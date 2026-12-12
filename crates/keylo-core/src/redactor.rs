//! Replaces secret values in command output with `[keylo:name]` before an agent sees it. Catches
//! accidental leaks (a command that echoes its token), not deliberate ones: a command can still
//! transform a value (base64, reversed) so it no longer matches.

use zeroize::Zeroize;

/// Shorter values would match ordinary text, so they aren't redacted.
pub const MIN_LENGTH: usize = 4;

#[derive(Default)]
pub struct OutputRedactor {
    labels: Vec<(String, String)>,
    longest: usize,
}

impl OutputRedactor {
    pub fn new() -> Self {
        Self::default()
    }

    /// Length (in bytes) of the longest value, so streaming callers know how much to hold back.
    pub fn longest_value(&self) -> usize {
        self.longest
    }

    pub fn add(&mut self, name: &str, value: &str) {
        // Values imported from files often end with a newline the output won't repeat.
        for variant in [value, value.trim()] {
            if variant.chars().count() < MIN_LENGTH || self.labels.iter().any(|(v, _)| v == variant) {
                continue;
            }
            self.labels.push((variant.to_string(), format!("[keylo:{name}]")));
            self.longest = self.longest.max(variant.len());
        }
        // Longest first, so a value containing another is replaced whole.
        self.labels.sort_by(|a, b| b.0.len().cmp(&a.0.len()));
    }

    /// Replaces every value in `text` with its label. Matches that overlap (the end of one value is
    /// the start of another, or a value overlaps itself) are merged and replaced as one span, so no
    /// fragment of either survives; the label is that of the longest value starting first.
    pub fn redact(&self, text: &str) -> String {
        // (start, end, label) of every occurrence of every value, overlapping ones included.
        let mut spans: Vec<(usize, usize, usize)> = Vec::new();
        for (idx, (value, _)) in self.labels.iter().enumerate() {
            let mut from = 0;
            while let Some(at) = text[from..].find(value.as_str()) {
                let start = from + at;
                spans.push((start, start + value.len(), idx));
                from = start + text[start..].chars().next().map_or(1, char::len_utf8);
            }
        }
        if spans.is_empty() {
            return text.to_string();
        }
        spans.sort_by(|a, b| a.0.cmp(&b.0).then(b.1.cmp(&a.1)));
        let mut out = String::with_capacity(text.len());
        let mut copied = 0;
        let mut k = 0;
        while k < spans.len() {
            let (start, mut end, idx) = spans[k];
            out.push_str(&text[copied..start]);
            k += 1;
            while k < spans.len() && spans[k].0 < end {
                end = end.max(spans[k].1);
                k += 1;
            }
            out.push_str(&self.labels[idx].1);
            copied = end;
        }
        out.push_str(&text[copied..]);
        out
    }
}

impl Drop for OutputRedactor {
    fn drop(&mut self) {
        for (v, _) in self.labels.iter_mut() {
            v.zeroize();
        }
    }
}

/// Masks anything in free text that looks like a credential, without knowing the values: well-known
/// token shapes (AWS access key ids, GitHub/GitLab/Slack/Stripe/OpenAI-style keys, Google API keys,
/// JWTs), `password=…`-style assignments, the word after "Bearer"/"Basic", and long random-looking
/// base64/hex runs. For text that may hold a value Keylo doesn't know about (its diagnostic log);
/// it errs toward masking.
pub fn mask_credentials(text: &str) -> String {
    const MASK: &str = "[redacted]";
    let is_token_char = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '+' | '/' | '=' | '.');
    let mut out = String::with_capacity(text.len());
    let mut after_scheme = false;
    let mut rest = text;
    while !rest.is_empty() {
        let split = rest.find(|c: char| !is_token_char(c)).unwrap_or(rest.len());
        if split == 0 {
            let c = rest.chars().next().unwrap();
            out.push(c);
            rest = &rest[c.len_utf8()..];
            continue;
        }
        let (token, tail) = rest.split_at(split);
        rest = tail;
        // Keep a sentence's final period out of the token.
        let (core, dots) = match token.trim_end_matches('.') {
            "" => (token, ""),
            t => (t, &token[t.len()..]),
        };
        if after_scheme && core.len() >= 8 {
            out.push_str(MASK);
        } else if looks_like_credential(core) {
            out.push_str(MASK);
        } else if let Some((key, _)) = core.split_once('=').filter(|(k, v)| !v.is_empty() && is_secret_key(k)) {
            out.push_str(key);
            out.push('=');
            out.push_str(MASK);
        } else {
            out.push_str(core);
        }
        out.push_str(dots);
        after_scheme = core.eq_ignore_ascii_case("bearer") || core.eq_ignore_ascii_case("basic");
    }
    out
}

fn is_secret_key(key: &str) -> bool {
    let k = key.to_ascii_lowercase();
    ["password", "passwd", "pwd", "secret", "token", "api_key", "apikey", "api-key", "access_key", "private_key", "auth"]
        .iter()
        .any(|w| k.ends_with(w))
}

fn looks_like_credential(t: &str) -> bool {
    let tail_ok = |prefix: &str, min: usize| {
        t.strip_prefix(prefix).is_some_and(|r| r.len() >= min && r.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-'))
    };
    // AWS access key ids.
    if (t.starts_with("AKIA") || t.starts_with("ASIA")) && t.len() >= 20 && t.chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit()) {
        return true;
    }
    const PREFIXES: &[&str] = &[
        "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", "glpat-", "xoxb-", "xoxp-", "xoxa-", "xoxr-", "xoxs-", "sk-", "sk_live_",
        "sk_test_", "rk_live_", "rk_test_", "whsec_", "AIza", "npm_", "pypi-",
    ];
    if PREFIXES.iter().any(|p| tail_ok(p, 16)) {
        return true;
    }
    // JWTs: three base64url parts, the first a JSON header.
    if t.starts_with("eyJ") && t.len() >= 30 && t.matches('.').count() == 2 {
        return true;
    }
    if t.contains('.') || t.len() < 32 {
        return false;
    }
    // Long random-looking runs: hex (hashes and keys), or base64 mixing cases and digits. Paths have
    // short segments between slashes on average; random base64 doesn't.
    if t.chars().all(|c| c.is_ascii_hexdigit()) {
        return true;
    }
    let slashes = t.matches('/').count();
    (t.len() - slashes) / (slashes + 1) >= 10
        && t.chars().any(|c| c.is_ascii_digit())
        && t.chars().any(|c| c.is_ascii_uppercase())
        && t.chars().any(|c| c.is_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_longest_first_and_trimmed() {
        let mut r = OutputRedactor::new();
        r.add("short", "abcd");
        r.add("long", "abcdefgh\n");
        assert_eq!(r.redact("x abcdefgh y abcd"), "x [keylo:long] y [keylo:short]");
    }

    #[test]
    fn ignores_tiny_values() {
        let mut r = OutputRedactor::new();
        r.add("t", "abc");
        assert_eq!(r.redact("abc"), "abc");
    }

    #[test]
    fn masks_credential_shapes() {
        let m = mask_credentials;
        assert_eq!(m("key AKIAIOSFODNN7EXAMPLE failed."), "key [redacted] failed.");
        assert_eq!(m("token ghp_abcdefghijklmnopqrstuvwxyz0123456789!"), "token [redacted]!");
        assert_eq!(m("Authorization: Bearer abc.def-ghij"), "Authorization: Bearer [redacted]");
        assert_eq!(m("url?password=hunter22&x=1"), "url?password=[redacted]&x=1");
        assert_eq!(m("jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc123"), "jwt [redacted]");
        assert_eq!(m("blob wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY end"), "blob [redacted] end");
        // Ordinary text survives: names, paths, uuids, file names.
        let plain = "secret 'aws/api-key' not found in C:/Users/me/AppData/Local/Keylo/config.json (550e8400-e29b-41d4-a716-446655440000)";
        assert_eq!(m(plain), plain);
    }
}
