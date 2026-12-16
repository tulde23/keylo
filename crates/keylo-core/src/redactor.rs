//! Replaces secret values in command output and API responses with `[keylo:name]` before an agent
//! sees them. Each value is matched as it is, trimmed, and in the encodings programs commonly print
//! a value in: base64 (standard and URL-safe, with or without padding, wrapped at 64 or 76
//! characters, or as part of a longer base64 stream), hex (lower and upper case), percent-encoded
//! (as URLs and forms write it) and JSON-escaped. A multi-line value (a PEM key) is also matched
//! with either line ending. And the random-looking runs of a long value (a key's base64 lines, a
//! token) are matched on their own and by any [`WINDOW`] characters of them, so a value printed a
//! line at a time, cut short, wrapped at another width or broken up by color codes is still caught
//! ([`random_runs`]). It catches accidental leaks and casual re-encoding,
//! not deliberate ones: a value reversed, split up, compressed, encrypted, or encoded some other way
//! still gets through. The defense against a deliberate leak is the command and egress allowlists.
//!
//! [`OutputRedactor`] works on a whole text; [`StreamRedactor`] on a byte stream that arrives in
//! chunks (a value split across chunks is still caught). Both use the same [`Patterns`].

use std::collections::HashMap;

use zeroize::Zeroize;

/// Shorter values would match ordinary text, so they aren't redacted.
pub const MIN_LENGTH: usize = 4;
/// Base64 and hex forms are matched only for values of at least this many bytes: the encodings of
/// shorter ones are short enough to turn up in ordinary output (hashes, ids, other base64).
pub const MIN_ENCODED_VALUE: usize = 6;
/// And only encoded forms (or the stable part of one) of at least this many characters.
pub const MIN_ENCODED_FORM: usize = 8;
/// A random-looking run of a value (see [`random_runs`]) at least this long is matched on its own:
/// programs print a multi-line value a line at a time, or one quoted piece per line (Node's
/// `util.inspect` writes `'…\n' +` pieces).
pub const MIN_RUN: usize = 12;
/// And any this many characters of such a run, for a value printed cut short, wrapped at another
/// width, or broken up by color codes. Twenty random base64 characters (about 120 bits) don't turn
/// up in ordinary output by chance.
pub const WINDOW: usize = 20;
/// Runs are taken only from values at least this long (keys and tokens, not short passwords) or of
/// several lines.
pub const MIN_RUNS_VALUE: usize = 24;

/// Every value's byte patterns, indexed by their first four bytes so a scan checks only the few that
/// could start at each position. Values are wiped when dropped.
#[derive(Clone, Default)]
pub struct Patterns {
    /// Pattern bytes, and the label each one is replaced with.
    pats: Vec<(Vec<u8>, usize)>,
    labels: Vec<Vec<u8>>,
    /// First four bytes → patterns starting with them, longest first.
    index: HashMap<[u8; 4], Vec<usize>>,
    /// Bytes some pattern starts with, for a fast skip.
    first: [u64; 4],
    longest: usize,
}

/// What starts at a position in the scanned bytes.
pub enum At {
    /// The pattern with this index (the longest that matches) starts here, this long.
    Match(usize, usize),
    /// No pattern starts here.
    No,
    /// Can't tell until more bytes arrive.
    Wait,
}

impl Patterns {
    pub fn is_empty(&self) -> bool {
        self.pats.is_empty()
    }

    /// Length in bytes of the longest pattern (an encoded form can be longer than the value).
    pub fn longest(&self) -> usize {
        self.longest
    }

    pub fn len(&self) -> usize {
        self.pats.len()
    }

    /// Registers `value` under `name`: the value, its trimmed form, and their encodings.
    pub fn add(&mut self, name: &str, value: &str) {
        let label = self.label(name);
        let mut variants = vec![value];
        if value.trim() != value {
            variants.push(value.trim());
        }
        for v in variants {
            if v.chars().count() < MIN_LENGTH {
                continue;
            }
            self.push(v.as_bytes(), label);
            for form in text_forms(v) {
                self.push(&form, label);
            }
            for form in encoded_forms(v.as_bytes()) {
                self.push(&form, label);
            }
        }
        if value.contains('\n') {
            self.add_lines(value, label);
        }
        if value.contains('\n') || value.chars().count() >= MIN_RUNS_VALUE {
            self.add_runs(value, label);
        }
    }

    /// A multi-line value, whole with either line ending (and as the text encodings print it).
    fn add_lines(&mut self, value: &str, label: usize) {
        let lf = value.replace("\r\n", "\n");
        let crlf = lf.replace('\n', "\r\n");
        for whole in [lf.trim(), crlf.trim()] {
            self.push(whole.as_bytes(), label);
            for form in text_forms(whole) {
                self.push(&form, label);
            }
        }
    }

    /// The value's random-looking runs, whole and by every [`WINDOW`] characters, each as printed
    /// plainly, in a Windows path ('/' turned to '\'), and escaped in JSON or a string literal.
    fn add_runs(&mut self, value: &str, label: usize) {
        for run in random_runs(value) {
            let n = run.len(); // runs are ASCII
            let pieces = std::iter::once(run).chain((n > WINDOW).then(|| (0..=n - WINDOW).map(move |i| &run[i..i + WINDOW])).into_iter().flatten());
            for piece in pieces {
                self.push(piece.as_bytes(), label);
                if piece.contains('/') {
                    for slash in ["\\", "\\\\", "\\/"] {
                        let mut form = piece.replace('/', slash);
                        self.push(form.as_bytes(), label);
                        form.zeroize();
                    }
                }
            }
        }
    }

    /// Registers a binary value (a certificate, a keystore) under `name`: its raw bytes (for byte
    /// streams) and its base64 and hex forms, the ways a program would print it.
    pub fn add_binary(&mut self, name: &str, value: &[u8]) {
        if value.len() < MIN_LENGTH {
            return;
        }
        let label = self.label(name);
        self.push(value, label);
        for form in encoded_forms(value) {
            self.push(&form, label);
        }
    }

    fn label(&mut self, name: &str) -> usize {
        let label = format!("[keylo:{name}]").into_bytes();
        match self.labels.iter().position(|l| *l == label) {
            Some(i) => i,
            None => {
                self.labels.push(label);
                self.labels.len() - 1
            }
        }
    }

    fn push(&mut self, pattern: &[u8], label: usize) {
        if pattern.len() < MIN_LENGTH {
            return;
        }
        let key = key(pattern);
        let bucket = self.index.entry(key).or_default();
        if bucket.iter().any(|&i| self.pats[i].0 == pattern) {
            return; // the first label registered for a pattern keeps it
        }
        self.pats.push((pattern.to_vec(), label));
        let id = self.pats.len() - 1;
        // Longest first, so a value containing another is replaced whole.
        let pats = &self.pats;
        let at = bucket.partition_point(|&i| pats[i].0.len() >= pattern.len());
        bucket.insert(at, id);
        self.first[pattern[0] as usize / 64] |= 1 << (pattern[0] % 64);
        self.longest = self.longest.max(pattern.len());
    }

    /// The label pattern `id` is replaced with.
    pub fn label_of(&self, id: usize) -> &[u8] {
        &self.labels[self.pats[id].1]
    }

    /// What starts at `hay[i..]`. With `eof` false, `hay` may continue: a position where a pattern
    /// could still complete (a longer one first) is [`At::Wait`].
    pub fn at(&self, hay: &[u8], i: usize, eof: bool) -> At {
        let rest = &hay[i..];
        if rest.is_empty() || self.first[rest[0] as usize / 64] & (1 << (rest[0] % 64)) == 0 {
            return At::No;
        }
        if rest.len() < 4 {
            // Every pattern is at least 4 bytes, so nothing matches yet; one may still start here.
            if !eof && self.pats.iter().any(|(p, _)| p.starts_with(rest)) {
                return At::Wait;
            }
            return At::No;
        }
        let Some(bucket) = self.index.get(&key(rest)) else { return At::No };
        for &id in bucket {
            let p = &self.pats[id].0;
            if rest.starts_with(p) {
                return At::Match(id, p.len());
            }
            if !eof && rest.len() < p.len() && p.starts_with(rest) {
                return At::Wait;
            }
        }
        At::No
    }
}

impl Drop for Patterns {
    fn drop(&mut self) {
        for (p, _) in self.pats.iter_mut() {
            p.zeroize();
        }
    }
}

/// The runs of `value` made only of base64, base64url and hex characters (split at anything else:
/// spaces, line breaks, quotes, `\n` escapes, PEM armor) that are at least [`MIN_RUN`] long and
/// look random: upper case, lower case and digits mixed, or a long hex string. Words and field
/// names in a structured secret (a service-account JSON) aren't runs, so they aren't redacted
/// wherever they appear.
pub fn random_runs(value: &str) -> Vec<&str> {
    let run_char = |c: char| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=' | '-' | '_');
    value
        .split(|c: char| !run_char(c))
        .map(|t| t.trim_matches(|c| matches!(c, '-' | '_' | '=')))
        .filter(|t| t.len() >= MIN_RUN && looks_random(t))
        .collect()
}

fn looks_random(t: &str) -> bool {
    let b = t.as_bytes();
    let upper = b.iter().any(u8::is_ascii_uppercase);
    let lower = b.iter().any(u8::is_ascii_lowercase);
    let digit = b.iter().any(u8::is_ascii_digit);
    let hex = b.iter().all(u8::is_ascii_hexdigit);
    (upper && lower && digit) || (hex && digit && (upper || lower) && t.len() >= 32)
}

fn key(p: &[u8]) -> [u8; 4] {
    [p[0], p[1], p[2], p[3]]
}

/// The forms a text value takes when a program writes it into a URL, a form or a JSON document, as
/// they differ from the value itself.
fn text_forms(value: &str) -> Vec<Vec<u8>> {
    let mut out: Vec<String> = Vec::new();
    // Percent-encoding: strict (RFC 3986 unreserved characters kept), as encodeURIComponent writes
    // it, as a form (space as '+'), and as a path ('/' kept). Upper- and lower-case hex digits.
    let unreserved = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~');
    let percent = |keep: &dyn Fn(u8) -> bool, plus: bool, lower: bool| {
        let mut s = String::with_capacity(value.len() * 3);
        for &b in value.as_bytes() {
            if keep(b) {
                s.push(b as char);
            } else if plus && b == b' ' {
                s.push('+');
            } else if lower {
                s.push_str(&format!("%{b:02x}"));
            } else {
                s.push_str(&format!("%{b:02X}"));
            }
        }
        s
    };
    let component = |b: u8| unreserved(b) || matches!(b, b'!' | b'\'' | b'(' | b')' | b'*');
    let path = |b: u8| unreserved(b) || b == b'/';
    for lower in [false, true] {
        out.push(percent(&unreserved, false, lower));
        out.push(percent(&unreserved, true, lower));
        out.push(percent(&component, false, lower));
        out.push(percent(&path, false, lower));
    }
    // JSON string escapes: minimal (serde, JavaScript), every non-ASCII character as \uXXXX
    // (Python's default), and either with '/' escaped too (PHP).
    let minimal = serde_json::to_string(value).map(|j| j[1..j.len() - 1].to_string()).unwrap_or_default();
    let mut ascii = String::with_capacity(minimal.len());
    for c in minimal.chars() {
        if c.is_ascii() {
            ascii.push(c);
        } else {
            let mut units = [0u16; 2];
            for u in c.encode_utf16(&mut units) {
                ascii.push_str(&format!("\\u{u:04x}"));
            }
        }
    }
    for j in [minimal, ascii] {
        out.push(j.replace('/', "\\/"));
        out.push(j);
    }
    let mut forms: Vec<Vec<u8>> = Vec::new();
    for mut f in out {
        if f != value && !forms.iter().any(|x| x == f.as_bytes()) {
            forms.push(f.as_bytes().to_vec());
        }
        f.zeroize();
    }
    forms
}

/// The base64 and hex forms of `bytes` (none for values under [`MIN_ENCODED_VALUE`] bytes).
///
/// Base64 standing alone: padded and not, in both alphabets, and wrapped the way `base64` and PEM
/// files wrap it. Base64 of a longer text the value is part of: the value can start at any of three
/// offsets in a 3-byte group, and the characters that also depend on the bytes around it differ, so
/// for each offset the form is the run of characters that depend only on the value.
fn encoded_forms(bytes: &[u8]) -> Vec<Vec<u8>> {
    use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
    use base64::Engine;
    let n = bytes.len();
    if n < MIN_ENCODED_VALUE {
        return Vec::new();
    }
    let mut out: Vec<String> = Vec::new();
    for (padded, bare) in [(&STANDARD, &STANDARD_NO_PAD), (&URL_SAFE, &URL_SAFE_NO_PAD)] {
        out.push(padded.encode(bytes));
        out.push(bare.encode(bytes));
        for k in 0..3usize {
            let mut shifted = vec![0u8; k];
            shifted.extend_from_slice(bytes);
            let mut enc = bare.encode(&shifted);
            // Character c covers bits 6c..6c+6 of the shifted bytes: it depends only on the value when
            // those bits lie within the value's bits (8k .. 8(k+n)).
            let first = (8 * k).div_ceil(6);
            let end = 8 * (k + n) / 6;
            out.push(enc[first..end].to_string());
            enc.zeroize();
            shifted.zeroize();
        }
    }
    let wrapped = STANDARD.encode(bytes);
    for (width, newline) in [(76, "\n"), (64, "\n"), (76, "\r\n")] {
        if wrapped.len() > width {
            let lines: Vec<&str> = wrapped.as_bytes().chunks(width).map(|c| std::str::from_utf8(c).unwrap()).collect();
            out.push(lines.join(newline));
        }
    }
    let lower = hex::encode(bytes);
    out.push(lower.to_ascii_uppercase());
    out.push(lower);
    let mut forms: Vec<Vec<u8>> = Vec::new();
    for mut f in out {
        if f.len() >= MIN_ENCODED_FORM && !forms.iter().any(|x| x == f.as_bytes()) {
            forms.push(f.as_bytes().to_vec());
        }
        f.zeroize();
    }
    let mut wrapped = wrapped;
    wrapped.zeroize();
    forms
}

/// Replaces values in whole texts (a captured output, an API response).
#[derive(Default)]
pub struct OutputRedactor {
    patterns: Patterns,
}

impl OutputRedactor {
    pub fn new() -> Self {
        Self::default()
    }

    /// Length (in bytes) of the longest form of any value, so callers that cut text know how much
    /// could be the start of one.
    pub fn longest_value(&self) -> usize {
        self.patterns.longest()
    }

    /// Registers a text value (with its trimmed form and encodings).
    pub fn add(&mut self, name: &str, value: &str) {
        self.patterns.add(name, value);
    }

    /// Registers a binary value's encodings.
    pub fn add_binary(&mut self, name: &str, value: &[u8]) {
        self.patterns.add_binary(name, value);
    }

    /// Replaces every value in `text` with its label. Matches that overlap (the end of one value is
    /// the start of another, or a value overlaps itself) are merged and replaced as one span, so no
    /// fragment of either survives; the label is that of the longest value starting first.
    pub fn redact(&self, text: &str) -> String {
        let hay = text.as_bytes();
        if self.patterns.is_empty() {
            return text.to_string();
        }
        let mut out: Vec<u8> = Vec::with_capacity(hay.len());
        let mut copied = 0;
        let mut i = 0;
        while i < hay.len() {
            let At::Match(id, len) = self.patterns.at(hay, i, true) else {
                i += 1;
                continue;
            };
            // Extend through every match that starts inside this span.
            let mut end = i + len;
            let mut j = i + 1;
            while j < end {
                if let At::Match(_, l) = self.patterns.at(hay, j, true) {
                    end = end.max(j + l);
                }
                j += 1;
            }
            out.extend_from_slice(&hay[copied..i]);
            out.extend_from_slice(self.patterns.label_of(id));
            copied = end;
            i = end;
        }
        if copied == 0 {
            return text.to_string();
        }
        out.extend_from_slice(&hay[copied..]);
        // Patterns are whole UTF-8 strings (or ASCII), so cuts fall on character boundaries.
        String::from_utf8(out).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
    }
}

/// A byte-level streaming redactor: replaces each value with `[keylo:name]` in a stream that arrives
/// in arbitrary chunks. A value (or an encoded form of it) split across chunks is still caught: the
/// redactor holds back only the tail that is a prefix of some pattern (so at most the longest form's
/// length less one), and releases everything else at once. Overlapping matches are merged and
/// replaced as one span. It works on raw bytes, so non-UTF-8 output is redacted too.
#[derive(Clone, Default)]
pub struct StreamRedactor {
    patterns: Patterns,
    /// Bytes received but not yet released (a possible prefix of a value).
    pending: Vec<u8>,
}

impl StreamRedactor {
    /// From `(name, value)` pairs.
    pub fn new(secrets: &[(String, String)]) -> Self {
        let mut patterns = Patterns::default();
        for (name, value) in secrets {
            patterns.add(name, value);
        }
        StreamRedactor { patterns, pending: Vec::new() }
    }

    pub fn is_empty(&self) -> bool {
        self.patterns.is_empty()
    }

    /// Adds `chunk` and returns what can safely be released now.
    pub fn feed(&mut self, chunk: &[u8]) -> Vec<u8> {
        self.pending.extend_from_slice(chunk);
        self.drain(false)
    }

    /// End of stream: releases everything still held, redacted.
    pub fn finish(&mut self) -> Vec<u8> {
        self.drain(true)
    }

    fn drain(&mut self, eof: bool) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.pending.len());
        let mut i = 0;
        let hay = &self.pending;
        'scan: while i < hay.len() {
            match self.patterns.at(hay, i, eof) {
                At::No => {
                    out.push(hay[i]);
                    i += 1;
                }
                At::Wait => break,
                At::Match(id, len) => {
                    // Extend through any value overlapping this one, so the merged span goes whole.
                    let mut end = i + len;
                    let mut j = i + 1;
                    while j < end {
                        match self.patterns.at(hay, j, eof) {
                            At::Match(_, l) => end = end.max(j + l),
                            At::Wait => break 'scan,
                            At::No => {}
                        }
                        j += 1;
                    }
                    out.extend_from_slice(self.patterns.label_of(id));
                    i = end;
                }
            }
        }
        // Wipe the released bytes as they leave the buffer.
        drop(zeroize::Zeroizing::new(self.pending.drain(..i).collect::<Vec<u8>>()));
        out
    }
}

impl Drop for StreamRedactor {
    fn drop(&mut self) {
        self.pending.zeroize();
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
    fn redacts_a_multi_line_key_printed_a_line_at_a_time_or_with_other_line_endings() {
        // A made-up key, not a real one: four body lines between PEM armor.
        let body = [
            "MIGTAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBHkwdwIBAQQgZmFrZWtleWZvcnRl",
            "c3Rpbmdvbmx5bm90cmVhbG5vdHJlYWxub3RyZWFsbm90cmVhbG5vdHJlYWxub3Ry",
            "ZWFsbm90cmVhbG5vdHJlYWxub3RyZWFsbm90cmVhbG5vdHJlYWxub3RyZWFsbm90",
            "cmVhbG5vdHJlYWw=",
        ];
        let key = format!("-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n", body.join("\n"));
        let mut r = OutputRedactor::new();
        r.add("asc-key", &key);
        let leaked = |out: &str| body.iter().any(|l| out.contains(l));

        // The key used as a file name, in an error message with CRLF line endings.
        let message = format!("Error: ENOENT: no such file or directory, open 'C:\\tmp\\{}'", key.trim().replace('\n', "\r\n"));
        let out = r.redact(&message);
        assert!(!leaked(&out), "{out}");
        assert!(out.contains("[keylo:asc-key]"));

        // The same on Windows, where the path's '/' became '\\' (base64 has plenty of '/').
        let windows = r.redact(&message.replace('/', "\\"));
        assert!(!body.iter().any(|l| windows.contains(&l.replace('/', "\\"))), "{windows}");

        // Node printing the error object: one quoted piece per line, newlines escaped.
        let inspected = format!(
            "  path: 'C:\\\\tmp\\\\-----BEGIN PRIVATE KEY-----\\n' +\r\n{}    '-----END PRIVATE KEY-----'",
            body.iter().map(|l| format!("    '{l}\\n' +\r\n")).collect::<String>()
        );
        let out = r.redact(&inspected);
        assert!(!leaked(&out), "{out}");

        // One line alone, and the key as one line (newlines turned to spaces).
        assert!(!leaked(&r.redact(&format!("bad key line: {}", body[1]))));
        assert!(!leaked(&r.redact(&key.replace('\n', " "))));

        // Armor and short lines stay: they aren't secret and would match ordinary text.
        assert!(r.redact("-----BEGIN PRIVATE KEY-----").contains("BEGIN PRIVATE KEY"));
    }

    #[test]
    fn redacts_a_long_value_cut_short_rewrapped_or_broken_by_color_codes() {
        let body = "MIGTAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBHkwdwIBAQQgZmFrZWtleWZvcnRlc3Rpbmdvbmx5bm90cmVhbG5vdHJl";
        let key = format!("-----BEGIN PRIVATE KEY-----\n{}\n{}\n-----END PRIVATE KEY-----\n", &body[..64], &body[64..]);
        let mut r = OutputRedactor::new();
        r.add("k", &key);
        // No run of WINDOW characters of the body may survive.
        let leaked = |out: &str| (0..=body.len() - WINDOW).any(|i| out.contains(&body[i..i + WINDOW]));

        let cut = format!("invalid key {}...", &body[10..40]);
        assert!(!leaked(&r.redact(&cut)), "cut short");
        let folded: String = body.as_bytes().chunks(50).map(|c| format!("{}\n", std::str::from_utf8(c).unwrap())).collect();
        assert!(!leaked(&r.redact(&folded)), "wrapped at 50");
        let colored = format!("{}\x1b[1m{}\x1b[0m{}", &body[..30], &body[30..70], &body[70..]);
        assert!(!leaked(&r.redact(&colored)), "color codes");
        let api = "sk-proj-4Fq9xZ2LmN8vR3tY7wK1pQ6sD0hJ5gB";
        let mut r2 = OutputRedactor::new();
        r2.add("api", api);
        assert_eq!(r2.redact(&format!("key {}…", &api[..24])), "key [keylo:api]…");
    }

    #[test]
    fn words_in_a_structured_secret_are_not_redacted_alone() {
        let sa = r#"{
  "type": "service_account",
  "client_email": "builder@example-project.iam.gserviceaccount.com",
  "client_x509_cert_url": "https://www.googleapis.com/robot/v1/metadata/x509/builder",
  "private_key": "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7\n-----END PRIVATE KEY-----\n"
}"#;
        let mut r = OutputRedactor::new();
        r.add("sa", sa);
        let text = "type service_account, client_x509_cert_url, https://www.googleapis.com/robot/v1/metadata/x509/builder";
        assert_eq!(r.redact(text), text);
        // The key inside it is still caught on its own.
        assert!(r.redact("got MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7 here").contains("[keylo:sa]"));
    }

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
    fn a_stream_catches_an_encoded_form_split_across_chunks() {
        use base64::Engine;
        let value = "SUPERSECRET-123456";
        let input = format!("a {} b {} c {} d", base64::engine::general_purpose::STANDARD.encode(value), hex::encode(value), value);
        for step in 1..input.len() {
            let mut r = StreamRedactor::new(&[("api".into(), value.into())]);
            let mut out = Vec::new();
            for c in input.as_bytes().chunks(step) {
                out.extend(r.feed(c));
            }
            out.extend(r.finish());
            assert_eq!(String::from_utf8(out).unwrap(), "a [keylo:api] b [keylo:api] c [keylo:api] d", "step {step}");
        }
    }

    #[test]
    fn binary_values_are_matched_by_their_encodings() {
        use base64::Engine;
        let der = [0x30u8, 0x82, 0x01, 0x0a, 0x02, 0x82, 0x01, 0x01, 0x00, 0xc3];
        let mut r = OutputRedactor::new();
        r.add_binary("cert", &der);
        let b = base64::engine::general_purpose::STANDARD.encode(der);
        assert_eq!(r.redact(&format!("{b} {}", hex::encode(der))), "[keylo:cert] [keylo:cert]");
    }

    /// Timing for many secrets over a large output. Run with
    /// `cargo test --release -p keylo-core redaction_speed -- --ignored --nocapture`.
    #[test]
    #[ignore]
    fn redaction_speed() {
        use std::time::Instant;
        for secrets in [1usize, 50, 500] {
            let t = Instant::now();
            let mut r = OutputRedactor::new();
            for i in 0..secrets {
                r.add(&format!("s{i}"), &format!("sk-live-{i:04}-{}", "x9Q/+".repeat(8)));
            }
            let build = t.elapsed();
            let line = "2026-12-12T10:00:00Z INFO request id=8f14e45f ceea167a 5a36dedd4bea2543 ok {\"a\":\"b+c/d==\"}\n";
            let text = line.repeat(1_000_000 / line.len());
            let t = Instant::now();
            let out = r.redact(&text);
            let scan = t.elapsed();
            assert_eq!(out.len(), text.len());
            let mut s = StreamRedactor::new(&(0..secrets).map(|i| (format!("s{i}"), format!("sk-live-{i:04}-{}", "x9Q/+".repeat(8)))).collect::<Vec<_>>());
            let t = Instant::now();
            let mut n = 0;
            for c in text.as_bytes().chunks(8192) {
                n += s.feed(c).len();
            }
            n += s.finish().len();
            let stream = t.elapsed();
            assert_eq!(n, text.len());
            println!("{secrets} secrets ({} patterns): build {build:?}, 1 MB whole {scan:?}, 1 MB streamed {stream:?}", r.patterns.len());
        }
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
