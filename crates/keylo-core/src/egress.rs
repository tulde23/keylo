//! Egress allowlists: an optional per-secret policy that limits where the secret's value may be
//! sent by `call_with_secrets`. It turns Keylo's audit ("you can see what an agent did") into
//! prevention ("the value is never injected into a request to an unapproved destination").
//!
//! A rule is `[METHODS ]host[/path-prefix]`:
//!   api.github.com                      any method, any path on that host
//!   *.github.com                        that host or any subdomain of it
//!   GET,POST api.github.com/repos/      only GET and POST under /repos/
//!
//! A secret with **no** rules is unrestricted — egress is opt-in. A secret **with** rules allows a
//! request only if at least one rule matches it (deny by default within the policy). A placeholder
//! left in the URL host can't match a rule, so a value smuggled into the host fails closed.
//!
//! A URL is parsed once, with the parser ureq itself uses, into a canonical [`Target`]: userinfo is
//! refused, the path is normalized (unreserved escapes decoded, dot segments resolved), and the
//! request sends that exact URI. A rule's path matches on segment boundaries (`/repos` covers
//! `/repos/x`, not `/reposX`). With rules, plain HTTP is allowed only to this machine.

use ureq::http::Uri;

/// A request destination, parsed once with the same parser ureq uses (`http::Uri`) and put in a
/// canonical form. The egress check runs on this, and `call_with_secrets` sends exactly
/// [`Target::uri`], so what was checked is what goes on the wire: no second parse can disagree.
#[derive(Debug, Clone)]
pub struct Target {
    /// The canonical URI to send: scheme, host (and port), normalized path, query. No userinfo,
    /// no fragment.
    pub uri: Uri,
    /// "http" or "https".
    pub scheme: String,
    /// Lowercased host without port (an IPv6 literal keeps its brackets).
    pub host: String,
    /// Normalized path, starting with `/`, without the query.
    pub path: String,
}

impl Target {
    /// Plain HTTP is allowed only to this machine (localhost, 127.0.0.0/8, ::1): a secret must
    /// never cross a network unencrypted.
    pub fn plaintext_ok(&self) -> bool {
        self.scheme == "https" || is_loopback(&self.host)
    }
}

fn is_loopback(host: &str) -> bool {
    let h = host.trim_start_matches('[').trim_end_matches(']');
    h == "localhost" || h.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// Parses `url` into a [`Target`], or says why it can't be used. Refuses anything ambiguous: a
/// scheme other than http/https, userinfo (`user@host`, the classic way to make a URL look like it
/// goes somewhere else), backslashes, bad percent-escapes.
pub fn target(url: &str) -> Result<Target, String> {
    let url = url.trim();
    if url.contains(|c: char| c == '\\' || c.is_whitespace() || c.is_control()) {
        return Err("The URL can't contain spaces, control characters or backslashes.".into());
    }
    let uri: Uri = url.parse().map_err(|_| "The URL isn't valid.".to_string())?;
    let scheme = uri.scheme_str().unwrap_or("").to_ascii_lowercase();
    if scheme != "https" && scheme != "http" {
        return Err("The URL must start with https://.".into());
    }
    let Some(authority) = uri.authority() else { return Err("The URL has no host.".into()) };
    if authority.as_str().contains('@') {
        return Err("The URL can't contain a user name or password before the host (user@host). Use auth or headers instead.".into());
    }
    let host = authority.host().to_ascii_lowercase();
    if host.is_empty() {
        return Err("The URL has no host.".into());
    }
    let path = normalize_path(uri.path()).ok_or_else(|| "The URL's path has an invalid percent-escape.".to_string())?;
    let rebuilt = match uri.query() {
        Some(q) => format!("{scheme}://{}{path}?{q}", authority.as_str()),
        None => format!("{scheme}://{}{path}", authority.as_str()),
    };
    let uri: Uri = rebuilt.parse().map_err(|_| "The URL isn't valid.".to_string())?;
    // Belt and braces: the URI we'll send must still say what we checked.
    if uri.host().map(str::to_ascii_lowercase).as_deref() != Some(host.as_str()) || uri.path() != path {
        return Err("The URL isn't valid.".into());
    }
    Ok(Target { uri, scheme, host, path })
}

fn unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')
}

/// RFC 3986 normalization: percent-escapes of unreserved characters are decoded (`%2e` → `.`),
/// other escapes are uppercased, and dot segments are resolved (`/a/./b/../c` → `/a/c`). An
/// encoded separator (`%2F`, `%5C`) stays encoded: see [`has_encoded_separator`].
fn normalize_path(raw: &str) -> Option<String> {
    let raw = if raw.is_empty() { "/" } else { raw };
    let mut segments: Vec<String> = Vec::new();
    let parts: Vec<&str> = raw.strip_prefix('/').unwrap_or(raw).split('/').collect();
    let last = parts.len() - 1;
    for (i, part) in parts.iter().enumerate() {
        let bytes = part.as_bytes();
        let mut seg: Vec<u8> = Vec::with_capacity(part.len());
        let mut j = 0;
        while j < bytes.len() {
            if bytes[j] == b'%' {
                let hex = bytes.get(j + 1..j + 3)?;
                let v = u8::from_str_radix(std::str::from_utf8(hex).ok()?, 16).ok()?;
                if unreserved(v) {
                    seg.push(v);
                } else {
                    seg.extend_from_slice(format!("%{v:02X}").as_bytes());
                }
                j += 3;
            } else {
                seg.push(bytes[j]);
                j += 1;
            }
        }
        let seg = String::from_utf8(seg).ok()?;
        match seg.as_str() {
            "." | ".." => {
                if seg == ".." {
                    segments.pop();
                }
                // "/a/b/.." is "/a/": a trailing dot segment leaves a trailing slash.
                if i == last {
                    segments.push(String::new());
                }
            }
            _ => segments.push(seg),
        }
    }
    Some(format!("/{}", segments.join("/")))
}

/// An encoded `/` or `\` in a path: some servers decode it into a separator, so a request could
/// match a path rule here and reach another path there. Refused for path-limited rules.
fn has_encoded_separator(path: &str) -> bool {
    let p = path.to_ascii_uppercase();
    p.contains("%2F") || p.contains("%5C")
}

struct Rule {
    methods: Vec<String>,
    host: String,
    wildcard: bool,
    path: String,
}

fn parse(rule: &str) -> Option<Rule> {
    let rule = rule.trim();
    if rule.is_empty() {
        return None;
    }
    // An optional leading "METHODS " token: letters and commas only, before the first space.
    let (methods, rest): (Vec<String>, &str) = match rule.split_once(' ') {
        Some((m, r))
            if m.chars().all(|c| c.is_ascii_alphabetic() || c == ',')
                && m.chars().any(|c| c.is_ascii_alphabetic()) =>
        {
            (m.split(',').filter(|s| !s.is_empty()).map(|s| s.to_ascii_uppercase()).collect(), r.trim())
        }
        _ => (Vec::new(), rule),
    };
    let rest = rest.split_once("://").map(|(_, r)| r).unwrap_or(rest);
    let (hostpart, path) = match rest.find('/') {
        Some(i) => (&rest[..i], normalize_path(&rest[i..])?),
        None => (rest, String::new()),
    };
    // An IPv6 literal keeps its brackets ("[::1]:8080" → "[::1]"), as the parsed request host does.
    let host = match hostpart.find(']') {
        Some(i) if hostpart.starts_with('[') => &hostpart[..=i],
        _ => hostpart.split(':').next().unwrap_or(""),
    };
    let host = host.trim().to_ascii_lowercase();
    if host.is_empty() || host.contains(|c: char| c.is_whitespace()) {
        return None;
    }
    let (host, wildcard) = match host.strip_prefix("*.") {
        Some(h) if !h.is_empty() => (h.to_string(), true),
        _ => (host, false),
    };
    Some(Rule { methods, host, wildcard, path })
}

impl Rule {
    fn matches(&self, method: &str, host: &str, path: &str) -> bool {
        if !self.methods.is_empty() && !self.methods.iter().any(|m| m.eq_ignore_ascii_case(method)) {
            return false;
        }
        let host_ok = if self.wildcard {
            host == self.host || host.ends_with(&format!(".{}", self.host))
        } else {
            host == self.host
        };
        host_ok && self.path_matches(path)
    }

    /// The rule's path is a prefix on segment boundaries: `/repos` covers `/repos` and `/repos/x`,
    /// not `/reposX`; `/repos/` covers everything under `/repos/`. A path-limited rule refuses an
    /// encoded separator, which a server might decode into a different path.
    fn path_matches(&self, path: &str) -> bool {
        if self.path.is_empty() || self.path == "/" {
            return true;
        }
        if has_encoded_separator(path) {
            return false;
        }
        if self.path.ends_with('/') {
            path.starts_with(&self.path)
        } else {
            path == self.path || path.strip_prefix(self.path.as_str()).is_some_and(|rest| rest.starts_with('/'))
        }
    }
}

/// Whether a `method` request to `url` is allowed by `rules`. An empty policy is unrestricted; with
/// rules, a URL that doesn't parse cleanly (see [`target`]) or isn't HTTPS (except to this machine)
/// is denied.
pub fn allows(rules: &[String], method: &str, url: &str) -> bool {
    if rules.is_empty() {
        return true;
    }
    target(url).is_ok_and(|t| allows_target(rules, method, &t))
}

/// [`allows`] for an already parsed [`Target`].
pub fn allows_target(rules: &[String], method: &str, t: &Target) -> bool {
    if rules.is_empty() {
        return true;
    }
    t.plaintext_ok() && rules.iter().filter_map(|r| parse(r)).any(|r| r.matches(method, &t.host, &t.path))
}

impl Rule {
    /// Host-only match, ignoring method and path. Used by the sandbox egress **proxy** (Phase 4): a
    /// `CONNECT host:port` tunnel is opaque — no method or path is visible — so the proxy can only
    /// decide by host. It allows the tunnel if some rule would permit *any* request to that host; the
    /// per-method/per-path narrowing still applies to `call_with_secrets` on the broker surface.
    fn host_matches(&self, host: &str) -> bool {
        if self.wildcard {
            host == self.host || host.ends_with(&format!(".{}", self.host))
        } else {
            host == self.host
        }
    }
}

/// Whether a bare `host` is reachable under `rules` (host-level, for the egress proxy's `CONNECT`
/// decision). Empty rules mean unrestricted, matching [`allows`]. A placeholder left in the host
/// can't match a rule, so it fails closed.
pub fn host_allowed(rules: &[String], host: &str) -> bool {
    if rules.is_empty() {
        return true;
    }
    let host = host.split(':').next().unwrap_or(host).trim().to_ascii_lowercase();
    if host.is_empty() {
        return false;
    }
    rules.iter().filter_map(|r| parse(r)).any(|r| r.host_matches(&host))
}

/// Whether a rule string is well-formed (for validation at set-time).
pub fn valid(rule: &str) -> bool {
    parse(rule).is_some()
}

/// A short, human description of a policy, for errors and display.
pub fn describe(rules: &[String]) -> String {
    rules.join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(rules: &[&str]) -> Vec<String> {
        rules.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn host_allowed_decides_by_host_for_the_proxy() {
        // Empty policy: anything.
        assert!(host_allowed(&[], "api.github.com"));
        // A method/path rule still permits the host at the tunnel level.
        let r = p(&["GET,POST api.github.com/repos/"]);
        assert!(host_allowed(&r, "api.github.com"));
        assert!(host_allowed(&r, "api.github.com:443"));
        assert!(!host_allowed(&r, "evil.example"));
        // Wildcards match host and subdomains only.
        let w = p(&["*.github.com"]);
        assert!(host_allowed(&w, "api.github.com"));
        assert!(host_allowed(&w, "github.com"));
        assert!(!host_allowed(&w, "github.com.evil.com"));
        // A placeholder left in the host fails closed.
        assert!(!host_allowed(&p(&["api.github.com"]), "{{host}}"));
    }

    #[test]
    fn empty_policy_allows_anything() {
        assert!(allows(&[], "GET", "https://anywhere.example/x"));
    }

    #[test]
    fn host_must_match() {
        let r = p(&["api.github.com"]);
        assert!(allows(&r, "GET", "https://api.github.com/user"));
        assert!(allows(&r, "POST", "https://api.github.com/repos/x"));
        assert!(!allows(&r, "GET", "https://evil.example/api.github.com"));
        assert!(!allows(&r, "GET", "https://raw.github.com/x"));
    }

    #[test]
    fn wildcard_matches_host_and_subdomains_only() {
        let r = p(&["*.github.com"]);
        assert!(allows(&r, "GET", "https://github.com/x"));
        assert!(allows(&r, "GET", "https://api.github.com/x"));
        assert!(!allows(&r, "GET", "https://github.com.evil.com/x"));
        assert!(!allows(&r, "GET", "https://notgithub.com/x"));
    }

    #[test]
    fn method_and_path_are_enforced() {
        let r = p(&["GET,POST api.github.com/repos/"]);
        assert!(allows(&r, "GET", "https://api.github.com/repos/o/r"));
        assert!(allows(&r, "post", "https://api.github.com/repos/o/r?page=2"));
        assert!(!allows(&r, "DELETE", "https://api.github.com/repos/o/r"));
        assert!(!allows(&r, "GET", "https://api.github.com/user"));
    }

    #[test]
    fn port_and_scheme_are_ignored_for_host() {
        let r = p(&["localhost"]);
        assert!(allows(&r, "GET", "http://localhost:8080/x"));
        assert!(allows(&r, "GET", "https://localhost/x"));
    }

    /// The audit's bypass: the host is evil.com (everything after '?' is the query), but the old
    /// splitter took the text after the last '@' and checked api.github.com.
    #[test]
    fn a_query_or_fragment_with_an_at_sign_cannot_fake_the_host() {
        let r = p(&["api.github.com"]);
        assert!(!allows(&r, "GET", "https://evil.com?@api.github.com/"));
        assert!(!allows(&r, "GET", "https://evil.com#@api.github.com/"));
        assert!(!allows(&r, "GET", "https://evil.com/?x=@api.github.com/"));
        let t = target("https://evil.com?@api.github.com/").unwrap();
        assert_eq!(t.host, "evil.com");
        assert_eq!(t.uri.host(), Some("evil.com"));
    }

    #[test]
    fn userinfo_is_refused() {
        let r = p(&["api.github.com", "localhost"]);
        assert!(!allows(&r, "GET", "https://user:pw@api.github.com/x"));
        assert!(!allows(&r, "GET", "https://api.github.com@evil.com/x"));
        assert!(!allows(&r, "GET", "http://user:pw@localhost/x"));
        assert!(target("https://a@api.github.com/").is_err());
    }

    #[test]
    fn plain_http_only_to_this_machine() {
        let r = p(&["api.github.com", "localhost", "127.0.0.1", "[::1]"]);
        assert!(!allows(&r, "GET", "http://api.github.com/x"));
        assert!(allows(&r, "GET", "https://api.github.com/x"));
        assert!(allows(&r, "GET", "http://127.0.0.1:8080/x"));
        assert!(allows(&r, "GET", "http://[::1]:8080/x"));
        assert!(!target("http://example.com/").unwrap().plaintext_ok());
        assert!(target("http://localhost/").unwrap().plaintext_ok());
        assert!(target("ftp://api.github.com/").is_err());
        assert!(target("api.github.com/x").is_err());
    }

    #[test]
    fn odd_urls_are_refused() {
        let r = p(&["api.github.com"]);
        assert!(!allows(&r, "GET", "https://api.github.com\\@evil.com/"));
        assert!(!allows(&r, "GET", "https://api.github.com /x"));
        assert!(!allows(&r, "GET", "https://api.github.com/%zz"));
    }

    #[test]
    fn paths_are_normalized_before_matching() {
        let r = p(&["api.github.com/repos/"]);
        assert!(!allows(&r, "GET", "https://api.github.com/repos/../admin"));
        assert!(!allows(&r, "GET", "https://api.github.com/repos/%2e%2e/admin"));
        assert!(!allows(&r, "GET", "https://api.github.com/repos/%2E%2E/admin"));
        assert!(!allows(&r, "GET", "https://api.github.com/repos/./../admin"));
        assert!(allows(&r, "GET", "https://api.github.com/repos/./o/r"));
        assert!(allows(&r, "GET", "https://api.github.com/x/../repos/o"));
        assert!(allows(&r, "GET", "https://api.github.com/%72epos/o"));
        // An encoded separator could be decoded by the server into another path.
        assert!(!allows(&r, "GET", "https://api.github.com/repos/..%2Fadmin"));
        assert!(!allows(&r, "GET", "https://api.github.com/repos/x%2f..%2f..%2fadmin"));
        assert!(!allows(&r, "GET", "https://api.github.com/repos/x%5C..%5Cadmin"));
        // A host-only rule doesn't care about the path (GitLab-style ids keep working).
        assert!(allows(&p(&["gitlab.com"]), "GET", "https://gitlab.com/api/v4/projects/g%2Fp"));
        // The URI that would be sent is the normalized one.
        let t = target("https://api.github.com/x/../repos/%7eo?q=1#frag").unwrap();
        assert_eq!(t.path, "/repos/~o");
        assert_eq!(t.uri.to_string(), "https://api.github.com/repos/~o?q=1");
    }

    #[test]
    fn rule_paths_match_on_segment_boundaries() {
        let r = p(&["api.github.com/repos"]);
        assert!(allows(&r, "GET", "https://api.github.com/repos"));
        assert!(allows(&r, "GET", "https://api.github.com/repos/o/r"));
        assert!(!allows(&r, "GET", "https://api.github.com/reposX"));
        assert!(!allows(&r, "GET", "https://api.github.com/repos-evil/x"));
        let slash = p(&["api.github.com/repos/"]);
        assert!(allows(&slash, "GET", "https://api.github.com/repos/o"));
        assert!(!allows(&slash, "GET", "https://api.github.com/reposX/o"));
        assert!(allows(&p(&["api.github.com/"]), "GET", "https://api.github.com/anything"));
    }

    #[test]
    fn a_placeholder_in_the_host_fails_closed() {
        let r = p(&["api.github.com"]);
        assert!(!allows(&r, "GET", "https://{{HOST}}/x"));
    }

    #[test]
    fn any_rule_matching_allows() {
        let r = p(&["api.stripe.com", "api.github.com"]);
        assert!(allows(&r, "GET", "https://api.github.com/x"));
        assert!(allows(&r, "GET", "https://api.stripe.com/x"));
        assert!(!allows(&r, "GET", "https://api.openai.com/x"));
    }

    #[test]
    fn validation() {
        assert!(valid("api.github.com"));
        assert!(valid("GET api.github.com/repos/"));
        assert!(valid("*.github.com"));
        assert!(!valid(""));
        assert!(!valid("   "));
    }
}
