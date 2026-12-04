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

/// Splits a URL into (lowercased host without port, path starting with `/`, query/fragment dropped).
fn host_and_path(url: &str) -> Option<(String, String)> {
    let rest = url.split_once("://").map(|(_, r)| r).unwrap_or(url);
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let authority = authority.rsplit_once('@').map(|(_, h)| h).unwrap_or(authority);
    let host = authority.split(':').next()?.trim().to_ascii_lowercase();
    if host.is_empty() {
        return None;
    }
    let path = path.split(['?', '#']).next().unwrap_or("/");
    Some((host, path.to_string()))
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
        Some(i) => (&rest[..i], rest[i..].to_string()),
        None => (rest, String::new()),
    };
    let host = hostpart.split(':').next().unwrap_or("").trim().to_ascii_lowercase();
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
        host_ok && path.starts_with(&self.path)
    }
}

/// Whether a `method` request to `url` is allowed by `rules`. An empty policy is unrestricted.
pub fn allows(rules: &[String], method: &str, url: &str) -> bool {
    if rules.is_empty() {
        return true;
    }
    let Some((host, path)) = host_and_path(url) else {
        return false;
    };
    rules.iter().filter_map(|r| parse(r)).any(|r| r.matches(method, &host, &path))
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
    fn port_userinfo_and_scheme_are_ignored_for_host() {
        let r = p(&["localhost"]);
        assert!(allows(&r, "GET", "http://localhost:8080/x"));
        assert!(allows(&r, "GET", "http://user:pw@localhost/x"));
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
