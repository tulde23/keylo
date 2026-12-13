//! Egress allowlists: an optional per-secret policy that limits where the secret's value may be
//! sent by `call_with_secrets`. It turns Keylo's audit ("you can see what an agent did") into
//! prevention ("the value is never injected into a request to an unapproved destination").
//!
//! A rule is `[METHODS ]host[:port][/path-prefix]`:
//!   api.github.com                      any method, any path on that host (ports 443 and 80)
//!   *.github.com                        that host or any subdomain of it
//!   GET,POST api.github.com/repos/      only GET and POST under /repos/
//!   git.example.com:8443                only port 8443
//! Without a port a rule allows 443 and 80, except a rule for this machine (`localhost`, `127.0.0.1`,
//! `[::1]`), which allows any port.
//!
//! **Addresses.** A rule names a host, but a connection goes to an address. [`usable_addrs`] keeps
//! a name from reaching addresses its rule didn't mean: a wildcard rule reaches only public
//! addresses, a rule for an exact name also reaches private networks (10.x, 192.168.x, fc00::/7…),
//! and only a rule for the address itself (`127.0.0.1`, `169.254.169.254`, `localhost`) reaches this
//! machine, link-local addresses or cloud metadata services. So a name whose DNS points at
//! 127.0.0.1 can't turn an allowed site into a way into this machine.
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
    /// The port the request goes to (the scheme's default when the URL names none).
    pub port: u16,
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
    // A port that doesn't fit (`:65536`) parses but has no number: refuse it rather than guess.
    let names_port = authority.as_str().rsplit_once(']').map_or(authority.as_str(), |(_, rest)| rest).contains(':');
    if names_port && uri.port_u16().is_none_or(|p| p == 0) {
        return Err("The URL's port isn't valid.".into());
    }
    let port = uri.port_u16().unwrap_or(if scheme == "https" { 443 } else { 80 });
    Ok(Target { uri, scheme, host, path, port })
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

/// What a server could still read as a different path than the one checked, refused for path-limited
/// rules like an encoded separator: a dot segment carrying a matrix parameter (`..;x`, which Java
/// servers read as `..`), and an encoded `%` (`%252e`, which a server that decodes twice reads as `.`).
fn has_ambiguous_segment(path: &str) -> bool {
    let p = path.to_ascii_uppercase();
    p.contains("%25")
        || p.split('/').any(|seg| {
            let head = seg.split(';').next().unwrap_or("");
            let head = head.split("%3B").next().unwrap_or("");
            head.len() < seg.len() && matches!(head, "." | "..")
        })
}

struct Rule {
    methods: Vec<String>,
    host: String,
    wildcard: bool,
    path: String,
    /// The one port allowed; None: 443 and 80 (any port for this machine).
    port: Option<u16>,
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
    let (host, port) = match hostpart.find(']') {
        Some(i) if hostpart.starts_with('[') => (&hostpart[..=i], hostpart[i + 1..].strip_prefix(':')),
        _ => match hostpart.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (hostpart, None),
        },
    };
    let port = match port {
        Some(p) => Some(p.trim().parse::<u16>().ok().filter(|p| *p != 0)?),
        None => None,
    };
    let host = host.trim().to_ascii_lowercase();
    if host.is_empty() || host.contains(|c: char| c.is_whitespace()) {
        return None;
    }
    let (host, wildcard) = match host.strip_prefix("*.") {
        Some(h) if !h.is_empty() => (h.to_string(), true),
        _ => (host, false),
    };
    Some(Rule { methods, host, wildcard, path, port })
}

impl Rule {
    /// A rule's port, or without one 443 and 80; a rule for this machine allows any port.
    fn port_matches(&self, port: u16) -> bool {
        match self.port {
            Some(p) => p == port,
            None => port == 443 || port == 80 || (!self.wildcard && is_loopback(&self.host)),
        }
    }

    fn matches(&self, method: &str, host: &str, path: &str, port: u16) -> bool {
        if !self.methods.is_empty() && !self.methods.iter().any(|m| m.eq_ignore_ascii_case(method)) {
            return false;
        }
        let host_ok = if self.wildcard {
            host == self.host || host.ends_with(&format!(".{}", self.host))
        } else {
            host == self.host
        };
        host_ok && self.port_matches(port) && self.path_matches(path)
    }

    /// The rule's path is a prefix on segment boundaries: `/repos` covers `/repos` and `/repos/x`,
    /// not `/reposX`; `/repos/` covers everything under `/repos/`. A path-limited rule refuses an
    /// encoded separator, which a server might decode into a different path.
    fn path_matches(&self, path: &str) -> bool {
        if self.path.is_empty() || self.path == "/" {
            return true;
        }
        if has_encoded_separator(path) || has_ambiguous_segment(path) {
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
    t.plaintext_ok() && rules.iter().filter_map(|r| parse(r)).any(|r| r.matches(method, &t.host, &t.path, t.port))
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

/// Whether `host` on `port` is reachable under `rules` (host-level, for the egress proxy's `CONNECT`
/// decision). Empty rules mean unrestricted, matching [`allows`]. A placeholder left in the host
/// can't match a rule, so it fails closed.
pub fn host_allowed(rules: &[String], host: &str, port: u16) -> bool {
    if rules.is_empty() {
        return true;
    }
    let host = host.trim().to_ascii_lowercase();
    if host.is_empty() {
        return false;
    }
    rules.iter().filter_map(|r| parse(r)).any(|r| r.host_matches(&host) && r.port_matches(port))
}

// ------------------------------------------------------------------------------------ addresses

/// How far an address reaches, from the outside in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Reach {
    /// On the internet.
    Public,
    /// A private network: 10/8, 172.16/12, 192.168/16, 100.64/10 (carrier NAT), 198.18/15, fc00::/7.
    Private,
    /// This machine, its link (169.254/16 and fe80::/10, where cloud metadata services live),
    /// unspecified, multicast or broadcast addresses.
    Local,
}

/// The [`Reach`] of an address. An IPv4 address carried in IPv6 (mapped, NAT64, 6to4) counts as
/// that IPv4 address.
pub fn reach(ip: std::net::IpAddr) -> Reach {
    use std::net::{IpAddr, Ipv4Addr};
    let v4 = |v4: Ipv4Addr| {
        let o = v4.octets();
        if v4.is_loopback() || v4.is_link_local() || v4.is_unspecified() || v4.is_broadcast() || v4.is_multicast() || o[0] == 0 {
            Reach::Local
        } else if v4.is_private() || (o[0] == 100 && (o[1] & 0xc0) == 64) || (o[0] == 198 && (o[1] & 0xfe) == 18) {
            Reach::Private
        } else {
            Reach::Public
        }
    };
    match ip {
        IpAddr::V4(a) => v4(a),
        IpAddr::V6(a) => {
            if let Some(m) = a.to_ipv4_mapped() {
                return v4(m);
            }
            let s = a.segments();
            let embedded = |hi: u16, lo: u16| Ipv4Addr::new((hi >> 8) as u8, hi as u8, (lo >> 8) as u8, lo as u8);
            if s[0] == 0x64 && s[1] == 0xff9b {
                return v4(embedded(s[6], s[7]));
            }
            if s[0] == 0x2002 {
                return v4(embedded(s[1], s[2]));
            }
            // IPv4-compatible (::a.b.c.d, deprecated but still parsed) and IPv4-translated
            // (::ffff:0:a.b.c.d) addresses carry an IPv4 address too; :: and ::1 fall in here as
            // 0.0.0.0 and 0.0.0.1, both local.
            if s[..6] == [0, 0, 0, 0, 0, 0] || s[..6] == [0, 0, 0, 0, 0xffff, 0] {
                return v4(embedded(s[6], s[7]));
            }
            // AWS's IPv6 metadata service sits in the unique-local range.
            if a == std::net::Ipv6Addr::new(0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x254) {
                return Reach::Local;
            }
            if a.is_loopback() || a.is_unspecified() || a.is_multicast() || (s[0] & 0xffc0) == 0xfe80 {
                Reach::Local
            } else if (s[0] & 0xfe00) == 0xfc00 || (s[0] & 0xffc0) == 0xfec0 {
                Reach::Private
            } else {
                Reach::Public
            }
        }
    }
}

/// How far `rules` let `host` reach: a rule for the address itself (or `localhost`) reaches
/// anything, an exact name reaches private networks, a wildcard only public addresses. None when no
/// rule matches.
fn reach_allowed(rules: &[String], host: &str) -> Option<Reach> {
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    let literal = bare == "localhost" || bare.parse::<std::net::IpAddr>().is_ok();
    rules
        .iter()
        .filter_map(|r| parse(r))
        .filter(|r| r.host_matches(host))
        .map(|r| match (literal, r.wildcard) {
            (true, false) => Reach::Local,
            (true, true) => Reach::Public,
            (false, false) => Reach::Private,
            (false, true) => Reach::Public,
        })
        .max()
}

/// Of the addresses `host` resolved to, the ones `rules` let a connection use (see the module docs,
/// "Addresses"). Empty rules: all of them. Errs, saying why, when none is left.
pub fn usable_addrs(rules: &[String], host: &str, addrs: Vec<std::net::SocketAddr>) -> Result<Vec<std::net::SocketAddr>, String> {
    if rules.is_empty() {
        return Ok(addrs);
    }
    let host = host.trim().to_ascii_lowercase();
    let Some(allowed) = reach_allowed(rules, &host) else {
        return Err(format!("'{host}' isn't allowed."));
    };
    let (keep, refused): (Vec<_>, Vec<_>) = addrs.into_iter().partition(|a| reach(a.ip()) <= allowed);
    if !keep.is_empty() {
        return Ok(keep);
    }
    let Some(first) = refused.first() else { return Err(format!("'{host}' didn't resolve to any address.")) };
    let kind = match reach(first.ip()) {
        Reach::Local => "this machine or its local link",
        _ => "a private network",
    };
    Err(format!(
        "'{host}' points to {} ({kind}). A site rule for a name reaches only public addresses (an exact name also reaches private networks). To allow it, add a rule for the address itself.",
        first.ip()
    ))
}

/// Whether a rule string is well-formed (for validation at set-time).
pub fn valid(rule: &str) -> bool {
    parse(rule).is_some()
}

/// A short, human description of a policy, for errors and display.
pub fn describe(rules: &[String]) -> String {
    rules.join(", ")
}

// ---------------------------------------------------------------------------- the sandbox's proxy

/// The user name in the sandbox egress proxy's address (the password is the run's token).
pub const PROXY_USER: &str = "keylo";

/// A new token for one run of the sandbox's egress proxy: only a program given the proxy's address
/// (with the token in it) can use the proxy, not any other program on this computer.
pub fn new_proxy_token() -> String {
    use rand::RngCore;
    let mut bytes = [0u8; 24];
    rand::thread_rng().fill_bytes(&mut bytes);
    hex::encode(bytes)
}

/// The proxy address to give the sandbox: `http://keylo:TOKEN@host:port`. HTTP clients (curl, git,
/// npm, Python requests, the AWS CLI, Go) send the user and password from it as a
/// `Proxy-Authorization: Basic` header.
pub fn proxy_url(endpoint: &str, token: &str) -> String {
    format!("http://{PROXY_USER}:{token}@{endpoint}")
}

/// Whether a proxy request's head carries the run's token in `Proxy-Authorization: Basic` (any user
/// name, the token as the password). Compared in constant time.
pub fn proxy_auth_ok(head: &str, token: &str) -> bool {
    use base64::Engine;
    let Some(value) = head
        .split("\r\n")
        .skip(1)
        .filter_map(|l| l.split_once(':'))
        .find(|(k, _)| k.trim().eq_ignore_ascii_case("proxy-authorization"))
        .map(|(_, v)| v.trim())
    else {
        return false;
    };
    let Some((scheme, cred)) = value.split_once(' ') else { return false };
    if !scheme.eq_ignore_ascii_case("basic") {
        return false;
    }
    let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(cred.trim()) else { return false };
    let Some(at) = decoded.iter().position(|&b| b == b':') else { return false };
    let password = &decoded[at + 1..];
    !token.is_empty() && crate::access::constant_time_eq(password, token.as_bytes())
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
        assert!(host_allowed(&[], "api.github.com", 443));
        // A method/path rule still permits the host at the tunnel level.
        let r = p(&["GET,POST api.github.com/repos/"]);
        assert!(host_allowed(&r, "api.github.com", 443));
        assert!(!host_allowed(&r, "evil.example", 443));
        // Wildcards match host and subdomains only.
        let w = p(&["*.github.com"]);
        assert!(host_allowed(&w, "api.github.com", 443));
        assert!(host_allowed(&w, "github.com", 443));
        assert!(!host_allowed(&w, "github.com.evil.com", 443));
        // A placeholder left in the host fails closed.
        assert!(!host_allowed(&p(&["api.github.com"]), "{{host}}", 443));
    }

    #[test]
    fn a_rule_allows_443_and_80_unless_it_names_a_port() {
        let r = p(&["api.github.com"]);
        assert!(host_allowed(&r, "api.github.com", 443) && host_allowed(&r, "api.github.com", 80));
        assert!(!host_allowed(&r, "api.github.com", 22));
        assert!(!allows(&r, "GET", "https://api.github.com:8443/x"));
        let r = p(&["git.example.com:8443", "GET *.example.org:9000/api/"]);
        assert!(host_allowed(&r, "git.example.com", 8443) && !host_allowed(&r, "git.example.com", 443));
        assert!(allows(&r, "GET", "https://git.example.com:8443/x"));
        assert!(!allows(&r, "GET", "https://git.example.com/x"));
        assert!(allows(&r, "GET", "https://a.example.org:9000/api/x"));
        // This machine: any port, unless the rule names one.
        assert!(host_allowed(&p(&["localhost"]), "localhost", 5432));
        assert!(host_allowed(&p(&["[::1]"]), "[::1]", 5432));
        assert!(!host_allowed(&p(&["127.0.0.1:3000"]), "127.0.0.1", 5432));
        // A bad port makes the rule invalid.
        assert!(!valid("api.github.com:http") && !valid("api.github.com:0") && !valid("api.github.com:99999"));
    }

    #[test]
    fn addresses_are_sorted_by_reach() {
        let r = |s: &str| reach(s.parse().unwrap());
        for s in ["127.0.0.1", "169.254.169.254", "0.0.0.0", "0.1.2.3", "255.255.255.255", "224.0.0.1", "::1", "::", "fe80::1", "ff02::1", "::ffff:127.0.0.1", "64:ff9b::7f00:1", "2002:7f00:1::", "fd00:ec2::254"] {
            assert_eq!(r(s), Reach::Local, "{s}");
        }
        for s in ["10.1.2.3", "172.16.0.1", "192.168.1.1", "100.100.100.200", "198.18.0.1", "fd12::1", "::ffff:10.0.0.1"] {
            assert_eq!(r(s), Reach::Private, "{s}");
        }
        for s in ["8.8.8.8", "140.82.112.3", "172.32.0.1", "2606:4700::1111", "::ffff:1.1.1.1"] {
            assert_eq!(r(s), Reach::Public, "{s}");
        }
    }

    #[test]
    fn a_name_reaches_only_the_addresses_its_rule_meant() {
        let a = |s: &[&str]| s.iter().map(|x| x.parse::<std::net::SocketAddr>().unwrap()).collect::<Vec<_>>();
        // A wildcard rule: public addresses only; a name pointed at this machine or the metadata
        // service is refused.
        let w = p(&["*.nip.io"]);
        assert!(usable_addrs(&w, "x.nip.io", a(&["127.0.0.1:443"])).unwrap_err().contains("127.0.0.1"));
        assert!(usable_addrs(&w, "x.nip.io", a(&["169.254.169.254:80"])).is_err());
        assert!(usable_addrs(&w, "x.nip.io", a(&["10.0.0.5:443"])).is_err());
        assert_eq!(usable_addrs(&w, "x.nip.io", a(&["127.0.0.1:443", "1.2.3.4:443"])).unwrap(), a(&["1.2.3.4:443"]));
        // An exact name: private networks too (a company's own servers), never this machine.
        let e = p(&["git.corp.example"]);
        assert!(usable_addrs(&e, "git.corp.example", a(&["10.0.0.5:443"])).is_ok());
        assert!(usable_addrs(&e, "git.corp.example", a(&["127.0.0.1:443"])).is_err());
        assert!(usable_addrs(&e, "git.corp.example", a(&["[::ffff:127.0.0.1]:443"])).is_err());
        // The address itself, or localhost: anything it names.
        assert!(usable_addrs(&p(&["127.0.0.1"]), "127.0.0.1", a(&["127.0.0.1:8080"])).is_ok());
        assert!(usable_addrs(&p(&["localhost"]), "localhost", a(&["127.0.0.1:8080", "[::1]:8080"])).is_ok());
        assert!(usable_addrs(&p(&["169.254.169.254"]), "169.254.169.254", a(&["169.254.169.254:80"])).is_ok());
        // No rule for the host; no rules at all.
        assert!(usable_addrs(&e, "other.example", a(&["1.2.3.4:443"])).is_err());
        assert!(usable_addrs(&[], "anything", a(&["127.0.0.1:443"])).is_ok());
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
    fn this_machine_allows_any_port_and_plain_http() {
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

#[cfg(test)]
mod proxy_auth_tests {
    use super::*;
    use base64::Engine;

    #[test]
    fn only_the_runs_token_passes() {
        let b = |s: &str| base64::engine::general_purpose::STANDARD.encode(s);
        let token = new_proxy_token();
        assert_eq!(token.len(), 48);
        let head = |h: &str| format!("CONNECT a.example:443 HTTP/1.1\r\nHost: a.example:443\r\n{h}\r\n");
        assert!(proxy_auth_ok(&head(&format!("Proxy-Authorization: Basic {}\r\n", b(&format!("keylo:{token}")))), &token));
        assert!(proxy_auth_ok(&head(&format!("proxy-authorization:basic  {}\r\n", b(&format!("x:{token}")))), &token));
        for bad in [String::new(), format!("Proxy-Authorization: Basic {}\r\n", b("keylo:nope")), format!("Proxy-Authorization: Basic {}\r\n", b(&token)), format!("Proxy-Authorization: Digest {token}\r\n"), "Proxy-Authorization: Basic !!!\r\n".into()] {
            assert!(!proxy_auth_ok(&head(&bad), &token), "{bad:?}");
        }
        assert!(!proxy_auth_ok(&head(&format!("Proxy-Authorization: Basic {}\r\n", b("keylo:"))), ""));
        assert_eq!(proxy_url("127.0.0.1:3128", "abc"), "http://keylo:abc@127.0.0.1:3128");
    }
}
