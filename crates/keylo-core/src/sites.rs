//! Which site a web address belongs to, and whether a saved login may be filled on a page. Shared by
//! the browser extension (see [`crate::browser`]), the phone's autofill and Doctor's duplicate check,
//! so they all draw the line in the same place.
//!
//! A site is a registrable domain, by the Public Suffix List (its ICANN and private sections):
//! "accounts.google.com" and "mail.google.com" are both "google.com", while "alice.github.io" and
//! "bob.github.io" are two sites (github.io is a public suffix: every name under it belongs to someone
//! else). An IP address, or a bare name like "localhost", is a site of its own.

/// The site a host belongs to: "www.github.com" → "github.com", "app.example.co.uk" →
/// "example.co.uk", "you.github.io" stays "you.github.io". A host that is itself a public suffix, an
/// IP address or a bare name ("localhost") is its own site.
pub fn site_of(host: &str) -> String {
    let host = host.trim().trim_end_matches('.').to_lowercase();
    if is_ip(&host) || !host.contains('.') {
        return host;
    }
    match psl::domain_str(&host) {
        Some(site) => site.to_string(),
        None => host,
    }
}

fn is_ip(host: &str) -> bool {
    host.trim_start_matches('[').trim_end_matches(']').parse::<std::net::IpAddr>().is_ok()
}

/// A web address taken apart: scheme (lowercase; "https" when none is written), host (lowercase,
/// without a trailing dot or credentials) and the port if one is written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Address {
    pub scheme: String,
    pub host: String,
    pub port: Option<u16>,
}

/// Parses `url` ("https://github.com/login", "github.com", "http://localhost:3000"). None when there's
/// no host, or the port isn't a number.
pub fn parse(url: &str) -> Option<Address> {
    let url = url.trim();
    let (scheme, rest) = match url.split_once("://") {
        Some((s, r)) => (s.to_ascii_lowercase(), r),
        None => ("https".to_string(), url),
    };
    // Credentials come before the last '@' of the authority: "https://github.com:443@evil.io/" is evil.io.
    let authority = rest.split(['/', '?', '#', '\\']).next()?.rsplit('@').next()?;
    let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
        let (inside, after) = v6.split_once(']')?;
        (format!("[{inside}]"), after.strip_prefix(':'))
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) => (h.to_string(), Some(p)),
            None => (authority.to_string(), None),
        }
    };
    let port = match port {
        None | Some("") => None,
        Some(p) => Some(p.parse::<u16>().ok()?),
    };
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() || host.contains(char::is_whitespace) {
        return None;
    }
    Some(Address { scheme, host, port })
}

/// A local address: localhost (or a name under it), 127.0.0.1 or [::1]. Plain http is fine there.
fn is_local(host: &str) -> bool {
    host == "localhost" || host.ends_with(".localhost") || host == "[::1]" || host.starts_with("127.")
}

/// Whether a page may be filled at all: https, or plain http on this computer (a site under
/// development).
pub fn fillable_page(page_url: &str) -> bool {
    parse(page_url).is_some_and(|a| a.scheme == "https" || (a.scheme == "http" && is_local(&a.host)))
}

/// Whether a login saved for `login_url` may be filled on `page_url`:
/// - the page is https (or plain http on this computer, see [`fillable_page`]);
/// - the hosts are the same site: the same registrable domain ([`site_of`]), so "github.com" fills on
///   "gist.github.com" and back, but never on "github.com.evil.io", "evilgithub.com" or another
///   "*.github.io";
/// - an IP address or a bare name (localhost) matches only itself;
/// - a port written in the login must be the page's port.
pub fn login_fits_page(login_url: &str, page_url: &str) -> bool {
    if !fillable_page(page_url) {
        return false;
    }
    let (Some(login), Some(page)) = (parse(login_url), parse(page_url)) else { return false };
    if !matches!(login.scheme.as_str(), "https" | "http") {
        return false;
    }
    if let Some(want) = login.port {
        let have = page.port.unwrap_or(if page.scheme == "http" { 80 } else { 443 });
        if want != have {
            return false;
        }
    }
    if is_ip(&login.host) || !login.host.contains('.') || is_ip(&page.host) || !page.host.contains('.') {
        return login.host == page.host;
    }
    site_of(&login.host) == site_of(&page.host)
}

/// Whether any of the addresses in a field (one per line) fits the page.
pub fn any_fits_page(field_value: &str, page_url: &str) -> bool {
    crate::types::addresses(field_value).into_iter().any(|a| login_fits_page(a, page_url))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sites_follow_the_public_suffix_list() {
        assert_eq!(site_of("www.github.com"), "github.com");
        assert_eq!(site_of("app.example.co.uk"), "example.co.uk");
        assert_eq!(site_of("alice.github.io"), "alice.github.io");
        assert_eq!(site_of("localhost"), "localhost");
        assert_eq!(site_of("192.168.1.10"), "192.168.1.10");
        assert_eq!(site_of("GitHub.com."), "github.com");
    }

    #[test]
    fn logins_fill_on_their_own_site_and_its_subdomains() {
        assert!(login_fits_page("https://github.com/login", "https://github.com/session"));
        assert!(login_fits_page("github.com", "https://www.github.com/"));
        assert!(login_fits_page("https://github.com", "https://gist.github.com/x"));
        assert!(login_fits_page("https://accounts.google.com", "https://mail.google.com/"), "same site, other subdomain");
        assert!(login_fits_page("https://example.co.uk", "https://login.example.co.uk/"));
        assert!(login_fits_page("http://github.com", "https://github.com/"), "a login saved over http fills on https");
    }

    #[test]
    fn lookalikes_never_match() {
        assert!(!login_fits_page("https://github.com", "https://github.com.evil.io/"));
        assert!(!login_fits_page("https://github.com", "https://evilgithub.com/"));
        assert!(!login_fits_page("https://github.com", "https://github.co/"));
        assert!(!login_fits_page("https://github.com", "https://xn--gthub-n4a.com/"), "a homograph is another name");
        assert!(!login_fits_page("https://alice.github.io", "https://bob.github.io/"), "a public suffix's names are separate sites");
        assert!(!login_fits_page("https://co.uk", "https://evil.co.uk/"));
        assert!(!login_fits_page("https://user@github.com", "https://github.com:443@evil.io/"), "credentials aren't the host");
        assert!(!login_fits_page("https://github.com", "https://evil.io\\@github.com/"));
        assert!(!login_fits_page("", "https://github.com/"));
        assert!(!login_fits_page("ftp://github.com", "https://github.com/"));
    }

    #[test]
    fn plain_http_only_on_this_computer() {
        assert!(!login_fits_page("https://github.com", "http://github.com/"), "never over plain http");
        assert!(login_fits_page("http://localhost:3000", "http://localhost:3000/login"));
        assert!(login_fits_page("http://127.0.0.1:8080", "http://127.0.0.1:8080/"));
        assert!(!login_fits_page("http://192.168.1.10", "http://192.168.1.10/"), "the local network isn't this computer");
        assert!(login_fits_page("https://192.168.1.10", "https://192.168.1.10/"));
        assert!(fillable_page("https://x.io") && !fillable_page("http://x.io") && !fillable_page("file:///c:/x.html"));
        assert!(!fillable_page("chrome://settings") && !fillable_page("javascript:alert(1)"));
    }

    #[test]
    fn ports_and_addresses() {
        assert!(!login_fits_page("http://localhost:3000", "http://localhost:4000/login"), "the port counts when given");
        assert!(login_fits_page("https://example.com:443", "https://example.com/"), "443 is https's port");
        assert!(!login_fits_page("https://example.com:8443", "https://example.com/"));
        assert!(login_fits_page("https://example.com:8443", "https://app.example.com:8443/"));
        assert!(!login_fits_page("https://10.0.0.1", "https://10.0.0.2/"), "an IP address matches only itself");
        assert!(!login_fits_page("https://10.0.0.1", "https://1.10.0.0.1.example.com/"));
        assert!(!login_fits_page("http://localhost", "http://evil.localhost/"), "a bare name matches only itself");
        assert!(login_fits_page("https://[::1]:8443", "https://[::1]:8443/x"));
        assert!(any_fits_page("https://old.example.org\nhttps://github.com", "https://github.com/login"));
    }
}
