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
    // A host name has letters, digits, '-', '.' and '_' (and an internationalized name's letters);
    // anything else (':' or ',') means this isn't a host at all: "javascript:x.github.com:443".
    if !host.starts_with('[') && host.chars().any(|c| c.is_ascii() && !(c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_'))) {
        return None;
    }
    Some(Address { scheme, host, port })
}

/// A local address: localhost (or a name under it), 127.0.0.1 or [::1]. Plain http is fine there.
/// A name that only starts like a loopback address ("127.0.0.1.evil.com") is on the internet.
fn is_local(host: &str) -> bool {
    host == "localhost" || host.ends_with(".localhost") || host == "[::1]" || (host.starts_with("127.") && is_ip(host))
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
    fillable_page(page_url) && same_site(login_url, page_url)
}

/// Whether a login saved for `login_url` may be offered on `page_url` because the two sites share
/// one sign-in ([`crate::related`]: a Microsoft login on live.com): the page is https (or local),
/// the login's address is https, and the sites are different members of one curated group. Never
/// for an IP address or a bare name. A login that fits the page itself is [`login_fits_page`].
pub fn login_fits_related_page(login_url: &str, page_url: &str) -> bool {
    let (Some(login), Some(page)) = (parse(login_url), parse(page_url)) else { return false };
    fillable_page(page_url) && login.scheme == "https" && page.scheme == "https" && crate::related::are_related(&login.host, &page.host)
}

/// Whether a page is plain http on a device of your home or office network: a private IP address
/// (10/8, 172.16/12, 192.168/16, fc00::/7, fe80::/10) or a ".local" name. Never filled without
/// your consent in Keylo's window (see [`page_warning`]'s "insecure-local").
pub fn insecure_local_page(page_url: &str) -> bool {
    parse(page_url).is_some_and(|a| a.scheme == "http" && !is_local(&a.host) && private_host(&a.host))
}

fn private_host(host: &str) -> bool {
    host.ends_with(".local") || (is_ip(host) && !public_ip(host) && !is_local(host))
}

/// [`login_fits_page`] for a page you consented to: https or local, or http on your own network
/// ([`insecure_local_page`]); the same site, host and port rules.
pub fn login_fits_consented_page(login_url: &str, page_url: &str) -> bool {
    (fillable_page(page_url) || insecure_local_page(page_url)) && same_site(login_url, page_url)
}

fn same_site(login_url: &str, page_url: &str) -> bool {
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

/// The site a web address belongs to ([`site_of`] of its host), or None when it has no host.
pub fn site_of_url(url: &str) -> Option<String> {
    parse(url).map(|a| site_of(&a.host))
}

/// Whether a frame at `frame_url` is from another site than the page it sits in (`top_url`): another
/// registrable domain, or another scheme. A frame from the page's own site, on any subdomain, isn't.
/// An address without a host counts as another site.
pub fn cross_site_frame(frame_url: &str, top_url: &str) -> bool {
    match (parse(frame_url), parse(top_url)) {
        (Some(f), Some(t)) => f.scheme != t.scheme || site_of(&f.host) != site_of(&t.host),
        _ => true,
    }
}

/// Whether any of the addresses in a field (one per line) fits the page.
pub fn any_fits_page(field_value: &str, page_url: &str) -> bool {
    crate::types::addresses(field_value).into_iter().any(|a| login_fits_page(a, page_url))
}

// ---------------------------------------------------------------------------- warnings

/// Why a page may not be the site it seems to be (see [`page_warning`]).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SiteWarning {
    /// "hidden-address", "brand-elsewhere", "lookalike", "ip-address", "insecure-local" (http on
    /// your own network) or "insecure-form" (the form sends to plain http). All but the last can be
    /// overridden by your consent in Keylo's window ([`SiteWarning::consentable`]).
    pub kind: &'static str,
    /// The site the page really is on.
    pub page_site: String,
    /// One of your sites the page seems to pass itself off as.
    pub looks_like: Option<String>,
}

impl SiteWarning {
    /// Whether you may still go ahead, by consenting in Keylo's window. A form that sends your
    /// password over plain http to the internet: never.
    pub fn consentable(&self) -> bool {
        self.kind != "insecure-form"
    }

    /// The warning in a sentence.
    pub fn message(&self) -> String {
        let page = &self.page_site;
        match (self.kind, &self.looks_like) {
            ("hidden-address", Some(l)) => format!("This address hides its real site. It isn't {l}: you're on {page}."),
            ("hidden-address", None) => format!("This address hides its real site: you're on {page}."),
            ("ip-address", _) => format!("This page is on a bare internet address ({page}), not a named site."),
            ("insecure-local", _) => "This page isn't secure (http). Anyone on your network could see what's sent.".to_string(),
            ("insecure-form", _) => "This form sends your password to an insecure address.".to_string(),
            (_, Some(l)) => format!("Careful: this isn't {l}. You're on {page}."),
            (_, None) => format!("Careful: you're on {page}."),
        }
    }
}

/// Whether a page looks like it's passing itself off as another site, judged against the sites
/// you have logins for (`saved_sites`, as [`site_of`] gives them; they never leave Keylo):
/// - "hidden-address": the address has a user part before '@' ("https://x.google@hacker.com"),
///   which hides the real site. Always flagged, even on one of your own sites.
/// - "ip-address": a bare public IP address (this computer and private networks are fine).
/// - "brand-elsewhere": one of your sites' names sits in another site's address
///   ("google.com.login-secure.xyz", "accounts-google.xyz"). Names under 4 letters don't count.
/// - "lookalike": the site's name is one or two letters off one of yours ("gooogle.com"), or the
///   same once look-alike characters are mapped ("g00gle.com", "rnicrosoft.com", a Cyrillic "о").
///
/// - "insecure-local": plain http on a device of your own network ([`insecure_local_page`]).
///
/// Nothing (other than a hidden address) is flagged on a page of one of your own sites. Plain http
/// on the internet isn't flagged here: it isn't [`fillable_page`] at all.
pub fn page_warning(page_url: &str, saved_sites: &[String]) -> Option<SiteWarning> {
    let page = parse(page_url)?;
    let page_site = site_of(&page.host);
    let saved: Vec<&str> = saved_sites.iter().map(|s| s.as_str()).filter(|s| !s.is_empty()).collect();
    let warn = |kind, looks_like: Option<&str>| Some(SiteWarning { kind, page_site: page_site.clone(), looks_like: looks_like.map(str::to_string) });

    if insecure_local_page(page_url) {
        return warn("insecure-local", None);
    }
    let rest = page_url.trim().split_once("://").map_or(page_url.trim(), |(_, r)| r);
    let authority = rest.split(['/', '?', '#', '\\']).next().unwrap_or("");
    if let Some((user, _)) = authority.rsplit_once('@') {
        let user = user.to_lowercase();
        let named = saved.iter().find(|s| user.contains(**s) || label_of(s).is_some_and(|l| l.chars().count() >= 4 && tokens(&user).any(|t| t == l)));
        return warn("hidden-address", named.copied());
    }
    if is_ip(&page.host) {
        return if public_ip(&page.host) { warn("ip-address", None) } else { None };
    }
    if !page.host.contains('.') || saved.contains(&page_site.as_str()) {
        return None;
    }
    let page_label = label_of(&page_site)?;
    for s in &saved {
        let Some(label) = label_of(s).filter(|l| *l != page_label) else { continue };
        if label.chars().count() >= 4 && (page.host.contains(&format!("{s}.")) || tokens(&page.host).any(|t| t == label)) {
            return warn("brand-elsewhere", Some(s));
        }
    }
    let page_skeleton = skeleton(&page_label);
    for s in &saved {
        let Some(label) = label_of(s) else { continue };
        if label == page_label {
            continue; // the same name under another ending (google.de): not a lookalike
        }
        let n = label.chars().count();
        let d = distance(&page_label, &label);
        if (n >= 4 && (skeleton(&label) == page_skeleton || d == 1)) || (d == 2 && n >= 5) {
            return warn("lookalike", Some(s));
        }
    }
    None
}

/// Whether the address a sign-in form sends to (its `action`, or the submit button's `formaction`)
/// makes filling it unsafe:
/// - plain http (other than this computer): "insecure-form", never overridden; except from a page
///   on your own network to a device on it, which is "insecure-local" like the page;
/// - another site that [`page_warning`] would flag (a lookalike, a brand in someone else's address,
///   a hidden address, a bare public IP). Another, ordinary https site is fine: many sign-ins post
///   to an account domain of their own.
pub fn form_warning(page_url: &str, action_url: &str, saved_sites: &[String]) -> Option<SiteWarning> {
    let action_url = action_url.trim();
    let lower = action_url.to_ascii_lowercase();
    if !(lower.starts_with("http://") || lower.starts_with("https://")) {
        return None; // javascript:, empty, or relative (the extension sends it resolved)
    }
    let page = parse(page_url)?;
    let action = parse(action_url)?;
    let page_site = site_of(&page.host);
    if action.scheme == "http" && !is_local(&action.host) {
        let kind = if insecure_local_page(page_url) && private_host(&action.host) { "insecure-local" } else { "insecure-form" };
        return Some(SiteWarning { kind, page_site, looks_like: None });
    }
    if site_of(&action.host) == page_site {
        return None;
    }
    page_warning(action_url, saved_sites).filter(|w| w.kind != "insecure-local")
}

/// A site's own name, without its public suffix: "google.com" → "google", "example.co.uk" →
/// "example"; an internationalized name (xn--…) decoded.
fn label_of(site: &str) -> Option<String> {
    if is_ip(site) || !site.contains('.') {
        return None;
    }
    let suffix = psl::suffix_str(site)?;
    let label = site.strip_suffix(suffix)?.trim_end_matches('.').rsplit('.').next()?;
    if label.is_empty() {
        return None;
    }
    Some(match label.strip_prefix("xn--") {
        Some(code) => punycode_decode(code).unwrap_or_else(|| label.to_string()),
        None => label.to_string(),
    })
}

/// The words of a host or user part: split at dots, hyphens and other punctuation.
fn tokens(text: &str) -> impl Iterator<Item = &str> {
    text.split(|c: char| !c.is_alphanumeric()).filter(|t| !t.is_empty())
}

fn public_ip(host: &str) -> bool {
    match host.trim_start_matches('[').trim_end_matches(']').parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v4)) => !(v4.is_loopback() || v4.is_private() || v4.is_link_local() || v4.is_unspecified()),
        Ok(std::net::IpAddr::V6(v6)) => {
            let first = v6.segments()[0];
            !(v6.is_loopback() || v6.is_unspecified() || (first & 0xfe00) == 0xfc00 || (first & 0xffc0) == 0xfe80)
        }
        Err(_) => false,
    }
}

/// A name with look-alike characters mapped to the letter they imitate: digits that pass for
/// letters, "rn" for "m", "vv" for "w", and Cyrillic and Greek letters that look Latin. Hyphens go.
fn skeleton(label: &str) -> String {
    let mapped: String = label
        .to_lowercase()
        .chars()
        .filter(|c| *c != '-')
        .map(|c| match c {
            '0' | 'о' | 'ο' | 'σ' => 'o',
            '1' | 'і' | 'ӏ' | 'ι' => 'l',
            '3' => 'e',
            '5' => 's',
            'а' | 'α' => 'a',
            'е' | 'ε' => 'e',
            'с' | 'ϲ' => 'c',
            'р' | 'ρ' => 'p',
            'х' | 'χ' => 'x',
            'у' | 'γ' => 'y',
            'к' | 'κ' => 'k',
            'м' => 'm',
            'т' | 'τ' => 't',
            'н' | 'η' => 'n',
            'в' | 'β' => 'b',
            'ѕ' => 's',
            'ј' => 'j',
            'ԁ' => 'd',
            'ɡ' => 'g',
            'ν' => 'v',
            'ω' | 'ш' => 'w',
            other => other,
        })
        .collect();
    // 'i' and 'l' pass for each other too.
    mapped.replace("rn", "m").replace("vv", "w").replace('i', "l")
}

/// The edit distance between two names (insertions, deletions, substitutions).
fn distance(a: &str, b: &str) -> usize {
    let b: Vec<char> = b.chars().collect();
    let mut row: Vec<usize> = (0..=b.len()).collect();
    for (i, ca) in a.chars().enumerate() {
        let mut prev = row[0];
        row[0] = i + 1;
        for (j, cb) in b.iter().enumerate() {
            let cur = row[j + 1];
            row[j + 1] = (prev + usize::from(ca != *cb)).min(row[j] + 1).min(cur + 1);
            prev = cur;
        }
    }
    row[b.len()]
}

/// Decodes the part after "xn--" of an internationalized name (Punycode, RFC 3492).
fn punycode_decode(input: &str) -> Option<String> {
    const BASE: u32 = 36;
    let (basic, digits) = match input.rfind('-') {
        Some(i) => (&input[..i], &input[i + 1..]),
        None => ("", input),
    };
    if !basic.is_ascii() {
        return None;
    }
    let mut out: Vec<char> = basic.chars().collect();
    let (mut n, mut i, mut bias) = (128u32, 0u32, 72u32);
    let mut it = digits.bytes().peekable();
    while it.peek().is_some() {
        let old = i;
        let mut w = 1u32;
        let mut k = BASE;
        loop {
            let c = it.next()?;
            let digit = match c {
                b'a'..=b'z' => c - b'a',
                b'A'..=b'Z' => c - b'A',
                b'0'..=b'9' => c - b'0' + 26,
                _ => return None,
            } as u32;
            i = i.checked_add(digit.checked_mul(w)?)?;
            let t = if k <= bias { 1 } else if k >= bias + 26 { 26 } else { k - bias };
            if digit < t {
                break;
            }
            w = w.checked_mul(BASE - t)?;
            k += BASE;
        }
        let len = out.len() as u32 + 1;
        // Adapt the bias.
        let mut delta = if old == 0 { (i - old) / 700 } else { (i - old) / 2 };
        delta += delta / len;
        let mut k = 0;
        while delta > ((BASE - 1) * 26) / 2 {
            delta /= BASE - 1;
            k += BASE;
        }
        bias = k + (BASE * delta) / (delta + 38);
        n = n.checked_add(i / len)?;
        i %= len;
        out.insert(i as usize, char::from_u32(n)?);
        i += 1;
    }
    Some(out.into_iter().collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn related_sites_fit_only_https_pages_of_the_group() {
        assert!(login_fits_related_page("https://login.microsoft.com", "https://login.live.com/oauth"));
        assert!(login_fits_related_page("icloud.com", "https://appleid.apple.com/sign-in"));
        assert!(!login_fits_related_page("https://microsoft.com", "http://login.live.com/"), "never plain http");
        assert!(!login_fits_related_page("http://microsoft.com", "https://login.live.com/"));
        assert!(!login_fits_related_page("https://microsoft.com", "https://microsoft.com/"), "the same site isn't related");
        assert!(!login_fits_related_page("https://microsoft.com", "https://live.com.evil.io/"));
        assert!(!login_fits_related_page("https://google.com", "https://apple.com/"));
    }

    #[test]
    fn a_frame_from_the_pages_own_site_is_not_cross_site() {
        assert!(!cross_site_frame("https://login.shop.com/frame", "https://www.shop.com/checkout"));
        assert!(!cross_site_frame("https://shop.co.uk/a", "https://pay.shop.co.uk/b"));
        assert!(cross_site_frame("https://accounts.paymentco.com/", "https://shop.com/"));
        assert!(cross_site_frame("https://bob.github.io/", "https://alice.github.io/"));
        assert!(cross_site_frame("http://shop.com/", "https://shop.com/"));
        assert!(cross_site_frame("about:blank", "https://shop.com/"));
        assert_eq!(site_of_url("https://accounts.paymentco.com/sign-in").as_deref(), Some("paymentco.com"));
    }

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

    fn saved(sites: &[&str]) -> Vec<String> {
        sites.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn hidden_addresses_are_flagged() {
        let w = page_warning("https://x35343$.google@hacker.com", &saved(&["google.com", "github.com"])).unwrap();
        assert_eq!((w.kind, w.page_site.as_str(), w.looks_like.as_deref()), ("hidden-address", "hacker.com", Some("google.com")));
        assert!(w.message().contains("hacker.com"));
        // Even on one of your own sites, and without a saved site to name.
        assert_eq!(page_warning("https://google.com@accounts.google.com/", &saved(&["google.com"])).unwrap().kind, "hidden-address");
        assert_eq!(page_warning("https://me@hacker.com/", &[]).unwrap().looks_like, None);
    }

    #[test]
    fn a_brand_in_someone_elses_address_is_flagged() {
        let mine = saved(&["google.com", "paypal.com"]);
        let w = page_warning("https://google.com.login-secure.xyz/", &mine).unwrap();
        assert_eq!((w.kind, w.page_site.as_str(), w.looks_like.as_deref()), ("brand-elsewhere", "login-secure.xyz", Some("google.com")));
        assert_eq!(page_warning("https://accounts-google.xyz/", &mine).unwrap().kind, "brand-elsewhere");
        assert_eq!(page_warning("https://paypal.secure-check.io/", &mine).unwrap().looks_like.as_deref(), Some("paypal.com"));
    }

    #[test]
    fn lookalikes_are_flagged() {
        let mine = saved(&["google.com", "microsoft.com", "github.com"]);
        let kind = |url: &str| page_warning(url, &mine).map(|w| (w.kind, w.looks_like.unwrap_or_default()));
        assert_eq!(kind("https://g00gle.com/"), Some(("lookalike", "google.com".into())));
        assert_eq!(kind("https://gooogle.com/"), Some(("lookalike", "google.com".into())));
        assert_eq!(kind("https://rnicrosoft.com/"), Some(("lookalike", "microsoft.com".into())));
        assert_eq!(punycode_decode("ggle-55da").as_deref(), Some("gооgle"));
        assert_eq!(kind("https://xn--ggle-55da.com/"), Some(("lookalike", "google.com".into())), "Cyrillic o's");
        assert_eq!(kind("https://xn--gthub-n4a.com/"), Some(("lookalike", "github.com".into())));
    }

    #[test]
    fn real_and_unrelated_sites_are_not_flagged() {
        let mine = saved(&["google.com", "x.com", "github.com", "bank.co.uk"]);
        for url in [
            "https://accounts.google.com/signin",
            "https://google.com/",
            "https://gist.github.com/",
            "https://example.org/",
            "https://xy.com/",
            "https://y.com/",
            "https://google.de/",
            "https://online.bank.co.uk/",
            "http://localhost:3000/",
            "https://192.168.1.10/",
            "https://10.0.0.5/",
            "https://[::1]/",
            "https://wikipedia.org/",
        ] {
            assert_eq!(page_warning(url, &mine), None, "{url}");
        }
        assert_eq!(page_warning("https://203.0.113.9/login", &mine).unwrap().kind, "ip-address");
    }

    #[test]
    fn plain_http_on_your_own_network_needs_consent() {
        for url in ["http://192.168.1.1/", "http://10.0.0.8:8080/admin", "http://172.20.1.1/", "http://printer.local/", "http://[fd00::1]/"] {
            assert!(!fillable_page(url), "{url}");
            assert!(insecure_local_page(url), "{url}");
            assert_eq!(page_warning(url, &[]).unwrap().kind, "insecure-local", "{url}");
        }
        assert!(!login_fits_page("http://192.168.1.1", "http://192.168.1.1/"));
        assert!(login_fits_consented_page("http://192.168.1.1", "http://192.168.1.1/login"));
        assert!(!login_fits_consented_page("http://192.168.1.1", "http://192.168.1.2/"), "an IP matches only itself");
        assert!(!login_fits_consented_page("http://192.168.1.1:8080", "http://192.168.1.1/"), "and its port");
        // The internet over plain http: never, consent or not.
        assert!(!insecure_local_page("http://example.com/") && page_warning("http://example.com/", &[]).is_none());
        assert!(!login_fits_consented_page("http://example.com", "http://example.com/"));
        assert!(!insecure_local_page("http://172.32.0.1/") && !insecure_local_page("http://8.8.8.8/"));
        // This computer, as before.
        assert!(login_fits_page("http://localhost:3000", "http://localhost:3000/") && page_warning("http://localhost:3000/", &[]).is_none());
    }

    #[test]
    fn forms_that_send_somewhere_unsafe_are_flagged() {
        let mine = saved(&["google.com"]);
        let kind = |page: &str, action: &str| form_warning(page, action, &mine).map(|w| w.kind);
        assert_eq!(kind("https://shop.example/", "http://shop.example/login"), Some("insecure-form"));
        assert!(!form_warning("https://shop.example/", "http://shop.example/login", &mine).unwrap().consentable());
        assert_eq!(kind("https://shop.example/", "https://google.com.login-secure.xyz/post"), Some("brand-elsewhere"));
        assert_eq!(kind("http://192.168.1.1/", "http://192.168.1.1/cgi-bin/login"), Some("insecure-local"));
        assert_eq!(kind("http://192.168.1.1/", "http://203.0.113.5/steal"), Some("insecure-form"));
        // Fine: the same site, another ordinary https site, this computer, javascript: or nothing.
        assert_eq!(kind("https://www.example.com/", "https://login.example.com/session"), None);
        assert_eq!(kind("https://app.example.com/", "https://auth.example-id.net/authorize"), None);
        assert_eq!(kind("http://localhost:3000/", "http://localhost:3000/login"), None);
        assert_eq!(kind("https://example.com/", "javascript:void(0)"), None);
        assert_eq!(kind("https://example.com/", ""), None);
    }
}

/// Adversarial tests: pages and form addresses built to trick autofill into filling a login on
/// the wrong site (see the threat model's "A phishing site or look-alike app" and "A web page in your
/// browser").
#[cfg(test)]
mod bad_actor {
    use super::*;

    fn saved(sites: &[&str]) -> Vec<String> {
        sites.iter().map(|s| s.to_string()).collect()
    }

    // ------------------------------------------------------------ subdomains and public suffixes

    // Attack: a page on another tenant of a shared host (evil.github.io for a victim.github.io login).
    // Defense: github.io and its kin are public suffixes, so each tenant is its own site.
    #[test]
    fn another_tenant_of_a_public_suffix_gets_no_fill() {
        for (login, page) in [
            ("https://victim.github.io", "https://evil.github.io/login"),
            ("https://victim.github.io", "https://github.io/"),
            ("https://victim.herokuapp.com", "https://evil.herokuapp.com/"),
            ("https://victim.vercel.app", "https://evil.vercel.app/"),
            ("https://victim.blogspot.com", "https://evil.blogspot.com/"),
            ("https://github.io", "https://evil.github.io/"),
            ("https://co.uk", "https://bank.co.uk/"),
        ] {
            assert!(!login_fits_page(login, page), "{login} on {page}");
        }
        // The tenant's own pages still fill.
        assert!(login_fits_page("https://victim.github.io", "https://victim.github.io/app/"));
        assert!(login_fits_page("https://victim.github.io", "https://www.victim.github.io/"));
    }

    // Attack: the saved site's name used as labels inside an attacker's domain. Defense: matching is
    // by registrable domain, which is the attacker's.
    #[test]
    fn the_saved_site_inside_an_attackers_domain_gets_no_fill() {
        for page in [
            "https://example.com.evil.com/",
            "https://login.example.com.evil.com/",
            "https://example.com-evil.com/",
            "https://evil-example.com/",
            "https://evilexample.com/",
            "https://example.co/",
            "https://example.com.co/",
            "https://example.org/",
            "https://wwwexample.com/",
            "https://example.evil.com/",
        ] {
            assert!(!login_fits_page("https://example.com", page), "{page}");
            assert!(!login_fits_page("https://login.example.com/signin", page), "{page}");
        }
    }

    // Attack: credentials in the page address so the saved site appears first
    // (https://example.com@evil.com). Defense: the host is what follows the last '@' of the authority.
    #[test]
    fn a_userinfo_disguise_gets_no_fill() {
        for page in [
            "https://example.com@evil.com/",
            "https://example.com:443@evil.com/",
            "https://user:pass@example.com@evil.com/",
            "https://www.example.com%2F@evil.com/",
            "https://EXAMPLE.COM@EVIL.COM/",
        ] {
            assert!(!login_fits_page("https://example.com", page), "{page}");
        }
        // The other way round: the attacker's name in the user part, the real site as the host, is the
        // real site (the browser goes there), but the page is still flagged.
        assert!(login_fits_page("https://example.com", "https://evil.com@example.com/"));
        assert_eq!(page_warning("https://evil.com@example.com/", &saved(&["example.com"])).unwrap().kind, "hidden-address");
    }

    // Attack: a path, query or fragment that holds the saved site after an '@', or a backslash that
    // some parsers treat as a path. Defense: the authority ends at the first '/', '?', '#' or '\'.
    #[test]
    fn the_saved_site_after_the_authority_gets_no_fill() {
        for page in [
            "https://evil.com/@example.com",
            "https://evil.com?@example.com",
            "https://evil.com#@example.com",
            "https://evil.com\\@example.com",
            "https://evil.com/https://example.com/",
            "https://evil.com/?next=https://example.com",
        ] {
            assert!(!login_fits_page("https://example.com", page), "{page}");
        }
    }

    // ------------------------------------------------------------ spelling tricks

    // Attack: an internationalized look-alike (Cyrillic letters, as the browser hands it over in
    // punycode, or raw). Defense: it's another name, so no fill.
    #[test]
    fn a_homograph_gets_no_fill() {
        for page in [
            "https://xn--80ak6aa92e.com/", // аррӏе.com
            "https://xn--exmple-4nf.com/", // exаmple.com
            "https://XN--EXMPLE-4NF.COM/",
            "https://exаmple.com/", // raw Cyrillic а
        ] {
            assert!(!login_fits_page("https://example.com", page), "{page}");
            assert!(!login_fits_page("https://apple.com", page), "{page}");
        }
    }

    // Attack: case and a trailing dot (EXAMPLE.COM., example.com.) to slip past a naive comparison.
    // Defense: hosts are lowercased and the root dot dropped; a look-alike stays a look-alike.
    #[test]
    fn case_and_a_trailing_dot_change_nothing() {
        assert!(login_fits_page("https://example.com", "https://EXAMPLE.COM./login"));
        assert!(login_fits_page("HTTPS://Example.Com.", "https://www.example.com/"));
        assert!(!login_fits_page("https://example.com", "https://EXAMPLE.COM.EVIL.COM./"));
        assert!(!login_fits_page("https://example.com", "https://example.com.evil.com./"));
        assert_eq!(site_of("EXAMPLE.COM.EVIL.COM."), "evil.com");
    }

    // ------------------------------------------------------------ ports, schemes, addresses

    // Attack: the right host on another port (another service on the same machine). Defense: a port
    // saved with the login must be the page's; a malformed port parses to nothing.
    #[test]
    fn a_saved_port_must_match() {
        assert!(!login_fits_page("https://example.com:8443", "https://example.com/"));
        assert!(!login_fits_page("https://example.com:8443", "https://example.com:9443/"));
        assert!(!login_fits_page("https://example.com:443", "https://example.com:8443/"));
        assert!(!login_fits_page("http://localhost:3000", "http://localhost/"));
        assert!(!login_fits_page("https://example.com", "https://example.com:99999/"), "not a port");
        assert!(!login_fits_page("https://example.com", "https://example.com:443abc/"));
        assert!(!login_fits_page("https://example.com:abc", "https://example.com/"));
        // Documented: a login saved without a port fills on any port of its site.
        assert!(login_fits_page("https://example.com", "https://example.com:8443/"));
    }

    // Attack: the saved site served over plain http (a hostile network). Defense: only https pages,
    // plus http on this computer; http on a private network only with consent; never on the internet.
    #[test]
    fn plain_http_pages_get_no_fill() {
        for login in ["https://example.com", "http://example.com", "example.com"] {
            assert!(!login_fits_page(login, "http://example.com/"), "{login}");
            assert!(!login_fits_page(login, "http://www.example.com/"), "{login}");
            assert!(!login_fits_consented_page(login, "http://example.com/"), "{login}");
        }
        // Private network: never without consent, and with it only the address itself.
        assert!(!login_fits_page("http://192.168.0.1", "http://192.168.0.1/"));
        assert!(login_fits_consented_page("http://192.168.0.1", "http://192.168.0.1/"));
        assert!(!login_fits_consented_page("http://router.local", "http://evil.local/"), "each .local name is a site of its own");
        // A public address over http isn't local, consent or not.
        assert!(!login_fits_consented_page("http://8.8.8.8", "http://8.8.8.8/"));
    }

    // Attack: a public DNS name that only looks like this computer ("localhost.evil.com",
    // "127.0.0.1.evil.com") so a plain-http page passes as local. Defense: only localhost, names under
    // .localhost and loopback IP addresses count as this computer.
    #[test]
    fn a_name_that_looks_like_this_computer_is_not_local() {
        for page in [
            "http://localhost.evil.com/",
            "http://localhost.example.com/",
            "http://127.0.0.1.example.com/",
            "http://127.0.0.1.nip.io/",
            "http://127.evil.com/",
            "http://localhostexample.com/",
        ] {
            assert!(!fillable_page(page), "{page}");
            assert!(!login_fits_page("https://example.com", page), "{page}");
            assert!(!insecure_local_page(page), "{page}");
        }
        // The real thing still is.
        for page in ["http://localhost/", "http://app.localhost:3000/", "http://127.0.0.1/", "http://127.1.2.3:8080/", "http://[::1]/"] {
            assert!(fillable_page(page), "{page}");
        }
    }

    // Attack: an IP address or a bare name that resembles the saved one. Defense: each matches only
    // itself.
    #[test]
    fn ip_addresses_and_bare_names_match_only_themselves() {
        for (login, page) in [
            ("https://10.0.0.1", "https://10.0.0.10/"),
            ("https://10.0.0.1", "https://10.0.0.1.nip.io/"),
            ("https://10.0.0.1", "https://110.0.0.1/"),
            ("https://[fd00::1]", "https://[fd00::2]/"),
            ("https://93.184.216.34", "https://example.com/"),
            ("https://example.com", "https://93.184.216.34/"),
            ("https://intranet", "https://intranet.evil.com/"),
            ("https://intranet", "https://evil.intranet/"),
            ("https://intranet.evil.com", "https://intranet/"),
            ("http://localhost", "http://localhost.localdomain/"),
        ] {
            assert!(!login_fits_page(login, page), "{login} on {page}");
        }
        assert!(login_fits_page("https://10.0.0.1:8443", "https://10.0.0.1:8443/admin"));
        assert!(login_fits_page("https://intranet", "https://INTRANET/"));
    }

    // Attack: a page that isn't on the web at all (data:, javascript:, file:, blob:, view-source:,
    // an extension page) carrying the saved site somewhere in its text. Defense: never fillable.
    #[test]
    fn non_web_pages_get_no_fill() {
        for page in [
            "data:text/html,<form action=https://example.com>",
            "data:text/html;base64,PGZvcm0+",
            "javascript:alert(1)//https://example.com/",
            "file:///C:/Users/me/example.com.html",
            "file://example.com/share/login.html",
            "blob:https://example.com/0b1c6c2e-1111-2222-3333-444455556666",
            "view-source:https://example.com/",
            "filesystem:https://example.com/temporary/x.html",
            "chrome-extension://abcdefghijklmnopabcdefghijklmnop/example.com",
            "about:blank",
            "ftp://example.com/",
            "ws://example.com/",
            "wss://example.com/",
        ] {
            assert!(!fillable_page(page), "{page}");
            assert!(!login_fits_page("https://example.com", page), "{page}");
            assert!(!login_fits_consented_page("https://example.com", page), "{page}");
        }
    }

    // Attack: a scheme-only page address built so the text after the scheme reads as the saved site
    // with a port ("javascript:x.example.com:443", "data:,x.example.com:443"). Defense: a host with
    // characters no host name has (':', ',') isn't a host, so the page isn't fillable.
    #[test]
    fn a_scheme_disguised_as_a_host_gets_no_fill() {
        for page in [
            "javascript:x.example.com:443",
            "data:,x.example.com:443",
            "mailto:x.example.com:443",
            "about:x.example.com:443",
            "data:,<b>x.example.com:443",
        ] {
            assert!(!fillable_page(page), "{page}");
            assert!(!login_fits_page("https://example.com", page), "{page}");
            assert_eq!(site_of_url(page).as_deref().filter(|s| *s == "example.com"), None, "{page}");
        }
    }

    // Attack: a login saved with a non-web scheme (javascript:, data:, an app link) offered on a page.
    // Defense: only http and https logins ever match.
    #[test]
    fn a_non_web_login_address_never_matches() {
        for login in ["javascript://example.com", "data://example.com", "file://example.com", "ftp://example.com", "android://example.com"] {
            assert!(!login_fits_page(login, "https://example.com/"), "{login}");
        }
    }

    // ------------------------------------------------------------ where the form sends it

    // Attack: a real page whose form posts the password over plain http, or to a name that only looks
    // local. Defense: "insecure-form", which no consent overrides.
    #[test]
    fn a_form_posting_over_plain_http_is_refused() {
        let mine = saved(&["example.com"]);
        for action in [
            "http://example.com/login",
            "HTTP://EXAMPLE.COM/login",
            "  http://example.com/login",
            "http://evil.com/collect",
            "http://localhost.evil.com/collect",
            "http://127.0.0.1.evil.com/collect",
            "http://8.8.8.8/collect",
        ] {
            let w = form_warning("https://example.com/", action, &mine).unwrap_or_else(|| panic!("{action}"));
            assert_eq!(w.kind, "insecure-form", "{action}");
            assert!(!w.consentable(), "{action}");
        }
        // This computer is fine.
        assert_eq!(form_warning("https://example.com/", "http://localhost:8080/login", &mine), None);
    }

    // Attack: a real page whose form posts to a look-alike of one of your sites, a hidden address or a
    // public IP. Defense: flagged like the page would be.
    #[test]
    fn a_form_posting_to_a_lookalike_is_flagged() {
        let mine = saved(&["example.com", "github.com"]);
        let kind = |action: &str| form_warning("https://shop.test/", action, &mine).map(|w| w.kind);
        assert_eq!(kind("https://examp1e.com/login"), Some("lookalike"));
        assert_eq!(kind("https://xn--exmple-4nf.com/login"), Some("lookalike"));
        assert_eq!(kind("https://example.com.evil.net/login"), Some("brand-elsewhere"));
        assert_eq!(kind("https://github-login.net/session"), Some("brand-elsewhere"));
        assert_eq!(kind("https://example.com@evil.net/login"), Some("hidden-address"));
        assert_eq!(kind("https://203.0.113.7/login"), Some("ip-address"));
        // Documented: another ordinary https site is fine (many sign-ins post to an account domain).
        assert_eq!(kind("https://accounts.unrelated-idp.net/authorize"), None);
    }

    // ------------------------------------------------------------ the look-alike warning

    // Attack: look-alike spellings of a saved site (digits, rn/m, i/l, a letter off, Cyrillic, hyphens).
    // Defense: flagged "lookalike", so every password action needs consent in Keylo's window.
    #[test]
    fn lookalike_spellings_are_flagged() {
        let mine = saved(&["example.com", "apple.com", "microsoft.com", "paypal.com"]);
        for (page, like) in [
            ("https://examp1e.com/", "example.com"),
            ("https://exarnple.com/", "example.com"),
            ("https://exampie.com/", "example.com"),
            ("https://exampel.com/", "example.com"),
            ("https://exxample.com/", "example.com"),
            ("https://examplle.net/", "example.com"),
            ("https://ex-ample.com/", "example.com"),
            ("https://xn--exmple-4nf.com/", "example.com"),
            ("https://xn--80ak6aa92e.com/", "apple.com"),
            ("https://rnicrosoft.com/", "microsoft.com"),
            ("https://paypa1.com/", "paypal.com"),
            ("https://PAYPA1.COM./", "paypal.com"),
        ] {
            let w = page_warning(page, &mine).unwrap_or_else(|| panic!("{page}"));
            assert_eq!((w.kind, w.looks_like.as_deref()), ("lookalike", Some(like)), "{page}");
            assert!(w.consentable());
        }
    }

    // Attack: a saved site's name placed in someone else's address. Defense: "brand-elsewhere".
    #[test]
    fn a_saved_brand_in_another_address_is_flagged() {
        let mine = saved(&["example.com", "paypal.com"]);
        for page in [
            "https://example.com.evil.net/",
            "https://EXAMPLE.COM.EVIL.NET/",
            "https://login.example.com.evil.net/",
            "https://example-login.net/",
            "https://secure.example.verify-account.io/",
            "https://paypal.com-secure.io/",
        ] {
            assert_eq!(page_warning(page, &mine).map(|w| w.kind), Some("brand-elsewhere"), "{page}");
        }
    }

    // Attack: a hidden address on any site, even one of yours; a bare public IP address. Defense:
    // always flagged.
    #[test]
    fn hidden_addresses_and_public_ips_are_flagged() {
        let mine = saved(&["example.com"]);
        assert_eq!(page_warning("https://example.com@evil.net/", &mine).unwrap().looks_like.as_deref(), Some("example.com"));
        assert_eq!(page_warning("https://www.example.com:443@evil.net/", &mine).unwrap().kind, "hidden-address");
        assert_eq!(page_warning("https://a@example.com/", &mine).unwrap().kind, "hidden-address");
        assert_eq!(page_warning("https://198.51.100.20/", &mine).unwrap().kind, "ip-address");
        assert_eq!(page_warning("https://[2001:db8::1]/", &mine).unwrap().kind, "ip-address");
    }

    // Documented limit: names under 4 letters aren't checked for brands or one-letter spellings, so a
    // look-alike of a short name ("x.com" → "xx.com") isn't flagged. Exact-site matching still keeps the
    // login off it.
    #[test]
    fn short_names_are_not_flagged_but_still_never_fill() {
        let mine = saved(&["x.com", "ibm.com"]);
        for page in ["https://xx.com/", "https://x.com.evil.net/", "https://ibrn.com/", "https://lbm.com/"] {
            assert_eq!(page_warning(page, &mine), None, "{page}");
        }
        assert!(!login_fits_page("https://x.com", "https://x.com.evil.net/"));
        assert!(!login_fits_page("https://ibm.com", "https://lbm.com/"));
    }
}
