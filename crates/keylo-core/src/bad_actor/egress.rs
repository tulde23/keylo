//! Egress allowlists: an agent sending a secret somewhere its allowlist doesn't name, by dressing up
//! the URL so a check and the connection disagree about where it goes.

use std::net::SocketAddr;

use super::strings;
use crate::egress::{allows, host_allowed, reach, target, usable_addrs, Reach};

fn denied(rules: &[&str], method: &str, url: &str) -> bool {
    !allows(&strings(rules), method, url)
}

// Attack: put a user name or password before the host, the classic way to make a URL read like
// another site. Defense: any userinfo is refused.
#[test]
fn userinfo_in_any_form_is_refused() {
    for url in [
        "https://api.github.com@evil.example/",
        "https://api.github.com:443@evil.example/",
        "https://user:pw@api.github.com/",
        "https://@api.github.com/",
        "https://api.github.com%40evil.example/",
    ] {
        assert!(denied(&["api.github.com"], "GET", url), "{url}");
    }
}

// Attack: send the secret over plain HTTP to an allowed host. Defense: secrets only go over HTTPS,
// except to this machine.
#[test]
fn plain_http_is_refused_except_to_this_machine() {
    for url in ["http://api.github.com/", "HTTP://api.github.com/", "http://api.github.com:443/", "ws://api.github.com/", "ftp://api.github.com/", "//api.github.com/"] {
        assert!(denied(&["api.github.com"], "GET", url), "{url}");
    }
    assert!(!denied(&["localhost"], "GET", "http://localhost:8080/"));
    // IPv4 loopback carried in IPv6 isn't loopback to the HTTP check: refused for plain HTTP.
    assert!(!target("http://[::ffff:127.0.0.1]/").unwrap().plaintext_ok());
}

// Attack: name the host another way: an IP literal in decimal, octal or hex, IPv6, a trailing dot,
// a look-alike or punycode name, a longer name that ends like the allowed one. Defense: the host
// must be the rule's host exactly (ASCII case aside).
#[test]
fn other_spellings_of_a_host_do_not_match() {
    for url in [
        "https://140.82.112.6/",
        "https://2130706433/",
        "https://0x7f000001/",
        "https://017700000001/",
        "https://[::ffff:8c52:7006]/",
        "https://api.github.com./x",
        "https://api.github.com.evil.example/",
        "https://evilapi.github.com/",
        "https://api-github.com/",
        "https://xn--pi-7ld.github.com/",
        "https://аpi.github.com/", // a Cyrillic а
        "https://api.github.com\u{3002}evil.example/",
    ] {
        assert!(denied(&["api.github.com"], "GET", url), "{url}");
    }
    assert!(!denied(&["api.github.com"], "GET", "https://API.GitHub.COM/x"), "ASCII case is the same host");
}

// Attack: a host that only ends like a wildcard rule's domain. Defense: a wildcard covers the domain
// and its subdomains, on a label boundary.
#[test]
fn a_wildcard_matches_on_label_boundaries_only() {
    for url in ["https://evilgithub.com/", "https://github.com.evil.example/", "https://xgithub.com/", "https://github.co/"] {
        assert!(denied(&["*.github.com"], "GET", url), "{url}");
    }
    assert!(!denied(&["*.github.com"], "GET", "https://a.b.github.com/"));
    assert!(!host_allowed(&strings(&["*.github.com"]), "github.com.evil.example", 443));
}

// Attack: climb out of an allowed path: dot segments plain or percent-encoded, encoded separators,
// a matrix parameter on a dot segment (`..;`, which Java servers treat as `..`), a double-encoded
// dot segment. Defense: paths are normalized before matching, and anything a server could still
// decode into another path is refused under a path rule.
#[test]
fn path_traversal_does_not_leave_an_allowed_path() {
    for url in [
        "https://api.github.com/repos/../admin",
        "https://api.github.com/repos/%2e%2e/admin",
        "https://api.github.com/repos/.%2E/admin",
        "https://api.github.com/repos/x/../../admin",
        "https://api.github.com/repos/..%2fadmin",
        "https://api.github.com/repos/..%5Cadmin",
        "https://api.github.com/repos/..;/admin",
        "https://api.github.com/repos/..;x=1/admin",
        "https://api.github.com/repos/%2e%2e;/admin",
        "https://api.github.com/repos/x/..;/..;/admin",
        "https://api.github.com/repos/%252e%252e/admin",
        "https://api.github.com/repos/%252F..%252Fadmin",
        "https://api.github.com/reposX/a",
        "https://api.github.com/repos\\..\\admin",
    ] {
        assert!(denied(&["api.github.com/repos/"], "GET", url), "{url}");
    }
    assert!(!denied(&["api.github.com/repos/"], "GET", "https://api.github.com/repos/o/r;v=1"));
    assert!(!denied(&["api.github.com/repos/"], "GET", "https://api.github.com/repos/o/r?next=../../admin"));
}

// Attack: a query or fragment that carries a second address. Defense: the host checked is the host
// connected to; anything after `?` or `#` is just a query.
#[test]
fn a_second_address_in_the_query_or_fragment_does_not_count() {
    let rules = strings(&["evil.example"]);
    for url in ["https://api.github.com/?u=https://evil.example/", "https://api.github.com/#@evil.example", "https://api.github.com/?@evil.example"] {
        assert!(!allows(&rules, "GET", url), "{url}");
        assert_eq!(target(url).unwrap().host, "api.github.com");
    }
}

// Attack: a method the rule doesn't list, in another case or made up. Defense: methods match the
// rule's list (ASCII case aside); anything else is refused.
#[test]
fn a_method_outside_the_rule_is_refused() {
    let rules = ["GET api.github.com"];
    assert!(!denied(&rules, "get", "https://api.github.com/x"));
    for m in ["POST", "DELETE", "GETX", "G", "", "GET POST"] {
        assert!(denied(&rules, m, "https://api.github.com/x"), "{m:?}");
    }
}

// Attack: a port the rule doesn't name. Defense: 443 and 80 only, unless the rule names a port.
#[test]
fn a_port_outside_the_rule_is_refused() {
    for url in ["https://api.github.com:8443/", "https://api.github.com:22/", "https://api.github.com:65536/", "https://api.github.com:0/", "https://api.github.com:-1/"] {
        assert!(denied(&["api.github.com"], "GET", url), "{url}");
    }
}

// Attack: put a `{{placeholder}}` in the host so the secret itself chooses where it goes. Defense:
// a placeholder can't match a rule; it fails closed.
#[test]
fn a_placeholder_in_the_host_fails_closed() {
    for url in ["https://{{HOST}}/x", "https://api.github.com.{{X}}/", "https://{{X}}api.github.com/", "https://api.github.com:{{PORT}}/"] {
        assert!(denied(&["api.github.com", "*.github.com"], "GET", url), "{url}");
    }
}

// Attack: an allowed name whose DNS points at this machine, the local link (cloud metadata), or a
// private network (DNS rebinding). Defense: checked when connecting: a wildcard rule reaches only
// public addresses, an exact name also private ones, never this machine or its link.
#[test]
fn an_allowed_name_cannot_be_pointed_at_this_machine() {
    let a = |s: &[&str]| s.iter().map(|x| x.parse::<SocketAddr>().unwrap()).collect::<Vec<_>>();
    let exact = strings(&["api.example.com"]);
    for addr in ["127.0.0.1:443", "[::1]:443", "169.254.169.254:80", "[fe80::1]:443", "0.0.0.0:443", "[::ffff:127.0.0.1]:443", "[64:ff9b::7f00:1]:443", "[::7f00:1]:443", "[::ffff:0:7f00:1]:443", "[fd00:ec2::254]:80"] {
        assert!(usable_addrs(&exact, "api.example.com", a(&[addr])).is_err(), "{addr}");
    }
    let wild = strings(&["*.example.com"]);
    for addr in ["10.0.0.1:443", "192.168.1.1:443", "[fd12::1]:443", "100.64.0.1:443"] {
        assert!(usable_addrs(&wild, "x.example.com", a(&[addr])).is_err(), "{addr}");
    }
    // A mix keeps only the addresses the rule may reach.
    assert_eq!(usable_addrs(&wild, "x.example.com", a(&["127.0.0.1:443", "1.2.3.4:443"])).unwrap(), a(&["1.2.3.4:443"]));
}

// Attack: an IPv4 address hidden in an IPv6 form that isn't the usual mapped one (IPv4-compatible
// `::a.b.c.d`, or the `::ffff:0:a.b.c.d` translated form). Defense: counted as the IPv4 address.
#[test]
fn ipv4_hidden_in_ipv6_counts_as_ipv4() {
    for s in ["::7f00:1", "::ffff:0:7f00:1", "::a9fe:a9fe"] {
        assert_eq!(reach(s.parse().unwrap()), Reach::Local, "{s}");
    }
    assert_eq!(reach("::ffff:0:a00:1".parse().unwrap()), Reach::Private);
    assert_eq!(reach("::1".parse().unwrap()), Reach::Local);
}
