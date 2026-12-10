//! Keylo's outbound HTTPS: every request goes through an agent from [`agent`], whose TLS uses
//! rustls with the aws-lc-rs provider. That provider offers the hybrid post-quantum key exchange
//! X25519MLKEM768 first (classical X25519 plus ML-KEM-768, FIPS 203) and falls back to classical
//! groups for servers that don't support it. A session recorded today (an API call carrying an
//! injected secret, an update download) then can't be decrypted later by a quantum computer, as long
//! as the server negotiated the hybrid group.
//!
//! ureq's own default provider is ring, which has no ML-KEM, so ureq is built without a provider and
//! each agent is given this one explicitly.

use std::sync::Arc;
use std::time::Duration;

use rustls::crypto::CryptoProvider;

/// rustls' aws-lc-rs provider with its defaults: X25519MLKEM768 preferred (the
/// `prefer-post-quantum` feature), then X25519, P-256 and P-384.
pub fn crypto_provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

/// Makes [`crypto_provider`] the process-wide rustls default, for HTTP clients Keylo doesn't
/// configure itself: the app's updater plugin (reqwest) installs ring only when no default is set.
/// Call early in `main`, before anything opens a TLS connection. A second call does nothing.
pub fn install_default_provider() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

/// A ureq agent config with Keylo's TLS, a `User-Agent` of "Keylo" and an overall `timeout`. Add
/// any other options, then `.build().into()`.
pub fn agent_config(timeout: Duration) -> ureq::config::ConfigBuilder<ureq::typestate::AgentScope> {
    ureq::Agent::config_builder()
        .tls_config(ureq::tls::TlsConfig::builder().unversioned_rustls_crypto_provider(crypto_provider()).build())
        .timeout_global(Some(timeout))
        .user_agent("Keylo")
}

/// A ureq agent with Keylo's TLS and an overall `timeout`.
pub fn agent(timeout: Duration) -> ureq::Agent {
    agent_config(timeout).build().into()
}

/// A ureq resolver that checks the addresses a name resolves to against egress rules (see
/// [`crate::egress::usable_addrs`]) at the moment of connecting, so a name can't be checked once
/// and resolve somewhere else for the connection. It checks only `host`: a proxy set in the
/// environment (which resolves the name itself) passes through.
#[derive(Debug)]
pub struct CheckedResolver {
    host: String,
    policies: Vec<Vec<String>>,
}

impl ureq::unversioned::resolver::Resolver for CheckedResolver {
    fn resolve(
        &self,
        uri: &ureq::http::Uri,
        config: &ureq::config::Config,
        timeout: ureq::unversioned::transport::NextTimeout,
    ) -> Result<ureq::unversioned::resolver::ResolvedSocketAddrs, ureq::Error> {
        let found = ureq::unversioned::resolver::DefaultResolver::default().resolve(uri, config, timeout)?;
        if uri.host().map(str::to_ascii_lowercase).as_deref() != Some(self.host.as_str()) {
            return Ok(found);
        }
        let mut addrs: Vec<std::net::SocketAddr> = found.iter().copied().collect();
        for rules in &self.policies {
            addrs = crate::egress::usable_addrs(rules, &self.host, addrs)
                .map_err(|why| ureq::Error::Io(std::io::Error::new(std::io::ErrorKind::PermissionDenied, why)))?;
        }
        let mut out = self.empty();
        for a in addrs {
            out.push(a);
        }
        Ok(out)
    }
}

/// An agent from `config` whose connections to `host` go only to addresses every one of
/// `policies` allows (each a secret's egress rules; an empty one allows any).
pub fn checked_agent(config: ureq::config::Config, host: &str, policies: Vec<Vec<String>>) -> ureq::Agent {
    let resolver = CheckedResolver { host: host.trim().to_ascii_lowercase(), policies };
    ureq::Agent::with_parts(config, ureq::unversioned::transport::DefaultConnector::new(), resolver)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A server on this machine, reached by a name that resolves to it ("localhost"): refused for
    /// a wildcard rule's name, allowed for a rule naming localhost.
    #[test]
    fn a_checked_agent_refuses_addresses_the_rules_dont_reach() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for s in listener.incoming().flatten() {
                use std::io::{Read, Write};
                let mut s = s;
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf);
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
            }
        });
        let url = format!("http://localhost:{port}/");
        let config = || agent_config(Duration::from_secs(5)).proxy(None).build();
        // "*.localhost" matches the name but reaches only public addresses.
        let refused = checked_agent(config(), "localhost", vec![vec!["*.localhost".into()]]).get(&url).call();
        assert!(refused.is_err_and(|e| e.to_string().contains("points to")), "a wildcard rule's name may not reach this machine");
        let ok = checked_agent(config(), "localhost", vec![vec!["localhost".into()], vec![]]).get(&url).call().unwrap();
        assert_eq!(ok.status(), 200);
    }

    #[test]
    fn the_provider_prefers_the_hybrid_post_quantum_group() {
        let p = crypto_provider();
        let first = p.kx_groups.first().expect("key exchange groups");
        assert_eq!(first.name(), rustls::NamedGroup::X25519MLKEM768);
    }

    /// Talks to Cloudflare's post-quantum test host, whose trace page echoes the key exchange it
    /// negotiated (`kex=`). Needs the network: `cargo test -p keylo-core -- --ignored net::`.
    #[test]
    #[ignore = "needs the network"]
    fn negotiates_x25519mlkem768_with_a_pq_server() {
        let mut response = agent(Duration::from_secs(20)).get("https://pq.cloudflareresearch.com/cdn-cgi/trace").call().unwrap();
        let body = response.body_mut().read_to_string().unwrap();
        let kex = body.lines().find_map(|l| l.strip_prefix("kex=")).unwrap_or("(none)");
        assert_eq!(kex, "X25519MLKEM768", "trace: {body}");
    }
}
