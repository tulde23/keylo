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

#[cfg(test)]
mod tests {
    use super::*;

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
