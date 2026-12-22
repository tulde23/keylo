//! Which server a signature is for, and whether a key may sign in to it.
//!
//! **session-bind.** OpenSSH 8.9 and later tells the agent which server it's talking to before it
//! asks for a signature: the `session-bind@openssh.com` extension carries the server's host key,
//! the session id, and the server's signature over that id. [`verify`] checks that signature, so the
//! host key is the server's, not something the client made up. The sign request that follows has
//! the same session id inside it ([`Purpose::Login`]), which ties the two together.
//!
//! **Host names.** A host key isn't a name. [`KnownHosts`] looks the key up in `known_hosts`, the
//! file `ssh` itself checks servers against: plain lines (`github.com,140.82.112.3 ssh-ed25519 …`),
//! hashed ones (`|1|salt|hash …`, what Ubuntu writes), `[host]:port`, wildcards and negations, and
//! `@revoked` keys.
//!
//! **Allowed hosts.** An SSH key's allowed hosts are its egress rules (`host` or `host:port`, the
//! same list API keys use for websites), or, when it has none, its `host` field. A sign-in to any
//! other server is refused, and so is one from a client that didn't say which server it's for.
//! [`check`] decides; the Keylo app asks you only after it passes.

use aws_lc_rs::hmac;
use aws_lc_rs::signature::{self, RsaPublicKeyComponents, UnparsedPublicKey};
use base64::Engine;

use super::wire::Reader;

// ------------------------------------------------------------------------------------- verify

/// Whether `sig` (an SSH signature: algorithm name and bytes) is `key`'s (an SSH public key blob)
/// over `data`. Ed25519, ECDSA P-256/384/521 and RSA with SHA-2; anything else (host certificates,
/// RSA with SHA-1) isn't verified, so it doesn't count.
pub fn verify(key: &[u8], sig: &[u8], data: &[u8]) -> bool {
    let mut k = Reader::new(key);
    let mut s = Reader::new(sig);
    let (Some(key_type), Some(sig_type), Some(sig_bytes)) = (k.string(), s.string(), s.string()) else { return false };
    if !s.is_empty() {
        return false;
    }
    match key_type {
        b"ssh-ed25519" => {
            let Some(public) = k.string() else { return false };
            sig_type == b"ssh-ed25519" && k.is_empty() && UnparsedPublicKey::new(&signature::ED25519, public).verify(data, sig_bytes).is_ok()
        }
        b"ecdsa-sha2-nistp256" | b"ecdsa-sha2-nistp384" | b"ecdsa-sha2-nistp521" => {
            let (Some(_curve), Some(point)) = (k.string(), k.string()) else { return false };
            if sig_type != key_type || !k.is_empty() {
                return false;
            }
            let (alg, size): (&'static signature::EcdsaVerificationAlgorithm, usize) = match key_type {
                b"ecdsa-sha2-nistp256" => (&signature::ECDSA_P256_SHA256_FIXED, 32),
                b"ecdsa-sha2-nistp384" => (&signature::ECDSA_P384_SHA384_FIXED, 48),
                _ => (&signature::ECDSA_P521_SHA512_FIXED, 66),
            };
            // r and s are mpints; the FIXED form is both, each padded to the curve's size.
            let mut inner = Reader::new(sig_bytes);
            let (Some(r), Some(s2)) = (inner.mpint(), inner.mpint()) else { return false };
            let (Some(r), Some(s2)) = (fixed(r, size), fixed(s2, size)) else { return false };
            inner.is_empty() && UnparsedPublicKey::new(alg, point).verify(data, &[r, s2].concat()).is_ok()
        }
        b"ssh-rsa" => {
            let (Some(e), Some(n)) = (k.mpint(), k.mpint()) else { return false };
            let params = match sig_type {
                b"rsa-sha2-256" => &signature::RSA_PKCS1_2048_8192_SHA256,
                b"rsa-sha2-512" => &signature::RSA_PKCS1_2048_8192_SHA512,
                _ => return false,
            };
            k.is_empty() && RsaPublicKeyComponents { n: strip(n), e: strip(e) }.verify(params, data, sig_bytes).is_ok()
        }
        _ => false,
    }
}

/// An mpint without its leading zero bytes.
fn strip(b: &[u8]) -> &[u8] {
    let start = b.iter().position(|&x| x != 0).unwrap_or(b.len());
    &b[start..]
}

/// An mpint as exactly `size` big-endian bytes, or None when it's too big.
fn fixed(b: &[u8], size: usize) -> Option<Vec<u8>> {
    let b = strip(b);
    if b.len() > size {
        return None;
    }
    let mut out = vec![0u8; size - b.len()];
    out.extend_from_slice(b);
    Some(out)
}

// ------------------------------------------------------------------------------------- known_hosts

#[derive(Debug, Clone, PartialEq, Eq)]
enum Pattern {
    /// A name or a wildcard pattern (`*.example.com`), maybe negated (`!bad.example.com`).
    Plain { pattern: String, negated: bool },
    /// `|1|salt|hash`: HMAC-SHA1 of the name, keyed by the salt.
    Hashed { salt: Vec<u8>, hash: Vec<u8> },
}

#[derive(Debug, Clone)]
struct Line {
    revoked: bool,
    patterns: Vec<Pattern>,
    key: Vec<u8>,
}

/// The servers `ssh` knows, from `known_hosts` files.
#[derive(Debug, Clone, Default)]
pub struct KnownHosts {
    lines: Vec<Line>,
}

impl KnownHosts {
    /// Reads the text of one or more `known_hosts` files. Lines it can't read are skipped, as `ssh`
    /// skips them; `@cert-authority` lines are skipped too (Keylo doesn't check host certificates).
    pub fn parse(text: &str) -> KnownHosts {
        let mut out = KnownHosts::default();
        out.add(text);
        out
    }

    /// Adds another file's lines.
    pub fn add(&mut self, text: &str) {
        for raw in text.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let mut parts = line.split_whitespace();
            let mut first = parts.next().unwrap_or("");
            let mut revoked = false;
            if first.starts_with('@') {
                match first {
                    "@revoked" => revoked = true,
                    _ => continue,
                }
                first = parts.next().unwrap_or("");
            }
            let (Some(_key_type), Some(key)) = (parts.next(), parts.next()) else { continue };
            let Ok(key) = base64::engine::general_purpose::STANDARD.decode(key) else { continue };
            let patterns = first.split(',').filter(|p| !p.is_empty()).filter_map(pattern).collect();
            self.lines.push(Line { revoked, patterns, key });
        }
    }

    /// Whether `key` is marked `@revoked`.
    pub fn revoked(&self, key: &[u8]) -> bool {
        self.lines.iter().any(|l| l.revoked && l.key == key)
    }

    /// Whether `name` (`host`, or `[host]:port` for a port other than 22, as `ssh` writes it) is
    /// known with `key`.
    pub fn knows(&self, key: &[u8], name: &str) -> bool {
        let name = name.to_ascii_lowercase();
        self.lines.iter().any(|l| !l.revoked && l.key == key && line_matches(&l.patterns, &name))
    }

    /// The plain (unhashed, non-wildcard) names `key` is known by, for showing.
    pub fn names(&self, key: &[u8]) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for l in self.lines.iter().filter(|l| !l.revoked && l.key == key) {
            for p in &l.patterns {
                if let Pattern::Plain { pattern, negated: false } = p {
                    if !pattern.contains(['*', '?']) && !out.contains(pattern) {
                        out.push(pattern.clone());
                    }
                }
            }
        }
        out
    }
}

fn pattern(p: &str) -> Option<Pattern> {
    if let Some(rest) = p.strip_prefix("|1|") {
        let (salt, hash) = rest.split_once('|')?;
        let b64 = base64::engine::general_purpose::STANDARD;
        return Some(Pattern::Hashed { salt: b64.decode(salt).ok()?, hash: b64.decode(hash).ok()? });
    }
    let (pattern, negated) = match p.strip_prefix('!') {
        Some(rest) => (rest, true),
        None => (p, false),
    };
    Some(Pattern::Plain { pattern: pattern.to_ascii_lowercase(), negated })
}

/// A line applies to `name` when one of its patterns matches and none of its negated ones does.
fn line_matches(patterns: &[Pattern], name: &str) -> bool {
    let mut hit = false;
    for p in patterns {
        match p {
            Pattern::Plain { pattern, negated } => {
                if glob(pattern, name) {
                    if *negated {
                        return false;
                    }
                    hit = true;
                }
            }
            Pattern::Hashed { salt, hash } => {
                let tag = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, salt), name.as_bytes());
                if tag.as_ref() == hash.as_slice() {
                    hit = true;
                }
            }
        }
    }
    hit
}

/// `*` (any run) and `?` (one character) matching, as `ssh`'s patterns.
pub fn glob(pattern: &str, name: &str) -> bool {
    let (p, n): (Vec<char>, Vec<char>) = (pattern.chars().collect(), name.chars().collect());
    let (mut pi, mut ni, mut star, mut mark) = (0, 0, None, 0);
    while ni < n.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == n[ni]) {
            pi += 1;
            ni += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = ni;
            pi += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ni = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// The `known_hosts` files ssh reads: yours (`~/.ssh/known_hosts` and `known_hosts2`) and the
/// computer's, plus `extra` (a WSL distribution's).
pub fn load_known_hosts(extra: &[std::path::PathBuf]) -> KnownHosts {
    use std::path::PathBuf;
    let mut files: Vec<PathBuf> = Vec::new();
    if let Some(h) = std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" }).map(PathBuf::from) {
        files.push(h.join(".ssh").join("known_hosts"));
        files.push(h.join(".ssh").join("known_hosts2"));
    }
    if cfg!(windows) {
        let data = std::env::var_os("ProgramData").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
        files.push(data.join("ssh").join("ssh_known_hosts"));
    } else {
        files.push(PathBuf::from("/etc/ssh/ssh_known_hosts"));
    }
    files.extend(extra.iter().cloned());
    let mut known = KnownHosts::default();
    for f in files {
        if let Ok(text) = std::fs::read_to_string(&f) {
            known.add(&text);
        }
    }
    known
}

/// The name ssh connects to for `host`: `HostName` from your ssh config (`ssh -G`), remembered for
/// a minute. Only plain host names are looked up, nothing ssh could read as an option.
pub fn resolve(host: &str) -> Option<String> {
    use std::sync::{LazyLock, Mutex};
    use std::time::{Duration, Instant};
    type Cache = std::collections::HashMap<String, (Instant, Option<String>)>;
    static CACHE: LazyLock<Mutex<Cache>> = LazyLock::new(Default::default);
    if host.is_empty() || host.starts_with('-') || !host.chars().all(|c| c.is_ascii_alphanumeric() || ".-_".contains(c)) {
        return None;
    }
    if let Some((at, answer)) = CACHE.lock().unwrap().get(host) {
        if at.elapsed() < Duration::from_secs(60) {
            return answer.clone();
        }
    }
    let ssh = if cfg!(windows) { r"C:\Windows\System32\OpenSSH\ssh.exe" } else { "ssh" };
    let mut cmd = std::process::Command::new(ssh);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // no console window
    }
    let answer = cmd.args(["-G", "--", host]).stdin(std::process::Stdio::null()).output().ok().filter(|o| o.status.success()).and_then(|o| {
        String::from_utf8_lossy(&o.stdout).lines().find_map(|l| l.strip_prefix("hostname ").map(|h| h.trim().to_string()))
    });
    CACHE.lock().unwrap().insert(host.to_string(), (Instant::now(), answer.clone()));
    answer
}

// ------------------------------------------------------------------------------------- requests

/// What a sign request is for, read from the data it asks to sign.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Purpose {
    /// Signing in to a server (an SSH user auth request).
    Login {
        user: String,
        session_id: Vec<u8>,
        /// The server's host key, when the client used `publickey-hostbound-v00@openssh.com`.
        host_key: Option<Vec<u8>>,
    },
    /// `ssh-keygen -Y sign` (Git commit signing, file signatures): never a way to sign in.
    Sshsig { namespace: String },
    /// Something else.
    Other,
}

const USERAUTH_REQUEST: u8 = 50;

/// What `data` is.
pub fn purpose(data: &[u8]) -> Purpose {
    if let Some(rest) = data.strip_prefix(b"SSHSIG") {
        if let Some(ns) = Reader::new(rest).string() {
            return Purpose::Sshsig { namespace: String::from_utf8_lossy(ns).into_owned() };
        }
        return Purpose::Other;
    }
    let mut r = Reader::new(data);
    let parsed = (|| {
        let session_id = r.string()?.to_vec();
        if r.byte()? != USERAUTH_REQUEST {
            return None;
        }
        let user = String::from_utf8_lossy(r.string()?).into_owned();
        let _service = r.string()?;
        let method = r.string()?;
        if r.byte()? != 1 {
            return None;
        }
        let _alg = r.string()?;
        let _key = r.string()?;
        let host_key = match method {
            b"publickey" => None,
            b"publickey-hostbound-v00@openssh.com" => Some(r.string()?.to_vec()),
            _ => return None,
        };
        r.is_empty().then_some(Purpose::Login { user, session_id, host_key })
    })();
    parsed.unwrap_or(Purpose::Other)
}

/// One `session-bind@openssh.com` on a connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bind {
    pub host_key: Vec<u8>,
    pub session_id: Vec<u8>,
    /// The client is forwarding this agent to that server.
    pub forwarded: bool,
}

/// What the agent knows about one connection: the servers it was bound to, in order.
#[derive(Debug, Clone, Default)]
pub struct Session {
    pub binds: Vec<Bind>,
}

/// The most binds a connection keeps (OpenSSH's own agent's limit).
const MAX_BINDS: usize = 16;

impl Session {
    /// A `session-bind@openssh.com` request's body (after the extension name). Ok when it's taken.
    pub fn bind(&mut self, body: &[u8]) -> Result<(), &'static str> {
        let mut r = Reader::new(body);
        let (Some(host_key), Some(session_id), Some(sig), Some(forwarding)) = (r.string(), r.string(), r.string(), r.byte()) else {
            return Err("malformed");
        };
        if !r.is_empty() {
            return Err("malformed");
        }
        if !verify(host_key, sig, session_id) {
            return Err("bad signature");
        }
        let bind = Bind { host_key: host_key.to_vec(), session_id: session_id.to_vec(), forwarded: forwarding != 0 };
        if let Some(last) = self.binds.last() {
            if last.session_id == bind.session_id {
                // ssh binding the same session again: fine if it's the same.
                return if *last == bind { Ok(()) } else { Err("rebind") };
            }
            // A connection bound for a sign-in is that sign-in's only (as OpenSSH's own agent).
            if !last.forwarded {
                return Err("already bound");
            }
        }
        if self.binds.len() >= MAX_BINDS {
            return Err("too many");
        }
        self.binds.push(bind);
        Ok(())
    }

    /// Whether this connection reached the agent through a forwarded agent.
    pub fn forwarded(&self) -> bool {
        self.binds.iter().any(|b| b.forwarded)
    }
}

/// Which server a sign request is for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Destination {
    /// The verified server (its host key).
    Host(Vec<u8>),
    /// The client didn't say (older OpenSSH, or something other than ssh).
    Unknown,
    /// Through a forwarded agent: a server is asking.
    Forwarded,
    /// The request is for a different session than the one the connection is bound to.
    Mismatch,
}

/// Which server `purpose` is for, on this connection.
pub fn destination(session: &Session, purpose: &Purpose) -> Destination {
    if session.forwarded() {
        return Destination::Forwarded;
    }
    let Some(last) = session.binds.last() else { return Destination::Unknown };
    match purpose {
        Purpose::Login { session_id, host_key, .. } => {
            if *session_id != last.session_id || host_key.as_ref().is_some_and(|k| *k != last.host_key) {
                return Destination::Mismatch;
            }
            Destination::Host(last.host_key.clone())
        }
        _ => Destination::Host(last.host_key.clone()),
    }
}

// ------------------------------------------------------------------------------------- rules

/// One allowed host: a name (maybe a wildcard) and a port when it isn't 22.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowedHost {
    pub host: String,
    pub port: Option<u16>,
}

impl AllowedHost {
    /// Reads `host`, `host:port` or `[host]:port`. An egress rule's methods and path, if it has
    /// any, don't apply to SSH and are ignored.
    pub fn parse(rule: &str) -> Option<AllowedHost> {
        let mut s = rule.trim();
        // A host field may say who to sign in as: "git@github.com".
        s = s.rsplit('@').next().unwrap_or(s);
        // "GET,POST host/path": the host is the last word, before any path.
        s = s.rsplit(' ').next().unwrap_or(s);
        s = s.split_once("://").map(|(_, r)| r).unwrap_or(s);
        s = s.split('/').next().unwrap_or(s);
        if s.is_empty() {
            return None;
        }
        if let Some(rest) = s.strip_prefix('[') {
            let (host, after) = rest.split_once(']')?;
            let port = after.strip_prefix(':').and_then(|p| p.parse().ok());
            return Some(AllowedHost { host: host.to_ascii_lowercase(), port: port.filter(|p| *p != 22) });
        }
        match s.rsplit_once(':') {
            Some((host, port)) if !host.contains(':') => {
                Some(AllowedHost { host: host.to_ascii_lowercase(), port: port.parse().ok().filter(|p| *p != 22) })
            }
            _ => Some(AllowedHost { host: s.to_ascii_lowercase(), port: None }),
        }
    }

    /// How it's shown: `host`, or `host:port`.
    pub fn display(&self) -> String {
        match self.port {
            Some(p) => format!("{}:{p}", self.host),
            None => self.host.clone(),
        }
    }

    /// The name as `known_hosts` has it for `host`.
    fn known_name(&self, host: &str) -> String {
        match self.port {
            Some(p) => format!("[{host}]:{p}"),
            None => host.to_string(),
        }
    }

    /// Whether this rule allows the server with `key`. `resolve` turns a name from your ssh config
    /// (`Host mac`) into the name `ssh` connects to (`HostName 192.168.1.5`), which is the one in
    /// `known_hosts`.
    pub fn allows(&self, key: &[u8], known: &KnownHosts, resolve: &dyn Fn(&str) -> Option<String>) -> bool {
        let mut names = vec![self.host.clone()];
        if !self.host.contains(['*', '?']) {
            if let Some(real) = resolve(&self.host).map(|h| h.to_ascii_lowercase()).filter(|h| *h != self.host) {
                names.push(real);
            }
        }
        names.iter().any(|name| {
            if name.contains(['*', '?']) {
                // A wildcard can only be checked against the names known_hosts shows.
                known.names(key).iter().any(|n| {
                    let (h, port) = split_known(n);
                    port == self.port && glob(name, h)
                })
            } else {
                known.knows(key, &self.known_name(name))
            }
        })
    }
}

/// `[host]:port` → (host, Some(port)); `host` → (host, None).
fn split_known(name: &str) -> (&str, Option<u16>) {
    if let Some(rest) = name.strip_prefix('[') {
        if let Some((h, p)) = rest.split_once("]:") {
            return (h, p.parse().ok().filter(|p| *p != 22));
        }
    }
    (name, None)
}

/// Why a signature was refused, or Ok with the server's name when it's known. `rules` are the key's
/// allowed hosts (empty: any server).
pub fn check(
    rules: &[AllowedHost],
    purpose: &Purpose,
    destination: &Destination,
    known: &KnownHosts,
    resolve: &dyn Fn(&str) -> Option<String>,
) -> Result<Option<String>, String> {
    if *destination == Destination::Forwarded {
        return Err("A server asked through a forwarded agent. Keylo doesn't sign for forwarded agents.".into());
    }
    if *destination == Destination::Mismatch {
        return Err("The request was for a different connection than the one it came on.".into());
    }
    let name = match destination {
        Destination::Host(key) => Some(known.names(key).into_iter().next().unwrap_or_else(|| unknown_host(key))),
        _ => None,
    };
    if let Destination::Host(key) = destination {
        if known.revoked(key) {
            return Err(format!("{} has a host key marked @revoked in known_hosts.", name.clone().unwrap_or_default()));
        }
    }
    if rules.is_empty() {
        return Ok(name);
    }
    match (purpose, destination) {
        // Git commit signing and other signatures that can't sign anyone in: the host rules are
        // about servers, so they don't apply.
        (Purpose::Sshsig { .. }, _) => Ok(name),
        (Purpose::Login { .. }, Destination::Host(key)) => {
            if rules.iter().any(|r| r.allows(key, known, resolve)) {
                Ok(name)
            } else {
                Err(format!(
                    "{} isn't one of this key's allowed hosts ({}).",
                    name.unwrap_or_default(),
                    rules.iter().map(|r| r.known_name(&r.host)).collect::<Vec<_>>().join(", ")
                ))
            }
        }
        (Purpose::Login { .. }, _) => Err(
            "This key has allowed hosts, and the program didn't say which server it's for. Update OpenSSH to 8.9 or later (it says so for you).".into(),
        ),
        (Purpose::Other, _) => Err("This key has allowed hosts, and the request isn't a sign-in to a server.".into()),
    }
}

/// How a server not in known_hosts is named: by its key's fingerprint.
fn unknown_host(key: &[u8]) -> String {
    match ssh_key::PublicKey::from_bytes(key) {
        Ok(k) => format!("a server not in known_hosts ({})", k.fingerprint(ssh_key::HashAlg::Sha256)),
        Err(_) => "a server not in known_hosts".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ssh_agent::keys::AgentKey;
    use crate::ssh_agent::wire::Writer;
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{EcdsaKeyPair, Ed25519KeyPair};

    fn b64(b: &[u8]) -> String {
        base64::engine::general_purpose::STANDARD.encode(b)
    }

    fn ed25519() -> AgentKey {
        let doc = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        AgentKey::parse(&pem("PRIVATE KEY", doc.as_ref()), None).unwrap()
    }

    fn pem(label: &str, der: &[u8]) -> String {
        format!("-----BEGIN {label}-----\n{}\n-----END {label}-----\n", b64(der))
    }

    #[test]
    fn verifies_host_signatures_of_each_kind() {
        let rng = SystemRandom::new();
        let mut keys = vec![ed25519()];
        for alg in [&signature::ECDSA_P256_SHA256_FIXED_SIGNING, &signature::ECDSA_P384_SHA384_FIXED_SIGNING, &signature::ECDSA_P521_SHA512_FIXED_SIGNING] {
            let doc = EcdsaKeyPair::generate_pkcs8(alg, &rng).unwrap();
            keys.push(AgentKey::parse(&pem("PRIVATE KEY", doc.as_ref()), None).unwrap());
        }
        let rsa = aws_lc_rs::rsa::KeyPair::generate(aws_lc_rs::rsa::KeySize::Rsa2048).unwrap();
        use aws_lc_rs::encoding::AsDer;
        keys.push(AgentKey::parse(&pem("PRIVATE KEY", rsa.as_der().unwrap().as_ref()), None).unwrap());
        for key in keys {
            let sig = key.sign(b"session id", crate::ssh_agent::keys::RSA_SHA2_512).unwrap();
            assert!(verify(key.public_blob(), &sig, b"session id"), "{key:?}");
            assert!(!verify(key.public_blob(), &sig, b"another id"), "{key:?}");
        }
    }

    #[test]
    fn reads_known_hosts_plain_hashed_ports_and_revoked() {
        let a = ed25519().public_blob().to_vec();
        let b = ed25519().public_blob().to_vec();
        let c = ed25519().public_blob().to_vec();
        let salt = b"0123456789abcdefghij";
        let tag = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, salt), b"hashed.example.com");
        let text = format!(
            "# comment\ngithub.com,140.82.112.3 ssh-ed25519 {}\n|1|{}|{} ssh-ed25519 {}\n[git.example.com]:2222 ssh-ed25519 {}\n*.corp.example,!bad.corp.example ssh-ed25519 {}\n@revoked * ssh-ed25519 {}\n@cert-authority *.x ssh-ed25519 {}\n",
            b64(&a), b64(salt), b64(tag.as_ref()), b64(&b), b64(&c), b64(&c), b64(&b), b64(&a)
        );
        let known = KnownHosts::parse(&text);
        assert!(known.knows(&a, "github.com") && known.knows(&a, "140.82.112.3") && known.knows(&a, "GitHub.com"));
        assert!(!known.knows(&a, "gitlab.com") && !known.knows(&b, "github.com"));
        assert!(known.knows(&b, "hashed.example.com") && !known.knows(&b, "other.example.com"));
        assert!(known.knows(&c, "[git.example.com]:2222") && !known.knows(&c, "git.example.com"));
        assert!(known.knows(&c, "x.corp.example") && !known.knows(&c, "bad.corp.example"));
        assert!(known.revoked(&b) && !known.revoked(&a));
        assert_eq!(known.names(&a), vec!["github.com", "140.82.112.3"]);
    }

    #[test]
    fn allowed_hosts_parse_like_egress_rules() {
        let p = |s| AllowedHost::parse(s).unwrap();
        assert_eq!(p("github.com"), AllowedHost { host: "github.com".into(), port: None });
        assert_eq!(p("git.example.com:2222"), AllowedHost { host: "git.example.com".into(), port: Some(2222) });
        assert_eq!(p("[git.example.com]:22"), AllowedHost { host: "git.example.com".into(), port: None });
        assert_eq!(p("GET api.github.com/repos/"), AllowedHost { host: "api.github.com".into(), port: None });
        assert_eq!(p("*.Example.com"), AllowedHost { host: "*.example.com".into(), port: None });
    }

    fn userauth(session_id: &[u8], host_key: Option<&[u8]>) -> Vec<u8> {
        let mut w = Writer::new();
        w.string(session_id);
        w.byte(USERAUTH_REQUEST);
        w.string(b"git");
        w.string(b"ssh-connection");
        w.string(if host_key.is_some() { b"publickey-hostbound-v00@openssh.com" as &[u8] } else { b"publickey" });
        w.byte(1);
        w.string(b"ssh-ed25519");
        w.string(b"key");
        if let Some(k) = host_key {
            w.string(k);
        }
        w.into_bytes()
    }

    fn bind_body(host: &AgentKey, session_id: &[u8], forwarding: bool) -> Vec<u8> {
        let mut w = Writer::new();
        w.string(host.public_blob());
        w.string(session_id);
        w.string(&host.sign(session_id, 0).unwrap());
        w.byte(forwarding as u8);
        w.into_bytes()
    }

    #[test]
    fn reads_what_a_signature_is_for() {
        assert_eq!(purpose(&userauth(b"sid", None)), Purpose::Login { user: "git".into(), session_id: b"sid".to_vec(), host_key: None });
        assert_eq!(purpose(&userauth(b"sid", Some(b"hk"))), Purpose::Login { user: "git".into(), session_id: b"sid".to_vec(), host_key: Some(b"hk".to_vec()) });
        let mut sshsig = b"SSHSIG".to_vec();
        let mut w = Writer::new();
        w.string(b"git");
        sshsig.extend(w.into_bytes());
        assert_eq!(purpose(&sshsig), Purpose::Sshsig { namespace: "git".into() });
        assert_eq!(purpose(b"anything"), Purpose::Other);
    }

    #[test]
    fn a_bind_needs_the_servers_signature_and_ties_the_sign_in_to_it() {
        let server = ed25519();
        let mut s = Session::default();
        // A signature by another key isn't the server's.
        let other = ed25519();
        let mut w = Writer::new();
        w.string(server.public_blob());
        w.string(b"sid");
        w.string(&other.sign(b"sid", 0).unwrap());
        w.byte(0);
        assert_eq!(s.bind(&w.into_bytes()), Err("bad signature"));
        assert_eq!(s.bind(&bind_body(&server, b"sid", false)), Ok(()));
        assert_eq!(s.bind(&bind_body(&server, b"sid", false)), Ok(()), "the same bind again");
        assert_eq!(s.bind(&bind_body(&server, b"sid2", false)), Err("already bound"));
        assert_eq!(destination(&s, &purpose(&userauth(b"sid", None))), Destination::Host(server.public_blob().to_vec()));
        assert_eq!(destination(&s, &purpose(&userauth(b"other", None))), Destination::Mismatch);
        assert_eq!(destination(&s, &purpose(&userauth(b"sid", Some(b"not the server")))), Destination::Mismatch);
        assert_eq!(destination(&Session::default(), &purpose(&userauth(b"sid", None))), Destination::Unknown);
        let mut fwd = Session::default();
        fwd.bind(&bind_body(&server, b"sid", true)).unwrap();
        fwd.bind(&bind_body(&other, b"next", false)).unwrap();
        assert_eq!(destination(&fwd, &purpose(&userauth(b"next", None))), Destination::Forwarded);
    }

    #[test]
    fn a_key_signs_in_only_to_its_allowed_hosts() {
        let github = ed25519().public_blob().to_vec();
        let evil = ed25519().public_blob().to_vec();
        let mac = ed25519().public_blob().to_vec();
        let known = KnownHosts::parse(&format!("github.com ssh-ed25519 {}\n192.168.1.5 ssh-ed25519 {}\n", b64(&github), b64(&mac)));
        // `Host mac` in ~/.ssh/config, with `HostName 192.168.1.5`.
        let resolve = |h: &str| (h == "mac").then(|| "192.168.1.5".to_string());
        let login = Purpose::Login { user: "git".into(), session_id: vec![], host_key: None };
        let rules = vec![AllowedHost::parse("github.com").unwrap(), AllowedHost::parse("mac").unwrap()];
        assert_eq!(check(&rules, &login, &Destination::Host(github.clone()), &known, &resolve), Ok(Some("github.com".into())));
        assert_eq!(check(&rules, &login, &Destination::Host(mac.clone()), &known, &resolve), Ok(Some("192.168.1.5".into())));
        let refused = check(&rules, &login, &Destination::Host(evil.clone()), &known, &resolve).unwrap_err();
        assert!(refused.contains("a server not in known_hosts") && refused.contains("isn't one of this key's allowed hosts"), "{refused}");
        assert!(check(&rules, &login, &Destination::Unknown, &known, &resolve).unwrap_err().contains("8.9"));
        assert!(check(&[], &login, &Destination::Forwarded, &known, &resolve).unwrap_err().contains("forwarded"));
        // No rules: any server, named when known.
        assert_eq!(check(&[], &login, &Destination::Host(evil), &known, &resolve).map(|n| n.is_some()), Ok(true));
        assert_eq!(check(&[], &login, &Destination::Unknown, &known, &resolve), Ok(None));
        // Git commit signing isn't a sign-in: the host rules don't apply.
        assert!(check(&rules, &Purpose::Sshsig { namespace: "git".into() }, &Destination::Unknown, &known, &resolve).is_ok());
        assert!(check(&rules, &Purpose::Other, &Destination::Unknown, &known, &resolve).is_err());
        // A wildcard rule matches the names known_hosts shows.
        let wild = vec![AllowedHost::parse("*.com").unwrap()];
        assert!(check(&wild, &login, &Destination::Host(github), &known, &resolve).is_ok());
    }
}
