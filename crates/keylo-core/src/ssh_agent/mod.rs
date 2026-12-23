//! Keylo as an SSH agent: `ssh`, `git` and anything else that speaks the agent protocol
//! (draft-miller-ssh-agent) can use the SSH keys in Keylo without the private key leaving the vault.
//! Design: `docs/design/ssh-agent.md`; tracked in #314.
//!
//! This module is the part every OS shares:
//! - the protocol ([`serve`] and [`handle`]): listing keys and signing. Requests to add, remove,
//!   lock or unlock keys are refused: keys are managed in Keylo, not with `ssh-add`;
//! - which keys are offered ([`Offer`], [`offered`]): `ssh` tries each listed key in turn and many
//!   servers stop after 6, so a key is listed only when you chose to offer it. A key with a host
//!   starts as Always; one without, as Never;
//! - who may sign ([`Approvals`]): the first signature by a program with a key asks you (the Keylo
//!   app shows the prompt), and the answer is remembered as the security profile says;
//! - signing ([`keys`]): the private key is read from the vault and decrypted only to sign.
//!
//! The listener (a Unix socket, or the `openssh-ssh-agent` pipe on Windows) and the prompt are the
//! Keylo app's (app/src-tauri/src/ssh_agent.rs); the pipe and socket code is in keylo-platform.

pub mod hosts;
pub mod keys;
pub mod wire;

use std::collections::{BTreeMap, HashMap};
use std::io::{Read, Write};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::secrets::SecretInfo;
use zeroize::Zeroizing;
use wire::{Reader, Writer};

pub use hosts::{AllowedHost, Destination, Purpose, Session};

/// The SSH key type's id (see [`crate::types`]).
pub const TYPE_ID: &str = "ssh_key";

// Message numbers (draft-miller-ssh-agent §6.1).
const FAILURE: u8 = 5;
const SUCCESS: u8 = 6;
const REQUEST_IDENTITIES: u8 = 11;
const IDENTITIES_ANSWER: u8 = 12;
const SIGN_REQUEST: u8 = 13;
const SIGN_RESPONSE: u8 = 14;
const EXTENSION: u8 = 27;

/// The longest request the agent reads. A sign request carries a session hash and a little more;
/// `git` signing a commit sends the commit's hash, not the commit.
pub const MAX_MESSAGE: usize = 256 * 1024;

/// The settings, in the signed config.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SshAgentConfig {
    /// The agent listens. Off until you turn it on, even after setup.
    #[serde(default)]
    pub enabled: bool,
    /// Your choice per key (by its name); a key not here gets [`Offer::default_for`].
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub offer: BTreeMap<String, Offer>,
    /// Approvals last until Keylo locks, whatever the session length (not with Paranoid).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub remember_until_lock: bool,
}

impl SshAgentConfig {
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }

    /// Whether `key` is offered to SSH.
    pub fn offer_of(&self, key: &SecretInfo) -> Offer {
        self.offer.get(&key.name).copied().unwrap_or_else(|| Offer::default_for(key))
    }
}

/// Whether the agent lists a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Offer {
    /// Listed for every connection.
    Always,
    /// Listed only when the connection is to one of the key's allowed hosts (the client has to say
    /// which server, with session-bind).
    #[serde(rename = "hosts")]
    OnlyForHosts,
    /// Kept in Keylo, never listed or used for SSH.
    Never,
}

impl Offer {
    /// A key you haven't chosen for: Always when it has a host (it was saved for a server), Never
    /// otherwise, imported keys included, so a vault full of old keys doesn't flood `ssh`.
    pub fn default_for(key: &SecretInfo) -> Offer {
        if key.fields.get("host").is_some_and(|h| !h.trim().is_empty()) {
            Offer::Always
        } else {
            Offer::Never
        }
    }
}

/// An SSH key the agent can list: its name in Keylo and its public key, read from the `public_key`
/// field (so listing keys never decrypts anything).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    pub name: String,
    /// How it's offered: Always or OnlyForHosts.
    pub offer: Offer,
    /// The servers it may sign in to ([`allowed_hosts`]); empty: any.
    pub hosts: Vec<AllowedHost>,
    /// The public key in the SSH wire format.
    pub blob: Vec<u8>,
    /// What `ssh-add -l` shows beside it: the key's name in Keylo.
    pub comment: String,
}

/// Why an SSH key can't be listed, for Settings → SSH agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct KeyStatus {
    pub name: String,
    pub offer: Offer,
    /// "ready", or what's missing: "no public key" (Keylo fills it in from the private key).
    pub state: String,
    /// The key's algorithm and fingerprint, when its public key is known ("ED25519 SHA256:…").
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
    /// The servers it may sign in to ([`allowed_hosts`]), as written; empty: any.
    pub hosts: Vec<String>,
}

/// An SSH key's allowed hosts: its `host` field, its own egress rules (`host` or `host:port`, the
/// list API keys use for websites) and its folders' (`folder_rules`). Empty: any server.
pub fn allowed_hosts(info: &SecretInfo, folder_rules: &[String]) -> Vec<AllowedHost> {
    let mut out: Vec<AllowedHost> = Vec::new();
    let host = info.fields.get("host").map(String::as_str).filter(|h| !h.trim().is_empty());
    for rule in host.into_iter().chain(info.egress.iter().map(String::as_str)).chain(folder_rules.iter().map(String::as_str)) {
        if let Some(h) = AllowedHost::parse(rule) {
            if !out.contains(&h) {
                out.push(h);
            }
        }
    }
    out
}

/// The public key in `public_key`, as a wire blob.
pub fn public_blob(info: &SecretInfo) -> Option<Vec<u8>> {
    let line = info.fields.get("public_key")?.trim();
    ssh_key::PublicKey::from_openssh(line).ok()?.to_bytes().ok()
}

fn fingerprint(info: &SecretInfo) -> Option<String> {
    let key = ssh_key::PublicKey::from_openssh(info.fields.get("public_key")?.trim()).ok()?;
    let alg = match key.algorithm() {
        ssh_key::Algorithm::Ed25519 => "ED25519".to_string(),
        ssh_key::Algorithm::Rsa { .. } => "RSA".to_string(),
        ssh_key::Algorithm::Ecdsa { .. } => "ECDSA".to_string(),
        other => other.as_str().to_uppercase(),
    };
    Some(format!("{alg} {}", key.fingerprint(ssh_key::HashAlg::Sha256)))
}

/// The SSH keys among `secrets`, and whether each can be listed.
pub fn statuses(config: &SshAgentConfig, secrets: &[SecretInfo], folder_rules: &dyn Fn(&str) -> Vec<String>) -> Vec<KeyStatus> {
    secrets
        .iter()
        .filter(|s| s.type_id.as_deref() == Some(TYPE_ID))
        .map(|s| KeyStatus {
            name: s.name.clone(),
            offer: config.offer_of(s),
            state: if public_blob(s).is_some() { "ready".into() } else { "no public key".into() },
            fingerprint: fingerprint(s),
            hosts: allowed_hosts(s, &s.category.as_deref().map(folder_rules).unwrap_or_default()).iter().map(AllowedHost::display).collect(),
        })
        .collect()
}

/// The keys the agent lists: SSH keys you offer whose public key is known, by name. Keys offered
/// only for their hosts are among them; [`listed`] picks those for a connection. `folder_rules`
/// gives a folder's egress rules (its own and its parents').
pub fn offered(config: &SshAgentConfig, secrets: &[SecretInfo], folder_rules: &dyn Fn(&str) -> Vec<String>) -> Vec<Identity> {
    let mut out: Vec<Identity> = secrets
        .iter()
        .filter(|s| s.type_id.as_deref() == Some(TYPE_ID) && config.offer_of(s) != Offer::Never)
        .filter_map(|s| {
            let folders = s.category.as_deref().map(folder_rules).unwrap_or_default();
            Some(Identity { name: s.name.clone(), offer: config.offer_of(s), hosts: allowed_hosts(s, &folders), blob: public_blob(s)?, comment: s.name.clone() })
        })
        .collect();
    out.sort_by(|a, b| a.name.cmp(&b.name));
    // Two secrets holding the same key: list it once.
    let mut seen = std::collections::HashSet::new();
    out.retain(|i| seen.insert(i.blob.clone()));
    out
}

/// The keys to list on a connection: those offered Always, and those offered only for their hosts
/// when the connection is bound to one of them. Nothing for a forwarded agent: a server is asking.
pub fn listed(ids: Vec<Identity>, session: &Session, known: &hosts::KnownHosts, resolve: &dyn Fn(&str) -> Option<String>) -> Vec<Identity> {
    if session.forwarded() {
        return Vec::new();
    }
    let bound = session.binds.last().map(|b| b.host_key.clone());
    ids.into_iter()
        .filter(|i| match i.offer {
            Offer::OnlyForHosts => bound.as_ref().is_some_and(|k| i.hosts.iter().any(|h| h.allows(k, known, resolve))),
            _ => true,
        })
        .collect()
}

// ------------------------------------------------------------------------------------- keys

/// The private key and passphrase of an SSH key secret, ready to sign.
fn agent_key(secret: &crate::secrets::Secret) -> Result<keys::AgentKey, String> {
    let catalog = crate::types::SecretTypeCatalog::default();
    let t = catalog.find(Some(TYPE_ID)).ok().flatten().ok_or("Keylo's SSH key type is missing.")?;
    // Each value is wiped when this returns.
    let fields: BTreeMap<String, Zeroizing<String>> =
        crate::types::read_fields(&t, &secret.info, &secret.value, false).into_iter().map(|(k, v)| (k, Zeroizing::new(v))).collect();
    let private = fields.get("private_key").filter(|k| !k.trim().is_empty()).ok_or("This SSH key has no private key saved.")?;
    keys::AgentKey::parse(private, fields.get("passphrase").map(|p| p.as_str())).map_err(|e| e.0)
}

/// Signs `data` with an SSH key secret, for a request that named the public key `blob`. Refuses
/// when the secret's private key isn't the key that was listed (its public key was edited).
pub fn sign_with(secret: &crate::secrets::Secret, blob: &[u8], data: &[u8], flags: u32) -> Result<Vec<u8>, String> {
    let key = agent_key(secret)?;
    if key.public_blob() != blob {
        return Err("This key's saved public key doesn't match its private key. Clear the Public key field, and Keylo fills it in again.".into());
    }
    key.sign(data, flags).map_err(|e| e.0)
}

/// Fills in an SSH key's empty `public_key` field from its private key, so the agent can list it
/// without decrypting. Returns the line it saved, or None when there was one already.
pub fn fill_public_key(store: &crate::store::SecretStore, name: &str) -> crate::Result<Option<String>> {
    let secret = store.get(name)?;
    if secret.info.type_id.as_deref() != Some(TYPE_ID) || public_blob(&secret.info).is_some() {
        return Ok(None);
    }
    let key = agent_key(&secret).map_err(crate::Error::msg)?;
    let leaf = name.rsplit(crate::category::SEPARATOR).next().unwrap_or(name);
    let line = key.public_openssh(leaf);
    let mut draft = crate::secrets::SecretDraft::from_secret(&secret);
    // The rules and the app-only choice stay as they are (unchanged, so nothing is re-signed).
    draft.egress = None;
    draft.commands = None;
    draft.visibility = None;
    draft.tags = None;
    draft.fields.insert("public_key".into(), line.clone());
    store.save(&draft, Some(name))?;
    Ok(Some(line))
}

/// Makes a new SSH key and saves it as `name` (an SSH key secret: private key, public key, and the
/// host and user name when given). Returns its public key line, to add on the server or GitHub.
pub fn new_key(store: &crate::store::SecretStore, name: &str, kind: keys::NewKind, host: Option<&str>, username: Option<&str>) -> crate::Result<String> {
    if store.exists(name)? {
        return Err(crate::Error::msg(format!("There's already a secret called \"{name}\". Choose another name.")));
    }
    let catalog = crate::types::SecretTypeCatalog::default();
    let t = catalog.find(Some(TYPE_ID))?.ok_or_else(|| crate::Error::msg("Keylo's SSH key type is missing."))?;
    let leaf = name.rsplit(crate::category::SEPARATOR).next().unwrap_or(name);
    let (private, public) = keys::generate(kind, leaf).map_err(|e| crate::Error::msg(e.0))?;
    let mut fields = BTreeMap::new();
    fields.insert("private_key".to_string(), private.to_string());
    fields.insert("public_key".to_string(), public.clone());
    for (id, v) in [("host", host), ("username", username)] {
        if let Some(v) = v.map(str::trim).filter(|v| !v.is_empty()) {
            fields.insert(id.to_string(), v.to_string());
        }
    }
    let draft = crate::types::typed_draft(&t, name, &fields, crate::category::parent(name).map(str::to_string), None, None, None);
    // The private key's copy in `fields` is wiped either way.
    if let Some(mut p) = fields.remove("private_key") {
        zeroize::Zeroize::zeroize(&mut p);
    }
    store.save(&draft?, None)?;
    Ok(public)
}

/// Where the agent listens on this computer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Address {
    /// A named pipe (Windows).
    Pipe(String),
    /// A Unix socket (macOS, Linux).
    Socket(std::path::PathBuf),
}

impl Address {
    pub fn display(&self) -> String {
        match self {
            Address::Pipe(p) => p.clone(),
            Address::Socket(p) => p.display().to_string(),
        }
    }
}

/// The agent's address. Windows: the pipe Windows' OpenSSH uses, so `ssh.exe` and `git` find it
/// without settings. Elsewhere: a socket you point `IdentityAgent` (or `SSH_AUTH_SOCK`) at.
/// A Keylo with its own data folder (KEYLO_HOME: a test, a second vault) gets an address of its own,
/// so it never takes the agent your everyday Keylo runs.
pub fn address() -> Address {
    let custom = std::env::var_os("KEYLO_HOME").is_some();
    let dir = crate::paths::data_dir();
    if cfg!(windows) {
        if custom {
            use sha2::{Digest, Sha256};
            let id = hex::encode(&Sha256::digest(dir.to_string_lossy().to_lowercase().as_bytes())[..8]);
            return Address::Pipe(format!(r"\\.\pipe\keylo-ssh-agent-{id}"));
        }
        return Address::Pipe(r"\\.\pipe\openssh-ssh-agent".into());
    }
    if !custom && cfg!(target_os = "linux") {
        if let Some(run) = std::env::var_os("XDG_RUNTIME_DIR").filter(|r| !r.is_empty()) {
            return Address::Socket(std::path::Path::new(&run).join("keylo").join("ssh-agent.sock"));
        }
    }
    // A folder of its own: the listener makes the socket's folder owner-only, which shouldn't
    // change Keylo's data folder.
    Address::Socket(dir.join("agent").join("ssh-agent.sock"))
}

// ------------------------------------------------------------------------------------- protocol

/// A sign request, with what it's for and which server it goes to (from the connection's binds).
#[derive(Debug, Clone)]
pub struct SignRequest<'a> {
    /// The public key blob it names.
    pub key: &'a [u8],
    pub data: &'a [u8],
    pub flags: u32,
    pub purpose: Purpose,
    pub destination: Destination,
}

/// What the agent answers with. The Keylo app implements it with the vault, the prompt and the
/// activity log; tests with a fake.
pub trait Backend {
    /// The keys to list on this connection.
    fn identities(&self, session: &Session) -> Vec<Identity>;
    /// Signs with the key whose public blob is `request.key`, after the host rules and the approval.
    /// `Err` refuses (the reason goes to the activity log; `ssh` only learns that it failed).
    fn sign(&self, request: &SignRequest) -> Result<Vec<u8>, String>;
    /// An extension other than session-bind. Answered with success when it returns true.
    fn extension(&self, _name: &[u8], _body: &[u8]) -> bool {
        false
    }
}

/// Answers one request (the message without its length). `session` is the connection's: the
/// servers it was bound to.
pub fn handle(backend: &dyn Backend, session: &mut Session, request: &[u8]) -> Vec<u8> {
    let mut r = Reader::new(request);
    let mut out = Writer::new();
    match r.byte() {
        Some(REQUEST_IDENTITIES) => {
            let ids = backend.identities(session);
            out.byte(IDENTITIES_ANSWER);
            out.u32(ids.len() as u32);
            for id in ids {
                out.string(&id.blob);
                out.string(id.comment.as_bytes());
            }
        }
        Some(SIGN_REQUEST) => {
            let parsed = (|| Some((r.string()?, r.string()?, r.u32()?)))();
            let signed = parsed.map(|(key, data, flags)| {
                let purpose = hosts::purpose(data);
                let destination = hosts::destination(session, &purpose);
                backend.sign(&SignRequest { key, data, flags, purpose, destination })
            });
            match signed {
                Some(Ok(sig)) => {
                    out.byte(SIGN_RESPONSE);
                    out.string(&sig);
                }
                _ => out.byte(FAILURE),
            }
        }
        // session-bind@openssh.com: which server this connection signs in to.
        Some(EXTENSION) => {
            let ok = match r.string() {
                Some(b"session-bind@openssh.com") => session.bind(r.rest()).is_ok(),
                Some(name) => backend.extension(name, r.rest()),
                None => false,
            };
            out.byte(if ok { SUCCESS } else { FAILURE });
        }
        // Adding, removing, locking and unlocking keys: refused. ssh carries on without them.
        _ => out.byte(FAILURE),
    }
    out.into_bytes()
}

/// Serves one connection until the client closes it: each request is a u32 length and a message.
/// A request longer than [`MAX_MESSAGE`] ends the connection.
pub fn serve(mut stream: impl Read + Write, backend: &dyn Backend) -> std::io::Result<()> {
    let mut session = Session::default();
    loop {
        let mut len = [0u8; 4];
        match stream.read_exact(&mut len) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(e) => return Err(e),
        }
        let len = u32::from_be_bytes(len) as usize;
        if len == 0 || len > MAX_MESSAGE {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "agent request too long"));
        }
        let mut request = vec![0u8; len];
        stream.read_exact(&mut request)?;
        let answer = handle(backend, &mut session, &request);
        stream.write_all(&(answer.len() as u32).to_be_bytes())?;
        stream.write_all(&answer)?;
        stream.flush()?;
    }
}

// ------------------------------------------------------------------------------------- approvals

/// How long an approval lasts, from the security profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Remember {
    /// Ask for every signature (Paranoid).
    Never,
    /// For the Keylo session's length (Balanced, Careful).
    For(Duration),
    /// Until Keylo locks (Relaxed).
    UntilLock,
}

impl Remember {
    /// What a security profile level means for SSH approvals. `session_minutes` is the session
    /// length setting; `until_lock`, the SSH agent's "until Keylo locks" setting (not for Paranoid).
    pub fn for_level(level: &str, session_minutes: i64, until_lock: bool) -> Remember {
        match level {
            "paranoid" => Remember::Never,
            "relaxed" => Remember::UntilLock,
            _ if until_lock => Remember::UntilLock,
            _ => Remember::For(Duration::from_secs(session_minutes.max(1) as u64 * 60)),
        }
    }

    fn still(self, at: Instant, now: Instant) -> bool {
        match self {
            Remember::Never => false,
            Remember::UntilLock => true,
            Remember::For(d) => now.duration_since(at) < d,
        }
    }
}

/// Approvals given, kept in memory only and [`Approvals::clear`]ed on lock:
/// - (program path, key name) → when: that program may use that key;
/// - (key name, server) → when: any program may use that key to sign in to that server, once you
///   allowed one to. Only for a server the agent verified by its host key (a sign-in), never for
///   signing a commit or a file.
#[derive(Default)]
pub struct Approvals {
    given: HashMap<(String, String), Instant>,
    servers: HashMap<(String, String), Instant>,
}

impl Approvals {
    /// Whether `program` may sign with `key` without asking; `server`, the verified server it signs
    /// in to, if any.
    pub fn allowed(&self, program: &str, key: &str, server: Option<&str>, remember: Remember, now: Instant) -> bool {
        let by_program = self.given.get(&(program.to_string(), key.to_string())).is_some_and(|at| remember.still(*at, now));
        let by_server = server.and_then(|s| self.servers.get(&(key.to_string(), s.to_string()))).is_some_and(|at| remember.still(*at, now));
        by_program || by_server
    }

    pub fn approve(&mut self, program: &str, key: &str, server: Option<&str>, now: Instant) {
        self.given.insert((program.to_string(), key.to_string()), now);
        if let Some(s) = server {
            self.servers.insert((key.to_string(), s.to_string()), now);
        }
    }

    /// Keylo locked: every approval ends.
    pub fn clear(&mut self) {
        self.given.clear();
        self.servers.clear();
    }
}

/// Programs that only carry a request for another: ssh and its tools, shells, and what a terminal
/// starts them through (macOS's Terminal opens each window with `login`; tmux and screen hold
/// sessions).
fn carrier(name: &str) -> bool {
    let n = name.strip_suffix(".exe").or_else(|| name.strip_suffix(".EXE")).unwrap_or(name);
    matches!(
        n.to_ascii_lowercase().as_str(),
        "ssh" | "scp" | "sftp" | "ssh-keygen" | "sh" | "bash" | "zsh" | "fish" | "dash" | "ksh" | "csh" | "tcsh" | "nu" | "login" | "tmux" | "screen" | "cmd" | "powershell" | "pwsh"
    )
}

/// The program behind a request: the first in the chain that isn't ssh or a shell (Fluxon, not the
/// ssh it started), else the nearest.
pub fn requester(chain: &[crate::caller::ProcessInfo]) -> Option<&crate::caller::ProcessInfo> {
    chain.iter().find(|p| !carrier(&p.name)).or(chain.first())
}

/// What an approval is remembered for: the program behind the request, by its path (and script, for
/// an interpreter). So approving ssh in your terminal doesn't approve Fluxon's ssh too.
pub fn approval_id(chain: &[crate::caller::ProcessInfo]) -> Option<String> {
    let p = requester(chain)?;
    let program = p.path.clone().unwrap_or_else(|| p.name.clone());
    Some(match &p.script {
        Some(script) => format!("{program} {script}"),
        None => program,
    })
}

/// How a program is named in the prompt and the activity log: the program that asked (`git`, not
/// the `ssh` it started), and the app it runs in when there's one ("VS Code (git)").
pub fn program_label(chain: &[crate::caller::ProcessInfo]) -> String {
    let base = |n: &str| n.strip_suffix(".exe").or_else(|| n.strip_suffix(".EXE")).unwrap_or(n).to_string();
    let names: Vec<String> = chain.iter().map(|p| base(&p.name)).collect();
    let Some(first) = requester(chain).map(|p| base(&p.name)) else { return "An unknown program".into() };
    let first = &first;
    if let Some(agent) = crate::caller::agent_of(chain) {
        return format!("{agent} ({first})");
    }
    const APPS: &[(&str, &str)] = &[
        ("code", "VS Code"),
        ("cursor", "Cursor"),
        ("windowsterminal", "Windows Terminal"),
        ("iterm2", "iTerm"),
        ("terminal", "Terminal"),
        ("idea64", "IntelliJ IDEA"),
        ("idea", "IntelliJ IDEA"),
        ("githubdesktop", "GitHub Desktop"),
        ("github desktop", "GitHub Desktop"),
        ("sourcetree", "Sourcetree"),
        ("fork", "Fork"),
    ];
    let app_of = |n: &str| APPS.iter().find(|(id, _)| n.eq_ignore_ascii_case(id)).map(|(_, label)| *label);
    if let Some(app) = app_of(first) {
        return app.to_string();
    }
    match names.iter().find_map(|n| app_of(n)) {
        Some(app) => format!("{app} ({first})"),
        None => first.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    fn info(name: &str, fields: &[(&str, &str)]) -> SecretInfo {
        let mut s = crate::account_kind::tests::info(name, Some(TYPE_ID), None, None);
        for (k, v) in fields {
            s.fields.insert(k.to_string(), v.to_string());
        }
        s
    }

    const PUB: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMrSTICoVxMof8K93fhPGiYB+LR2kAD7g2F+HxiISCvX test";

    #[test]
    fn offers_keys_with_a_host_and_those_you_chose() {
        let with_host = info("servers/prod", &[("host", "prod.example.com"), ("public_key", PUB)]);
        let imported = info("old/laptop", &[("public_key", PUB.replace("IMrS", "IMrT").as_str())]);
        let no_public = info("new/key", &[("host", "github.com")]);
        let secrets = vec![with_host.clone(), imported.clone(), no_public.clone()];
        let mut config = SshAgentConfig::default();
        assert_eq!(offered(&config, &secrets, &|_| vec![]).iter().map(|i| i.name.as_str()).collect::<Vec<_>>(), ["servers/prod"]);
        config.offer.insert("old/laptop".into(), Offer::Always);
        config.offer.insert("servers/prod".into(), Offer::Never);
        assert_eq!(offered(&config, &secrets, &|_| vec![]).iter().map(|i| i.name.as_str()).collect::<Vec<_>>(), ["old/laptop"]);
        let st = statuses(&config, &secrets, &|_| vec![]);
        // Allowed hosts: the host field, the key's own rules and its folders'.
        let mut ruled = with_host.clone();
        ruled.egress = vec!["github.com".into(), "GET prod.example.com/x".into()];
        let hosts = allowed_hosts(&ruled, &["git.example.com:2222".into()]);
        assert_eq!(hosts.iter().map(|h| (h.host.as_str(), h.port)).collect::<Vec<_>>(), [("prod.example.com", None), ("github.com", None), ("git.example.com", Some(2222))]);
        assert!(allowed_hosts(&imported, &[]).is_empty());
        assert_eq!(st.iter().find(|s| s.name == "new/key").unwrap().state, "no public key");
        assert!(st.iter().find(|s| s.name == "old/laptop").unwrap().fingerprint.as_deref().unwrap().starts_with("ED25519 SHA256:"));
    }

    #[test]
    fn a_new_key_is_saved_ready_to_offer_and_sign() {
        let dir = crate::testing::setup();
        let store = crate::store::SecretStore::new(Some(&dir), Some(&crate::testing::prefix()));
        let public = new_key(&store, "ssh/github", keys::NewKind::Ed25519, Some("github.com"), Some("git")).unwrap();
        assert!(public.starts_with("ssh-ed25519 ") && public.ends_with(" github"));
        let secret = store.get("ssh/github").unwrap();
        assert_eq!(secret.info.fields.get("public_key"), Some(&public));
        assert_eq!(secret.info.fields.get("host").map(String::as_str), Some("github.com"));
        assert_eq!(secret.info.category.as_deref(), Some("ssh"));
        let config = SshAgentConfig::default();
        let ids = offered(&config, std::slice::from_ref(&secret.info), &|_| vec![]);
        assert_eq!(ids.len(), 1, "a key with a host is offered");
        assert_eq!(ids[0].hosts, vec![AllowedHost::parse("github.com").unwrap()]);
        assert!(sign_with(&secret, &ids[0].blob, b"data", 0).is_ok());
        assert!(new_key(&store, "ssh/github", keys::NewKind::Ed25519, None, None).unwrap_err().to_string().contains("already"));
    }

    /// A signature request the fake agent got: key blob, data, flags.
    type Signed = (Vec<u8>, Vec<u8>, u32);

    struct Fake {
        ids: Vec<Identity>,
        signed: RefCell<Vec<Signed>>,
    }

    impl Backend for Fake {
        fn identities(&self, _session: &Session) -> Vec<Identity> {
            self.ids.clone()
        }
        fn sign(&self, r: &SignRequest) -> Result<Vec<u8>, String> {
            self.signed.borrow_mut().push((r.key.to_vec(), r.data.to_vec(), r.flags));
            if r.key == b"refused" { Err("no".into()) } else { Ok(b"sig".to_vec()) }
        }
    }

    fn frame(body: &[u8]) -> Vec<u8> {
        let mut v = (body.len() as u32).to_be_bytes().to_vec();
        v.extend_from_slice(body);
        v
    }

    /// A stream whose reads come from a buffer and writes go to another.
    struct Pipe<'a> {
        input: &'a [u8],
        output: Vec<u8>,
    }
    impl Read for Pipe<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.input.read(buf)
        }
    }
    impl Write for Pipe<'_> {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.output.write(buf)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn lists_signs_and_refuses_the_rest() {
        let fake = Fake { ids: vec![Identity { name: "k".into(), offer: Offer::Always, hosts: vec![], blob: b"blob".to_vec(), comment: "k".into() }], signed: RefCell::new(vec![]) };
        // List.
        let mut input = frame(&[REQUEST_IDENTITIES]);
        // Sign.
        let mut w = Writer::new();
        w.byte(SIGN_REQUEST);
        w.string(b"blob");
        w.string(b"session data");
        w.u32(keys::RSA_SHA2_256);
        input.extend(frame(&w.into_bytes()));
        // Refused sign, ssh-add -D (remove all: 19), lock (22), an extension (27).
        let mut w = Writer::new();
        w.byte(SIGN_REQUEST);
        w.string(b"refused");
        w.string(b"x");
        w.u32(0);
        input.extend(frame(&w.into_bytes()));
        for t in [19u8, 22, 27] {
            input.extend(frame(&[t]));
        }
        let mut pipe = Pipe { input: &input, output: vec![] };
        serve(&mut pipe, &fake).unwrap();
        let out = pipe.output;
        let mut r = Reader::new(&out);
        let answers: Vec<&[u8]> = std::iter::from_fn(|| r.string()).collect();
        let mut list = Reader::new(answers[0]);
        assert_eq!(list.byte(), Some(IDENTITIES_ANSWER));
        assert_eq!(list.u32(), Some(1));
        assert_eq!(list.string(), Some(&b"blob"[..]));
        assert_eq!(list.string(), Some(&b"k"[..]));
        let mut sig = Reader::new(answers[1]);
        assert_eq!(sig.byte(), Some(SIGN_RESPONSE));
        assert_eq!(sig.string(), Some(&b"sig"[..]));
        assert_eq!(answers[2..], [&[FAILURE][..], &[FAILURE], &[FAILURE], &[FAILURE]]);
        assert_eq!(fake.signed.borrow()[0], (b"blob".to_vec(), b"session data".to_vec(), keys::RSA_SHA2_256));
    }

    #[test]
    fn a_short_or_huge_request_is_refused_without_a_panic() {
        let fake = Fake { ids: vec![], signed: RefCell::new(vec![]) };
        assert_eq!(handle(&fake, &mut Session::default(), &[SIGN_REQUEST, 0, 0, 0, 9]), [FAILURE]);
        assert_eq!(handle(&fake, &mut Session::default(), &[]), [FAILURE]);
        let huge = ((MAX_MESSAGE + 1) as u32).to_be_bytes();
        let mut pipe = Pipe { input: &huge, output: vec![] };
        assert!(serve(&mut pipe, &fake).is_err());
        assert!(pipe.output.is_empty());
    }

    #[test]
    fn approvals_follow_the_profile_and_end_on_lock() {
        let t0 = Instant::now();
        let mut a = Approvals::default();
        let session = Remember::for_level("balanced", 15, false);
        assert!(!a.allowed("/usr/bin/git", "gh", None, session, t0));
        a.approve("/usr/bin/git", "gh", None, t0);
        assert!(a.allowed("/usr/bin/git", "gh", None, session, t0 + Duration::from_secs(60)));
        assert!(!a.allowed("/usr/bin/git", "gh", None, session, t0 + Duration::from_secs(16 * 60)), "the session ended");
        assert!(!a.allowed("/usr/bin/git", "other", None, session, t0), "per key");
        assert!(!a.allowed("/usr/bin/ssh", "gh", None, session, t0), "per program");
        assert!(a.allowed("/usr/bin/git", "gh", None, Remember::for_level("relaxed", 15, false), t0 + Duration::from_secs(86_400)));
        assert!(!a.allowed("/usr/bin/git", "gh", None, Remember::for_level("paranoid", 15, true), t0), "Paranoid asks every time, whatever the setting");
        // "Until Keylo locks" outlasts the session.
        assert!(a.allowed("/usr/bin/git", "gh", None, Remember::for_level("balanced", 15, true), t0 + Duration::from_secs(16 * 60)));
        a.clear();
        assert!(!a.allowed("/usr/bin/git", "gh", None, Remember::UntilLock, t0));
    }

    #[test]
    fn a_sign_in_approval_covers_that_server_for_any_program() {
        let t0 = Instant::now();
        let mut a = Approvals::default();
        let session = Remember::for_level("balanced", 15, false);
        a.approve("/usr/bin/git", "gh", Some("github.com"), t0);
        assert!(a.allowed("/Applications/VS Code", "gh", Some("github.com"), session, t0), "same key, same server");
        assert!(!a.allowed("/Applications/VS Code", "gh", Some("gitlab.com"), session, t0), "another server");
        assert!(!a.allowed("/Applications/VS Code", "gh", None, session, t0), "a signature that isn't that sign-in");
        assert!(!a.allowed("/Applications/VS Code", "other", Some("github.com"), session, t0), "another key");
        assert!(!a.allowed("/Applications/VS Code", "gh", Some("github.com"), session, t0 + Duration::from_secs(16 * 60)), "the session ended");
        a.clear();
        assert!(!a.allowed("/usr/bin/git", "gh", Some("github.com"), Remember::UntilLock, t0));
    }

    #[test]
    fn names_the_program_a_person_knows() {
        let p = |name: &str| crate::caller::ProcessInfo { name: name.into(), pid: 1, path: None, script: None };
        assert_eq!(program_label(&[p("ssh.exe"), p("git.exe"), p("Code.exe"), p("explorer.exe")]), "VS Code (git)");
        assert_eq!(program_label(&[p("ssh"), p("zsh"), p("iTerm2")]), "iTerm");
        // macOS's Terminal starts each window through login: that's not who asked.
        assert_eq!(program_label(&[p("ssh-keygen"), p("zsh"), p("login"), p("Terminal")]), "Terminal");
        assert_eq!(program_label(&[p("git"), p("zsh"), p("login"), p("Terminal")]), "Terminal (git)");
        assert_eq!(program_label(&[p("ssh"), p("bash"), p("tmux")]), "ssh");
        assert_eq!(program_label(&[p("ssh"), p("bash")]), "ssh");
        assert_eq!(program_label(&[]), "An unknown program");
    }

    #[test]
    fn an_approval_is_for_the_program_behind_ssh() {
        let p = |name: &str, path: &str| crate::caller::ProcessInfo { name: name.into(), pid: 1, path: Some(path.into()), script: None };
        let ssh = p("ssh.exe", r"C:\Windows\System32\OpenSSH\ssh.exe");
        let fluxon = [ssh.clone(), p("Fluxon.exe", r"C:\Fluxon\Fluxon.exe"), p("explorer.exe", r"C:\Windows\explorer.exe")];
        let terminal = [ssh.clone(), p("pwsh.exe", r"C:\pwsh\pwsh.exe"), p("WindowsTerminal.exe", r"C:\WT\WindowsTerminal.exe")];
        assert_eq!(approval_id(&fluxon).as_deref(), Some(r"C:\Fluxon\Fluxon.exe"));
        assert_eq!(approval_id(&terminal).as_deref(), Some(r"C:\WT\WindowsTerminal.exe"));
        assert_ne!(approval_id(&fluxon), approval_id(&terminal), "the same ssh, two programs: two approvals");
        assert_eq!(approval_id(&[ssh]).as_deref(), Some(r"C:\Windows\System32\OpenSSH\ssh.exe"), "ssh alone is itself");
        assert_eq!(approval_id(&[]), None);
    }
}
