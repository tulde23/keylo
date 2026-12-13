//! Access keys (let a tool such as Claude Code pass secrets to commands without the identity check)
//! and the audit log of every access that skipped it.
//!
//! A tool presents its key in KEYLO_ACCESS_KEY; Keylo stores only its SHA-256 hash. Keys are
//! run-only: they let a tool pass secrets to commands, never read values.

use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

use base64::Engine;
use chrono::{DateTime, Duration, FixedOffset, Local, Utc};
use rand::Rng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::config::KeyloConfig;
use crate::secrets::SecretInfo;
use crate::{eq_ic, paths, platform, Result};

pub const ENVIRONMENT_VARIABLE: &str = "KEYLO_ACCESS_KEY";
const TOKEN_PREFIX: &str = "kyl_";

/// What a caller is doing with secrets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SecretOperation {
    /// Listing or searching names and details (never values).
    Browse,
    /// Handing values to a child process as environment variables.
    Run,
    /// Printing, copying or exporting a value.
    Get,
}

impl SecretOperation {
    pub fn as_str(self) -> &'static str {
        match self {
            SecretOperation::Browse => "browse",
            SecretOperation::Run => "run",
            SecretOperation::Get => "get",
        }
    }

    /// Whether this operation surfaces a raw secret value to the caller (printing, copying, writing it
    /// out). Reveal operations always require a fresh presence check — they never ride an ambient
    /// session unlock, so a value is only ever exposed to a human proving presence at that moment.
    pub fn reveals_value(self) -> bool {
        matches!(self, SecretOperation::Get)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub enum KeyScope {
    /// Its categories and secrets (none of either: nothing).
    #[default]
    Selected,
    /// Every secret.
    All,
}

/// What an access key does with an API call that changes something (`call_with_secrets` with any
/// method but GET or HEAD). The answer to the confused deputy: an agent misled by text it read can
/// still only send a secret where the egress allowlist lets it, but it could send a harmful write
/// there. Reads stay automatic; changes can need you, request by request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub enum ChangePolicy {
    /// Changes go through like reads (within the key's scope and the egress allowlist).
    #[default]
    Allow,
    /// Each change shows you the method, address and body, and needs your approval for that one
    /// request. Never remembered, never added to the key.
    Ask,
    /// Read-only: changes are refused.
    Block,
}

impl ChangePolicy {
    pub fn is_allow(&self) -> bool {
        *self == ChangePolicy::Allow
    }

    pub fn as_str(self) -> &'static str {
        match self {
            ChangePolicy::Allow => "allow",
            ChangePolicy::Ask => "ask",
            ChangePolicy::Block => "block",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        match text.trim().to_ascii_lowercase().as_str() {
            "allow" => Some(ChangePolicy::Allow),
            "ask" => Some(ChangePolicy::Ask),
            "block" | "deny" | "read-only" | "readonly" => Some(ChangePolicy::Block),
            _ => None,
        }
    }
}

/// Whether an HTTP method changes something. Only GET and HEAD count as reads: an unknown method is
/// treated as a change, so it fails safe.
pub fn is_change(method: &str) -> bool {
    !(method.eq_ignore_ascii_case("GET") || method.eq_ignore_ascii_case("HEAD"))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccessKey {
    /// Short public id (not secret).
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    /// Lowercase hex SHA-256 of the full key.
    #[serde(default)]
    pub hash: String,
    #[serde(default)]
    pub scope: KeyScope,
    #[serde(default)]
    pub categories: Vec<String>,
    /// Individual secrets, mostly added by "Always allow" in an approval.
    #[serde(default)]
    pub secrets: Vec<String>,
    pub created: DateTime<FixedOffset>,
    #[serde(default)]
    pub expires: Option<DateTime<FixedOffset>>,
    /// A `keylo shell` sandbox key. Any process authorized by it is **sealed**, regardless of the
    /// `KEYLO_NO_AMBIENT` environment variable: use-only within scope, no reveal, no mutation, no
    /// approval escalation, no ambient-unlock fallback. The seal rides the key so a sandboxed agent
    /// can't lift it by clearing the environment.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub sandboxed: bool,
    /// What happens to an API call that changes something. See [`ChangePolicy`].
    #[serde(default, skip_serializing_if = "ChangePolicy::is_allow")]
    pub changes: ChangePolicy,
    /// A key Keylo made for one run of an app it launched (`keylo launch`). It lives as long as that
    /// run, and lets the app read the values it covers (see [`crate::apps`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app: Option<AppLaunch>,
    /// Logins whose one-time code (2FA) this key may ask for, each allowed by name. A code is never
    /// covered by the key's scope (all secrets, a folder, or the login itself), and each use still
    /// asks you: see [`AccessKey::covers_code`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub codes: Vec<String>,
}

/// How an approval names a login's one-time code, rather than the login ("Personal/GitHub (one-time
/// code)"). Granting a name like that ([`grant`]) allows the code, not the login.
pub const CODE_SUFFIX: &str = " (one-time code)";

/// Which app a launch key belongs to, and the `keylo launch` process that holds it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppLaunch {
    /// The app's id in `config.apps`.
    pub id: String,
    /// The `keylo launch` process: the key is revoked when it ends (or found stale later).
    pub pid: u32,
}

impl AccessKey {
    pub fn is_expired(&self, now: DateTime<FixedOffset>) -> bool {
        self.expires.is_some_and(|e| e <= now)
    }

    pub fn covers(&self, secret: &SecretInfo) -> bool {
        self.scope == KeyScope::All
            || self.secrets.iter().any(|s| eq_ic(s, &secret.name))
            // A granted category covers its whole subtree: "Product Development" covers
            // "Product Development/AWS" and anything deeper.
            || secret.category.as_ref().is_some_and(|c| self.categories.iter().any(|k| crate::category::is_under(c, k)))
    }

    /// Whether this key may ask for `secret`'s one-time code: only when the code was allowed by name.
    pub fn covers_code(&self, secret: &SecretInfo) -> bool {
        self.codes.iter().any(|s| eq_ic(s, &secret.name))
    }

    /// Whether this key alone allows `op` on every one of `secrets`. Browsing is always allowed;
    /// reading values never is (that always needs the user), except for an app Keylo launched, which
    /// may read what its key covers (the caller still checks command rules).
    pub fn allows(&self, op: SecretOperation, secrets: &[SecretInfo]) -> bool {
        match op {
            SecretOperation::Browse => true,
            SecretOperation::Get => self.app.is_some() && !secrets.is_empty() && secrets.iter().all(|s| self.covers(s)),
            SecretOperation::Run => !secrets.is_empty() && secrets.iter().all(|s| self.covers(s)),
        }
    }
}

fn now() -> DateTime<FixedOffset> {
    Local::now().fixed_offset()
}

/// Creates a key; the returned token is shown once and never stored.
pub fn create(name: &str, expires_days: Option<i64>) -> (AccessKey, String) {
    let mut bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut bytes);
    let token = format!("{TOKEN_PREFIX}{}", base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes));
    let mut id = [0u8; 4];
    rand::rng().fill_bytes(&mut id);
    let created = now();
    let key = AccessKey {
        id: hex::encode(id),
        name: name.trim().to_string(),
        hash: hash_of(&token),
        scope: KeyScope::Selected,
        categories: vec![],
        secrets: vec![],
        created,
        expires: expires_days.map(|d| created + Duration::days(d)),
        sandboxed: false,
        changes: ChangePolicy::Allow,
        app: None,
        codes: vec![],
    };
    (key, token)
}

/// The unexpired key matching `token`: the key itself, or a reference to it ([`store_reference`]).
pub fn find<'a>(config: &'a KeyloConfig, token: Option<&str>) -> Option<&'a AccessKey> {
    let token = token?.trim();
    let resolved;
    let token = if token.starts_with(REF_PREFIX) {
        resolved = resolve_reference_in(&paths::data_dir(), token)?;
        resolved.as_str()
    } else {
        token
    };
    // A run of an app the Keylo app started: its token lives in that app's memory, which vouches for it.
    if token.starts_with(crate::desktop_run::TOKEN_PREFIX) {
        return crate::desktop_run::resolve(config, token);
    }
    if !token.starts_with(TOKEN_PREFIX) {
        return None;
    }
    let hash = hash_of(token);
    let now = now();
    config
        .access_keys
        .iter()
        .find(|k| !k.is_expired(now) && constant_time_eq(k.hash.as_bytes(), hash.as_bytes()))
}

/// The key this process was given through KEYLO_ACCESS_KEY, if valid. Inside a `keylo shell` sandbox
/// only that sandbox's key is: another key within the agent's reach (an app's standing one, read from
/// its settings) doesn't widen what the sandbox may use. See [`crate::sandbox_lock`].
pub fn from_environment(config: &KeyloConfig) -> Option<&AccessKey> {
    let key = find(config, std::env::var(ENVIRONMENT_VARIABLE).ok().as_deref())?;
    match crate::sandbox_lock::current() {
        Some(locked) if locked != key.id => None,
        _ => Some(key),
    }
}

/// Whether the key in KEYLO_ACCESS_KEY is valid but refused because this process runs inside a sandbox
/// with a different key, for clearer errors.
pub fn refused_by_sandbox(config: &KeyloConfig) -> bool {
    let key = find(config, std::env::var(ENVIRONMENT_VARIABLE).ok().as_deref());
    key.is_some() && crate::sandbox_lock::current().is_some_and(|locked| key.is_some_and(|k| k.id != locked))
}

/// Whether this process was given a key at all (valid or not), for clearer errors.
pub fn is_present_in_environment() -> bool {
    std::env::var(ENVIRONMENT_VARIABLE).is_ok_and(|v| !v.trim().is_empty())
}

/// Whether the key in KEYLO_ACCESS_KEY is a sandbox key — i.e. this process is sealed by virtue of its
/// key, independent of the `KEYLO_NO_AMBIENT` variable.
pub fn env_key_is_sandboxed(config: &KeyloConfig) -> bool {
    from_environment(config).is_some_and(|k| k.sandboxed)
}

/// Adds secrets to a key's scope, e.g. after "Always allow" in an approval. For an app's launch key,
/// the app gets them too, so the next launch has them.
///
/// A name ending in [`CODE_SUFFIX`] allows that login's one-time code instead (never for an app).
pub fn grant(config: &mut KeyloConfig, key_id: &str, secrets: &[String]) -> bool {
    let Some(key) = config.access_keys.iter_mut().find(|k| k.id == key_id) else { return false };
    let (codes, secrets): (Vec<&String>, Vec<&String>) = secrets.iter().partition(|s| s.ends_with(CODE_SUFFIX));
    for c in codes {
        let name = c.trim_end_matches(CODE_SUFFIX).to_string();
        if key.app.is_none() && !key.codes.iter().any(|k| eq_ic(k, &name)) {
            key.codes.push(name);
        }
    }
    for s in &secrets {
        if !key.secrets.iter().any(|k| eq_ic(k, s)) {
            key.secrets.push((*s).clone());
        }
    }
    let app = key.app.as_ref().map(|a| a.id.clone());
    if let Some(app) = config.apps.iter_mut().find(|a| Some(&a.id) == app.as_ref()) {
        for s in secrets {
            if !app.secrets.iter().any(|k| eq_ic(k, s)) {
                app.secrets.push(s.clone());
            }
        }
    }
    true
}

// ---------------------------------------------------------------------------- key references

/// What an app's settings hold instead of an access key: `kylref_` and a hash of the key. The key
/// itself is kept in Keylo's data folder, sealed by the operating system for this user (DPAPI, the
/// Keychain, the Secret Service), and the MCP server resolves the reference when it starts.
const REF_PREFIX: &str = "kylref_";
const REF_ENTROPY: &[u8] = b"keylo:key-ref:v1";
/// The folder in Keylo's data folder that holds sealed keys for references.
pub const REF_DIR: &str = "key-refs";

fn ref_id(token: &str) -> String {
    hash_of(token)[..32].to_string()
}

fn ref_path_in(dir: &Path, id: &str) -> PathBuf {
    dir.join(REF_DIR).join(format!("{id}.bin"))
}

/// Seals `token` in Keylo's data folder and returns a reference to write into an app's settings in
/// its place, so the settings file (often synced, backed up or shared) never holds a usable key. A
/// reference only works on this computer, for this user, while the key is live.
pub fn store_reference(token: &str) -> Result<String> {
    store_reference_in(&paths::data_dir(), token)
}

pub fn store_reference_in(dir: &Path, token: &str) -> Result<String> {
    let token = token.trim();
    if !token.starts_with(TOKEN_PREFIX) {
        return Err(crate::Error::msg("That isn't an access key."));
    }
    let id = ref_id(token);
    let sealed = platform::current().data_protector().protect(token.as_bytes(), REF_ENTROPY)?;
    fs::create_dir_all(dir.join(REF_DIR))?;
    fs::write(ref_path_in(dir, &id), sealed)?;
    Ok(format!("{REF_PREFIX}{id}"))
}

/// The key a reference stands for, if its sealed copy is here and matches.
fn resolve_reference_in(dir: &Path, reference: &str) -> Option<zeroize::Zeroizing<String>> {
    let id = reference.strip_prefix(REF_PREFIX)?;
    if id.len() != 32 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let sealed = fs::read(ref_path_in(dir, id)).ok()?;
    let plain = platform::current().data_protector().unprotect(&sealed, REF_ENTROPY).ok()?;
    let token = zeroize::Zeroizing::new(String::from_utf8(plain.to_vec()).ok()?);
    // The file must hold the key the reference names, not another one put in its place.
    (constant_time_eq(ref_id(&token).as_bytes(), id.as_bytes())).then_some(token)
}

/// Removes the sealed copy kept for a key's references (when the key is revoked).
pub fn forget_reference_in(dir: &Path, key_hash: &str) {
    if key_hash.len() >= 32 {
        let _ = fs::remove_file(ref_path_in(dir, &key_hash[..32]));
    }
}

/// Whether `value` (from an app's settings) is a key reference rather than the key itself.
pub fn is_reference(value: &str) -> bool {
    value.trim().starts_with(REF_PREFIX)
}

pub fn hash_of(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

// ---------------------------------------------------------------------------- audit log

pub fn audit_path_in(dir: &Path) -> PathBuf {
    dir.join("audit.log")
}

#[derive(Serialize)]
struct AuditEntry<'a> {
    time: String,
    operation: &'a str,
    secrets: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    key: Option<&'a str>,
    #[serde(rename = "keyId", skip_serializing_if = "Option::is_none")]
    key_id: Option<&'a str>,
    via: &'a str,
    #[serde(flatten)]
    caller: Caller,
}

/// Who asked, for an audit entry: the chain of programs (nearest first) and the agent among them.
/// `chain` ("name(pid)", six at most) is what older versions read; `processes` adds paths and goes
/// further back. See [`crate::caller`].
#[derive(Serialize)]
pub(crate) struct Caller {
    chain: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    processes: Vec<crate::caller::ProcessInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    agent: Option<&'static str>,
}

impl Caller {
    /// This process's callers, or the requester's while this thread answers one (see [`on_behalf_of`]).
    pub(crate) fn now() -> Caller {
        let processes = caller_processes();
        Caller { chain: crate::caller::legacy_chain(&processes), agent: crate::caller::agent_of(&processes), processes }
    }
}

/// Whose request this thread is answering: a process id (its chain is read when an entry needs it)
/// or a chain already read.
enum Requester {
    Pid(u32),
    Read(Vec<crate::caller::ProcessInfo>),
}

thread_local! {
    static REQUESTER: std::cell::RefCell<Option<Requester>> = const { std::cell::RefCell::new(None) };
}

/// While this lives, audit entries this thread writes name the requester's programs instead of this
/// process's own: the Keylo app answering a request from another program on its local channel
/// records that program, as the OS names it by the connection's process id (never what the request
/// says about itself). Dropping it puts back what was there before.
#[must_use]
pub struct OnBehalf(Option<Requester>);

impl Drop for OnBehalf {
    fn drop(&mut self) {
        let previous = self.0.take();
        REQUESTER.with(|r| *r.borrow_mut() = previous);
    }
}

fn set_requester(r: Requester) -> OnBehalf {
    OnBehalf(REQUESTER.with(|cell| cell.borrow_mut().replace(r)))
}

/// Entries written on this thread name process `pid` (the other end of a local channel) and the
/// programs that started it. Its chain is read from the OS only if an entry is written.
pub fn on_behalf_of_process(pid: u32) -> OnBehalf {
    set_requester(Requester::Pid(pid))
}

/// Entries written on this thread name these programs (read earlier with [`requester_processes`],
/// for an answer given later, after you decide).
pub fn on_behalf_of(processes: Vec<crate::caller::ProcessInfo>) -> OnBehalf {
    set_requester(Requester::Read(processes))
}

/// Process `pid` and the programs that started it, nearest first, as the OS has them.
pub fn requester_processes(pid: u32) -> Vec<crate::caller::ProcessInfo> {
    if pid == 0 || !platform::is_installed() {
        return vec![];
    }
    crate::caller::bounded(&platform::current().processes().of(pid, crate::caller::MAX_PROCESSES))
}

/// The programs an entry written now names: the requester's (see [`on_behalf_of`]), else the ones
/// that started this process.
pub fn caller_processes() -> Vec<crate::caller::ProcessInfo> {
    let requested = REQUESTER.with(|cell| {
        let mut r = cell.borrow_mut();
        match r.as_mut()? {
            Requester::Read(list) => Some(list.clone()),
            Requester::Pid(pid) => {
                let list = requester_processes(*pid);
                *r = Some(Requester::Read(list.clone()));
                Some(list)
            }
        }
    });
    if let Some(list) = requested {
        return list;
    }
    if !platform::is_installed() {
        return vec![];
    }
    crate::caller::bounded(&platform::current().processes().current(crate::caller::MAX_PROCESSES))
}

/// Appends one line to audit.log (one JSON object per line) and prunes old entries.
/// `via`: the access key's name, or "approved" for a one-off approval.
pub fn audit(operation: &str, secrets: &[String], key: Option<&AccessKey>, via: &str) -> Result<()> {
    audit_in(&paths::data_dir(), operation, secrets, key, via)
}

/// [`audit`] into the log in `dir` (the data folder).
pub fn audit_in(dir: &Path, operation: &str, secrets: &[String], key: Option<&AccessKey>, via: &str) -> Result<()> {
    let time = now();
    let entry = AuditEntry {
        time: time.to_rfc3339(),
        operation,
        secrets: secrets.to_vec(),
        key: key.map(|k| k.name.as_str()),
        key_id: key.map(|k| k.id.as_str()),
        via,
        caller: Caller::now(),
    };
    append_lines(dir, &[serde_json::to_string(&entry).unwrap()])?;
    if crate::sync::activity::is_read_operation(operation) {
        let at = time.with_timezone(&Utc);
        let _ = crate::last_used::note(dir, secrets.iter().map(|n| (n.as_str(), at)));
    }
    Ok(())
}

/// Appends whole lines (JSON objects) to audit.log in `dir`, then prunes old entries. The one writer
/// for every kind of entry: uses here, changes in [`crate::changes`].
pub(crate) fn append_lines(dir: &Path, lines: &[String]) -> Result<()> {
    // Tests that don't set KEYLO_HOME must never reach the real data folder's log.
    #[cfg(test)]
    if std::env::var_os("KEYLO_HOME").is_none() && dir == paths::data_dir() {
        return Ok(());
    }
    fs::create_dir_all(dir)?;
    let path = audit_path_in(dir);

    // The CLI, the app and MCP servers can all write at once; a prune must not drop an append.
    // Android has no file locks in Rust's std (lock() is Unsupported there); the phone app is the
    // only writer of its log, so it goes without.
    let lock = OpenOptions::new().create(true).truncate(false).write(true).open(dir.join("audit.lock"))?;
    match lock.lock() {
        Err(e) if e.kind() == std::io::ErrorKind::Unsupported => {}
        r => r?,
    }
    // Each entry is sealed into the log's tamper-evident chain (crate::audit_chain).
    let lines = crate::audit_chain::seal(dir, lines);
    let mut file = OpenOptions::new().create(true).append(true).read(true).open(&path)?;
    let mut body = String::new();
    // A log left ending in half a line (a crash, or a program that cut it) mustn't swallow this entry.
    if ends_mid_line(&mut file) {
        body.push('\n');
    }
    for line in &lines {
        body.push_str(line);
        body.push('\n');
    }
    // One write, so a batch of lines lands together.
    file.write_all(body.as_bytes())?;
    drop(file);
    let days = KeyloConfig::load_from(dir).map(|c| c.audit_retention_days).unwrap_or(90);
    let result = prune(&path, days, now());
    let _ = lock.unlock();
    result.map(|_| ())
}

fn ends_mid_line(file: &mut fs::File) -> bool {
    use std::io::{Read, Seek, SeekFrom};
    let mut last = [0u8; 1];
    file.metadata().is_ok_and(|m| m.len() > 0) && file.seek(SeekFrom::End(-1)).is_ok() && file.read_exact(&mut last).is_ok() && last[0] != b'\n'
}

/// Drops entries older than `days` (0: keep all). Only rewrites the file when its first entry has
/// expired. Unreadable lines are kept.
pub fn prune(path: &Path, days: i64, now: DateTime<FixedOffset>) -> Result<usize> {
    if days <= 0 || !path.exists() {
        return Ok(0);
    }
    let cutoff = now - Duration::days(days);
    let first = BufReader::new(fs::File::open(path)?).lines().next().transpose()?;
    match first.as_deref().and_then(time_of) {
        Some(t) if t < cutoff => {}
        _ => return Ok(0),
    }
    let text = fs::read_to_string(path)?;
    let lines: Vec<&str> = text.lines().filter(|l| !l.is_empty()).collect();
    // Old entries go from the start only, up to the first one still in time (an older one after it,
    // from a clock change, waits): so what's left is one unbroken run of the sealed chain.
    let end = lines.iter().position(|l| time_of(l).is_some_and(|t| t >= cutoff)).unwrap_or(lines.len());
    let mut kept: Vec<&str> = Vec::with_capacity(lines.len());
    let mut dropped: Vec<&str> = Vec::new();
    for (i, l) in lines.iter().enumerate() {
        // Unreadable lines are kept.
        if i >= end || time_of(l).is_none() {
            kept.push(l);
        } else {
            dropped.push(l);
        }
    }
    let temp = path.with_extension("log.tmp");
    let mut body = kept.join("\n");
    if !body.is_empty() {
        body.push('\n');
    }
    fs::write(&temp, body)?;
    fs::rename(&temp, path)?;
    // The chain now starts after the dropped entries: record where (a checkpoint).
    if let Some(dir) = path.parent() {
        crate::audit_chain::pruned(dir, &dropped);
    }
    Ok(lines.len() - kept.len())
}

pub fn time_of(line: &str) -> Option<DateTime<FixedOffset>> {
    let v: serde_json::Value = serde_json::from_str(line).ok()?;
    DateTime::parse_from_rfc3339(v.get("time")?.as_str()?).ok()
}

#[cfg(test)]
mod reference_tests {
    use super::*;

    // The finding: the access key sat in plain text in every connected app's settings file. Now the
    // file holds a reference that's useless without the sealed copy in Keylo's data folder.
    #[test]
    fn a_reference_resolves_to_its_key_and_nothing_else() {
        let dir = crate::testing::setup();
        let (_, token) = create("Claude Desktop", None);
        let r = store_reference_in(&dir, &token).unwrap();
        assert!(is_reference(&r) && !r.contains(&token[TOKEN_PREFIX.len()..]));
        assert_eq!(resolve_reference_in(&dir, &r).as_deref().map(String::as_str), Some(token.as_str()));
        // Another key's sealed copy put under this name doesn't resolve.
        let (other, other_token) = create("other", None);
        let other_ref = store_reference_in(&dir, &other_token).unwrap();
        fs::copy(ref_path_in(&dir, &other_ref[REF_PREFIX.len()..]), ref_path_in(&dir, &r[REF_PREFIX.len()..])).unwrap();
        assert!(resolve_reference_in(&dir, &r).is_none());
        // Made-up or malformed references don't either, and revoking forgets the copy.
        assert!(resolve_reference_in(&dir, "kylref_../../config").is_none());
        forget_reference_in(&dir, &other.hash);
        assert!(resolve_reference_in(&dir, &other_ref).is_none());
        assert!(store_reference_in(&dir, "not-a-key").is_err());
    }
}

#[cfg(test)]
mod change_tests {
    use super::*;

    #[test]
    fn only_get_and_head_are_reads() {
        for m in ["GET", "get", "HEAD"] {
            assert!(!is_change(m), "{m}");
        }
        for m in ["POST", "PUT", "PATCH", "DELETE", "OPTIONS", "PROPFIND", ""] {
            assert!(is_change(m), "{m}");
        }
    }

    #[test]
    fn the_default_policy_is_left_out_of_the_saved_key() {
        let (mut key, _) = create("agent", None);
        let json = serde_json::to_value(&key).unwrap();
        assert!(json.get("changes").is_none());
        key.changes = ChangePolicy::Ask;
        let json = serde_json::to_value(&key).unwrap();
        assert_eq!(json["changes"], "ask");
        let back: AccessKey = serde_json::from_value(json).unwrap();
        assert_eq!(back.changes, ChangePolicy::Ask);
    }

    #[test]
    fn parses_the_cli_words() {
        assert_eq!(ChangePolicy::parse("Ask"), Some(ChangePolicy::Ask));
        assert_eq!(ChangePolicy::parse("read-only"), Some(ChangePolicy::Block));
        assert_eq!(ChangePolicy::parse("maybe"), None);
    }
}

#[cfg(test)]
mod requester_tests {
    use super::*;
    use crate::caller::ProcessInfo;

    fn last_entry(dir: &Path) -> serde_json::Value {
        let text = fs::read_to_string(audit_path_in(dir)).unwrap();
        serde_json::from_str(text.lines().last().unwrap()).unwrap()
    }

    // The Keylo app answers another program's request (the browser extension's `keylo`, an agent's
    // command) on its local channel: the entry names that program, as the OS has it by the
    // connection's process id, not the app's own chain.
    #[test]
    fn an_entry_written_for_a_requester_names_the_requesters_programs() {
        let dir = crate::testing::setup();
        {
            let _who = on_behalf_of_process(crate::testing::REQUESTER_PID);
            audit_in(&dir, "fill", &["web/login".into()], None, "you (browser: Google Chrome)").unwrap();
        }
        let v = last_entry(&dir);
        let names: Vec<&str> = v["processes"].as_array().unwrap().iter().map(|p| p["name"].as_str().unwrap()).collect();
        assert_eq!(names, ["keylo.exe", "node.exe", "claude.exe", "WindowsTerminal.exe"]);
        assert_eq!(v["processes"][0]["pid"], crate::testing::REQUESTER_PID);
        assert_eq!(v["processes"][2]["path"], r"C:\Users\me\.local\bin\claude.exe");
        assert_eq!(v["chain"][0], format!("keylo.exe({})", crate::testing::REQUESTER_PID));
        assert_eq!(v["agent"], "Claude Code");

        // Once the answer is given, entries are this process's own again (none in tests).
        audit_in(&dir, "get", &["web/login".into()], None, "you (app)").unwrap();
        let v = last_entry(&dir);
        assert!(v.get("processes").is_none() && v.get("agent").is_none());
        assert_eq!(v["chain"], serde_json::json!([]));
    }

    #[test]
    fn a_chain_read_earlier_is_used_for_an_answer_given_later_and_guards_nest() {
        let dir = crate::testing::setup();
        let read = requester_processes(crate::testing::REQUESTER_PID);
        assert_eq!(read.len(), 4);
        let other = vec![ProcessInfo { name: "codex".into(), pid: 9, path: None, script: None }];
        {
            let _outer = on_behalf_of(read);
            {
                let _inner = on_behalf_of(other);
                audit_in(&dir, "run", &["a".into()], None, "approved for the session").unwrap();
                assert_eq!(last_entry(&dir)["agent"], "Codex");
            }
            audit_in(&dir, "run", &["a".into()], None, "approved for the session").unwrap();
            assert_eq!(last_entry(&dir)["agent"], "Claude Code");
        }
        assert!(caller_processes().is_empty());
        // No process, no chain.
        assert!(requester_processes(0).is_empty());
    }
}
