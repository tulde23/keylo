//! **Presence-signed policy** (ARCHITECTURE.md, "Signed policy"): a change to Keylo's policy that wasn't
//! made through Keylo, with you present, has no effect.
//!
//! The policy documents (`config.json`, `categories.json`, `sandboxes.json`) and each secret's own
//! policy (egress, commands, environments) are signed. A program running as you can rewrite the
//! files, but it can't produce a valid signature:
//!
//! - **Presence** (Windows Hello, Touch ID): approving a change signs a short-lived *certificate*
//!   with the platform's presence-bound key ([`crate::platform::PresenceKey`]). The certificate names
//!   an Ed25519 key that exists only in this process's memory for a couple of minutes; that key signs
//!   the documents written for the change. One prompt, as before, now doubles as the signature.
//! - **Basic** (no presence key, or the check turned off): an HMAC with a key kept under the
//!   platform's data protection (DPAPI…). It stops scripts, agents and hand edits, not malware aimed
//!   at Keylo, and Keylo says so.
//!
//! Reading verifies. A document whose signature fails falls back to the last good copy
//! (`<file>.good`); with none, the caller gets nothing and applies its most restrictive default. Each
//! failure is audited once and reported (CLI warning, app banner) until you review it: **accept**
//! (one approval re-signs what's on disk) or **discard** (restore the good copy).
//!
//! Two writes happen without you, and are safe unsigned: revoking access keys goes to
//! `revocations.json` (it can only remove keys), and bookkeeping goes to `state.json`.
//!
//! **Sync.** Folder rules and each secret's rules also arrive from your other devices, where they were
//! changed in Keylo (and approved there). A change that only tightens them (a new or narrower
//! allowlist, app-only turned on) applies here without a review: the sync layer notes the exact
//! content it delivered in a ledger under this device's data protection (`policy-synced.bin`), which
//! reading honors like a signature. A change that loosens them (a wider or removed allowlist, a
//! folder's rules removed, app-only turned off) is held for review on this device instead
//! ([`rules_loosen`], [`synced_document_loosens`]): the old rules stay in effect (a secret's are
//! denied) until you approve it here. A change made outside Keylo on any device is still caught
//! there, and isn't sent.
//!
//! **Sticky protection.** Once protection is on, a record of it (its strength, and a counter per
//! document) is kept inside the vault ([`crate::platform::CredentialStore`], whose rows the vault
//! seals and checks as a set). Deleting the presence key and every `.sig`/`.good` file then doesn't
//! turn protection off: the documents read as untrusted and the most restrictive defaults apply.
//! Turning protection off takes an approval ([`turn_off`]). Each signature covers a counter that
//! only goes up, and the vault keeps the highest one per document, so restoring an older document
//! with its old signature (a revoked access key, say) is caught as a change made outside Keylo.
//! The record is as strong as the vault's own protection (with a passphrase or Windows Hello unlock,
//! stronger than the data protection the files use).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
#[cfg(not(test))]
use std::sync::atomic::AtomicBool;
use std::sync::atomic::{AtomicIsize, Ordering};
use std::sync::Mutex;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{self as sig, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use chrono::{DateTime, Duration, Utc};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::platform::{self, PresenceAlg, PresenceKey};
use crate::{paths, Error, Result};

/// The documents this module protects.
pub const DOCUMENTS: &[&str] = &["config.json", "categories.json", "sandboxes.json", SECRET_POLICY_FILE];
/// Each secret's own policy, by fingerprint: `{ "<name, lowercased>": "<digest>" }` for every secret
/// with an egress or command allowlist. See [`secret_digest`].
pub const SECRET_POLICY_FILE: &str = "secret-policy.json";
/// Unsigned, subtract-only: access key ids that are revoked.
pub const REVOCATIONS_FILE: &str = "revocations.json";
/// Unsigned bookkeeping that changes without you (it grants nothing).
pub const STATE_FILE: &str = "state.json";
const BASIC_KEY_FILE: &str = "policy-basic.key";
const BASIC_ENTROPY: &[u8] = b"keylo-policy-basic:v1";
const CERT_TAG: &[u8] = b"keylo-policy-cert:v1\0";
const DOC_TAG: &[u8] = b"keylo-policy-doc:v1\0";
/// Version 2 signatures: the document's label, its counter and its bytes.
const DOC_TAG_V2: &[u8] = b"keylo-policy-doc:v2\0";
/// The vault entry recording that protection is on (see the module docs, "Sticky protection").
const MARKER_PREFIX: &str = "KeyloPolicyState:";
/// How long one approval may sign for: long enough for the change it approved.
const SESSION_SECONDS: i64 = 120;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Strength {
    Basic,
    Presence,
}

/// A detached signature, `<file>.sig`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Signature {
    pub v: u32,
    pub strength: Strength,
    /// Which key: the first 16 hex digits of SHA-256 of its public key (or of the basic key).
    pub key_id: String,
    pub signed_at: String,
    /// Presence only: the certificate the presence key signed, and its signature.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_sig: Option<String>,
    /// Version 2: the document's counter, which only goes up (see the module docs).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub counter: Option<u64>,
    pub sig: String,
}

/// What reading a document found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Status {
    /// Signed, and the signature holds.
    Verified,
    /// Policy protection was never turned on: read as before (no signatures anywhere).
    Unprotected,
    /// Changed outside Keylo; the last good copy is in effect.
    Restored,
    /// Changed outside Keylo and no good copy: the caller's most restrictive default is in effect.
    Untrusted,
}

struct Session {
    strength: Strength,
    expires: DateTime<Utc>,
    key_id: String,
    /// Presence: the ephemeral key and its certificate.
    eph: Option<(Ed25519KeyPair, Vec<u8>, Vec<u8>)>,
}

static SESSION: Mutex<Option<Session>> = Mutex::new(None);
static REPORTED: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// The documents that verify (or aren't protected yet) right now, with their bytes.
fn verified_documents() -> Vec<(PathBuf, Vec<u8>)> {
    let dir = paths::data_dir();
    DOCUMENTS
        .iter()
        .filter_map(|d| {
            let path = dir.join(d);
            match read(&path) {
                Ok((Some(b), Status::Verified | Status::Unprotected)) => Some((path, b)),
                _ => None,
            }
        })
        .collect()
}

fn presence_key() -> Option<&'static dyn PresenceKey> {
    if !platform::is_installed() {
        return None;
    }
    platform::current().presence_key().filter(|k| k.available())
}

fn key_id_of(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))[..16].to_string()
}

/// The strength this machine requires: Presence once a presence key exists (made by approving a
/// change), otherwise Basic.
pub fn required() -> Strength {
    required_in(&paths::data_dir())
}

/// [`required`] for the documents in `dir`: also Presence once the vault records that presence was
/// required here, even with the presence key gone (deleting it needs no gesture). Its signatures
/// then can't verify, so policy fails closed until you approve with a new key.
pub fn required_in(dir: &Path) -> Strength {
    // `exists`, not `public_key`: a key that's there but unreadable right now still requires
    // presence (its signatures then fail to verify, so policy fails closed rather than accepting
    // basic signatures).
    if presence_key_exists() {
        return Strength::Presence;
    }
    match marker(dir) {
        MarkerRead::Known(Some(m)) if m.strength == Strength::Presence => Strength::Presence,
        _ => Strength::Basic,
    }
}

fn presence_key_exists() -> bool {
    presence_key().is_some_and(|k| k.exists())
}

// ---- the record in the vault (sticky protection, counters) ----

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Marker {
    v: u32,
    strength: Strength,
    /// The highest counter signed per document.
    #[serde(default)]
    counters: BTreeMap<String, u64>,
    /// The sync ledger's counter (see `Synced::n`).
    #[serde(default)]
    ledger: u64,
    /// Access keys revoked here ([`revoke_in`]): `revocations.json` is an unsigned file, so deleting it
    /// must not bring a revoked key back. Pruned with it after a signed config write.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    revoked: Vec<String>,
}

/// The most revocations the vault's record keeps (the newest); the record must fit a credential.
const MAX_REVOKED_IN_RECORD: usize = 128;

enum MarkerRead {
    /// What the vault holds (`None`: no record, protection was never on here).
    Known(Option<Marker>),
    /// The vault can't be read right now (locked): callers keep to what the files say.
    Unknown,
}

static MARKERS: Mutex<Vec<(PathBuf, Option<Marker>, std::time::Instant)>> = Mutex::new(Vec::new());
/// How long a read of the record is reused (it changes only with signed writes and syncs).
const MARKER_TTL: std::time::Duration = std::time::Duration::from_secs(5);

fn marker_target(dir: &Path) -> String {
    let dir = std::path::absolute(dir).unwrap_or_else(|_| dir.to_path_buf());
    format!("{MARKER_PREFIX}{}", key_id_of(dir.to_string_lossy().to_lowercase().as_bytes()))
}

fn marker(dir: &Path) -> MarkerRead {
    if let Some((_, m, _)) = MARKERS.lock().unwrap().iter().find(|(d, _, at)| d == dir && at.elapsed() < MARKER_TTL) {
        return MarkerRead::Known(m.clone());
    }
    if !platform::is_installed() {
        return MarkerRead::Unknown;
    }
    let read = match platform::current().credentials().read(&marker_target(dir)) {
        Ok(Some(c)) => serde_json::from_slice::<Marker>(&c.blob).ok(),
        Ok(None) => None,
        Err(_) => return MarkerRead::Unknown,
    };
    remember_marker(dir, read.clone());
    MarkerRead::Known(read)
}

fn remember_marker(dir: &Path, m: Option<Marker>) {
    let mut cache = MARKERS.lock().unwrap();
    cache.retain(|(d, _, _)| d != dir);
    cache.push((dir.to_path_buf(), m, std::time::Instant::now()));
}

/// Changes the record (creating it); a vault that can't be written now is skipped (logged).
fn update_marker(dir: &Path, f: impl FnOnce(&mut Marker)) {
    let (mut m, existed) = match marker(dir) {
        MarkerRead::Known(Some(m)) => (m, true),
        MarkerRead::Known(None) => (Marker { v: 1, strength: Strength::Basic, counters: BTreeMap::new(), ledger: 0, revoked: Vec::new() }, false),
        MarkerRead::Unknown => return,
    };
    let before = m.clone();
    f(&mut m);
    if existed && m == before {
        return;
    }
    let blob = serde_json::to_vec(&m).unwrap();
    match platform::current().credentials().write(&marker_target(dir), &blob, None, Some("Keylo policy protection"), &BTreeMap::new()) {
        Ok(()) => remember_marker(dir, Some(m)),
        Err(e) => crate::diag::warn("policy", format!("couldn't record policy protection in the vault: {e}")),
    }
}

/// Records that protection is on here at `strength` (at least), once.
fn note_protected(dir: &Path, strength: Strength) {
    match marker(dir) {
        MarkerRead::Known(Some(m)) if m.strength >= strength => {}
        MarkerRead::Known(_) => update_marker(dir, |m| m.strength = m.strength.max(strength)),
        MarkerRead::Unknown => {}
    }
}

fn counter_floor(dir: &Path, label: &str) -> u64 {
    match marker(dir) {
        MarkerRead::Known(Some(m)) => m.counters.get(label).copied().unwrap_or(0),
        _ => 0,
    }
}

/// What protects policy here, for posture and the CLI: ("Windows Hello", Presence) etc.
pub fn protection() -> (String, Strength) {
    match presence_key() {
        Some(_) if required() == Strength::Presence => (crate::gate::verifier_name(), Strength::Presence),
        Some(_) => (format!("basic (approve a settings change with {} to upgrade)", crate::gate::verifier_name()), Strength::Basic),
        None => ("basic".into(), Strength::Basic),
    }
}

// ---- approving (the signing session) ----

/// Approves a policy change: the presence prompt, which also starts a short signing session. With
/// `prompt_off` (the check is turned off), no prompt and Basic signing. Called by
/// [`crate::gate::AccessGate::confirm`] and the app's fresh-presence check.
pub fn authorize(owner: isize, message: &str, prompt_off: bool) -> Result<()> {
    let expires = Utc::now() + Duration::seconds(SESSION_SECONDS);
    if let Some(key) = presence_key().filter(|k| !prompt_off || k.public_key().is_some()) {
        // The first approval creates the presence key, after which Basic signatures no longer count:
        // note what verifies now, to re-sign it under the new key.
        let upgrading: Vec<(PathBuf, Vec<u8>)> = if key.public_key().is_none() { verified_documents() } else { Vec::new() };
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).map_err(|_| Error::msg("Couldn't make a signing key."))?;
        let eph = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).map_err(|_| Error::msg("Couldn't make a signing key."))?;
        let mut cert = CERT_TAG.to_vec();
        cert.extend_from_slice(eph.public_key().as_ref());
        cert.extend_from_slice(&expires.timestamp().to_be_bytes());
        let cert_sig = key.sign(owner, message, &cert).map_err(|(r, d)| crate::gate::denial(r, d))?;
        let public = key.public_key().ok_or_else(|| Error::msg("The presence key signed, but its public key can't be read."))?;
        // Check the platform's signature now, so a broken key fails here rather than on every read.
        if !verify_presence(key.algorithm(), &public, &cert, &cert_sig) {
            return Err(Error::msg("The presence key's signature didn't verify."));
        }
        *SESSION.lock().unwrap() = Some(Session { strength: Strength::Presence, expires, key_id: key_id_of(&public), eph: Some((eph, cert, cert_sig)) });
        // From now on presence stays required here, even if the key is later deleted.
        if enabled_in(&paths::data_dir()) || !upgrading.is_empty() {
            note_protected(&paths::data_dir(), Strength::Presence);
        }
        // secret-policy.json is one of the documents, so each secret's policy is re-signed here too.
        // What sync delivered is signed now as well, at the new strength.
        for (path, bytes) in upgrading {
            if let Some(dir) = path.parent() {
                update_synced(dir, |s| drop(s.docs.remove(&label_of(&path))))?;
            }
            write_one(&path, &bytes)?;
        }
        return Ok(());
    }
    if !prompt_off {
        crate::gate::AccessGate::verify(owner, message)?;
    }
    *SESSION.lock().unwrap() = Some(Session { strength: Strength::Basic, expires, key_id: "basic".into(), eph: None });
    Ok(())
}

/// The window an implicit approval's prompt belongs to (the app sets its main window; 0 = none).
static PROMPT_OWNER: AtomicIsize = AtomicIsize::new(0);

pub fn set_prompt_owner(owner: isize) {
    PROMPT_OWNER.store(owner, Ordering::Relaxed);
}

/// Set when this process let an ordinary change through on the change window instead of a fresh
/// approval ([`crate::gate::AccessGate::confirm_change`]). From then on, any signed write first needs
/// an approval made in this process, at any strength: the window covers data, never policy.
#[cfg(not(test))]
static RODE_WINDOW: AtomicBool = AtomicBool::new(false);
// Per test thread, so one test riding the window doesn't change what another can sign.
#[cfg(test)]
thread_local!(static RODE_WINDOW_T: std::cell::Cell<bool> = const { std::cell::Cell::new(false) });

/// Records that this process is riding the change window (see `RODE_WINDOW`).
pub fn note_riding_window() {
    #[cfg(not(test))]
    RODE_WINDOW.store(true, Ordering::Relaxed);
    #[cfg(test)]
    RODE_WINDOW_T.with(|r| r.set(true));
}

fn rode_window() -> bool {
    #[cfg(not(test))]
    return RODE_WINDOW.load(Ordering::Relaxed);
    #[cfg(test)]
    return RODE_WINDOW_T.with(|r| r.get());
}

fn live_session() -> bool {
    SESSION.lock().unwrap().as_ref().is_some_and(|s| s.expires > Utc::now())
}

/// Makes sure a signed write can happen: under presence strength with no live approval, asks for one
/// now (`what` names the change in the prompt). Commands that change policy usually approved
/// moments ago; this covers the rest, such as the first save of a file after protection is on.
/// A process riding the change window always asks, even at Basic strength.
pub fn ensure_approved(what: &str) -> Result<()> {
    if can_sign() {
        return Ok(());
    }
    authorize(PROMPT_OWNER.load(Ordering::Relaxed), &format!("Keylo: approve a change to {what}"), false)
}

fn describe(label: &str) -> &str {
    match label {
        "config.json" => "Keylo's settings",
        "categories.json" => "folder rules",
        "sandboxes.json" => "sandbox profiles",
        SECRET_POLICY_FILE => "secret rules",
        other => other,
    }
}

/// Whether a signed write would succeed now (Basic, or a live Presence approval), so a caller can
/// refuse a change before making half of it.
/// A process riding the change window can't sign at any strength until it gets an approval of its own.
pub fn can_sign() -> bool {
    if required() == Strength::Basic {
        return !rode_window() || live_session();
    }
    SESSION.lock().unwrap().as_ref().is_some_and(|s| s.strength == Strength::Presence && s.expires > Utc::now())
}

// ---- each secret's own policy ----

/// The fingerprint of a secret's own policy (its egress and command allowlists, order-insensitive,
/// and its app-only choice when it made one). Empty when it has none: such a secret isn't listed.
pub fn secret_digest(egress: &[String], commands: &[String], visibility: Option<&str>) -> String {
    let visibility = crate::visibility::normalize(visibility);
    if egress.is_empty() && commands.is_empty() && visibility.is_none() {
        return String::new();
    }
    let norm = |v: &[String]| {
        let mut v: Vec<String> = v.iter().map(|r| r.trim().to_ascii_lowercase()).collect();
        v.sort();
        v.join("\n")
    };
    // The visibility choice joins the digest only when set, so rules signed before it existed verify.
    let base = format!("egress\n{}\0commands\n{}", norm(egress), norm(commands));
    let text = match visibility {
        Some(v) => format!("{base}\0visibility\n{v}"),
        None => base,
    };
    hex::encode(Sha256::digest(text.as_bytes()))
}

/// The signed fingerprints, with what sync delivered since laid over them, and whether they can be
/// trusted (`false`: changed outside Keylo with no good copy, so every secret with a policy is
/// treated as tampered).
pub fn secret_policies_in(dir: &Path) -> (BTreeMap<String, String>, bool) {
    let (mut map, trusted) = signed_secret_policies(dir);
    for (name, digest) in load_synced(dir).secrets {
        if digest.is_empty() {
            map.remove(&name);
        } else {
            map.insert(name, digest);
        }
    }
    (map, trusted)
}

/// The fingerprints `secret-policy.json` itself holds (verified), without the sync ledger.
fn signed_secret_policies(dir: &Path) -> (BTreeMap<String, String>, bool) {
    match read(&dir.join(SECRET_POLICY_FILE)) {
        Ok((bytes, status)) => {
            let map = bytes.and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
            (map, status != Status::Untrusted)
        }
        Err(_) => (BTreeMap::new(), false),
    }
}

/// Whether a secret's policy is as Keylo last signed it. A secret with no policy and no entry is fine;
/// before protection is on, everything is.
pub fn secret_policy_ok(map: &(BTreeMap<String, String>, bool), protected: bool, name: &str, egress: &[String], commands: &[String], visibility: Option<&str>) -> bool {
    if !protected {
        return true;
    }
    let digest = secret_digest(egress, commands, visibility);
    let (map, trusted) = map;
    match map.get(&name.to_lowercase()) {
        Some(signed) => *trusted && *signed == digest,
        None => digest.is_empty(),
    }
}

/// Records a secret's policy (or removes its entry: `None`, or an empty policy). Signed, so it needs
/// a live approval unless nothing changes.
pub fn set_secret_policy_in(dir: &Path, name: &str, policy: Option<(&[String], &[String], Option<&str>)>) -> Result<()> {
    let path = dir.join(SECRET_POLICY_FILE);
    let (mut map, _) = secret_policies_in(dir);
    let key = name.to_lowercase();
    let digest = policy.map(|(e, c, v)| secret_digest(e, c, v)).unwrap_or_default();
    let before = map.get(&key).cloned();
    if digest.is_empty() {
        map.remove(&key);
    } else {
        map.insert(key, digest.clone());
    }
    if before.unwrap_or_default() == digest && path.exists() {
        return Ok(());
    }
    write(&path, &serde_json::to_vec_pretty(&map).unwrap())?;
    fold_synced_secrets(dir)
}

/// Moves a secret's entry to its new name (a rename or move). Whatever `to` had (a secret the move
/// replaced) is dropped, so the moved secret is judged by its own policy alone.
pub fn rename_secret_policy_in(dir: &Path, from: &str, to: &str) -> Result<()> {
    let path = dir.join(SECRET_POLICY_FILE);
    let (mut map, _) = secret_policies_in(dir);
    let moved = map.remove(&from.to_lowercase());
    let dropped = map.remove(&to.to_lowercase());
    if moved.is_none() && dropped.is_none() {
        return Ok(());
    }
    if let Some(d) = moved {
        map.insert(to.to_lowercase(), d);
    }
    write(&path, &serde_json::to_vec_pretty(&map).unwrap())?;
    fold_synced_secrets(dir)
}

// ---- policy that arrived by sync ----
//
// A change made in Keylo on one of your synced devices was approved there. When it arrives here by
// sync (in a device file signed by a device the vault trusts), a change that only tightens rules
// takes effect without a review: its content is noted in a ledger kept under this device's data
// protection, and reading honors the ledger as it honors a signature. The ledger names exact content
// (a document's signed part, a secret's policy digest), so anything else, such as a hand edit made
// afterwards, is still caught. A signed write here supersedes the ledger's entries for what it signs.
// A change that loosens rules isn't noted: it's held for review here (`hold_synced_*`), because the
// device that sent it may be one a program running as you took over.

const SYNCED_FILE: &str = "policy-synced.bin";
/// The policy documents sync carries. Only these can be vouched for by the ledger: access keys
/// (`config.json`) and sandbox profiles never come from another device.
const SYNCED_DOCUMENTS: &[&str] = &["categories.json"];
const SYNCED_ENTROPY: &[u8] = b"keylo-policy-synced:v1";

#[derive(Default, Serialize, Deserialize, PartialEq)]
struct Synced {
    /// Document → its signed part as it arrived (base64), or `None`: the document was deleted by sync.
    #[serde(default)]
    docs: BTreeMap<String, Option<String>>,
    /// Secret (lowercased) → its policy digest as it arrived ("": no policy).
    #[serde(default)]
    secrets: BTreeMap<String, String>,
    /// Documents sync delivered with looser rules, held for review: label → the device it came from.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    held_docs: BTreeMap<String, String>,
    /// Secrets (lowercased) likewise.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    held_secrets: BTreeMap<String, String>,
    /// Goes up with every save; the vault keeps the highest, so an older copy of this file put back
    /// counts for nothing.
    #[serde(default)]
    n: u64,
}

fn load_synced(dir: &Path) -> Synced {
    let Ok(data) = fs::read(dir.join(SYNCED_FILE)) else { return Synced::default() };
    let s: Synced = platform::current().data_protector().unprotect(&data, SYNCED_ENTROPY).ok().and_then(|p| serde_json::from_slice(&p).ok()).unwrap_or_default();
    if let MarkerRead::Known(Some(m)) = marker(dir) {
        if s.n < m.ledger {
            return Synced::default(); // an older copy: what it vouches for no longer counts
        }
    }
    s
}

fn save_synced(dir: &Path, s: &Synced) -> Result<()> {
    let path = dir.join(SYNCED_FILE);
    if s.docs.is_empty() && s.secrets.is_empty() && s.held_docs.is_empty() && s.held_secrets.is_empty() {
        let _ = fs::remove_file(path);
        return Ok(());
    }
    fs::create_dir_all(dir)?;
    let floor = match marker(dir) {
        MarkerRead::Known(Some(m)) => m.ledger,
        _ => 0,
    };
    let n = s.n.max(floor) + 1;
    let mut out = serde_json::to_value(s).unwrap();
    out["n"] = serde_json::json!(n);
    let protected = platform::current().data_protector().protect(&serde_json::to_vec(&out).unwrap(), SYNCED_ENTROPY)?;
    write_atomic(&path, &protected)?;
    update_marker(dir, |m| m.ledger = m.ledger.max(n));
    Ok(())
}

fn update_synced(dir: &Path, f: impl FnOnce(&mut Synced)) -> Result<()> {
    let mut s = load_synced(dir);
    let before = serde_json::to_vec(&s).unwrap();
    f(&mut s);
    if serde_json::to_vec(&s).unwrap() == before {
        return Ok(());
    }
    save_synced(dir, &s)
}

/// The signed part of a document as sync delivered it: `Some(None)` when sync deleted it.
fn synced_doc(dir: &Path, label: &str) -> Option<Option<Vec<u8>>> {
    if !SYNCED_DOCUMENTS.contains(&label) {
        return None;
    }
    load_synced(dir).docs.get(label).map(|c| c.as_ref().map(|c| B64.decode(c).unwrap_or_default()))
}

/// Takes a policy document that arrived by sync from a paired device (`None`: sync deleted it) as
/// made in Keylo: it reads as verified here, with no approval. The caller writes the file itself.
/// The caller checks first that it doesn't loosen the rules here ([`synced_document_loosens`]; a
/// change that does is held for review, [`hold_synced_document`]). Whatever the caller does, sync
/// can never delete `categories.json` into a verified empty one while folders have rules.
pub fn accept_synced_document(path: &Path, bytes: Option<&[u8]>) -> Result<()> {
    let dir = path.parent().unwrap_or(Path::new("."));
    let label = label_of(path);
    if !SYNCED_DOCUMENTS.contains(&label.as_str()) || !enabled_in(dir) {
        return Ok(());
    }
    if bytes.is_none() && synced_document_loosens(path, None, &|_| true) {
        return Err(Error::msg(format!("Another device deleted the {} here; that waits for your review", describe(&label))));
    }
    let part = bytes.map(|b| covered(&label, b));
    // What the signature here already covers needs no entry.
    let signed = match &part {
        Some(p) => read_sig(path).is_some_and(|s| verify(dir, &label, p, &s)),
        None => false,
    };
    update_synced(dir, |s| {
        s.held_docs.remove(&label);
        if signed {
            s.docs.remove(&label);
        } else {
            s.docs.insert(label.clone(), part.map(|p| B64.encode(p)));
        }
    })?;
    REPORTED.lock().unwrap().retain(|r| r != &label);
    Ok(())
}

/// Takes a secret's policy that arrived by sync (its [`secret_digest`]; "" for none) as made in Keylo.
/// The caller checks first that it doesn't loosen the rules here ([`rules_loosen`]).
pub fn accept_synced_secret(dir: &Path, name: &str, digest: &str) -> Result<()> {
    if !enabled_in(dir) {
        return Ok(());
    }
    let key = name.trim().to_lowercase();
    let signed = signed_secret_policies(dir).0;
    let matches = signed.get(&key).map(String::as_str).unwrap_or("") == digest;
    update_synced(dir, |s| {
        s.held_secrets.remove(&key);
        if matches {
            s.secrets.remove(&key);
        } else {
            s.secrets.insert(key, digest.to_string());
        }
    })
}

/// Notes a document sync delivered with looser rules (written to disk unaccepted, so it reads as
/// changed outside Keylo and the last good rules apply until you review it). `from`: the device.
pub fn hold_synced_document(path: &Path, from: &str) -> Result<()> {
    let dir = path.parent().unwrap_or(Path::new("."));
    let label = label_of(path);
    update_synced(dir, |s| drop(s.held_docs.insert(label, from.to_string())))
}

/// Notes a secret whose looser rules sync delivered (stored unsigned, so it's denied until you
/// review it). `from`: the device.
pub fn hold_synced_secret(dir: &Path, name: &str, from: &str) -> Result<()> {
    let key = name.trim().to_lowercase();
    update_synced(dir, |s| drop(s.held_secrets.insert(key, from.to_string())))
}

/// What sync delivered with looser rules and is held for review here.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HeldBySync {
    /// Document label → the device it came from.
    pub documents: BTreeMap<String, String>,
    /// Secret name (lowercased) → the device it came from.
    pub secrets: BTreeMap<String, String>,
}

pub fn held_by_sync(dir: &Path) -> HeldBySync {
    let s = load_synced(dir);
    HeldBySync { documents: s.held_docs.clone(), secrets: s.held_secrets.clone() }
}

fn rule_set(rules: &[String]) -> std::collections::BTreeSet<String> {
    rules.iter().map(|r| r.trim().to_ascii_lowercase()).filter(|r| !r.is_empty()).collect()
}

/// Whether an allowlist change lets more through: an allowlist removed, or a rule added to one (an
/// empty list allows everything).
fn allowlist_loosens(old: &[String], new: &[String]) -> bool {
    let (old, new) = (rule_set(old), rule_set(new));
    !old.is_empty() && (new.is_empty() || !new.is_subset(&old))
}

/// Whether a secret's rules changing from `old` to `new` (egress, commands, app-only choice) lets
/// more through: an allowlist widened or removed, or app-only turned off. Tightening, or no change,
/// is false.
pub fn rules_loosen(old: (&[String], &[String], Option<&str>), new: (&[String], &[String], Option<&str>)) -> bool {
    let vis_old = crate::visibility::normalize(old.2);
    let vis_new = crate::visibility::normalize(new.2);
    let app = Some(crate::visibility::APP);
    let visibility_loosens = (vis_old == app && vis_new != app) || (vis_old.is_none() && vis_new.is_some() && vis_new != app);
    allowlist_loosens(old.0, new.0) || allowlist_loosens(old.1, new.1) || visibility_loosens
}

/// The folder rules a covered part of `categories.json` holds: folder → (egress, commands, app-only).
fn folder_rules(part: &[u8]) -> BTreeMap<String, (Vec<String>, Vec<String>, bool)> {
    let map: BTreeMap<String, serde_json::Value> = serde_json::from_slice(part).unwrap_or_default();
    let list = |v: Option<&serde_json::Value>| -> Vec<String> {
        v.and_then(|v| v.as_array()).map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect()).unwrap_or_default()
    };
    map.into_iter()
        .map(|(name, p)| {
            let app = p.get("appOnly").and_then(serde_json::Value::as_bool).unwrap_or(false);
            (name.to_lowercase(), (list(p.get("egress")), list(p.get("commands")), app))
        })
        .collect()
}

/// Whether a policy document arriving by sync (`None`: deleted) would loosen what's in effect here
/// now: for `categories.json`, a folder's allowlist widened or removed, app-only turned off, or a
/// folder with rules gone while secrets still live in it (`in_use`, by lowercased folder path: a
/// renamed folder's secrets have moved by then). Always false before protection is on (nothing is
/// reviewed then).
pub fn synced_document_loosens(path: &Path, incoming: Option<&[u8]>, in_use: &dyn Fn(&str) -> bool) -> bool {
    let dir = path.parent().unwrap_or(Path::new("."));
    let label = label_of(path);
    if !enabled_in(dir) {
        return false;
    }
    if label != "categories.json" {
        return true; // no other document comes by sync
    }
    let current = match read(path) {
        Ok((bytes, Status::Verified | Status::Unprotected | Status::Restored)) => covered(&label, bytes.as_deref().unwrap_or(b"{}")),
        // Nothing here can be trusted: only a change a review approves applies.
        _ => return true,
    };
    let new = covered(&label, incoming.unwrap_or(b"{}"));
    if new == b"<invalid>" {
        return true;
    }
    let (old, new) = (folder_rules(&current), folder_rules(&new));
    old.iter().any(|(folder, (e, c, app))| match new.get(folder) {
        None => (!e.is_empty() || !c.is_empty() || *app) && in_use(folder),
        Some((ne, nc, napp)) => allowlist_loosens(e, ne) || allowlist_loosens(c, nc) || (*app && !napp),
    })
}

/// After a signed write of every secret's policy (which includes what sync delivered): the ledger's
/// secret entries are in the signature now.
pub(crate) fn fold_synced_secrets(dir: &Path) -> Result<()> {
    update_synced(dir, |s| s.secrets.clear())
}

/// Ends the signing session (after the change it approved is written).
pub fn end_session() {
    *SESSION.lock().unwrap() = None;
}

// ---- the change window's token ----
//
// After you approve an ordinary change, later ordinary changes skip the prompt for a few minutes (see
// [`crate::gate::AccessGate::confirm_change`]). The window is kept in a file across processes, so it
// has to be something a program running as you can't make up. At presence strength, the approval's
// ephemeral key signs it (domain-separated from document signatures, so a token is never a document
// signature or the other way round), and the presence key vouches for that key through the
// certificate. The ephemeral key itself never leaves memory: the window lets a process skip a
// prompt, never sign policy. At Basic strength the token is only the time, under the caller's data
// protection, like the unlock session.

const WINDOW_TAG: &[u8] = b"keylo-change-window:v1\0";
/// The furthest a token may end past the approval that signed it.
const WINDOW_MAX_SECONDS: i64 = crate::gate::MAX_CHANGE_WINDOW_MINUTES * 60;

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct WindowToken {
    v: u32,
    strength: Strength,
    /// Unix seconds.
    expires: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    key_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cert: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cert_sig: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sig: Option<String>,
}

fn window_message(expires: i64) -> Vec<u8> {
    let mut m = WINDOW_TAG.to_vec();
    m.extend_from_slice(&expires.to_be_bytes());
    m
}

/// What an app-read token's signature covers: its own tag, what it was approved for (`subject`, see
/// [`crate::app_reads`]) and when it ends. Never a window token or a document signature.
const APP_READ_TAG: &[u8] = b"keylo-app-read:v1\0";

fn app_read_message(subject: &[u8], expires: i64) -> Vec<u8> {
    let mut m = APP_READ_TAG.to_vec();
    m.extend_from_slice(&(subject.len() as u32).to_be_bytes());
    m.extend_from_slice(subject);
    m.extend_from_slice(&expires.to_be_bytes());
    m
}

/// A token for a change window ending at `expires`, made from the approval just given in this process.
/// `None` when presence is required and there's no live presence approval to sign it.
pub fn window_token(expires: DateTime<Utc>) -> Option<Vec<u8>> {
    signed_token(expires, &window_message)
}

/// A token that lets one launched app's reads skip the prompt until `expires` ([`crate::app_reads`]),
/// made from the approval just given in this process, like [`window_token`]. `subject` names what was
/// approved (the run's token hash, the app and its program's fingerprint; or, for
/// [`crate::program_reads`], a running program and a secret).
pub fn app_read_token(subject: &[u8], expires: DateTime<Utc>) -> Option<Vec<u8>> {
    signed_token(expires, &|at| app_read_message(subject, at))
}

/// When an app-read token for `subject` ends, if it holds at the strength this machine requires.
pub fn app_read_token_expires(subject: &[u8], bytes: &[u8]) -> Option<DateTime<Utc>> {
    signed_token_expires(bytes, &|at| app_read_message(subject, at))
}

fn signed_token(expires: DateTime<Utc>, message: &dyn Fn(i64) -> Vec<u8>) -> Option<Vec<u8>> {
    let at = expires.timestamp();
    if required() == Strength::Presence {
        let guard = SESSION.lock().unwrap();
        let s = guard.as_ref().filter(|s| s.strength == Strength::Presence && s.expires > Utc::now())?;
        let (eph, cert, cert_sig) = s.eph.as_ref()?;
        let t = WindowToken {
            v: 1,
            strength: Strength::Presence,
            expires: at,
            key_id: Some(s.key_id.clone()),
            cert: Some(B64.encode(cert)),
            cert_sig: Some(B64.encode(cert_sig)),
            sig: Some(B64.encode(eph.sign(&message(at)).as_ref())),
        };
        return serde_json::to_vec(&t).ok();
    }
    serde_json::to_vec(&WindowToken { v: 1, strength: Strength::Basic, expires: at, key_id: None, cert: None, cert_sig: None, sig: None }).ok()
}

/// When the change window a token stands for ends, if the token holds at the strength this machine
/// requires. The caller still checks the time against the window's length and the unlock session.
pub fn window_token_expires(bytes: &[u8]) -> Option<DateTime<Utc>> {
    signed_token_expires(bytes, &window_message)
}

fn signed_token_expires(bytes: &[u8], message: &dyn Fn(i64) -> Vec<u8>) -> Option<DateTime<Utc>> {
    let t: WindowToken = serde_json::from_slice(bytes).ok()?;
    if t.v != 1 || t.strength < required() {
        return None; // a Basic token never counts once presence is required
    }
    if t.strength == Strength::Presence {
        let key = presence_key()?;
        let public = key.public_key()?;
        if t.key_id.as_deref() != Some(key_id_of(&public).as_str()) || !presence_token_holds(key.algorithm(), &public, &t, message) {
            return None;
        }
    }
    DateTime::from_timestamp(t.expires, 0)
}

#[cfg(test)]
fn presence_window_holds(alg: PresenceAlg, public: &[u8], t: &WindowToken) -> bool {
    presence_token_holds(alg, public, t, &window_message)
}

/// Whether a presence token's certificate was signed by `public` and its ephemeral key signed
/// `message` for it (a window, an app read), ending no later than the approval allows.
fn presence_token_holds(alg: PresenceAlg, public: &[u8], t: &WindowToken, message: &dyn Fn(i64) -> Vec<u8>) -> bool {
    let decode = |v: &Option<String>| v.as_ref().and_then(|c| B64.decode(c).ok());
    let (Some(cert), Some(cert_sig), Some(sig)) = (decode(&t.cert), decode(&t.cert_sig), decode(&t.sig)) else {
        return false;
    };
    if !cert.starts_with(CERT_TAG) || cert.len() != CERT_TAG.len() + 32 + 8 || !verify_presence(alg, public, &cert, &cert_sig) {
        return false;
    }
    let eph = &cert[CERT_TAG.len()..CERT_TAG.len() + 32];
    let approved_until = i64::from_be_bytes(cert[CERT_TAG.len() + 32..].try_into().unwrap());
    t.expires <= approved_until + WINDOW_MAX_SECONDS && UnparsedPublicKey::new(&sig::ED25519, eph).verify(&message(t.expires), &sig).is_ok()
}

/// What a signature covers: the document's label and bytes, and from version 2 its counter.
fn message(label: &str, counter: Option<u64>, bytes: &[u8]) -> Vec<u8> {
    let mut m = if counter.is_some() { DOC_TAG_V2.to_vec() } else { DOC_TAG.to_vec() };
    m.extend_from_slice(label.as_bytes());
    m.push(0);
    if let Some(c) = counter {
        m.extend_from_slice(&c.to_be_bytes());
    }
    m.extend_from_slice(bytes);
    m
}

/// The counter the next signature of `label` gets: past the vault's record and the signature there.
fn next_counter(dir: &Path, label: &str) -> u64 {
    let on_disk = read_sig(&dir.join(label)).and_then(|s| s.counter).unwrap_or(0);
    counter_floor(dir, label).max(on_disk).saturating_add(1)
}

/// Signs `bytes` as document `label`, with its next counter. Presence needs a live session (an
/// approval in this process, moments ago); Basic signs without one, since a Basic key protects
/// nothing a prompt would add.
pub fn sign(dir: &Path, label: &str, bytes: &[u8]) -> Result<Signature> {
    let counter = next_counter(dir, label);
    let msg = message(label, Some(counter), bytes);
    let now = Utc::now();
    let guard = SESSION.lock().unwrap();
    let live = guard.as_ref().filter(|s| s.expires > now);
    if required_in(dir) == Strength::Presence || live.is_some_and(|s| s.strength == Strength::Presence) {
        let s = live.filter(|s| s.strength == Strength::Presence).ok_or_else(|| {
            Error::AccessDenied(format!("This change has to be approved with {} first.", crate::gate::verifier_name()))
        })?;
        let (eph, cert, cert_sig) = s.eph.as_ref().unwrap();
        return Ok(Signature {
            v: 2,
            strength: Strength::Presence,
            key_id: s.key_id.clone(),
            signed_at: now.to_rfc3339(),
            cert: Some(B64.encode(cert)),
            cert_sig: Some(B64.encode(cert_sig)),
            counter: Some(counter),
            sig: B64.encode(eph.sign(&msg).as_ref()),
        });
    }
    drop(guard);
    let key = basic_key_in(dir)?;
    Ok(Signature { v: 2, strength: Strength::Basic, key_id: "basic".into(), signed_at: now.to_rfc3339(), cert: None, cert_sig: None, counter: Some(counter), sig: B64.encode(hmac(&key, &msg)) })
}

fn hmac(key: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut m = <Hmac<Sha256> as hmac::KeyInit>::new_from_slice(key).expect("any key length");
    m.update(msg);
    m.finalize().into_bytes().to_vec()
}

/// The Basic key, kept beside the documents it signs (so a test's documents never touch yours).
fn basic_key_in(dir: &Path) -> Result<Vec<u8>> {
    let path = dir.join(BASIC_KEY_FILE);
    let dp = platform::current().data_protector();
    if let Ok(stored) = fs::read(&path) {
        if let Ok(k) = dp.unprotect(&stored, BASIC_ENTROPY) {
            return Ok(k.to_vec());
        }
    }
    // Created exclusively: two processes making it at once must end up with one key, not two.
    let key: [u8; 32] = rand::random();
    fs::create_dir_all(dir)?;
    let protected = dp.protect(&key, BASIC_ENTROPY)?;
    match fs::OpenOptions::new().write(true).create_new(true).open(&path) {
        Ok(mut f) => {
            use std::io::Write;
            f.write_all(&protected)?;
            Ok(key.to_vec())
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            // Lost the race (or the file is unreadable: then it's left for review, not replaced).
            std::thread::sleep(std::time::Duration::from_millis(20));
            let stored = fs::read(&path)?;
            dp.unprotect(&stored, BASIC_ENTROPY).map(|k| k.to_vec()).map_err(|e| {
                Error::msg(format!("Keylo's policy key ({}) can't be read ({e}). If it was copied from another account or machine, remove it and approve a settings change to make a new one.", path.display()))
            })
        }
        Err(e) => Err(e.into()),
    }
}

// ---- verifying ----

fn verify_presence(alg: PresenceAlg, public: &[u8], data: &[u8], signature: &[u8]) -> bool {
    let alg: &dyn sig::VerificationAlgorithm = match alg {
        PresenceAlg::RsaPkcs1Sha256 => &sig::RSA_PKCS1_2048_8192_SHA256,
        PresenceAlg::EcdsaP256Sha256 => &sig::ECDSA_P256_SHA256_ASN1,
    };
    UnparsedPublicKey::new(alg, public).verify(data, signature).is_ok()
}

/// Whether `s` is a valid signature of `bytes` as `label`, at the strength this machine requires.
/// A signature older than the newest one the vault recorded for `label` is a rollback (an older
/// copy put back) and doesn't verify.
pub fn verify(dir: &Path, label: &str, bytes: &[u8], s: &Signature) -> bool {
    if s.strength < required_in(dir) {
        return false; // a downgrade: Basic can be forged by anything that runs as you
    }
    if s.counter.unwrap_or(0) < counter_floor(dir, label) {
        return false;
    }
    let Ok(raw) = B64.decode(&s.sig) else { return false };
    let msg = message(label, s.counter, bytes);
    match s.strength {
        Strength::Basic => basic_key_in(dir).is_ok_and(|k| {
            let expected = hmac(&k, &msg);
            expected.len() == raw.len() && expected.iter().zip(&raw).fold(0u8, |a, (x, y)| a | (x ^ y)) == 0
        }),
        Strength::Presence => {
            let Some(key) = presence_key() else { return false };
            let Some(public) = key.public_key() else { return false };
            if key_id_of(&public) != s.key_id {
                return false;
            }
            let (Some(cert), Some(cert_sig)) = (s.cert.as_ref().and_then(|c| B64.decode(c).ok()), s.cert_sig.as_ref().and_then(|c| B64.decode(c).ok())) else {
                return false;
            };
            if !cert.starts_with(CERT_TAG) || cert.len() != CERT_TAG.len() + 32 + 8 {
                return false;
            }
            if !verify_presence(key.algorithm(), &public, &cert, &cert_sig) {
                return false;
            }
            let eph = &cert[CERT_TAG.len()..CERT_TAG.len() + 32];
            UnparsedPublicKey::new(&sig::ED25519, eph).verify(&msg, &raw).is_ok()
        }
    }
}

// ---- documents on disk ----

fn sig_path(path: &Path) -> PathBuf {
    PathBuf::from(format!("{}.sig", path.display()))
}
fn good_path(path: &Path) -> PathBuf {
    PathBuf::from(format!("{}.good", path.display()))
}
fn label_of(path: &Path) -> String {
    path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()
}

/// Whether policy protection is on in `dir`: any document has a signature, a presence key exists,
/// or the vault records that protection was turned on here (so deleting the key and the signature
/// files doesn't turn it off: see the module docs). The first time protection is seen on, the
/// vault records it.
pub fn enabled_in(dir: &Path) -> bool {
    let key = presence_key_exists();
    if key || DOCUMENTS.iter().any(|d| sig_path(&dir.join(d)).exists() || good_path(&dir.join(d)).exists()) {
        note_protected(dir, if key { Strength::Presence } else { Strength::Basic });
        return true;
    }
    matches!(marker(dir), MarkerRead::Known(Some(_)))
}

/// Turns policy protection off, deliberately: removes every signature and good copy, the sync
/// ledger, the vault's record and the presence key, so documents read as they are again. Needs a
/// live approval ([`authorize`]); the caller asks for it with this change named.
pub fn turn_off() -> Result<()> {
    if !live_session() {
        return Err(Error::AccessDenied("Approve turning policy protection off first.".into()));
    }
    let dir = paths::data_dir();
    turn_off_in(&dir)?;
    if let Some(k) = presence_key().filter(|k| k.exists()) {
        k.remove()?;
    }
    crate::changes::record(&dir, crate::changes::Change::new("settings").fields(&["policyProtection"]));
    end_session();
    Ok(())
}

fn turn_off_in(dir: &Path) -> Result<()> {
    for d in DOCUMENTS {
        let path = dir.join(d);
        let _ = fs::remove_file(sig_path(&path));
        let _ = fs::remove_file(good_path(&path));
    }
    let _ = fs::remove_file(dir.join(SYNCED_FILE));
    if platform::is_installed() {
        platform::current().credentials().delete(&marker_target(dir))?;
    }
    remember_marker(dir, None);
    REPORTED.lock().unwrap().clear();
    Ok(())
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let tmp = PathBuf::from(format!("{}.tmp-{}", path.display(), std::process::id()));
    fs::write(&tmp, bytes)?;
    fs::rename(&tmp, path)?;
    Ok(())
}

/// Writes a policy document with its signature, and the good copy beside it. The first signed write
/// turns protection on, so it signs the other documents as they are too (else they'd read as
/// tampered).
pub fn write(path: &Path, bytes: &[u8]) -> Result<()> {
    let dir = path.parent().unwrap_or(Path::new(".")).to_path_buf();
    // Turning protection on: sign each secret's egress/command rules as they stand first, or every
    // secret with rules would read as tampered (and be denied) from this moment. That inner write
    // turns protection on and signs the other documents.
    if !enabled_in(&dir) && label_of(path) != SECRET_POLICY_FILE && dir == paths::data_dir() {
        crate::store::SecretStore::default().sign_all_policies()?;
    }
    let first = !enabled_in(&dir);
    write_one(path, bytes)?;
    if first {
        for d in DOCUMENTS {
            let other = dir.join(d);
            if other != path {
                if let Ok(b) = fs::read(&other) {
                    write_one(&other, &b)?;
                }
            }
        }
    }
    Ok(())
}

fn write_one(path: &Path, bytes: &[u8]) -> Result<()> {
    let label = label_of(path);
    let part = covered(&label, bytes);
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    // A save that doesn't change what's signed (a folder's icon, a no-op) needs no new signature, and
    // so no approval.
    let dir = path.parent().unwrap_or(Path::new("."));
    // Nor does one that keeps what sync delivered (a restyle after a synced allowlist change).
    let unchanged = read_sig(path).is_some_and(|s| verify(dir, &label, &part, &s)) || synced_doc(dir, &label) == Some(Some(part.clone()));
    if unchanged && enabled_in(dir) {
        return write_atomic(path, bytes);
    }
    ensure_approved(describe(&label))?;
    let s = sign(dir, &label, &part)?;
    let envelope = serde_json::to_vec_pretty(&s).unwrap();
    write_atomic(path, bytes)?;
    write_atomic(&sig_path(path), &envelope)?;
    let counter = s.counter;
    let good = serde_json::to_vec(&Good { signature: s, content: B64.encode(&part) }).unwrap();
    write_atomic(&good_path(path), &good)?;
    // The vault keeps the newest counter, so an older copy put back doesn't verify.
    if let Some(c) = counter {
        update_marker(dir, |m| {
            let e = m.counters.entry(label.clone()).or_insert(0);
            *e = (*e).max(c);
        });
    }
    // The signature now covers this document as it is: what sync delivered before is superseded.
    update_synced(dir, |s| {
        s.docs.remove(&label);
        s.held_docs.remove(&label);
    })?;
    REPORTED.lock().unwrap().retain(|r| r != &label);
    Ok(())
}

/// What a document's signature covers. Usually the whole file; for `categories.json`, only each
/// folder's egress and command allowlists and its app-only flag, so restyling a folder needs no
/// approval.
fn covered(label: &str, bytes: &[u8]) -> Vec<u8> {
    if label != "categories.json" {
        return bytes.to_vec();
    }
    let Ok(map) = serde_json::from_slice::<BTreeMap<String, serde_json::Value>>(strip_bom(bytes)) else {
        return b"<invalid>".to_vec();
    };
    let mut policy: BTreeMap<String, serde_json::Value> = BTreeMap::new();
    for (name, meta) in map {
        let egress = meta.get("egress").cloned().unwrap_or(serde_json::Value::Null);
        let commands = meta.get("commands").cloned().unwrap_or(serde_json::Value::Null);
        let empty = |v: &serde_json::Value| v.is_null() || v.as_array().is_some_and(|a| a.is_empty());
        // App-only is covered only when set, so files signed before it existed still verify.
        let app_only = meta.get("appOnly").and_then(serde_json::Value::as_bool).unwrap_or(false);
        if app_only {
            policy.insert(name, serde_json::json!({ "egress": egress, "commands": commands, "appOnly": true }));
        } else if !empty(&egress) || !empty(&commands) {
            policy.insert(name, serde_json::json!({ "egress": egress, "commands": commands }));
        }
    }
    serde_json::to_vec(&policy).unwrap()
}

fn strip_bom(b: &[u8]) -> &[u8] {
    b.strip_prefix("\u{feff}".as_bytes()).unwrap_or(b)
}

/// The document to use when it was changed outside Keylo: the good copy, or for `categories.json`
/// what's on disk with its allowlists replaced by the good ones.
fn restored(label: &str, on_disk: Option<&[u8]>, good: Vec<u8>) -> Vec<u8> {
    if label != "categories.json" {
        return good;
    }
    let mut map: BTreeMap<String, serde_json::Value> =
        on_disk.and_then(|b| serde_json::from_slice(strip_bom(b)).ok()).unwrap_or_default();
    for meta in map.values_mut() {
        if let Some(o) = meta.as_object_mut() {
            o.remove("egress");
            o.remove("commands");
            o.remove("appOnly");
        }
    }
    let policy: BTreeMap<String, serde_json::Value> = serde_json::from_slice(&good).unwrap_or_default();
    for (name, p) in policy {
        let entry = map.entry(name).or_insert_with(|| serde_json::json!({}));
        if let Some(o) = entry.as_object_mut() {
            for field in ["egress", "commands", "appOnly"] {
                if let Some(v) = p.get(field).filter(|v| !v.is_null()) {
                    o.insert(field.to_string(), v.clone());
                }
            }
        }
    }
    serde_json::to_vec_pretty(&map).unwrap()
}

#[derive(Serialize, Deserialize)]
struct Good {
    signature: Signature,
    content: String,
}

fn read_sig(path: &Path) -> Option<Signature> {
    fs::read(sig_path(path)).ok().and_then(|b| serde_json::from_slice(&b).ok())
}

/// The last good copy: what sync delivered last, if it did after the last signed write here (a
/// document sync deleted has no allowlists), or else the signed good copy, if it verifies.
fn read_good(path: &Path) -> Option<Vec<u8>> {
    let label = label_of(path);
    match synced_doc(path.parent().unwrap_or(Path::new(".")), &label) {
        Some(Some(part)) => return Some(part),
        Some(None) => return Some(covered(&label, b"{}")),
        None => {}
    }
    let g: Good = serde_json::from_slice(&fs::read(good_path(path)).ok()?).ok()?;
    let bytes = B64.decode(&g.content).ok()?;
    verify(path.parent().unwrap_or(Path::new(".")), &label_of(path), &bytes, &g.signature).then_some(bytes)
}

/// Reads a policy document, verified. `None` with [`Status::Verified`] means there's no document (use
/// the default); with [`Status::Untrusted`], use the most restrictive default.
pub fn read(path: &Path) -> Result<(Option<Vec<u8>>, Status)> {
    let dir = path.parent().unwrap_or(Path::new("."));
    let on_disk = match fs::read(path) {
        Ok(b) => Some(b),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e.into()),
    };
    if !enabled_in(dir) {
        return Ok((on_disk, Status::Unprotected));
    }
    let label = label_of(path);
    let ok = match (&on_disk, read_sig(path)) {
        (Some(b), Some(s)) => verify(dir, &label, &covered(&label, b), &s),
        (None, None) => !good_path(path).exists(), // never written
        _ => false,
    };
    // Or it's what sync last delivered from a paired device (see `accept_synced_document`).
    let ok = ok
        || match (synced_doc(dir, &label), &on_disk) {
            (Some(Some(part)), Some(b)) => covered(&label, b) == part,
            (Some(None), None) => true,
            _ => false,
        };
    if ok {
        return Ok((on_disk, Status::Verified));
    }
    report(&label);
    match read_good(path) {
        Some(good) => Ok((Some(restored(&label, on_disk.as_deref(), good)), Status::Restored)),
        None => Ok((None, Status::Untrusted)),
    }
}

/// Audits a tampered document once per process.
fn report(label: &str) {
    let mut r = REPORTED.lock().unwrap();
    if !r.iter().any(|x| x == label) {
        r.push(label.to_string());
        // Release the lock before auditing: the audit reads config.json, which, when it's the
        // tampered document, comes back here (and returns at once, as it's now listed).
        drop(r);
        // No lock held here: the diagnostic log takes none of policy's (a no-op in tests).
        crate::diag::warn("policy", format!("{label} was changed outside Keylo; the change has no effect until it's approved (keylo policy review {label})"));
        // Tests check tampering in their own folders; the audit log is the real one.
        #[cfg(not(test))]
        {
            // Writing the audit entry reads config.json while holding the audit log's lock. If that
            // read finds config.json untrusted too, its own report must not audit again from inside
            // (the lock isn't re-entrant: it would wait on itself). It's still logged above.
            thread_local!(static AUDITING: std::cell::Cell<bool> = const { std::cell::Cell::new(false) });
            if !AUDITING.with(|a| a.replace(true)) {
                let _ = crate::access::audit(&format!("policy tampered: {label}"), &[], None, "keylo");
                AUDITING.with(|a| a.set(false));
            }
        }
    }
}

/// One document's state, for `keylo policy` and the app.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DocumentState {
    pub name: String,
    pub status: Status,
    /// Set when the change waiting for review came by sync and loosens the rules: the device it
    /// came from.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub from_sync: Option<String>,
}

/// Every document's state in the data folder.
pub fn status() -> Vec<DocumentState> {
    let dir = paths::data_dir();
    let held = held_by_sync(&dir);
    DOCUMENTS
        .iter()
        .map(|d| {
            let status = read(&dir.join(d)).map(|(_, s)| s).unwrap_or(Status::Untrusted);
            let from_sync = held.documents.get(*d).filter(|_| matches!(status, Status::Restored | Status::Untrusted)).cloned();
            DocumentState { name: d.to_string(), status, from_sync }
        })
        .collect()
}

/// The documents changed outside Keylo.
pub fn tampered() -> Vec<String> {
    status().into_iter().filter(|d| matches!(d.status, Status::Restored | Status::Untrusted)).map(|d| d.name).collect()
}

/// For review: (what's on disk, the last good copy), as text.
pub fn review(name: &str) -> Result<(Option<String>, Option<String>)> {
    let path = document_path(name)?;
    let on_disk = fs::read(&path).ok().map(|b| String::from_utf8_lossy(&b).into_owned());
    let raw = fs::read(&path).ok();
    let good = read_good(&path).map(|g| String::from_utf8_lossy(&restored(name, raw.as_deref(), g)).into_owned());
    Ok((on_disk, good))
}

fn document_path(name: &str) -> Result<PathBuf> {
    if !DOCUMENTS.contains(&name) {
        return Err(Error::msg(format!("'{name}' isn't one of Keylo's policy documents.")));
    }
    Ok(paths::data_dir().join(name))
}

/// Accepts what's on disk (signs it). Needs a live approval ([`authorize`]).
pub fn accept(name: &str) -> Result<()> {
    let path = document_path(name)?;
    let bytes = fs::read(&path).unwrap_or_default();
    write(&path, &bytes)?;
    crate::changes::record(&paths::data_dir(), crate::changes::Change::new("policy-accept").target(name));
    Ok(())
}

/// Discards an outside change: restores the last good copy (or removes the document, so its default
/// applies). Needs a live approval when the copy must be re-signed.
pub fn discard(name: &str) -> Result<()> {
    let path = document_path(name)?;
    crate::changes::record(&paths::data_dir(), crate::changes::Change::new("policy-discard").target(name));
    match read_good(&path) {
        Some(good) => {
            let doc = restored(name, fs::read(&path).ok().as_deref(), good);
            write(&path, &doc)
        }
        None => {
            let _ = fs::remove_file(&path);
            let _ = fs::remove_file(sig_path(&path));
            let _ = fs::remove_file(good_path(&path));
            REPORTED.lock().unwrap().retain(|r| r != name);
            Ok(())
        }
    }
}

/// Turns protection on (or re-signs everything with a new key): signs every document as it is now.
/// Needs a live approval. The caller shows the policy being approved first.
pub fn protect_all() -> Result<()> {
    let dir = paths::data_dir();
    let was_on = enabled_in(&dir);
    for d in DOCUMENTS {
        let path = dir.join(d);
        if let Ok(bytes) = fs::read(&path) {
            write(&path, &bytes)?;
        }
    }
    let field = if was_on { "policySignatures" } else { "policyProtection" };
    crate::changes::record(&dir, crate::changes::Change::new("settings").fields(&[field]));
    Ok(())
}

// ---- unsigned side files ----

#[derive(Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct Revocations {
    #[serde(default)]
    key_ids: Vec<String>,
}

/// Access key ids revoked without a signed write (a sandbox's key when it exits). Subtract-only. While
/// protection is on, the vault's record of revocations counts too, so deleting the file doesn't
/// bring a key back.
pub fn revoked_in(dir: &Path) -> Vec<String> {
    let mut ids = revoked_file_in(dir);
    if let MarkerRead::Known(Some(m)) = marker(dir) {
        for id in m.revoked {
            if !ids.contains(&id) {
                ids.push(id);
            }
        }
    }
    ids
}

fn revoked_file_in(dir: &Path) -> Vec<String> {
    fs::read(dir.join(REVOCATIONS_FILE)).ok().and_then(|b| serde_json::from_slice::<Revocations>(&b).ok()).map(|r| r.key_ids).unwrap_or_default()
}

/// Revokes an access key without an approval: it can only take access away. Recorded in
/// `revocations.json` and, while protection is on, in the vault's record too.
pub fn revoke_in(dir: &Path, key_id: &str) -> Result<()> {
    let mut r = Revocations { key_ids: revoked_file_in(dir) };
    if !r.key_ids.iter().any(|k| k == key_id) {
        r.key_ids.push(key_id.to_string());
    }
    fs::create_dir_all(dir)?;
    write_atomic(&dir.join(REVOCATIONS_FILE), &serde_json::to_vec_pretty(&r).unwrap())?;
    // Only a record that's already there: revoking a key mustn't turn protection on.
    if matches!(marker(dir), MarkerRead::Known(Some(_))) {
        update_marker(dir, |m| {
            if !m.revoked.iter().any(|k| k == key_id) {
                m.revoked.push(key_id.to_string());
            }
            let extra = m.revoked.len().saturating_sub(MAX_REVOKED_IN_RECORD);
            m.revoked.drain(..extra);
        });
    }
    Ok(())
}

/// After a signed config write: forget revocations of keys no longer in it.
pub fn prune_revocations_in(dir: &Path, live_key_ids: &[String]) {
    let r = Revocations { key_ids: revoked_file_in(dir).into_iter().filter(|k| live_key_ids.contains(k)).collect() };
    let path = dir.join(REVOCATIONS_FILE);
    if r.key_ids.is_empty() {
        let _ = fs::remove_file(path);
    } else {
        let _ = write_atomic(&path, &serde_json::to_vec_pretty(&r).unwrap());
    }
    if matches!(marker(dir), MarkerRead::Known(Some(ref m)) if !m.revoked.is_empty()) {
        update_marker(dir, |m| m.revoked.retain(|k| live_key_ids.contains(k)));
    }
}

/// Reads unsigned bookkeeping (`state.json`): values that grant nothing.
pub fn state_in(dir: &Path) -> BTreeMap<String, serde_json::Value> {
    fs::read(dir.join(STATE_FILE)).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

pub fn set_state_in(dir: &Path, key: &str, value: serde_json::Value) -> Result<()> {
    let mut s = state_in(dir);
    s.insert(key.to_string(), value);
    fs::create_dir_all(dir)?;
    write_atomic(&dir.join(STATE_FILE), &serde_json::to_vec_pretty(&s).unwrap())
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_digest_without_a_visibility_choice_is_unchanged() {
        use sha2::{Digest, Sha256};
        let old = hex::encode(Sha256::digest("egress\napi.example.com\0commands\naws".as_bytes()));
        let e = vec!["API.example.com ".to_string()];
        let c = vec!["aws".to_string()];
        assert_eq!(super::secret_digest(&e, &c, None), old);
        assert_ne!(super::secret_digest(&e, &c, Some("app")), old);
        assert_ne!(super::secret_digest(&e, &c, Some("app")), super::secret_digest(&e, &c, Some("agents")));
        assert_eq!(super::secret_digest(&[], &[], None), "");
        assert_ne!(super::secret_digest(&[], &[], Some("app")), "");
    }

    use super::*;

    #[test]
    fn basic_signatures_verify_and_edits_are_caught() {
        let dir = crate::testing::setup();
        let path = dir.join("config.json");
        // Before protection is on, documents read as they are.
        fs::write(&path, b"{}").unwrap();
        assert_eq!(read(&path).unwrap(), (Some(b"{}".to_vec()), Status::Unprotected));
        write(&path, br#"{"dev":{}}"#).unwrap();
        assert_eq!(read(&path).unwrap(), (Some(br#"{"dev":{}}"#.to_vec()), Status::Verified));
        // An outside edit: the good copy applies.
        fs::write(&path, br#"{"dev":{"egress":["evil.example"]}}"#).unwrap();
        assert_eq!(read(&path).unwrap(), (Some(br#"{"dev":{}}"#.to_vec()), Status::Restored));
        // The good copy tampered too: nothing is trusted.
        fs::write(good_path(&path), b"{}").unwrap();
        assert_eq!(read(&path).unwrap().1, Status::Untrusted);
    }

    #[test]
    fn folder_styles_change_freely_but_allowlists_are_signed() {
        let dir = crate::testing::setup();
        let path = dir.join("categories.json");
        write(&path, br#"{"dev":{"icon":"Code","egress":["api.github.com"]}}"#).unwrap();
        // Restyling (outside Keylo, even) doesn't touch what's signed.
        fs::write(&path, br#"{"dev":{"icon":"Rocket","egress":["api.github.com"]}}"#).unwrap();
        assert_eq!(read(&path).unwrap().1, Status::Verified);
        // Widening the allowlist is caught: the good allowlist applies, the new icon stays.
        fs::write(&path, br#"{"dev":{"icon":"Rocket","egress":["evil.example"]}}"#).unwrap();
        let (bytes, status) = read(&path).unwrap();
        assert_eq!(status, Status::Restored);
        let v: serde_json::Value = serde_json::from_slice(&bytes.unwrap()).unwrap();
        assert_eq!(v["dev"]["egress"], serde_json::json!(["api.github.com"]));
        assert_eq!(v["dev"]["icon"], "Rocket");
    }

    #[test]
    fn a_signature_for_one_document_doesnt_fit_another() {
        let dir = crate::testing::setup();
        let a = dir.join("config.json");
        let b = dir.join("sandboxes.json");
        write(&a, b"{}").unwrap();
        fs::write(&b, b"{}").unwrap();
        fs::copy(sig_path(&a), sig_path(&b)).unwrap();
        assert_eq!(read(&b).unwrap().1, Status::Untrusted);
    }

    #[test]
    fn a_deleted_signature_or_document_is_caught() {
        let dir = crate::testing::setup();
        let path = dir.join("config.json");
        write(&path, b"{\"a\":1}").unwrap();
        fs::remove_file(sig_path(&path)).unwrap();
        assert_eq!(read(&path).unwrap(), (Some(b"{\"a\":1}".to_vec()), Status::Restored));
        write(&path, b"{\"a\":1}").unwrap();
        fs::remove_file(&path).unwrap();
        assert_eq!(read(&path).unwrap().1, Status::Restored);
    }

    #[test]
    fn revocations_only_subtract_and_are_pruned() {
        let dir = crate::testing::setup();
        revoke_in(&dir, "k1").unwrap();
        revoke_in(&dir, "k2").unwrap();
        assert_eq!(revoked_in(&dir), vec!["k1".to_string(), "k2".to_string()]);
        prune_revocations_in(&dir, &["k2".to_string()]);
        assert_eq!(revoked_in(&dir), vec!["k2".to_string()]);
    }

    #[test]
    fn presence_certificates_verify_with_the_platform_algorithm() {
        // A Secure Enclave key signs ECDSA P-256 (ASN.1) and exposes an uncompressed point.
        use aws_lc_rs::signature::{EcdsaKeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref()).unwrap();
        let cert = [CERT_TAG, &[7u8; 40]].concat();
        let s = key.sign(&rng, &cert).unwrap();
        let public = key.public_key().as_ref();
        assert!(verify_presence(PresenceAlg::EcdsaP256Sha256, public, &cert, s.as_ref()));
        assert!(!verify_presence(PresenceAlg::EcdsaP256Sha256, public, b"other", s.as_ref()));
        // A Basic signature is never enough once Presence is required.
        assert!(Strength::Basic < Strength::Presence);
    }

    /// A presence token as `window_token` makes one, signed by `presence` (standing in for Hello).
    fn presence_window(expires: i64, approved_until: i64) -> (Vec<u8>, WindowToken) {
        presence_token(expires, approved_until, &window_message)
    }

    fn presence_token(expires: i64, approved_until: i64, message: &dyn Fn(i64) -> Vec<u8>) -> (Vec<u8>, WindowToken) {
        use aws_lc_rs::signature::{EcdsaKeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let presence = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref()).unwrap();
        let eph = Ed25519KeyPair::from_pkcs8(Ed25519KeyPair::generate_pkcs8(&rng).unwrap().as_ref()).unwrap();
        let mut cert = CERT_TAG.to_vec();
        cert.extend_from_slice(eph.public_key().as_ref());
        cert.extend_from_slice(&approved_until.to_be_bytes());
        let cert_sig = presence.sign(&rng, &cert).unwrap();
        let t = WindowToken {
            v: 1,
            strength: Strength::Presence,
            expires,
            key_id: None,
            cert: Some(B64.encode(&cert)),
            cert_sig: Some(B64.encode(cert_sig.as_ref())),
            sig: Some(B64.encode(eph.sign(&message(expires)).as_ref())),
        };
        (presence.public_key().as_ref().to_vec(), t)
    }

    #[test]
    fn a_presence_window_token_holds_only_as_signed() {
        let now = Utc::now().timestamp();
        let (public, mut t) = presence_window(now + 300, now + 120);
        assert!(presence_window_holds(PresenceAlg::EcdsaP256Sha256, &public, &t));
        // Stretching it breaks the ephemeral key's signature.
        t.expires += 3600;
        assert!(!presence_window_holds(PresenceAlg::EcdsaP256Sha256, &public, &t));
        // Another presence key didn't vouch for it.
        let (other, t) = presence_window(now + 300, now + 120);
        let (_, t2) = presence_window(now + 300, now + 120);
        assert!(!presence_window_holds(PresenceAlg::EcdsaP256Sha256, &other, &t2));
        assert!(presence_window_holds(PresenceAlg::EcdsaP256Sha256, &other, &t));
        // Signed to end later than any window may after its approval: refused.
        let (public, t) = presence_window(now + 120 + WINDOW_MAX_SECONDS + 60, now + 120);
        assert!(!presence_window_holds(PresenceAlg::EcdsaP256Sha256, &public, &t));
    }

    #[test]
    fn a_document_signature_is_never_a_window_token() {
        // The same ephemeral key signs both; the tags keep them apart.
        let now = Utc::now().timestamp();
        let (public, mut t) = presence_window(now + 300, now + 120);
        assert!(!window_message(now + 300).starts_with(DOC_TAG));
        assert!(!message("config.json", Some(1), &(now + 300).to_be_bytes()).starts_with(WINDOW_TAG));
        t.sig = Some(B64.encode([0u8; 64]));
        assert!(!presence_window_holds(PresenceAlg::EcdsaP256Sha256, &public, &t));
    }

    #[test]
    fn an_app_read_token_holds_only_for_its_subject_and_is_never_a_window_token() {
        let now = Utc::now().timestamp();
        let (public, t) = presence_window(now + 300, now + 120);
        // Signed as a window: not an app read.
        assert!(!presence_token_holds(PresenceAlg::EcdsaP256Sha256, &public, &t, &|at| app_read_message(b"run-a", at)));
        // Signed as an app read for run A: holds for A only, and never as a window.
        let (public, t) = presence_token(now + 300, now + 120, &|at| app_read_message(b"run-a", at));
        assert!(presence_token_holds(PresenceAlg::EcdsaP256Sha256, &public, &t, &|at| app_read_message(b"run-a", at)));
        assert!(!presence_token_holds(PresenceAlg::EcdsaP256Sha256, &public, &t, &|at| app_read_message(b"run-b", at)));
        assert!(!presence_window_holds(PresenceAlg::EcdsaP256Sha256, &public, &t));
        assert!(!app_read_message(b"", now).starts_with(WINDOW_TAG) && !window_message(now).starts_with(APP_READ_TAG));
        // Basic strength: reads back for its subject only.
        let _ = crate::testing::setup();
        let ends = Utc::now() + Duration::minutes(3);
        let token = app_read_token(b"run-a", ends).unwrap();
        assert_eq!(app_read_token_expires(b"run-a", &token).map(|e| e.timestamp()), Some(ends.timestamp()));
    }

    #[test]
    fn a_basic_window_token_reads_back_at_basic_strength() {
        let _ = crate::testing::setup();
        let ends = Utc::now() + Duration::minutes(3);
        let token = window_token(ends).unwrap();
        assert_eq!(window_token_expires(&token).map(|e| e.timestamp()), Some(ends.timestamp()));
        assert!(window_token_expires(b"{}").is_none());
    }

    #[test]
    fn deleting_every_signature_doesnt_turn_protection_off() {
        let dir = crate::testing::setup();
        let path = dir.join("config.json");
        write(&path, br#"{"keys":[]}"#).unwrap();
        assert!(enabled_in(&dir));
        // A program deletes every signature and good copy, then writes the settings it wants.
        for d in DOCUMENTS {
            let _ = fs::remove_file(sig_path(&dir.join(d)));
            let _ = fs::remove_file(good_path(&dir.join(d)));
        }
        fs::write(&path, br#"{"keys":["evil"]}"#).unwrap();
        assert!(enabled_in(&dir), "the vault remembers that protection is on");
        assert_eq!(read(&path).unwrap(), (None, Status::Untrusted), "the most restrictive default applies");
        // Turning protection off is a deliberate step.
        turn_off_in(&dir).unwrap();
        assert!(!enabled_in(&dir));
        assert_eq!(read(&path).unwrap().1, Status::Unprotected);
    }

    #[test]
    fn presence_stays_required_when_the_presence_key_is_deleted() {
        let dir = crate::testing::setup();
        let path = dir.join("config.json");
        write(&path, b"{}").unwrap();
        assert_eq!(read(&path).unwrap().1, Status::Verified);
        // As after an approval with Windows Hello whose key a program then deleted (that takes no
        // gesture): no presence key here, but the vault says presence was required.
        note_protected(&dir, Strength::Presence);
        assert_eq!(required_in(&dir), Strength::Presence);
        // A Basic signature (anything running as you can make one) no longer counts.
        assert_eq!(read(&path).unwrap().1, Status::Untrusted);
        let forged = sign(&dir, "config.json", br#"{"keys":["evil"]}"#);
        assert!(forged.is_err() || !verify(&dir, "config.json", br#"{"keys":["evil"]}"#, &forged.unwrap()));
    }

    #[test]
    fn an_older_signed_copy_put_back_is_caught() {
        let dir = crate::testing::setup();
        let path = dir.join("config.json");
        write(&path, br#"{"keys":["revoked-later"]}"#).unwrap();
        let old = (fs::read(&path).unwrap(), fs::read(sig_path(&path)).unwrap(), fs::read(good_path(&path)).unwrap());
        write(&path, br#"{"keys":[]}"#).unwrap();
        assert_eq!(read_sig(&path).unwrap().counter, Some(2));
        // The old document, signature and good copy, all put back.
        fs::write(&path, &old.0).unwrap();
        fs::write(sig_path(&path), &old.1).unwrap();
        fs::write(good_path(&path), &old.2).unwrap();
        let (bytes, status) = read(&path).unwrap();
        assert_eq!(status, Status::Untrusted);
        assert_eq!(bytes, None);
    }

    #[test]
    fn a_signature_from_before_counters_verifies_until_the_first_new_one() {
        let dir = crate::testing::setup();
        let path = dir.join("config.json");
        let key = basic_key_in(&dir).unwrap();
        let s = Signature { v: 1, strength: Strength::Basic, key_id: "basic".into(), signed_at: Utc::now().to_rfc3339(), cert: None, cert_sig: None, counter: None, sig: B64.encode(hmac(&key, &message("config.json", None, b"{}"))) };
        fs::write(&path, b"{}").unwrap();
        fs::write(sig_path(&path), serde_json::to_vec(&s).unwrap()).unwrap();
        assert_eq!(read(&path).unwrap().1, Status::Verified);
        write(&path, br#"{"a":1}"#).unwrap();
        assert!(!verify(&dir, "config.json", b"{}", &s), "older than the newest signature");
    }

    #[test]
    fn loosening_and_tightening_rules() {
        let v = |s: &[&str]| s.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        let none: Vec<String> = vec![];
        assert!(!rules_loosen((&none, &none, None), (&v(&["a.example"]), &none, None)), "adding an allowlist tightens");
        assert!(!rules_loosen((&v(&["a.example", "b.example"]), &none, None), (&v(&["A.example"]), &none, None)));
        assert!(rules_loosen((&v(&["a.example"]), &none, None), (&v(&["a.example", "evil.example"]), &none, None)));
        assert!(rules_loosen((&v(&["a.example"]), &none, None), (&none, &none, None)), "removing it loosens");
        assert!(rules_loosen((&none, &v(&["aws"]), None), (&none, &v(&["bash"]), None)));
        assert!(rules_loosen((&none, &none, Some("app")), (&none, &none, None)));
        assert!(!rules_loosen((&none, &none, None), (&none, &none, Some("app"))));
    }

    #[test]
    fn riding_the_window_gives_no_signing_power() {
        let _ = crate::testing::setup();
        end_session();
        assert!(can_sign());
        note_riding_window();
        // Even at Basic strength, a signed write now needs an approval made in this process.
        assert!(!can_sign());
        authorize(0, "test", false).unwrap();
        assert!(can_sign());
        end_session();
    }
}
