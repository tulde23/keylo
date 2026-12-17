//! Keylo's passphrase vault, for machines without a desktop keyring or an accessible login Keychain
//! (Linux servers, containers and WSL; a headless/SSH macOS session), and the headless vault a
//! desktop publishes for them (`headless-vault.db`).
//!
//! It's the same SQLite vault as keylo.db ([`SqliteVault`]): values and details sealed one by one
//! with AES-256-GCM, rows found by a keyed hash of their name, and an integrity record over the
//! whole set. Two things differ. The vault key is wrapped by a key derived from the passphrase
//! (Argon2id) instead of by the operating system. And the vault is kept in one self-contained file
//! (a rollback journal, not WAL), so it can be copied to a server whole. Any value fits, large files
//! included, so publishing doesn't have to leave file-backed secrets behind.
//!
//! The passphrase comes from KEYLO_PASSPHRASE or KEYLO_PASSPHRASE_FILE, or is asked for on the
//! terminal. On Linux the passphrase-derived key is then cached in the kernel keyring for
//! KEYLO_VAULT_CACHE_MINUTES (15 by default), so later commands don't ask again; elsewhere there's no
//! cross-process cache, so each command relies on KEYLO_PASSPHRASE or a prompt (a long-running app or
//! MCP server keeps the key in memory once unlocked).
//!
//! Earlier versions kept this vault as one sealed JSON file (`vault.json`, `headless-vault.json`).
//! The first unlock moves it into the SQLite file under the same vault key (so files sealed with that
//! key still open), checks every secret arrived, and removes the JSON file.

// Windows only writes headless vaults (publish, update); the store side goes unused there.
#![cfg_attr(windows, allow(dead_code))]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use chrono::{DateTime, FixedOffset, Utc};
use keylo_core::headless::{headless_vault_exists, HEADLESS_VAULT_FILE};
#[cfg(test)]
use keylo_core::headless::LEGACY_HEADLESS_VAULT_FILE;
use keylo_core::platform::{CredentialDetails, CredentialStore, RawCredential, VerificationResult};
use keylo_core::{bail, Error, Result};
use rusqlite::{Connection, OpenFlags};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::crypto::{open, seal};
use crate::sqlite_vault::{derive_kek, has_meta_table, meta_value, Kdf, OsKey, SqliteVault};
#[cfg(unix)]
use crate::unix;

// The unlocked-key cache: the kernel keyring on Linux (shared across processes, like ssh-agent);
// elsewhere there's no cross-process keyring, so the key lives only in this process.
#[cfg(target_os = "linux")]
use crate::linux::keycache;
#[cfg(not(target_os = "linux"))]
mod keycache {
    use std::time::Duration;
    use zeroize::Zeroizing;
    pub fn get(_description: &str) -> Option<Zeroizing<Vec<u8>>> {
        None
    }
    pub fn put(_description: &str, _key: &[u8], _lifetime: Duration) {}
    pub fn remove(_description: &str) {}
}

/// This machine's own passphrase vault, in Keylo's data folder.
pub const OWN_VAULT_FILE: &str = "vault.db";
#[cfg(test)]
const LEGACY_OWN_VAULT_FILE: &str = "vault.json";

/// How the vault key is protected, as recorded in the vault (an OS-protected keylo.db says "dpapi",
/// "keychain"…), so neither kind of vault can be opened as the other.
const PROTECTION: &str = "passphrase";
const KEY_AAD: &[u8] = b"keylo:vault:passphrase-key:v1";

/// Whether terminal prompts are allowed (the CLI; not the MCP server or the app).
pub static CAN_PROMPT_ON_TERMINAL: AtomicBool = AtomicBool::new(false);

type Slot = Arc<Mutex<Option<Zeroizing<Vec<u8>>>>>;

/// The vault key's protection: AES-256-GCM under the passphrase-derived key, held in memory once
/// unlocked.
struct PassphraseKey {
    kek: Slot,
    /// A vault key to start a new vault with (moving an older vault in); used once.
    carried: Slot,
}

impl OsKey for PassphraseKey {
    fn kind(&self) -> &'static str {
        PROTECTION
    }
    fn protect(&self, key: &[u8]) -> Result<Vec<u8>> {
        let kek = self.kek.lock().unwrap().clone().ok_or_else(|| Error::msg("Keylo's vault is locked."))?;
        seal(&kek, key, KEY_AAD)
    }
    fn unprotect(&self, stored: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let kek = self.kek.lock().unwrap().clone().ok_or_else(|| Error::msg("Keylo's vault is locked."))?;
        open(&kek, stored, KEY_AAD).ok_or_else(|| Error::msg("That passphrase doesn't unlock Keylo's vault."))
    }
    fn new_key(&self) -> Zeroizing<Vec<u8>> {
        self.carried.lock().unwrap().take().unwrap_or_else(crate::crypto::random_key)
    }
}

pub struct FileVault {
    /// The SQLite file.
    path: PathBuf,
    /// The JSON file an earlier version kept in its place, moved in on first unlock.
    legacy: PathBuf,
    cache_name: String,
    kek: Slot,
    carried: Slot,
    db: SqliteVault,
}

impl FileVault {
    /// The vault at `path` (a `.db` file; a `.json` path means the `.db` beside it).
    pub fn new(path: PathBuf) -> Self {
        let path = if path.extension().is_some_and(|e| e == "json") { path.with_extension("db") } else { path };
        let legacy = path.with_extension("json");
        let full = std::path::absolute(&path).unwrap_or_else(|_| path.clone());
        let digest = hex::encode(Sha256::digest(full.to_string_lossy().as_bytes()));
        let kek = Slot::default();
        let carried = Slot::default();
        let db = SqliteVault::single_file(path.clone(), Box::new(PassphraseKey { kek: kek.clone(), carried: carried.clone() }));
        // This machine's own vault keeps a marker, so losing its file is reported rather than met with a
        // new vault; a published copy (replaced on every publish) doesn't.
        let published = path.file_name().is_some_and(|n| n.to_string_lossy().starts_with("headless-vault"));
        let db = if published { db } else { db.with_marker() };
        FileVault { cache_name: format!("keylo:vault-kek:{}", &digest[..16]), path, legacy, kek, carried, db }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Whether there's a vault here (or an earlier version's, still to move in).
    pub fn exists(&self) -> bool {
        self.path.is_file() || self.legacy.is_file()
    }

    /// Whether this vault existed here (its marker says so) but its file is gone or empty now.
    pub fn is_missing(&self) -> bool {
        !self.is_published() && !self.legacy.is_file() && keylo_core::vault_marker::vault_missing(&self.path)
    }

    /// What's wrong with the vault, if anything (see [`SqliteVault::health`]).
    pub fn health(&self) -> Option<(keylo_core::vault_marker::Problem, String)> {
        if self.legacy.is_file() {
            return None;
        }
        self.db.health()
    }

    /// Starts over: forgets the key and moves the vault file aside (see [`SqliteVault::start_over`]).
    /// The next command asks for a passphrase for a new vault.
    pub fn start_over(&self) -> Result<Option<PathBuf>> {
        self.lock();
        self.db.start_over()
    }

    /// Whether this is a published headless vault rather than a vault of its own.
    pub fn is_published(&self) -> bool {
        self.path.file_name().is_some_and(|n| n.to_string_lossy().starts_with("headless-vault"))
    }

    /// The identity check for a published vault: its passphrase. Nothing in it can be read without
    /// that, so once it unlocks (asked here, cached, or from KEYLO_PASSPHRASE / KEYLO_PASSPHRASE_FILE)
    /// the person is verified. This is what lets a container or server with no system
    /// authentication (polkit, Touch ID) use a vault published to it.
    pub fn verify_by_passphrase(&self) -> (VerificationResult, Option<String>) {
        match self.ensure_unlocked() {
            Ok(()) => (VerificationResult::Verified, None),
            Err(e) if e.to_string() == "Canceled." => (VerificationResult::Canceled, None),
            Err(e) => (VerificationResult::Failed, Some(e.to_string())),
        }
    }

    /// The vault key (for sealing protected files), unlocking first if needed.
    pub fn vault_key(&self) -> Result<Zeroizing<Vec<u8>>> {
        self.ensure_unlocked()?;
        let kek = self.kek.lock().unwrap().clone().ok_or_else(|| Error::msg("Keylo's vault is locked."))?;
        let stored = meta_value(&self.read_only()?, "key")?;
        let key = open(&kek, &stored, KEY_AAD).ok_or_else(|| Error::msg(format!("Keylo's vault ({}) is damaged: its key isn't valid.", self.path.display())))?;
        if key.len() != 32 {
            bail!("Keylo's vault ({}) is damaged: its key isn't valid.", self.path.display());
        }
        Ok(key)
    }

    /// Unlocks without asking: a cached key, KEYLO_PASSPHRASE, or KEYLO_PASSPHRASE_FILE.
    pub fn try_unlock_quietly(&self) -> Result<bool> {
        if self.db.is_open() {
            return Ok(true);
        }
        if !self.exists() {
            return Ok(false);
        }
        if self.path.is_file() {
            if let Some(cached) = keycache::get(&self.cache_name).filter(|k| k.len() == 32) {
                if self.open_with(cached).is_ok() {
                    self.finish_move()?;
                    return Ok(true);
                }
            }
        }
        if let Some(p) = environment_passphrase()? {
            self.unlock(&p)?;
            return Ok(true);
        }
        Ok(false)
    }

    /// Unlocks with `passphrase`; fails when it's wrong. An earlier version's vault is moved in here.
    pub fn unlock(&self, passphrase: &str) -> Result<()> {
        if self.is_missing() {
            return Err(keylo_core::vault_marker::missing_error(&self.path));
        }
        if !self.path.is_file() {
            if self.legacy.is_file() {
                return self.move_in(passphrase);
            }
            bail!("There's no Keylo vault at {}.", self.path.display());
        }
        let conn = self.read_only()?;
        if !has_meta_table(&conn)? {
            bail!("Keylo's vault ({}) isn't readable.", self.path.display());
        }
        let kdf = Kdf::parse(&meta_value(&conn, "kdf")?, &meta_value(&conn, "kdf_salt")?)?;
        let stored = meta_value(&conn, "key")?;
        drop(conn);
        let kek = derive_kek(passphrase.as_bytes(), &kdf)?;
        if open(&kek, &stored, KEY_AAD).is_none() {
            bail!("That passphrase doesn't unlock Keylo's vault.");
        }
        self.open_with(kek)?;
        self.cache();
        // A move that was interrupted after the new file was made: finish it.
        if self.legacy.is_file() {
            self.absorb_legacy(passphrase)?;
        }
        Ok(())
    }

    /// Creates an empty vault protected by `passphrase`.
    pub fn create(&self, passphrase: &str) -> Result<()> {
        // A vault that was here and is gone isn't replaced without being asked ('keylo recover').
        if self.is_missing() {
            return Err(keylo_core::vault_marker::missing_error(&self.path));
        }
        if self.exists() {
            bail!("A Keylo vault already exists at {}.", self.path.display());
        }
        self.create_with(passphrase, None)
    }

    /// Forgets the vault key here and in the kernel keyring.
    pub fn lock(&self) {
        self.db.lock();
        *self.kek.lock().unwrap() = None;
        keycache::remove(&self.cache_name);
    }

    fn create_with(&self, passphrase: &str, carried: Option<Zeroizing<Vec<u8>>>) -> Result<()> {
        if self.path.is_file() {
            bail!("A Keylo vault already exists at {}.", self.path.display());
        }
        if let Some(dir) = self.path.parent() {
            fs::create_dir_all(dir)?;
        }
        // Made empty and private first; SQLite gives its journal the same permissions.
        {
            let mut options = fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
            options.open(&self.path)?;
        }
        let made = (|| -> Result<()> {
            let mut salt = [0u8; 16];
            rand::Rng::fill_bytes(&mut rand::rng(), &mut salt);
            let kdf = Kdf::new(salt.to_vec());
            {
                let conn = Connection::open(&self.path).map_err(|e| Error::msg(format!("Couldn't create Keylo's vault ({}): {e}", self.path.display())))?;
                conn.execute_batch(
                    "CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value BLOB NOT NULL) WITHOUT ROWID;",
                )
                .and_then(|_| conn.execute("INSERT INTO meta (key, value) VALUES ('kdf', ?1)", [kdf.spec().into_bytes()]))
                .and_then(|_| conn.execute("INSERT INTO meta (key, value) VALUES ('kdf_salt', ?1)", [kdf.salt.clone()]))
                .map_err(|e| Error::msg(format!("Couldn't create Keylo's vault ({}): {e}", self.path.display())))?;
            }
            let kek = derive_kek(passphrase.as_bytes(), &kdf)?;
            *self.carried.lock().unwrap() = carried;
            self.open_with(kek)
        })();
        if let Err(e) = made {
            self.db.lock();
            *self.kek.lock().unwrap() = None;
            let _ = fs::remove_file(&self.path);
            return Err(e);
        }
        self.cache();
        Ok(())
    }

    /// Opens the database with `kek` (the vault's own checks run here); clears it on failure.
    fn open_with(&self, kek: Zeroizing<Vec<u8>>) -> Result<()> {
        *self.kek.lock().unwrap() = Some(kek);
        match self.db.try_unlock_quietly() {
            Ok(true) => Ok(()),
            Ok(false) => {
                *self.kek.lock().unwrap() = None;
                bail!("Keylo's vault is locked.")
            }
            Err(e) => {
                *self.kek.lock().unwrap() = None;
                Err(e)
            }
        }
    }

    /// Moves an earlier version's JSON vault into a new SQLite file, keeping its vault key.
    fn move_in(&self, passphrase: &str) -> Result<()> {
        let (key, _) = read_legacy(&self.legacy, passphrase)?;
        self.create_with(passphrase, Some(key))?;
        self.absorb_legacy(passphrase)
    }

    /// Copies the JSON vault's secrets in (keeping any newer copy here), checks each arrived, then
    /// removes the JSON file.
    fn absorb_legacy(&self, passphrase: &str) -> Result<()> {
        let (_, items) = read_legacy(&self.legacy, passphrase)?;
        let creds: Vec<RawCredential> = items.iter().map(to_credential).collect();
        self.db.import(&creds)?;
        for c in &creds {
            if self.db.read(&c.target)?.is_none() {
                bail!("Couldn't move '{}' into Keylo's vault; {} was left as it is.", c.target, self.legacy.display());
            }
        }
        fs::remove_file(&self.legacy)?;
        let _ = fs::remove_file(format!("{}.lock", self.legacy.display()));
        Ok(())
    }

    /// The JSON file is moved in only with its passphrase: after a quiet unlock from the cache, a
    /// leftover one waits for the next unlock that has it.
    fn finish_move(&self) -> Result<()> {
        if self.legacy.is_file() {
            if let Some(p) = environment_passphrase()? {
                self.absorb_legacy(&p)?;
            }
        }
        Ok(())
    }

    fn ensure_unlocked(&self) -> Result<()> {
        if self.try_unlock_quietly()? {
            return Ok(());
        }
        let can_prompt = CAN_PROMPT_ON_TERMINAL.load(Ordering::Relaxed) && terminal_available();
        if self.is_missing() {
            return Err(keylo_core::vault_marker::missing_error(&self.path));
        }
        if !self.exists() {
            if let Some(p) = environment_passphrase()? {
                if let Some(weak) = keylo_core::backup::check_password(&p) {
                    bail!("KEYLO_PASSPHRASE can't protect a new vault: {weak}");
                }
                return self.create(&p);
            }
            if !can_prompt {
                bail!(
                    "Keylo has no vault yet and there's no desktop keyring. Run any keylo command in a terminal to create one \
                     (it asks for a passphrase), or set KEYLO_PASSPHRASE."
                );
            }
            eprintln!("No desktop keyring here, so Keylo keeps secrets in an encrypted vault ({}).", self.path.display());
            loop {
                let first = read_hidden("New vault passphrase: ").ok_or_else(|| Error::msg("Canceled."))?;
                if let Some(problem) = keylo_core::backup::check_password(&first) {
                    eprintln!("{problem}");
                    continue;
                }
                if read_hidden("Repeat it: ").map(|r| r.as_str() == first.as_str()) != Some(true) {
                    eprintln!("They don't match.");
                    continue;
                }
                self.create(&first)?;
                eprintln!("Vault created. Don't lose the passphrase: without it the vault can't be opened.");
                return Ok(());
            }
        }
        if !can_prompt {
            bail!(
                "Keylo's vault is locked. Run 'keylo unlock' in a terminal (it stays unlocked for a while), \
                 or set KEYLO_PASSPHRASE / KEYLO_PASSPHRASE_FILE."
            );
        }
        for attempt in 1.. {
            let p = read_hidden("Keylo vault passphrase: ").ok_or_else(|| Error::msg("Canceled."))?;
            match self.unlock(&p) {
                Ok(()) => return Ok(()),
                Err(e) if attempt < 3 && e.to_string().contains("passphrase doesn't unlock") => eprintln!("That's not it. Try again."),
                Err(e) => return Err(e),
            }
        }
        unreachable!()
    }

    fn cache(&self) {
        let minutes: u64 = std::env::var("KEYLO_VAULT_CACHE_MINUTES").ok().and_then(|m| m.parse().ok()).unwrap_or(15);
        if let Some(kek) = self.kek.lock().unwrap().as_ref() {
            keycache::put(&self.cache_name, kek, Duration::from_secs(minutes * 60));
        }
    }

    fn read_only(&self) -> Result<Connection> {
        Connection::open_with_flags(&self.path, OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX)
            .map_err(|e| Error::msg(format!("Couldn't open Keylo's vault ({}): {e}", self.path.display())))
    }
}

// Windows writes headless vaults (`keylo headless publish --to`) for a Linux box, WSL or a container
// to read; it never opens one as its own store, so it has no terminal prompt to offer.
#[cfg(unix)]
fn read_hidden(prompt: &str) -> Option<Zeroizing<String>> {
    unix::read_hidden(prompt)
}
#[cfg(not(unix))]
fn read_hidden(_prompt: &str) -> Option<Zeroizing<String>> {
    None
}
fn terminal_available() -> bool {
    #[cfg(unix)]
    return unix::terminal_available();
    #[cfg(not(unix))]
    false
}

fn environment_passphrase() -> Result<Option<Zeroizing<String>>> {
    if let Ok(p) = std::env::var("KEYLO_PASSPHRASE") {
        if !p.is_empty() {
            return Ok(Some(Zeroizing::new(p)));
        }
    }
    if let Ok(file) = std::env::var("KEYLO_PASSPHRASE_FILE") {
        if !file.is_empty() {
            let text = fs::read_to_string(&file).map_err(|e| Error::msg(format!("Couldn't read KEYLO_PASSPHRASE_FILE ({file}): {e}")))?;
            return Ok(Some(Zeroizing::new(text.trim_end_matches(['\r', '\n']).to_string())));
        }
    }
    Ok(None)
}

impl CredentialStore for FileVault {
    fn max_blob_bytes(&self) -> usize {
        self.db.max_blob_bytes()
    }
    fn max_attribute_bytes(&self) -> usize {
        self.db.max_attribute_bytes()
    }
    fn max_attributes(&self) -> usize {
        self.db.max_attributes()
    }
    fn read(&self, target: &str) -> Result<Option<RawCredential>> {
        self.ensure_unlocked()?;
        self.db.read(target)
    }
    fn enumerate(&self, prefix: &str) -> Result<Vec<RawCredential>> {
        self.ensure_unlocked()?;
        self.db.enumerate(prefix)
    }
    fn write(&self, target: &str, blob: &[u8], user_name: Option<&str>, comment: Option<&str>, attributes: &BTreeMap<String, String>) -> Result<()> {
        self.ensure_unlocked()?;
        self.db.write(target, blob, user_name, comment, attributes)
    }
    fn delete(&self, target: &str) -> Result<bool> {
        self.ensure_unlocked()?;
        self.db.delete(target)
    }
    fn enumerate_details(&self, prefix: &str) -> Result<Vec<CredentialDetails>> {
        self.ensure_unlocked()?;
        self.db.enumerate_details(prefix)
    }
    fn read_details(&self, target: &str) -> Result<Option<CredentialDetails>> {
        self.ensure_unlocked()?;
        self.db.read_details(target)
    }
    fn update_details(&self, target: &str, user_name: Option<&str>, comment: Option<&str>, attributes: &BTreeMap<String, String>) -> Result<bool> {
        self.ensure_unlocked()?;
        self.db.update_details(target, user_name, comment, attributes)
    }
}

// --- The earlier JSON vault, read only to move it in ---------------------------------------------

const LEGACY_KEY_AAD: &[u8] = b"keylo-vault:key:v1";
const LEGACY_DATA_AAD: &[u8] = b"keylo-vault:data:v1";

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Item {
    target: String,
    user_name: Option<String>,
    comment: Option<String>,
    last_written: DateTime<FixedOffset>,
    blob: String,
    #[serde(default)]
    attributes: BTreeMap<String, String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct LegacyKdf {
    iterations: u32,
    salt: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Envelope {
    kdf: LegacyKdf,
    key: String,
    data: String,
}

/// The JSON vault's key and items, opened with `passphrase` (PBKDF2-SHA256).
fn read_legacy(path: &Path, passphrase: &str) -> Result<(Zeroizing<Vec<u8>>, Vec<Item>)> {
    let unreadable = || Error::msg(format!("Keylo's vault ({}) isn't readable.", path.display()));
    let bytes = fs::read(path)?;
    let e: Envelope = serde_json::from_slice(&bytes).map_err(|_| unreadable())?;
    let mut kek = Zeroizing::new(vec![0u8; 32]);
    pbkdf2::pbkdf2_hmac::<Sha256>(passphrase.as_bytes(), &B64.decode(&e.kdf.salt).unwrap_or_default(), e.kdf.iterations, &mut kek);
    let key = open(&kek, &B64.decode(&e.key).unwrap_or_default(), LEGACY_KEY_AAD).ok_or_else(|| Error::msg("That passphrase doesn't unlock Keylo's vault."))?;
    if e.data.is_empty() {
        return Ok((key, vec![]));
    }
    let plain = open(&key, &B64.decode(&e.data).unwrap_or_default(), LEGACY_DATA_AAD)
        .ok_or_else(|| Error::msg(format!("Keylo's vault ({}) is damaged or was changed outside Keylo.", path.display())))?;
    let items = serde_json::from_slice(&plain).map_err(|_| unreadable())?;
    Ok((key, items))
}

fn to_credential(i: &Item) -> RawCredential {
    RawCredential {
        target: i.target.clone(),
        user_name: i.user_name.clone(),
        comment: i.comment.clone(),
        last_written: i.last_written.with_timezone(&Utc),
        blob: Zeroizing::new(B64.decode(&i.blob).unwrap_or_default()),
        attributes: i.attributes.clone(),
    }
}

// --- Choosing the file, and publishing ------------------------------------------------------------

/// Whether `db` (or the JSON file an earlier version kept in its place) is there.
fn present(db: &Path) -> bool {
    db.is_file() || db.with_extension("json").is_file()
}

/// Whether this machine has a passphrase vault of its own in `dir`.
pub(crate) fn own_vault_exists(dir: &Path) -> bool {
    // One that's gone but remembered still decides the store, so its loss is reported.
    present(&dir.join(OWN_VAULT_FILE)) || keylo_core::vault_marker::exists(&dir.join(OWN_VAULT_FILE))
}

/// The passphrase vault this machine's file store opens, in `dir`: its own vault, or, when there's
/// none, a published headless vault (from `keylo headless publish`, here or `--to` this folder from
/// another machine). A box that only ever received a published vault (a server, WSL, a container)
/// uses it as its store.
pub(crate) fn store_file(dir: &Path) -> PathBuf {
    let own = dir.join(OWN_VAULT_FILE);
    if !present(&own) && !keylo_core::vault_marker::exists(&own) && headless_vault_exists(dir) {
        dir.join(HEADLESS_VAULT_FILE)
    } else {
        own
    }
}

/// See [`crate::publish_headless`]. Writes `creds` into the headless vault in `dir` (a file separate
/// from this machine's own vault), creating it with `passphrase` on first use, then reconciling it to
/// exactly `creds`: each is written, and any item under `prefix` no longer in the set is removed.
pub fn publish(dir: &Path, passphrase: &str, prefix: &str, creds: &[RawCredential], new_passphrase: bool) -> Result<crate::HeadlessPublish> {
    let vault = FileVault::new(dir.join(HEADLESS_VAULT_FILE));
    if vault.exists() && !new_passphrase {
        if passphrase.is_empty() {
            bail!("The passphrase is empty. Give the headless vault's passphrase, or set a new one.");
        }
        if let Err(e) = vault.unlock(passphrase) {
            // Made by an earlier version, which took an empty passphrase.
            if vault.unlock("").is_ok() {
                vault.lock();
                bail!("This headless vault has no passphrase, so anyone with the file can read it. Publish again with a new passphrase.");
            }
            return Err(e);
        }
        let mut result = mirror(&vault, prefix, creds)?;
        result.weak = keylo_core::backup::check_password(passphrase);
        return Ok(result);
    }
    if let Some(problem) = keylo_core::backup::check_password(passphrase) {
        bail!("Choose a stronger passphrase for the headless vault. {problem}");
    }
    if !vault.exists() {
        vault.create(passphrase)?;
        return mirror(&vault, prefix, creds);
    }
    // A new passphrase: a whole new file is made beside the old one, then takes its place in one
    // step, so whoever reads it never finds half of it, and a failure leaves the old one working.
    let temp = dir.join(format!("headless-vault-new-{}.db", std::process::id()));
    let _ = fs::remove_file(&temp);
    let fresh = FileVault::new(temp.clone());
    let made = fresh.create(passphrase).and_then(|()| mirror(&fresh, prefix, creds));
    fresh.lock();
    let swapped = made.and_then(|r| {
        vault.lock();
        fs::rename(&temp, &vault.path)?;
        Ok(r)
    });
    if swapped.is_err() {
        let _ = fs::remove_file(&temp);
        return swapped;
    }
    if vault.legacy.is_file() {
        fs::remove_file(&vault.legacy)?;
    }
    swapped
}

/// Makes `vault` hold exactly `creds` (among the items under `prefix`).
fn mirror(vault: &FileVault, prefix: &str, creds: &[RawCredential]) -> Result<crate::HeadlessPublish> {
    let mut written = 0;
    for c in creds {
        vault.write(&c.target, &c.blob, c.user_name.as_deref(), c.comment.as_deref(), &c.attributes)?;
        written += 1;
    }
    // Reconcile: drop anything in the headless vault that's no longer chosen.
    let desired: std::collections::HashSet<String> = creds.iter().map(|c| c.target.to_lowercase()).collect();
    let mut removed = 0;
    for existing in vault.enumerate_details(prefix)? {
        if !desired.contains(&existing.target.to_lowercase()) && vault.delete(&existing.target)? {
            removed += 1;
        }
    }
    Ok(crate::HeadlessPublish { written, removed, weak: None })
}

/// See [`crate::headless_update`]. Writes `creds` into an existing headless vault in `dir` without
/// reconciling: nothing is removed. This is the auto-sync path: only the chosen secrets whose values
/// drifted are rewritten, leaving every other published secret untouched (unlike [`publish`], which
/// mirrors the file to exactly the set it's given). Errors if there's no headless vault yet (a manual
/// publish creates it first).
pub fn update(dir: &Path, passphrase: &str, creds: &[RawCredential]) -> Result<usize> {
    let vault = FileVault::new(dir.join(HEADLESS_VAULT_FILE));
    if !vault.exists() {
        keylo_core::bail!("There's no headless vault to update yet; publish once first.");
    }
    vault.unlock(passphrase)?;
    let mut written = 0;
    for c in creds {
        vault.write(&c.target, &c.blob, c.user_name.as_deref(), c.comment.as_deref(), &c.attributes)?;
        written += 1;
    }
    Ok(written)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("keylo-fv-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn cred(target: &str, value: &[u8]) -> RawCredential {
        RawCredential {
            target: target.into(),
            user_name: None,
            comment: None,
            last_written: Utc::now(),
            blob: Zeroizing::new(value.to_vec()),
            attributes: BTreeMap::new(),
        }
    }

    /// Every byte of the vault's files in `dir`, for checking nothing readable is left.
    fn bytes_in(dir: &Path) -> Vec<u8> {
        let mut all = Vec::new();
        for f in fs::read_dir(dir).unwrap() {
            let f = f.unwrap().path();
            if f.is_file() {
                all.extend(fs::read(f).unwrap());
            }
        }
        all
    }

    fn contains(hay: &[u8], needle: &[u8]) -> bool {
        hay.windows(needle.len()).any(|w| w == needle)
    }

    /// An earlier version's JSON vault, as it wrote one (cheap PBKDF2 for the test).
    fn legacy_vault(path: &Path, passphrase: &str, key: &[u8], items: &[(&str, &[u8], Option<&str>)]) {
        let salt = [7u8; 16];
        let mut kek = [0u8; 32];
        pbkdf2::pbkdf2_hmac::<Sha256>(passphrase.as_bytes(), &salt, 1000, &mut kek);
        let items: Vec<serde_json::Value> = items
            .iter()
            .map(|(t, v, u)| {
                serde_json::json!({
                    "target": t, "userName": u, "comment": null,
                    "lastWritten": "2025-03-01T10:00:00+00:00", "blob": B64.encode(v), "attributes": {"category": "dev"}
                })
            })
            .collect();
        let data = seal(key, &serde_json::to_vec(&items).unwrap(), LEGACY_DATA_AAD).unwrap();
        let envelope = serde_json::json!({
            "format": "keylo-vault", "version": 1,
            "kdf": {"alg": "pbkdf2-sha256", "iterations": 1000, "salt": B64.encode(salt)},
            "key": B64.encode(seal(&kek, key, LEGACY_KEY_AAD).unwrap()),
            "data": B64.encode(data),
        });
        fs::write(path, serde_json::to_vec(&envelope).unwrap()).unwrap();
    }

    #[test]
    fn create_write_reopen_with_a_large_value_in_one_sealed_file() {
        let dir = temp("reopen");
        let path = dir.join(OWN_VAULT_FILE);
        let v = FileVault::new(path.clone());
        v.create("correct horse battery").unwrap();
        let mut attrs = BTreeMap::new();
        attrs.insert("category".to_string(), "dev".to_string());
        v.write("Keylo:a", b"value-1", Some("octocat"), None, &attrs).unwrap();
        // A file far past the old 16 KB limit stays inside the vault.
        let big: Vec<u8> = (0..3 * 1024 * 1024).map(|i| (i % 251) as u8).collect();
        v.write("Keylo:certs/big.p12", &big, None, None, &BTreeMap::new()).unwrap();
        v.lock();

        let again = FileVault::new(path.clone());
        assert!(again.unlock("wrong passphrase!").is_err());
        assert!(!again.db.is_open());
        again.unlock("correct horse battery").unwrap();
        let c = again.read("keylo:A").unwrap().unwrap();
        assert_eq!(c.blob.as_slice(), b"value-1");
        assert_eq!(c.attribute("category"), Some("dev"));
        assert_eq!(again.read("Keylo:certs/big.p12").unwrap().unwrap().blob.as_slice(), big.as_slice());
        assert!(again.delete("Keylo:a").unwrap());
        assert_eq!(again.enumerate("Keylo:").unwrap().len(), 1);
        again.lock();

        // One self-contained file: no WAL beside it, and nothing readable in it.
        // (Its marker sits beside it: it says a vault was here, nothing more.)
        let names: Vec<String> = fs::read_dir(&dir).unwrap().map(|f| f.unwrap().file_name().to_string_lossy().into_owned()).filter(|n| !n.ends_with(".marker")).collect();
        assert_eq!(names, [OWN_VAULT_FILE], "{names:?}");
        let all = bytes_in(&dir);
        for needle in [&b"value-1"[..], b"octocat", b"Keylo:", b"certs/big"] {
            assert!(!contains(&all, needle), "found {:?}", String::from_utf8_lossy(needle));
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_passphrase_vault_and_an_os_vault_cannot_open_each_other() {
        let dir = temp("kinds");
        let v = FileVault::new(dir.join(OWN_VAULT_FILE));
        v.create("correct horse battery").unwrap();
        v.write("Keylo:a", b"A", None, None, &BTreeMap::new()).unwrap();
        v.lock();
        struct Plain;
        impl OsKey for Plain {
            fn kind(&self) -> &'static str {
                "test"
            }
            fn protect(&self, key: &[u8]) -> Result<Vec<u8>> {
                Ok(key.to_vec())
            }
            fn unprotect(&self, stored: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
                Ok(Zeroizing::new(stored.to_vec()))
            }
        }
        let os = SqliteVault::new(dir.join(OWN_VAULT_FILE), Box::new(Plain));
        assert!(os.read("Keylo:a").is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_earlier_json_vault_is_moved_in_with_its_key_and_removed() {
        let dir = temp("move");
        let key = crate::crypto::random_key();
        legacy_vault(&dir.join(LEGACY_OWN_VAULT_FILE), "correct horse battery", &key, &[("Keylo:db-url", b"postgres://demo", Some("admin"))]);

        let v = FileVault::new(store_file(&dir));
        assert_eq!(v.path(), dir.join(OWN_VAULT_FILE));
        assert!(v.exists());
        assert!(v.unlock("wrong passphrase!").is_err());
        assert!(dir.join(LEGACY_OWN_VAULT_FILE).is_file() && !dir.join(OWN_VAULT_FILE).is_file(), "a wrong passphrase changes nothing");

        v.unlock("correct horse battery").unwrap();
        assert!(!dir.join(LEGACY_OWN_VAULT_FILE).exists());
        // The same vault key: files sealed with it (blobs/, settings) still open.
        assert_eq!(v.vault_key().unwrap().as_slice(), key.as_slice());
        let c = v.read("Keylo:db-url").unwrap().unwrap();
        assert_eq!(c.blob.as_slice(), b"postgres://demo");
        assert_eq!(c.user_name.as_deref(), Some("admin"));
        assert_eq!(c.last_written.to_rfc3339(), "2025-03-01T10:00:00+00:00");
        v.lock();
        assert!(!contains(&bytes_in(&dir), b"postgres://demo") && !contains(&bytes_in(&dir), b"db-url"));

        let again = FileVault::new(dir.join(OWN_VAULT_FILE));
        again.unlock("correct horse battery").unwrap();
        assert_eq!(again.vault_key().unwrap().as_slice(), key.as_slice());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_interrupted_move_finishes_on_the_next_unlock() {
        let dir = temp("resume");
        let key = crate::crypto::random_key();
        let legacy = dir.join(LEGACY_HEADLESS_VAULT_FILE);
        legacy_vault(&legacy, "correct horse battery", &key, &[("Keylo:a", b"A", None), ("Keylo:b", b"B", None)]);
        // The new file was made, but the move stopped before the secrets were copied.
        let v = FileVault::new(dir.join(HEADLESS_VAULT_FILE));
        v.create_with("correct horse battery", Some(key.clone())).unwrap();
        v.lock();
        assert!(legacy.is_file());

        let again = FileVault::new(dir.join(HEADLESS_VAULT_FILE));
        again.unlock("correct horse battery").unwrap();
        assert!(!legacy.exists());
        assert_eq!(again.enumerate("Keylo:").unwrap().len(), 2);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn publish_creates_then_reconciles_to_the_chosen_set() {
        let dir = temp("pub");
        // First publish creates the file with two secrets.
        let r = publish(&dir, "correct horse battery", "Keylo:", &[cred("Keylo:a", b"A"), cred("Keylo:b", b"B")], false).unwrap();
        assert_eq!((r.written, r.removed), (2, 0));
        assert!(dir.join(HEADLESS_VAULT_FILE).exists());
        assert!(headless_vault_exists(&dir));

        // Re-publishing a smaller set reconciles: 'a' is updated, 'b' is removed.
        let r = publish(&dir, "correct horse battery", "Keylo:", &[cred("Keylo:a", b"A2")], false).unwrap();
        assert_eq!((r.written, r.removed), (1, 1));
        assert!(publish(&dir, "another passphrase!", "Keylo:", &[cred("Keylo:a", b"A3")], false).is_err());

        let v = FileVault::new(dir.join(HEADLESS_VAULT_FILE));
        v.unlock("correct horse battery").unwrap();
        assert_eq!(v.read("Keylo:a").unwrap().unwrap().blob.as_slice(), b"A2");
        assert!(v.read("Keylo:b").unwrap().is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_new_headless_vault_needs_a_real_passphrase() {
        let dir = temp("pub-weak");
        for weak in ["", "short", "aaaaaaaaaaaa", "password123"] {
            assert!(publish(&dir, weak, "Keylo:", &[cred("Keylo:a", b"A")], false).is_err(), "{weak}");
            assert!(!headless_vault_exists(&dir), "{weak}: nothing is written");
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_new_passphrase_replaces_the_file_and_the_old_one_stops_working() {
        let dir = temp("pub-new");
        let path = dir.join(HEADLESS_VAULT_FILE);
        // A file made before passphrases were checked, with none at all.
        let old = FileVault::new(path.clone());
        old.create("").unwrap();
        old.write("Keylo:gone", b"G", None, None, &BTreeMap::new()).unwrap();
        old.lock();
        let creds = [cred("Keylo:a", b"A")];
        assert!(publish(&dir, "", "Keylo:", &creds, false).is_err());
        let e = publish(&dir, "correct horse battery", "Keylo:", &creds, false).err().unwrap().to_string();
        assert!(e.contains("has no passphrase"), "{e}");

        // A weak new one changes nothing.
        let before = fs::read(&path).unwrap();
        assert!(publish(&dir, "", "Keylo:", &creds, true).is_err());
        assert_eq!(fs::read(&path).unwrap(), before);

        fs::write(dir.join(LEGACY_HEADLESS_VAULT_FILE), b"{}").unwrap();
        let r = publish(&dir, "correct horse battery", "Keylo:", &creds, true).unwrap();
        assert_eq!((r.written, r.weak), (1, None));
        let v = FileVault::new(path);
        assert!(v.unlock("").is_err());
        v.unlock("correct horse battery").unwrap();
        assert_eq!(v.read("Keylo:a").unwrap().unwrap().blob.as_slice(), b"A");
        assert!(v.read("Keylo:gone").unwrap().is_none());
        v.lock();
        // Only the vault is left: no earlier file, and nothing half made.
        let left: Vec<String> = fs::read_dir(&dir).unwrap().map(|f| f.unwrap().file_name().to_string_lossy().into_owned()).filter(|n| n.contains("new") || n.ends_with(".json")).collect();
        assert!(left.is_empty(), "{left:?}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_weak_passphrase_from_before_still_publishes_and_is_reported() {
        let dir = temp("pub-old-weak");
        let old = FileVault::new(dir.join(HEADLESS_VAULT_FILE));
        old.create("short").unwrap();
        old.lock();
        assert!(publish(&dir, "short", "Keylo:", &[cred("Keylo:a", b"A")], false).unwrap().weak.is_some());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn publishing_over_an_earlier_json_headless_vault_moves_it_first() {
        let dir = temp("pub-legacy");
        let key = crate::crypto::random_key();
        legacy_vault(&dir.join(LEGACY_HEADLESS_VAULT_FILE), "correct horse battery", &key, &[("Keylo:old", b"O", None)]);
        assert!(headless_vault_exists(&dir));
        let r = publish(&dir, "correct horse battery", "Keylo:", &[cred("Keylo:new", b"N")], false).unwrap();
        assert_eq!((r.written, r.removed), (1, 1));
        assert!(!dir.join(LEGACY_HEADLESS_VAULT_FILE).exists());
        let v = FileVault::new(dir.join(HEADLESS_VAULT_FILE));
        v.unlock("correct horse battery").unwrap();
        assert_eq!(v.read("Keylo:new").unwrap().unwrap().blob.as_slice(), b"N");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn update_rewrites_only_the_given_secrets_and_keeps_the_rest() {
        let dir = temp("upd");
        // update before any publish is an error.
        assert!(update(&dir, "pw correct horse", &[cred("Keylo:a", b"A")]).is_err());

        // Publish two, then auto-sync just 'a' — 'b' must survive (no reconcile).
        publish(&dir, "pw correct horse", "Keylo:", &[cred("Keylo:a", b"A"), cred("Keylo:b", b"B")], false).unwrap();
        let n = update(&dir, "pw correct horse", &[cred("Keylo:a", b"A2")]).unwrap();
        assert_eq!(n, 1);

        let v = FileVault::new(dir.join(HEADLESS_VAULT_FILE));
        v.unlock("pw correct horse").unwrap();
        assert_eq!(v.read("Keylo:a").unwrap().unwrap().blob.as_slice(), b"A2");
        assert_eq!(v.read("Keylo:b").unwrap().unwrap().blob.as_slice(), b"B", "a non-reconciling update must not remove other secrets");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_file_store_opens_a_published_vault_only_when_there_is_no_own_vault() {
        let dir = temp("store-file");
        assert_eq!(store_file(&dir), dir.join(OWN_VAULT_FILE));

        // A box that only received a published vault (WSL, a container) opens it as its store.
        publish(&dir, "correct horse battery", "Keylo:", &[cred("Keylo:db-url", b"postgres://demo")], false).unwrap();
        assert_eq!(store_file(&dir), dir.join(HEADLESS_VAULT_FILE));
        let v = FileVault::new(store_file(&dir));
        assert!(v.is_published());
        v.unlock("correct horse battery").unwrap();
        assert_eq!(v.read("Keylo:db-url").unwrap().unwrap().blob.as_slice(), b"postgres://demo");

        // Its own vault always wins, in either format.
        fs::write(dir.join(LEGACY_OWN_VAULT_FILE), b"{}").unwrap();
        assert_eq!(store_file(&dir), dir.join(OWN_VAULT_FILE));
        assert!(own_vault_exists(&dir));
        fs::remove_file(dir.join(LEGACY_OWN_VAULT_FILE)).unwrap();
        FileVault::new(dir.join(OWN_VAULT_FILE)).create("another passphrase!").unwrap();
        assert_eq!(store_file(&dir), dir.join(OWN_VAULT_FILE));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_lost_passphrase_vault_is_reported_not_replaced() {
        let dir = temp("lost");
        let v = FileVault::new(dir.join(OWN_VAULT_FILE));
        v.create("correct horse battery").unwrap();
        v.write("Keylo:a", b"A", None, None, &BTreeMap::new()).unwrap();
        v.lock();
        assert!(keylo_core::vault_marker::exists(&dir.join(OWN_VAULT_FILE)));
        fs::remove_file(dir.join(OWN_VAULT_FILE)).unwrap();
        // It stays the store, reported missing; no new vault, even with a passphrase at hand.
        assert!(own_vault_exists(&dir));
        assert_eq!(store_file(&dir), dir.join(OWN_VAULT_FILE));
        let again = FileVault::new(dir.join(OWN_VAULT_FILE));
        assert!(again.is_missing());
        assert_eq!(again.health().unwrap().0, keylo_core::vault_marker::Problem::Missing);
        let e = again.create("another passphrase!").unwrap_err().to_string();
        assert!(e.starts_with(keylo_core::vault_marker::MISSING), "{e}");
        assert!(again.unlock("correct horse battery").is_err());
        assert!(!dir.join(OWN_VAULT_FILE).exists());
        // Starting over clears the way for a new one.
        again.start_over().unwrap();
        assert!(!again.is_missing());
        again.create("another passphrase!").unwrap();
        // A published copy keeps no marker (it's replaced on every publish).
        let published = FileVault::new(dir.join(HEADLESS_VAULT_FILE));
        published.create("published passphrase!").unwrap();
        assert!(!keylo_core::vault_marker::exists(&dir.join(HEADLESS_VAULT_FILE)));
        let _ = fs::remove_dir_all(&dir);
    }
}
