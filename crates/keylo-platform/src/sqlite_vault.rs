//! Keylo's vault: one SQLite database (keylo.db in Keylo's data folder).
//!
//! - **Values** are sealed one by one with AES-256-GCM, bound to their row's id, and decrypted only
//!   when one is read (`read`); listing, searching and changing details never decrypt them.
//! - **Details** (name, folder, type, username, website and other non-secret fields, notes, time)
//!   are sealed too, one AES-256-GCM blob per row bound to its id, so a copied file shows nothing
//!   about what's in it. A row is found by a keyed hash of its lowercased name (meta-free: the hash
//!   key is derived from the vault key), and listing decrypts the details (never the values). Each
//!   row carries an HMAC over its id, name hash, sealed details and sealed value, so a change made
//!   outside Keylo is detected when the row is read. Schema 2 vaults (readable details) are upgraded
//!   on first open, and the file is then vacuumed (with secure_delete on) so the old text is gone.
//! - **An integrity record** (meta `state`): an HMAC over a monotonic counter, the schema, the
//!   key's protection and every row's id and HMAC. It's checked before every read, list and change
//!   and re-signed after each change, so rows deleted, added, altered or put back from an older copy
//!   are refused — and the record itself can't be removed or reset without the key.
//! - **The vault key** is random (32 bytes), protected by the OS through an [`OsKey`] (DPAPI on
//!   Windows) and, optionally, wrapped again by a key derived from a master passphrase (Argon2id) so
//!   the vault can't be opened on a copied disk, or by same-user code, without it. The value and HMAC
//!   keys are derived from the vault key with HKDF-SHA256. When a passphrase is set, the unlocked key
//!   is shared with other Keylo processes through a short-lived, OS-sealed session file.
//! - **Rotating the key** ([`SqliteVault::rotate_key`], and every passphrase set or change) makes a
//!   new random vault key and seals every row again under it in one transaction, so an old copy of
//!   the file or of its wrapped key, with the old passphrase, opens nothing written afterwards. The
//!   Windows Hello / Touch ID wrap (of the old key) is removed; other processes notice the new
//!   wrapped key and open again.
//!
//! Every change is one SQLite transaction (WAL, synchronous=FULL): durable when it returns, and
//! serialized between the app, the CLI and the MCP server by SQLite's own locking.

// On Linux the vault is used only as the keyring store (read/write); its passphrase/lock API is
// wired on Windows and macOS, so several methods are legitimately unused here.
#![cfg_attr(any(target_os = "linux", target_os = "android", target_os = "ios"), allow(dead_code))]

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::Duration;

use chrono::{DateTime, Utc};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use keylo_core::platform::{CredentialDetails, CredentialStore, RawCredential};
use keylo_core::{bail, Error, Result};
use rusqlite::{params, Connection, OpenFlags, OptionalExtension, TransactionBehavior};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::crypto::{open, random_key, seal};
use crate::RotateReport;

/// The schema this build writes. Schema 1 (Keylo 2.0, a weaker manifest) is read and upgraded; a
/// newer schema is refused rather than rewritten.
const SCHEMA: i64 = 3;
const VALUE_AAD: &str = "keylo:vault:value:v1:";
const DETAILS_AAD: &str = "keylo:vault:details:v1:";
const GUARD_AAD: &[u8] = b"keylo:vault:guard:v1";
/// AAD for the optional "unlock with Windows Hello" wrap (meta `hello`): the vault key sealed under a
/// key the Hello-protected TPM credential derives. Sits beside the passphrase, never replacing it.
const HELLO_AAD: &[u8] = b"keylo:vault:hello:v1";
/// AAD prefix for a security-key wrap (meta `security_keys`), followed by the slot's id, so a wrap
/// can't be moved to another slot.
const SECURITY_KEY_AAD: &str = "keylo:vault:security-key:v1:";
/// The most security keys one vault takes (a main key and spares).
pub(crate) const MAX_SECURITY_KEYS: usize = 5;

/// One "unlock with a security key" slot: a FIDO2 credential on a hardware key, and the vault key
/// sealed under a key derived from that credential's hmac-secret (PRF) output for `prf_input`. Stored
/// in the vault's meta (`security_keys`, the list as JSON, protected by the OS key). Nothing here is
/// secret on its own: the output needs the hardware key, its PIN and a touch.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SecurityKeySlot {
    /// Random, names the slot (and binds its wrap).
    pub id: String,
    /// What the person called the key ("Blue YubiKey").
    pub name: String,
    /// When it was added (RFC 3339).
    pub created: String,
    /// The relying party the credential was made for.
    pub rp_id: String,
    /// The credential's id on the key (base64).
    pub credential_id: String,
    /// The PRF input (base64, 32 random bytes): the key's hmac-secret salt is SHA-256("WebAuthn
    /// PRF" || 0x00 || this), as a browser would compute it.
    pub prf_input: String,
    /// The vault key sealed (AES-256-GCM) under the slot's key (base64). Empty while being made.
    #[serde(default)]
    pub wrapped: String,
}

impl SecurityKeySlot {
    pub(crate) fn credential(&self) -> Result<Vec<u8>> {
        b64(&self.credential_id)
    }

    pub(crate) fn prf_input(&self) -> Result<[u8; 32]> {
        b64(&self.prf_input)?.try_into().map_err(|_| Error::msg("A security key slot in the vault is damaged."))
    }
}

fn b64(s: &str) -> Result<Vec<u8>> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.decode(s).map_err(|_| Error::msg("A security key slot in the vault is damaged."))
}

fn to_b64(b: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(b)
}

/// Keeps the vault key safe with the operating system, so the vault opens for this user only.
pub trait OsKey: Send + Sync {
    /// How the key is protected, recorded in the vault: "dpapi", "keychain"…
    fn kind(&self) -> &'static str;
    /// Protects a new vault key; the result is stored in the vault.
    fn protect(&self, key: &[u8]) -> Result<Vec<u8>>;
    /// The vault key from what [`OsKey::protect`] returned.
    fn unprotect(&self, stored: &[u8]) -> Result<Zeroizing<Vec<u8>>>;
    /// The key a new vault starts with: random, unless the key source carries one over (moving an
    /// older vault in, so files sealed with its key still open).
    fn new_key(&self) -> Zeroizing<Vec<u8>> {
        random_key()
    }
}

struct Opened {
    conn: Connection,
    keys: Keys,
    /// The wrapped key (meta `key`) as it was when this was opened. When it differs from the file's,
    /// another process changed the key (rotated it, or re-wrapped it), so this is opened again.
    stored: Vec<u8>,
}

/// The keys derived from the vault key (HKDF-SHA256).
#[derive(Clone)]
struct Keys {
    value: Zeroizing<Vec<u8>>,
    mac: Zeroizing<Vec<u8>>,
    details: Zeroizing<Vec<u8>>,
    index: Zeroizing<Vec<u8>>,
}

pub struct SqliteVault {
    path: PathBuf,
    os_key: Box<dyn OsKey>,
    /// Opened on first use; a failure isn't remembered, so the next call tries again.
    opened: Mutex<Option<Opened>>,
    /// A self-contained file (the passphrase vault for servers, and the published headless vault):
    /// a rollback journal instead of WAL, so the one file is always complete to copy, and no shared
    /// session file (its key source isn't the OS, so there's nothing to seal one with).
    single_file: bool,
    /// Keeps a marker beside the file ([`keylo_core::vault_marker`]): once this vault has opened, a
    /// missing or empty file is reported as missing instead of being replaced by a new, empty vault.
    marker: bool,
}

fn db_err(e: rusqlite::Error) -> Error {
    Error::msg(format!("Keylo's vault: {e}"))
}

/// One row, as stored.
struct Row {
    id: String,
    target: String,
    user_name: Option<String>,
    comment: Option<String>,
    last_written: String,
    attributes: String,
    summary: Vec<u8>,
    value: Vec<u8>,
    mac: Vec<u8>,
    /// Schema 3: the sealed details. None only in a schema 2 row not yet upgraded.
    details: Option<Vec<u8>>,
}

const COLUMNS: &str = "id, target, user_name, comment, last_written, attributes, summary, value, mac, details";

fn row(r: &rusqlite::Row) -> rusqlite::Result<Row> {
    Ok(Row {
        id: r.get(0)?,
        target: r.get(1)?,
        user_name: r.get(2)?,
        comment: r.get(3)?,
        last_written: r.get(4)?,
        attributes: r.get(5)?,
        summary: r.get(6)?,
        value: r.get(7)?,
        mac: r.get(8)?,
        details: r.get(9)?,
    })
}

/// A row's details as sealed in schema 3.
#[derive(serde::Serialize, serde::Deserialize)]
struct Sealed {
    target: String,
    #[serde(default)]
    user: Option<String>,
    #[serde(default)]
    comment: Option<String>,
    when: String,
    #[serde(default)]
    attributes: BTreeMap<String, String>,
    #[serde(default)]
    summary: Vec<u8>,
}

impl SqliteVault {
    pub fn new(path: PathBuf, os_key: Box<dyn OsKey>) -> Self {
        let vault = SqliteVault { path, os_key, opened: Mutex::new(None), single_file: false, marker: true };
        // Every Keylo process that starts clears a shared session that has run out (or can't be read),
        // so an expired unlock doesn't sit on disk until the next lock.
        vault.sweep_session();
        vault
    }

    /// A vault kept in one self-contained file (see `single_file`).
    pub fn single_file(path: PathBuf, os_key: Box<dyn OsKey>) -> Self {
        SqliteVault { path, os_key, opened: Mutex::new(None), single_file: true, marker: false }
    }

    /// Keeps a vault marker for this file too (a single-file vault that's this machine's own, not a
    /// published copy).
    pub fn with_marker(mut self) -> Self {
        self.marker = true;
        self
    }

    /// The vault file.
    pub fn path(&self) -> &std::path::Path {
        &self.path
    }

    /// What's wrong with the vault, if anything, for the recovery screens: missing (its marker says
    /// it existed), damaged, changed outside Keylo, or its key gone. None when it's fine, new, or
    /// locked behind a passphrase (unlocking reports a problem then). May open the vault (no secret
    /// is read) to find out.
    pub fn health(&self) -> Option<(keylo_core::vault_marker::Problem, String)> {
        if let Some(p) = self.health_quietly() {
            return Some(p);
        }
        if !self.path.is_file() || self.is_open() || !has_meta_table_at(&self.path) {
            return None;
        }
        if self.guard_kind().is_ok_and(|g| g == "passphrase") && self.session_path().exists().then(|| self.session_key().ok().flatten()).flatten().is_none() {
            return None;
        }
        match self.try_unlock_quietly() {
            Ok(_) => None,
            Err(e) => {
                let m = e.to_string();
                keylo_core::vault_marker::classify(&m).map(|p| (p, m))
            }
        }
    }

    /// [`SqliteVault::health`] without opening the vault (no key is used): missing, or a file that
    /// isn't a vault or lost its key. On a phone, where opening needs the person, this is all there is
    /// before unlocking.
    pub fn health_quietly(&self) -> Option<(keylo_core::vault_marker::Problem, String)> {
        use keylo_core::vault_marker::{self as vm, Problem};
        if self.marker && vm::vault_missing(&self.path) {
            return Some((Problem::Missing, vm::missing_error(&self.path).to_string()));
        }
        if !self.path.is_file() {
            return None;
        }
        let damaged = |m: String| Some((vm::classify(&m).unwrap_or(Problem::Damaged), m));
        let conn = match Connection::open_with_flags(&self.path, OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX) {
            Ok(c) => c,
            Err(e) => return damaged(format!("Couldn't open Keylo's vault ({}): {e}", self.path.display())),
        };
        match has_meta_table(&conn) {
            Err(e) => return damaged(format!("Couldn't open Keylo's vault ({}): {e}", self.path.display())),
            // Never set up: a first open that didn't finish, unless the marker says it had been.
            Ok(false) if self.marker && vm::exists(&self.path) => {
                return damaged(format!("Keylo's vault ({}) is damaged: it has no key.", self.path.display()))
            }
            Ok(false) => return None,
            Ok(true) => {}
        }
        // Set up, but its key is gone (a damaged or hand-edited file): it can't open.
        let key = conn.query_row("SELECT count(*) FROM meta WHERE key = 'key'", [], |r| r.get::<_, i64>(0)).unwrap_or(0);
        if key == 0 && self.marker && vm::exists(&self.path) {
            return damaged(format!("Keylo's vault ({}) is damaged: it has no key.", self.path.display()));
        }
        None
    }

    /// Starts over: forgets the open vault and moves its file aside (`keylo.db.damaged-<time>`, with
    /// its journal), removing its marker, so the next open makes a new, empty vault. Never deletes a
    /// vault. Returns where the old file went.
    pub fn start_over(&self) -> Result<Option<PathBuf>> {
        self.lock();
        keylo_core::vault_marker::set_aside(&self.path)
    }

    /// Writes the marker after a successful open, when there's none or it isn't this vault's.
    /// Best effort: a vault that can't write it (a read-only sandbox) still works.
    fn note_marker(&self, vault_key: &[u8], fresh: bool) {
        use keylo_core::vault_marker::{self as vm, Marker};
        if !self.marker {
            return;
        }
        let Ok(mac_key) = derive(vault_key, b"keylo:vault:marker:v1") else { return };
        let sign = |m: &Marker| {
            let mut h = <Hmac<Sha256> as hmac::KeyInit>::new_from_slice(&mac_key).expect("any key length");
            h.update(&m.signed_bytes());
            // (By hand: the hex crate isn't a dependency on phones.)
            h.finalize().into_bytes().iter().map(|b| format!("{b:02x}")).collect::<String>()
        };
        let file = self.path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
        if !fresh {
            if let Some(m) = vm::read(&self.path) {
                if m.file == file && m.protection == self.os_key.kind() && constant_eq(m.mac.as_bytes(), sign(&m).as_bytes()) {
                    return;
                }
            }
        }
        let mut m = Marker::new(&file, self.os_key.kind(), Utc::now());
        m.mac = sign(&m);
        if let Err(e) = vm::write(&self.path, &m) {
            keylo_core::diag::warn("vault", format!("couldn't write the vault marker: {e}"));
        }
    }

    /// Whether the vault is open (its key unlocked) in this process.
    pub fn is_open(&self) -> bool {
        let mut g = self.opened.lock().unwrap();
        self.drop_if_stale(&mut g);
        g.is_some()
    }

    fn with<T>(&self, f: impl FnOnce(&mut Opened) -> Result<T>) -> Result<T> {
        let mut guard = self.opened.lock().unwrap();
        self.drop_if_stale(&mut guard);
        if guard.is_none() {
            *guard = Some(self.open(None)?);
        }
        f(guard.as_mut().unwrap())
    }

    /// Drops this process's open vault when the file's wrapped key has changed since it was opened
    /// (another process rotated or re-wrapped it), so the next use opens it again with the current key.
    fn drop_if_stale(&self, g: &mut Option<Opened>) {
        if let Some(o) = g.as_ref() {
            if meta_value(&o.conn, "key").map(|k| k != o.stored).unwrap_or(true) {
                *g = None;
            }
        }
    }

    /// A connection to the vault file, set up as every Keylo connection is.
    fn connect(&self) -> Result<Connection> {
        if let Some(dir) = self.path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        // CREATE only makes a missing file; an existing one that can't be opened is an error, never
        // replaced.
        let conn = Connection::open_with_flags(
            &self.path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|e| Error::msg(format!("Couldn't open Keylo's vault ({}): {e}", self.path.display())))?;
        conn.busy_timeout(Duration::from_secs(30)).map_err(db_err)?;
        conn.set_db_config(rusqlite::config::DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true).map_err(db_err)?;
        conn.pragma_update(None, "trusted_schema", "OFF").map_err(db_err)?;
        // Deleted and replaced content is zeroed, not left in free pages.
        conn.pragma_update(None, "secure_delete", "ON").map_err(db_err)?;
        conn.pragma_update(None, "journal_mode", if self.single_file { "DELETE" } else { "WAL" }).map_err(db_err)?;
        conn.pragma_update(None, "synchronous", "FULL").map_err(db_err)?;
        Ok(conn)
    }

    fn open(&self, passphrase: Option<&str>) -> Result<Opened> {
        // A vault that existed here and is gone (or empty) now is reported, never silently replaced.
        if self.marker && keylo_core::vault_marker::vault_missing(&self.path) {
            return Err(keylo_core::vault_marker::missing_error(&self.path));
        }
        let had_marker = self.marker && keylo_core::vault_marker::exists(&self.path);
        let mut fresh = false;
        let mut conn = self.connect()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(db_err)?;
        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value BLOB NOT NULL) WITHOUT ROWID;
             CREATE TABLE IF NOT EXISTS items (
                 id TEXT PRIMARY KEY,
                 target TEXT NOT NULL UNIQUE COLLATE NOCASE,
                 user_name TEXT,
                 comment TEXT,
                 last_written TEXT NOT NULL,
                 attributes TEXT NOT NULL,
                 summary BLOB NOT NULL,
                 value BLOB NOT NULL,
                 mac BLOB NOT NULL,
                 details BLOB
             );",
        )
        .map_err(db_err)?;
        let meta = |key: &str| -> Result<Option<Vec<u8>>> {
            tx.query_row("SELECT value FROM meta WHERE key = ?1", [key], |r| r.get(0)).optional().map_err(db_err)
        };

        let schema = meta("schema")?.map(|v| String::from_utf8_lossy(&v).parse::<i64>().unwrap_or(i64::MAX));
        if let Some(s) = schema {
            if s > SCHEMA {
                bail!("Keylo's vault ({}) was written by a newer Keylo. Update Keylo to open it.", self.path.display());
            }
        }

        let mut share = false;
        let vault_key = match (meta("protection")?, meta("key")?) {
            (Some(protection), Some(stored)) => {
                let protection = String::from_utf8_lossy(&protection).to_string();
                if protection != self.os_key.kind() {
                    bail!("Keylo's vault ({}) is protected by {protection}, not {}; it can't be opened here.", self.path.display(), self.os_key.kind());
                }
                let guard = meta("guard")?.map(|v| String::from_utf8_lossy(&v).to_string()).filter(|g| !g.is_empty()).unwrap_or_else(|| "none".into());
                let bad_key = || Error::msg(format!("Keylo's vault ({}) is damaged: its key isn't valid.", self.path.display()));
                match guard.as_str() {
                    "none" => {
                        let key = self.os_key.unprotect(&stored).map_err(|e| Error::msg(format!("Couldn't open Keylo's vault: {e}")))?;
                        if key.len() != 32 {
                            return Err(bad_key());
                        }
                        key
                    }
                    "passphrase" => {
                        // A shared session may already hold the unlocked key: then no passphrase is asked for.
                        if let Some(key) = self.session_key()? {
                            key
                        } else {
                            let wrapped = self.os_key.unprotect(&stored).map_err(|e| Error::msg(format!("Couldn't open Keylo's vault: {e}")))?;
                            let kdf = Kdf::parse(&meta("kdf")?.unwrap_or_default(), &meta("kdf_salt")?.unwrap_or_default())?;
                            let pass = match passphrase {
                                Some(p) => Zeroizing::new(p.as_bytes().to_vec()),
                                None => self.quiet_passphrase()?,
                            };
                            let kek = derive_kek(&pass, &kdf)?;
                            let key = open(&kek, &wrapped, GUARD_AAD).ok_or_else(|| Error::msg("That passphrase doesn't unlock Keylo's vault."))?;
                            if key.len() != 32 {
                                return Err(bad_key());
                            }
                            // Shared once the vault has verified under it (below), never before.
                            share = true;
                            key
                        }
                    }
                    other => bail!("Keylo's vault ({}) uses an unlock method this Keylo doesn't support ({other}).", self.path.display()),
                }
            }
            (None, None) => {
                // A new vault: nothing in it yet, so nothing can be lost by making its key.
                let count: i64 = tx.query_row("SELECT count(*) FROM items", [], |r| r.get(0)).map_err(db_err)?;
                if count > 0 {
                    bail!("Keylo's vault ({}) is damaged: it has secrets but no key.", self.path.display());
                }
                // It had been set up (its marker says so): its key is gone, so don't make a new one.
                if had_marker {
                    bail!("Keylo's vault ({}) is damaged: it has no key.", self.path.display());
                }
                fresh = true;
                let key = self.os_key.new_key();
                if key.len() != 32 {
                    bail!("Keylo's vault ({}) couldn't be created: its key isn't valid.", self.path.display());
                }
                tx.execute("INSERT INTO meta (key, value) VALUES ('schema', ?1)", [SCHEMA.to_string().into_bytes()]).map_err(db_err)?;
                tx.execute("INSERT INTO meta (key, value) VALUES ('protection', ?1)", [self.os_key.kind().as_bytes().to_vec()]).map_err(db_err)?;
                tx.execute("INSERT INTO meta (key, value) VALUES ('key', ?1)", [self.os_key.protect(&key)?]).map_err(db_err)?;
                tx.execute("INSERT INTO meta (key, value) VALUES ('guard', ?1)", [b"none".to_vec()]).map_err(db_err)?;
                key
            }
            _ => bail!("Keylo's vault ({}) is damaged: its key is incomplete.", self.path.display()),
        };
        let keys = derive_keys(&vault_key)?;
        let mac_key = &keys.mac;
        let rows: i64 = tx.query_row("SELECT count(*) FROM items", [], |r| r.get(0)).map_err(db_err)?;
        match meta("state")? {
            // Already on the authenticated-state scheme: it must verify.
            Some(stored) => {
                if !constant_eq(&stored, &state_mac(&tx, mac_key)?) {
                    bail!("Keylo's vault ({}) was changed outside Keylo, so it isn't trusted.", self.path.display());
                }
            }
            None => match meta("manifest")? {
                // A Keylo 2.0 vault (the weaker manifest): verify it, then upgrade to the state record.
                Some(m) => {
                    if !constant_eq(&m, &legacy_manifest(&tx, mac_key)?) {
                        bail!("Keylo's vault ({}) was changed outside Keylo, so it isn't trusted.", self.path.display());
                    }
                    tx.execute("DELETE FROM meta WHERE key = 'manifest'", []).map_err(db_err)?;
                    tx.execute("INSERT OR REPLACE INTO meta (key, value) VALUES ('schema', ?1)", [b"2".to_vec()]).map_err(db_err)?;
                    sign_state(&tx, mac_key)?;
                }
                // No integrity record at all. Only a brand-new, empty vault is allowed to make one;
                // rows without a record mean it was removed outside Keylo to hide other changes.
                None => {
                    if rows > 0 {
                        bail!("Keylo's vault ({}) has no integrity record; it may have been changed outside Keylo.", self.path.display());
                    }
                    sign_state(&tx, mac_key)?;
                }
            },
        }
        // Schema 2 (readable details): seal every row's details now, verified as they were.
        let current: i64 = String::from_utf8_lossy(&meta("schema")?.unwrap_or_default()).parse().unwrap_or(SCHEMA);
        let upgraded = current < 3;
        if upgraded {
            upgrade_to_3(&tx, &keys)?;
            tx.execute("INSERT OR REPLACE INTO meta (key, value) VALUES ('schema', ?1)", [SCHEMA.to_string().into_bytes()]).map_err(db_err)?;
            sign_state(&tx, &keys.mac)?;
        }
        tx.commit().map_err(db_err)?;
        if share {
            self.write_session_key(&vault_key)?;
        }
        if upgraded {
            // Rewrite the file so no page (free, or in the journal) still holds the old readable text.
            conn.execute_batch("VACUUM").map_err(db_err)?;
            conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(())).map_err(db_err)?;
        }
        let stored = meta_value(&conn, "key")?;
        self.note_marker(&vault_key, fresh);
        Ok(Opened { conn, keys, stored })
    }

    /// Adds `credentials` with their original times, keeping a vault item that's newer. Returns how
    /// many it wrote. One transaction: all or nothing. For moving another store's items in.
    pub fn import(&self, credentials: &[RawCredential]) -> Result<usize> {
        self.with(|o| {
            let tx = o.conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(db_err)?;
            check_state(&tx, &o.keys.mac)?;
            let mut written = 0;
            for c in credentials {
                let existing = find(&tx, &o.keys, &c.target)?;
                let newer = existing.is_none_or(|(_, d)| parse_time(&d.when).is_none_or(|t| t < c.last_written));
                if newer {
                    put(&tx, &o.keys, &c.target, &c.blob, c.user_name.as_deref(), c.comment.as_deref(), &c.attributes, c.last_written)?;
                    written += 1;
                }
            }
            sign_state(&tx, &o.keys.mac)?;
            tx.commit().map_err(db_err)?;
            Ok(written)
        })
    }

    /// The vault's unlock method: "none" (the OS key alone) or "passphrase". Readable without unlocking.
    pub fn guard_kind(&self) -> Result<String> {
        if !self.path.is_file() {
            return Ok("none".into());
        }
        let conn = Connection::open_with_flags(&self.path, OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX)
            .map_err(|e| Error::msg(format!("Couldn't open Keylo's vault ({}): {e}", self.path.display())))?;
        // A file without the meta table was never set up (its first open didn't finish): nothing guards it.
        if !has_meta_table(&conn)? {
            return Ok("none".into());
        }
        let g = conn.query_row("SELECT value FROM meta WHERE key = 'guard'", [], |r| r.get::<_, Vec<u8>>(0)).optional().map_err(db_err)?;
        Ok(g.map(|v| String::from_utf8_lossy(&v).to_string()).filter(|s| !s.is_empty()).unwrap_or_else(|| "none".into()))
    }

    /// Whether a master passphrase is set.
    pub fn has_passphrase(&self) -> Result<bool> {
        Ok(self.guard_kind()? == "passphrase")
    }

    /// Opens the vault with `passphrase`; fails if it's wrong. Caches the unlocked key for this
    /// process and, for other Keylo processes, in a short-lived OS-sealed session file.
    pub fn unlock(&self, passphrase: &str) -> Result<()> {
        let mut g = self.opened.lock().unwrap();
        self.drop_if_stale(&mut g);
        if g.is_none() {
            *g = Some(self.open(Some(passphrase))?);
        }
        Ok(())
    }

    /// Unlocks without asking (the session cache, or KEYLO_PASSPHRASE). True when the vault is open
    /// afterwards; always true when there's no passphrase.
    pub fn try_unlock_quietly(&self) -> Result<bool> {
        let mut g = self.opened.lock().unwrap();
        self.drop_if_stale(&mut g);
        if g.is_some() {
            return Ok(true);
        }
        match self.open(None) {
            Ok(o) => {
                *g = Some(o);
                Ok(true)
            }
            Err(_) if self.guard_kind()? == "passphrase" => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Forgets the unlocked key here and removes the shared session, so the vault locks everywhere.
    pub fn lock(&self) {
        *self.opened.lock().unwrap() = None;
        if !self.single_file {
            let _ = std::fs::remove_file(self.session_path());
        }
    }

    /// Sets, changes or removes the master passphrase.
    ///
    /// Setting or changing it (`new` of `Some`) replaces the vault key ([`SqliteVault::rotate_key`]):
    /// every secret is sealed again under a new random key, so an old copy of the wrapped key or of
    /// keylo.db, with the old passphrase, opens nothing written from now on. Any Windows Hello /
    /// Touch ID unlock is removed (it wrapped the old key) and has to be set up again; the report says
    /// whether there was one. When a passphrase is set, `current` must be correct if given; if it's
    /// `None`, the vault must be unlocked (in this process, or through the shared session).
    ///
    /// Removing it (`new` of `None`, back to the OS key alone) needs `current` and only re-wraps the
    /// same vault key; it removes any Hello / Touch ID unlock too.
    pub fn set_passphrase(&self, current: Option<&str>, new: Option<&str>) -> Result<()> {
        self.change_passphrase(current, new).map(|_| ())
    }

    /// [`SqliteVault::set_passphrase`], saying whether a Windows Hello / Touch ID unlock was removed.
    pub fn change_passphrase(&self, current: Option<&str>, new: Option<&str>) -> Result<RotateReport> {
        if let Some(p) = new {
            if let Some(problem) = keylo_core::backup::check_password(p) {
                bail!("{problem}");
            }
        }
        if !self.path.is_file() {
            bail!("There's no Keylo vault to protect yet.");
        }
        if let Some(new) = new {
            // Verify the current passphrase when it's given; otherwise the unlocked key is used.
            let old = match current {
                Some(cur) if self.has_passphrase()? => Some(self.unwrap_with(cur)?),
                _ => None,
            };
            let mut g = self.opened.lock().unwrap();
            let (report, vault_key) = self.rotate_locked(&mut g, old, Some(new))?;
            // Keep this unlock going for the other Keylo processes, under the new key.
            if !self.single_file {
                self.write_session_key(&vault_key)?;
            }
            return Ok(report);
        }
        // Removing: the same vault key, now protected by the OS key alone.
        let had_hello = self.has_hello()?;
        let had_keys = self.security_keys().map(|k| k.len()).unwrap_or(0);
        let vault_key = if self.has_passphrase()? {
            let cur = current.ok_or_else(|| Error::msg("A master passphrase is set; give the current one to remove it."))?;
            self.unwrap_with(cur)?
        } else {
            let conn = Connection::open_with_flags(&self.path, OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX)
                .map_err(|e| Error::msg(format!("Couldn't open Keylo's vault ({}): {e}", self.path.display())))?;
            let key = self.os_key.unprotect(&meta_value(&conn, "key")?).map_err(|e| Error::msg(format!("Couldn't open Keylo's vault: {e}")))?;
            if key.len() != 32 {
                bail!("Keylo's vault is damaged: its key isn't valid.");
            }
            key
        };
        let new_stored = self.os_key.protect(&vault_key)?;
        let mut conn = Connection::open_with_flags(&self.path, OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX)
            .map_err(|e| Error::msg(format!("Couldn't open Keylo's vault ({}): {e}", self.path.display())))?;
        conn.busy_timeout(Duration::from_secs(30)).map_err(db_err)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(db_err)?;
        tx.execute("INSERT OR REPLACE INTO meta (key, value) VALUES ('key', ?1)", [new_stored]).map_err(db_err)?;
        tx.execute("INSERT OR REPLACE INTO meta (key, value) VALUES ('guard', ?1)", [b"none".to_vec()]).map_err(db_err)?;
        // The Hello and security-key wraps sit on top of the passphrase; removing the passphrase
        // removes them too.
        tx.execute("DELETE FROM meta WHERE key IN ('kdf', 'kdf_salt', 'hello', 'hello_tpm', 'security_keys')", []).map_err(db_err)?;
        tx.commit().map_err(db_err)?;
        // The passphrase is gone, so the shared session goes too; other processes open with the OS key.
        let _ = std::fs::remove_file(self.session_path());
        Ok(RotateReport { hello_removed: had_hello, security_keys_removed: had_keys })
    }

    /// The vault key from the wrapped key in the file and the passphrase `passphrase` (which must be
    /// right).
    fn unwrap_with(&self, passphrase: &str) -> Result<Zeroizing<Vec<u8>>> {
        let conn = Connection::open_with_flags(&self.path, OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX)
            .map_err(|e| Error::msg(format!("Couldn't open Keylo's vault ({}): {e}", self.path.display())))?;
        let stored = meta_value(&conn, "key")?;
        if stored.is_empty() {
            bail!("Keylo's vault is damaged: its key is missing.");
        }
        let wrapped = self.os_key.unprotect(&stored).map_err(|e| Error::msg(format!("Couldn't open Keylo's vault: {e}")))?;
        let kdf = Kdf::parse(&meta_value(&conn, "kdf")?, &meta_value(&conn, "kdf_salt")?)?;
        let kek = derive_kek(passphrase.as_bytes(), &kdf)?;
        let key = open(&kek, &wrapped, GUARD_AAD).ok_or_else(|| Error::msg("The current passphrase is wrong."))?;
        if key.len() != 32 {
            bail!("Keylo's vault is damaged: its key isn't valid.");
        }
        Ok(key)
    }

    /// Replaces the vault key with a new random one, and seals everything again under it.
    ///
    /// The vault must be unlocked (in this process, through the shared session, or by the OS key
    /// alone when there's no passphrase). In one transaction, every row's value and details are
    /// sealed again, its name hash and HMAC recomputed, the new key protected by the OS key and,
    /// with `new_passphrase`, wrapped by it (`None` leaves the vault on the OS key alone), any
    /// Windows Hello / Touch ID wrap removed (it wrapped the old key), and the integrity record signed
    /// with the new keys. Then the file is vacuumed (secure_delete is on) so the old ciphertext
    /// doesn't linger, and the shared session is removed, so other Keylo processes have to unlock
    /// again. This process stays unlocked under the new key; lock it to lock it.
    ///
    /// An old copy of keylo.db still opens with the old passphrase, but holds nothing written after
    /// this; and nothing from it (its wrapped key, its rows, its integrity record) is accepted by the
    /// rotated vault.
    // The platform wrappers reach this through `set_passphrase` today (see lib.rs `rotate_vault_key`).
    #[allow(dead_code)]
    pub fn rotate_key(&self, new_passphrase: Option<&str>) -> Result<RotateReport> {
        if let Some(p) = new_passphrase {
            if let Some(problem) = keylo_core::backup::check_password(p) {
                bail!("{problem}");
            }
        }
        if !self.path.is_file() {
            bail!("There's no Keylo vault yet.");
        }
        let mut g = self.opened.lock().unwrap();
        let (report, _) = self.rotate_locked(&mut g, None, new_passphrase)?;
        Ok(report)
    }

    /// [`SqliteVault::rotate_key`] with the open-vault lock held. `old` is the current vault key when
    /// the caller has verified it; otherwise the unlocked one is used. Returns the new vault key too.
    fn rotate_locked(&self, g: &mut Option<Opened>, old: Option<Zeroizing<Vec<u8>>>, new_passphrase: Option<&str>) -> Result<(RotateReport, Zeroizing<Vec<u8>>)> {
        self.drop_if_stale(g);
        let old = match old {
            Some(key) => derive_keys(&key)?,
            None => match g.as_ref() {
                Some(o) => o.keys.clone(),
                None => self.open(None).map_err(|e| Error::msg(format!("Unlock the vault first: {e}")))?.keys,
            },
        };
        let new_key = random_key();
        let new_keys = derive_keys(&new_key)?;
        let kdf = new_passphrase.map(|_| {
            let mut salt = [0u8; 16];
            rand::Rng::fill_bytes(&mut rand::rng(), &mut salt);
            Kdf::new(salt.to_vec())
        });
        let new_stored = match (&kdf, new_passphrase) {
            (Some(kdf), Some(p)) => {
                let kek = derive_kek(p.as_bytes(), kdf)?;
                self.os_key.protect(&seal(&kek, &new_key, GUARD_AAD)?)?
            }
            _ => self.os_key.protect(&new_key)?,
        };

        let mut conn = self.connect()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(db_err)?;
        // The vault must be as Keylo left it (this also proves `old` is its key): a tampered vault
        // isn't blessed by sealing it again under a new key.
        check_state(&tx, &old.mac)?;
        let rows: Vec<Row> = {
            let mut stmt = tx.prepare(&format!("SELECT {COLUMNS} FROM items")).map_err(db_err)?;
            let rows = stmt.query_map([], row).map_err(db_err)?.collect::<rusqlite::Result<Vec<_>>>().map_err(db_err)?;
            rows
        };
        for (n, r) in rows.iter().enumerate() {
            #[cfg(test)]
            tests::maybe_fail_rotation(n)?;
            let _ = n;
            let d = unseal(&old, r)?;
            let aad = format!("{VALUE_AAD}{}", r.id);
            let blob = open(&old.value, &r.value, aad.as_bytes())
                .ok_or_else(|| Error::msg(format!("Keylo's vault: '{}' couldn't be decrypted.", d.target)))?;
            // The row keeps its id; its value, details, name hash and HMAC are all new.
            let value = seal(&new_keys.value, &blob, aad.as_bytes())?;
            store_row(&tx, &new_keys, &r.id, &d, &value)?;
        }
        let hello_removed = !meta_value(&tx, "hello")?.is_empty();
        // A list that can't be read still goes; count it as one key so the caller says so.
        let security_keys_removed = match meta_value(&tx, "security_keys")? {
            v if v.is_empty() => 0,
            _ => self.read_slots(&tx).map(|s| s.len()).unwrap_or(1),
        };
        tx.execute("INSERT OR REPLACE INTO meta (key, value) VALUES ('key', ?1)", [new_stored.clone()]).map_err(db_err)?;
        match &kdf {
            None => {
                tx.execute("INSERT OR REPLACE INTO meta (key, value) VALUES ('guard', ?1)", [b"none".to_vec()]).map_err(db_err)?;
                tx.execute("DELETE FROM meta WHERE key IN ('kdf', 'kdf_salt')", []).map_err(db_err)?;
            }
            Some(kdf) => {
                tx.execute("INSERT OR REPLACE INTO meta (key, value) VALUES ('guard', ?1)", [b"passphrase".to_vec()]).map_err(db_err)?;
                tx.execute("INSERT OR REPLACE INTO meta (key, value) VALUES ('kdf', ?1)", [kdf.spec().into_bytes()]).map_err(db_err)?;
                tx.execute("INSERT OR REPLACE INTO meta (key, value) VALUES ('kdf_salt', ?1)", [kdf.salt.clone()]).map_err(db_err)?;
            }
        }
        // The Hello / Touch ID and security-key wraps sealed the old key: they can't open the new
        // one, so they go.
        tx.execute("DELETE FROM meta WHERE key IN ('hello', 'hello_tpm', 'security_keys')", []).map_err(db_err)?;
        // Signed with the new MAC key; the counter carries on from where it was (never reset), so the
        // rotated vault is never older than a copy taken before it.
        sign_state(&tx, &new_keys.mac)?;
        tx.commit().map_err(db_err)?;

        // Other processes' sessions hold the old key: remove it so they unlock again.
        if !self.single_file {
            let _ = std::fs::remove_file(self.session_path());
        }
        // Rewrite the file so no free page (or the WAL) still holds the old ciphertext. Already
        // committed, so a failure here (another process busy) doesn't undo the rotation; secure_delete
        // has zeroed the replaced rows anyway.
        let _ = conn.execute_batch("VACUUM");
        let _ = conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()));
        *g = Some(Opened { conn, keys: new_keys, stored: new_stored });
        Ok((RotateReport { hello_removed, security_keys_removed }, new_key))
    }

    /// Whether an "unlock with Windows Hello" wrap is stored for this vault.
    #[cfg_attr(not(windows), allow(dead_code))] // macOS Touch ID will reuse this (Phase 2).
    pub fn has_hello(&self) -> Result<bool> {
        if !self.path.is_file() {
            return Ok(false);
        }
        let conn = Connection::open_with_flags(&self.path, OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX)
            .map_err(|e| Error::msg(format!("Couldn't open Keylo's vault ({}): {e}", self.path.display())))?;
        Ok(!meta_value(&conn, "hello")?.is_empty())
    }

    /// The unlocked vault key right now, from the shared session or by opening with `passphrase`.
    #[cfg_attr(not(windows), allow(dead_code))]
    pub(crate) fn vault_key_now(&self, passphrase: Option<&str>) -> Result<Zeroizing<Vec<u8>>> {
        if let Some(k) = self.session_key()? {
            return Ok(k);
        }
        // No live session: open with the passphrase, which caches the session, then read it back.
        self.open(passphrase)?;
        self.session_key()?
            .ok_or_else(|| Error::msg("Unlock the vault first (enter your master passphrase)."))
    }

    /// Turns "unlock with Windows Hello" on or off. The caller derives `hello_kek` from the Hello
    /// gesture. Enabling stores the vault key sealed under that key (and the OS key) beside the
    /// passphrase, so Hello becomes a second way in and the passphrase stays the recovery factor.
    /// Requires a master passphrase, so a lost Hello key never loses the vault.
    #[cfg_attr(not(windows), allow(dead_code))]
    pub fn set_hello(&self, enable: bool, passphrase: Option<&str>, hello_kek: Option<&[u8; 32]>) -> Result<()> {
        self.set_hello_with(enable, passphrase, hello_kek, None)
    }

    /// The TPM-sealed secret mixed into the Windows Hello key (meta `hello_tpm`), if this vault's
    /// Hello wrap uses one; None for a wrap from the signature alone (or no wrap).
    #[cfg_attr(not(windows), allow(dead_code))]
    pub fn hello_tpm(&self) -> Result<Option<Vec<u8>>> {
        if !self.path.is_file() {
            return Ok(None);
        }
        let conn = Connection::open_with_flags(&self.path, OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX)
            .map_err(|e| Error::msg(format!("Couldn't open Keylo's vault ({}): {e}", self.path.display())))?;
        let v = meta_value(&conn, "hello_tpm")?;
        Ok(if v.is_empty() { None } else { Some(v) })
    }

    /// [`set_hello`] that also stores the TPM-sealed secret `hello_kek` was derived with, in the same
    /// transaction, so the wrap and its secret never get out of step.
    #[cfg_attr(not(windows), allow(dead_code))]
    pub fn set_hello_with(&self, enable: bool, passphrase: Option<&str>, hello_kek: Option<&[u8; 32]>, tpm_sealed: Option<&[u8]>) -> Result<()> {
        if !self.path.is_file() {
            bail!("There's no Keylo vault yet.");
        }
        let mut conn = Connection::open_with_flags(&self.path, OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX)
            .map_err(|e| Error::msg(format!("Couldn't open Keylo's vault ({}): {e}", self.path.display())))?;
        conn.busy_timeout(Duration::from_secs(30)).map_err(db_err)?;
        if enable {
            if meta_value(&conn, "guard")?.as_slice() != b"passphrase" {
                bail!("Set a master passphrase first. Windows Hello unlock sits on top of it, so you can still open the vault with the passphrase if the Hello key is ever lost (a reset PIN, a cleared TPM, a new PC).");
            }
            let kek = hello_kek.ok_or_else(|| Error::msg("No Windows Hello key was provided."))?;
            let vault_key = self.vault_key_now(passphrase)?;
            if vault_key.len() != 32 {
                bail!("Keylo's vault is damaged: its key isn't valid.");
            }
            let stored = self.os_key.protect(&seal(&kek[..], &vault_key, HELLO_AAD)?)?;
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(db_err)?;
            tx.execute("INSERT OR REPLACE INTO meta (key, value) VALUES ('hello', ?1)", [stored]).map_err(db_err)?;
            match tpm_sealed {
                Some(t) => tx.execute("INSERT OR REPLACE INTO meta (key, value) VALUES ('hello_tpm', ?1)", [t.to_vec()]).map_err(db_err)?,
                None => tx.execute("DELETE FROM meta WHERE key = 'hello_tpm'", []).map_err(db_err)?,
            };
            tx.commit().map_err(db_err)?;
        } else {
            conn.execute("DELETE FROM meta WHERE key IN ('hello', 'hello_tpm')", []).map_err(db_err)?;
        }
        Ok(())
    }

    /// Unlocks with a Windows Hello-derived key (the gesture happened in the caller). Caches the
    /// session so the CLI and MCP server follow, exactly as a passphrase unlock does.
    #[cfg_attr(not(windows), allow(dead_code))]
    pub fn unlock_hello(&self, hello_kek: &[u8; 32]) -> Result<()> {
        let conn = Connection::open_with_flags(&self.path, OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX)
            .map_err(|e| Error::msg(format!("Couldn't open Keylo's vault ({}): {e}", self.path.display())))?;
        let stored = meta_value(&conn, "hello")?;
        if stored.is_empty() {
            bail!("Windows Hello unlock isn't set up for this vault.");
        }
        let wrapped = self.os_key.unprotect(&stored).map_err(|e| Error::msg(format!("Couldn't open Keylo's vault: {e}")))?;
        let vault_key = open(&hello_kek[..], &wrapped, HELLO_AAD)
            .ok_or_else(|| Error::msg("Windows Hello didn't unlock the vault. The Hello key may have changed (a reset PIN or cleared TPM); use your master passphrase."))?;
        if vault_key.len() != 32 {
            bail!("Keylo's vault is damaged: its key isn't valid.");
        }
        drop(conn);
        self.open_with_key(&vault_key)
    }

    /// Shares an unwrapped vault key with the other Keylo processes and opens the vault with it here.
    fn open_with_key(&self, vault_key: &[u8]) -> Result<()> {
        self.write_session_key(vault_key)?;
        let mut g = self.opened.lock().unwrap();
        self.drop_if_stale(&mut g);
        if g.is_none() {
            *g = Some(self.open(None)?);
        }
        Ok(())
    }

    // ---- unlock with a security key ----
    //
    // Like the Windows Hello wrap: another copy of the vault key, beside the passphrase, sealed under
    // a key a hardware security key derives (its FIDO2 hmac-secret). One slot per key, so a spare
    // can be added. They need a master passphrase, which stays the way back in when a key is lost,
    // and they go whenever the vault key is replaced or the passphrase removed.

    /// The security keys that can unlock this vault. Readable while it's locked (the unlock screen
    /// needs the credentials to ask for).
    pub(crate) fn security_keys(&self) -> Result<Vec<SecurityKeySlot>> {
        if !self.path.is_file() {
            return Ok(Vec::new());
        }
        let conn = Connection::open_with_flags(&self.path, OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX)
            .map_err(|e| Error::msg(format!("Couldn't open Keylo's vault ({}): {e}", self.path.display())))?;
        if !has_meta_table(&conn)? {
            return Ok(Vec::new());
        }
        self.read_slots(&conn)
    }

    fn read_slots(&self, conn: &Connection) -> Result<Vec<SecurityKeySlot>> {
        let stored = meta_value(conn, "security_keys")?;
        if stored.is_empty() {
            return Ok(Vec::new());
        }
        let plain = self.os_key.unprotect(&stored).map_err(|e| Error::msg(format!("Couldn't read the vault's security keys: {e}")))?;
        serde_json::from_slice(&plain).map_err(|_| Error::msg("The vault's list of security keys is damaged."))
    }

    fn write_slots(&self, conn: &Connection, slots: &[SecurityKeySlot]) -> Result<()> {
        if slots.is_empty() {
            conn.execute("DELETE FROM meta WHERE key = 'security_keys'", []).map_err(db_err)?;
        } else {
            let json = serde_json::to_vec(slots).map_err(|e| Error::msg(e.to_string()))?;
            conn.execute("INSERT OR REPLACE INTO meta (key, value) VALUES ('security_keys', ?1)", [self.os_key.protect(&json)?]).map_err(db_err)?;
        }
        Ok(())
    }

    /// Adds a security-key slot: `slot` (its `wrapped` is filled in here) with the vault key sealed
    /// under `kek`, the key the caller derived from the security key's output. Needs a master
    /// passphrase, and the vault unlocked (a live session) or `passphrase`. Refuses a credential that's
    /// already a slot, and more than [`MAX_SECURITY_KEYS`].
    pub(crate) fn add_security_key(&self, passphrase: Option<&str>, mut slot: SecurityKeySlot, kek: &[u8; 32]) -> Result<()> {
        if !self.path.is_file() {
            bail!("There's no Keylo vault yet.");
        }
        let mut conn = Connection::open_with_flags(&self.path, OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX)
            .map_err(|e| Error::msg(format!("Couldn't open Keylo's vault ({}): {e}", self.path.display())))?;
        conn.busy_timeout(Duration::from_secs(30)).map_err(db_err)?;
        if meta_value(&conn, "guard")?.as_slice() != b"passphrase" {
            bail!("Set a master passphrase first. A security key sits on top of it, so you can still open the vault with the passphrase if the key is ever lost.");
        }
        let vault_key = self.vault_key_now(passphrase)?;
        if vault_key.len() != 32 {
            bail!("Keylo's vault is damaged: its key isn't valid.");
        }
        let aad = format!("{SECURITY_KEY_AAD}{}", slot.id);
        slot.wrapped = to_b64(&seal(&kek[..], &vault_key, aad.as_bytes())?);
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(db_err)?;
        let mut slots = self.read_slots(&tx)?;
        if slots.len() >= MAX_SECURITY_KEYS {
            bail!("This vault already has {MAX_SECURITY_KEYS} security keys. Remove one first.");
        }
        if slots.iter().any(|s| s.credential_id == slot.credential_id || s.id == slot.id) {
            bail!("That security key is already set up for this vault.");
        }
        slots.push(slot);
        self.write_slots(&tx, &slots)?;
        tx.commit().map_err(db_err)?;
        Ok(())
    }

    /// Removes the security key `id`. False when there was no such key.
    pub(crate) fn remove_security_key(&self, id: &str) -> Result<bool> {
        if !self.path.is_file() {
            return Ok(false);
        }
        let mut conn = Connection::open_with_flags(&self.path, OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX)
            .map_err(|e| Error::msg(format!("Couldn't open Keylo's vault ({}): {e}", self.path.display())))?;
        conn.busy_timeout(Duration::from_secs(30)).map_err(db_err)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(db_err)?;
        let mut slots = self.read_slots(&tx)?;
        let before = slots.len();
        slots.retain(|s| s.id != id);
        if slots.len() == before {
            return Ok(false);
        }
        self.write_slots(&tx, &slots)?;
        tx.commit().map_err(db_err)?;
        Ok(true)
    }

    /// Unlocks with the security key in slot `id`, given `kek` (derived from that key's output, the
    /// touch having happened in the caller). Caches the session so the CLI and MCP server follow,
    /// exactly as a passphrase unlock does.
    pub(crate) fn unlock_security_key(&self, id: &str, kek: &[u8; 32]) -> Result<()> {
        let slot = self.security_keys()?.into_iter().find(|s| s.id == id).ok_or_else(|| Error::msg("That security key isn't set up for this vault."))?;
        let aad = format!("{SECURITY_KEY_AAD}{}", slot.id);
        let vault_key = open(&kek[..], &b64(&slot.wrapped)?, aad.as_bytes())
            .ok_or_else(|| Error::msg("The security key didn't unlock the vault. It may have been reset; use your master passphrase."))?;
        if vault_key.len() != 32 {
            bail!("Keylo's vault is damaged: its key isn't valid.");
        }
        self.open_with_key(&vault_key)
    }

    fn session_path(&self) -> PathBuf {
        self.path.with_file_name("keylo-session.bin")
    }

    /// The unlocked vault key from the shared session file, if it's there and unexpired. A file that's
    /// expired, unreadable, in another format, or that claims a session longer than any Keylo writes
    /// is deleted.
    fn session_key(&self) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let path = self.session_path();
        let Ok(sealed) = std::fs::read(&path) else { return Ok(None) };
        let now = chrono::Utc::now().timestamp_millis();
        match self.os_key.unprotect(&sealed).ok().and_then(|plain| session_from(&plain, now)) {
            Some(key) => Ok(Some(key)),
            None => {
                let _ = std::fs::remove_file(&path);
                Ok(None)
            }
        }
    }

    /// Deletes the shared session file if it has run out (or can't be read). The app runs this on a
    /// timer too, so an expired unlock is gone within a minute even when nothing else reads it.
    pub fn sweep_session(&self) {
        if !self.single_file && self.session_path().exists() {
            let _ = self.session_key();
        }
    }

    /// Shares the unlocked vault key with other Keylo processes: OS-sealed, with an expiry and the time
    /// it was made (both inside the sealed, authenticated blob). At most an hour.
    fn write_session_key(&self, vault_key: &[u8]) -> Result<()> {
        let minutes: i64 = std::env::var("KEYLO_VAULT_CACHE_MINUTES").ok().and_then(|m| m.parse().ok()).unwrap_or(15).clamp(1, SESSION_MAX_MINUTES);
        let now = chrono::Utc::now().timestamp_millis();
        let expires = now + minutes * 60_000;
        let mut plain = Zeroizing::new(SESSION_MAGIC.to_vec());
        plain.extend_from_slice(&expires.to_le_bytes());
        plain.extend_from_slice(&now.to_le_bytes());
        plain.extend_from_slice(vault_key);
        let sealed = self.os_key.protect(&plain)?;
        let path = self.session_path();
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        use std::io::Write;
        options.open(&path)?.write_all(&sealed)?;
        Ok(())
    }

    /// A passphrase from the environment, for headless use; otherwise the vault stays locked.
    fn quiet_passphrase(&self) -> Result<Zeroizing<Vec<u8>>> {
        if let Ok(p) = std::env::var("KEYLO_PASSPHRASE") {
            if !p.is_empty() {
                return Ok(Zeroizing::new(p.into_bytes()));
            }
        }
        if let Ok(file) = std::env::var("KEYLO_PASSPHRASE_FILE") {
            if !file.is_empty() {
                let text = std::fs::read_to_string(&file).map_err(|e| Error::msg(format!("Couldn't read KEYLO_PASSPHRASE_FILE ({file}): {e}")))?;
                return Ok(Zeroizing::new(text.trim_end_matches(['\r', '\n']).as_bytes().to_vec()));
            }
        }
        bail!("Keylo's vault is locked. Unlock it in the Keylo app, or set KEYLO_PASSPHRASE.");
    }
}

/// A 32-byte key derived from the vault key with HKDF-SHA256 for `info`.
fn derive(vault_key: &[u8], info: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let mut k = Zeroizing::new(vec![0u8; 32]);
    Hkdf::<Sha256>::new(None, vault_key).expand(info, &mut k).map_err(|_| Error::msg("HKDF failed."))?;
    Ok(k)
}

/// The value, details, MAC and index keys, derived from the vault key with HKDF-SHA256.
fn derive_keys(vault_key: &[u8]) -> Result<Keys> {
    let derive = |info: &[u8]| derive(vault_key, info);
    Ok(Keys {
        value: derive(b"keylo:vault:value-key:v1")?,
        mac: derive(b"keylo:vault:mac-key:v1")?,
        details: derive(b"keylo:vault:details-key:v1")?,
        index: derive(b"keylo:vault:index-key:v1")?,
    })
}

/// The shared session's format: this tag, the expiry and the time it was made (ms since 1970, LE), the key.
const SESSION_MAGIC: &[u8; 4] = b"KSS2";
/// The longest a shared session lasts, whatever `KEYLO_VAULT_CACHE_MINUTES` says.
const SESSION_MAX_MINUTES: i64 = 60;

/// The vault key from a session file's unsealed contents, if it's live at `now` (ms). A session made in
/// the future, or one that would outlast the longest Keylo writes, is refused. (The first format, 40
/// bytes without the tag, is no longer read: it just means unlocking once more after an update.)
fn session_from(plain: &[u8], now: i64) -> Option<Zeroizing<Vec<u8>>> {
    if plain.len() != 4 + 8 + 8 + 32 || &plain[..4] != SESSION_MAGIC {
        return None;
    }
    let expires = i64::from_le_bytes(plain[4..12].try_into().ok()?);
    let made = i64::from_le_bytes(plain[12..20].try_into().ok()?);
    let live = made <= now + 60_000 && now < expires && expires - made <= SESSION_MAX_MINUTES * 60_000;
    live.then(|| Zeroizing::new(plain[20..].to_vec()))
}

fn parse_time(s: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(s).ok().map(|t| t.with_timezone(&Utc))
}

fn clean(attributes: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    attributes.iter().filter(|(_, v)| !v.is_empty()).map(|(k, v)| (k.clone(), v.clone())).collect()
}

/// The HMAC over a row's details and its sealed value (length-prefixed, so fields can't run together).
fn mac_of(mac_key: &[u8], id: &str, target: &str, user: Option<&str>, comment: Option<&str>, when: &str, attributes: &str, summary: &[u8], value: &[u8]) -> Vec<u8> {
    let mut m = <Hmac<Sha256> as hmac::KeyInit>::new_from_slice(mac_key).expect("HMAC takes any key length");
    let mut field = |b: &[u8]| {
        m.update(&(b.len() as u64).to_le_bytes());
        m.update(b);
    };
    field(b"keylo:vault:row:v1");
    field(id.as_bytes());
    field(target.as_bytes());
    field(user.map(str::as_bytes).unwrap_or(b"\0none"));
    field(comment.map(str::as_bytes).unwrap_or(b"\0none"));
    field(when.as_bytes());
    field(attributes.as_bytes());
    field(summary);
    field(&Sha256::digest(value));
    m.finalize().into_bytes().to_vec()
}

/// Checks a schema 2 row (readable details), before it's upgraded.
fn verify_v2(mac_key: &[u8], r: &Row) -> Result<()> {
    let expected = mac_of(mac_key, &r.id, &r.target, r.user_name.as_deref(), r.comment.as_deref(), &r.last_written, &r.attributes, &r.summary, &r.value);
    if !constant_eq(&expected, &r.mac) {
        bail!("Keylo's vault: '{}' was changed outside Keylo, so it isn't trusted.", r.target);
    }
    Ok(())
}

/// The HMAC over a schema 3 row: its id, name hash, sealed details and sealed value.
fn mac_v3(mac_key: &[u8], id: &str, index: &str, details: &[u8], value: &[u8]) -> Vec<u8> {
    let mut m = <Hmac<Sha256> as hmac::KeyInit>::new_from_slice(mac_key).expect("HMAC takes any key length");
    let mut field = |b: &[u8]| {
        m.update(&(b.len() as u64).to_le_bytes());
        m.update(b);
    };
    field(b"keylo:vault:row:v3");
    field(id.as_bytes());
    field(index.as_bytes());
    field(details);
    field(&Sha256::digest(value));
    m.finalize().into_bytes().to_vec()
}

/// Where a name is filed: a keyed hash of it, lowercased as SQLite's NOCASE does (ASCII only), so a
/// lookup is case-insensitive as before and the file never shows the name.
fn index_of(index_key: &[u8], target: &str) -> String {
    let mut m = <Hmac<Sha256> as hmac::KeyInit>::new_from_slice(index_key).expect("HMAC takes any key length");
    m.update(b"keylo:vault:name:v1\0");
    m.update(target.to_ascii_lowercase().as_bytes());
    let mut out = String::from("h");
    for b in m.finalize().into_bytes() {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// A schema 3 row's details: its HMAC checked, its details opened, and its name matching its hash.
fn unseal(keys: &Keys, r: &Row) -> Result<Sealed> {
    let bad = || Error::msg("Keylo's vault: a secret was changed outside Keylo, so it isn't trusted.");
    let Some(details) = &r.details else { return Err(bad()) };
    if !constant_eq(&mac_v3(&keys.mac, &r.id, &r.target, details, &r.value), &r.mac) {
        return Err(bad());
    }
    let plain = open(&keys.details, details, format!("{DETAILS_AAD}{}", r.id).as_bytes()).ok_or_else(bad)?;
    let sealed: Sealed = serde_json::from_slice(&plain).map_err(|_| bad())?;
    if index_of(&keys.index, &sealed.target) != r.target {
        return Err(bad());
    }
    Ok(sealed)
}

/// Seals `d` into the row `id` (keeping `value`, already sealed to that id), replacing any row with
/// the same name.
fn store_row(conn: &Connection, keys: &Keys, id: &str, d: &Sealed, value: &[u8]) -> Result<()> {
    let index = index_of(&keys.index, &d.target);
    let plain = Zeroizing::new(serde_json::to_vec(d).map_err(|e| Error::msg(e.to_string()))?);
    let details = seal(&keys.details, &plain, format!("{DETAILS_AAD}{id}").as_bytes())?;
    let mac = mac_v3(&keys.mac, id, &index, &details, value);
    conn.execute("DELETE FROM items WHERE target = ?1 OR id = ?2", params![index, id]).map_err(db_err)?;
    conn.execute(
        &format!("INSERT INTO items ({COLUMNS}) VALUES (?1, ?2, NULL, NULL, '', '', x'', ?3, ?4, ?5)"),
        params![id, index, value, mac, details],
    )
    .map_err(db_err)?;
    Ok(())
}

/// The row named `target` (case-insensitively), checked and opened.
fn find(conn: &Connection, keys: &Keys, target: &str) -> Result<Option<(Row, Sealed)>> {
    let r = conn
        .query_row(&format!("SELECT {COLUMNS} FROM items WHERE target = ?1"), [index_of(&keys.index, target)], row)
        .optional()
        .map_err(db_err)?;
    match r {
        None => Ok(None),
        Some(r) => {
            let d = unseal(keys, &r)?;
            Ok(Some((r, d)))
        }
    }
}

/// Every row, checked and opened, whose name starts with `prefix` (ASCII case-insensitively, as the
/// old LIKE did), in name order.
fn all_under(conn: &Connection, keys: &Keys, prefix: &str) -> Result<Vec<(Row, Sealed)>> {
    let mut stmt = conn.prepare(&format!("SELECT {COLUMNS} FROM items")).map_err(db_err)?;
    let rows = stmt.query_map([], row).map_err(db_err)?;
    let mut out = Vec::new();
    for r in rows {
        let r = r.map_err(db_err)?;
        let d = unseal(keys, &r)?;
        let t = d.target.as_bytes();
        if t.len() >= prefix.len() && t[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes()) {
            out.push((r, d));
        }
    }
    out.sort_by_key(|(_, d)| d.target.to_ascii_lowercase());
    Ok(out)
}

/// Schema 2 to 3: seals each row's readable details, after checking its schema 2 HMAC. The row keeps
/// its id, so its sealed value (bound to the id) stays as it is.
fn upgrade_to_3(conn: &Connection, keys: &Keys) -> Result<()> {
    let has_details: bool = conn
        .query_row("SELECT count(*) FROM pragma_table_info('items') WHERE name = 'details'", [], |r| r.get::<_, i64>(0))
        .map_err(db_err)?
        > 0;
    if !has_details {
        conn.execute("ALTER TABLE items ADD COLUMN details BLOB", []).map_err(db_err)?;
    }
    let old: Vec<Row> = {
        let mut stmt = conn.prepare(&format!("SELECT {COLUMNS} FROM items WHERE details IS NULL")).map_err(db_err)?;
        let rows = stmt.query_map([], row).map_err(db_err)?.collect::<rusqlite::Result<Vec<_>>>().map_err(db_err)?;
        rows
    };
    for r in old {
        verify_v2(&keys.mac, &r)?;
        let d = Sealed {
            target: r.target.clone(),
            user: r.user_name.clone(),
            comment: r.comment.clone(),
            when: r.last_written.clone(),
            attributes: serde_json::from_str(&r.attributes).map_err(|_| Error::msg(format!("Keylo's vault: '{}' has unreadable details.", r.target)))?,
            summary: r.summary.clone(),
        };
        store_row(conn, keys, &r.id, &d, &r.value)?;
    }
    Ok(())
}

fn constant_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Whether the file at `path` opens as SQLite and has the meta table.
fn has_meta_table_at(path: &std::path::Path) -> bool {
    Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX)
        .ok()
        .is_some_and(|c| matches!(has_meta_table(&c), Ok(true)))
}

pub(crate) fn has_meta_table(conn: &Connection) -> Result<bool> {
    conn.query_row("SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = 'meta'", [], |r| r.get::<_, i64>(0))
        .map(|n| n > 0)
        .map_err(db_err)
}

/// Whether the vault at `path` has been set up: it holds a wrapped key. A missing file, or one left
/// empty by a first open that didn't finish (the key couldn't be made, say), hasn't.
pub(crate) fn is_set_up(path: &std::path::Path) -> bool {
    if !path.is_file() {
        return false;
    }
    let Ok(conn) = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX) else {
        return false;
    };
    matches!(has_meta_table(&conn), Ok(true))
        && conn.query_row("SELECT count(*) FROM meta WHERE key = 'key'", [], |r| r.get::<_, i64>(0)).map(|n| n > 0).unwrap_or(false)
}

/// Whether a new OS master key may be made (macOS Keychain, Linux keyring): not while a vault that
/// was sealed under the old one is still there, since a new key would never open it. Then the key
/// is reported missing, and only starting a new vault (which moves the old file aside) makes one.
#[cfg_attr(not(any(target_os = "macos", target_os = "linux")), allow(dead_code))]
pub(crate) fn may_make_master_key(db: &std::path::Path, what: &str) -> Result<()> {
    if is_set_up(db) {
        return Err(keylo_core::vault_marker::key_missing_error(db, what));
    }
    Ok(())
}

pub(crate) fn meta_value(conn: &Connection, key: &str) -> Result<Vec<u8>> {
    Ok(conn
        .query_row("SELECT value FROM meta WHERE key = ?1", [key], |r| r.get::<_, Vec<u8>>(0))
        .optional()
        .map_err(db_err)?
        .unwrap_or_default())
}

/// The integrity record: an HMAC over a monotonic counter, the schema, the key's protection and
/// every row's id and HMAC (in id order). The counter lets a spliced-in older row be told from the
/// current one; binding schema and protection stops them being downgraded unnoticed.
fn state_mac(conn: &Connection, mac_key: &[u8]) -> Result<Vec<u8>> {
    let mut m = <Hmac<Sha256> as hmac::KeyInit>::new_from_slice(mac_key).expect("HMAC takes any key length");
    let mut field = |b: &[u8]| {
        m.update(&(b.len() as u64).to_le_bytes());
        m.update(b);
    };
    field(b"keylo:vault:state:v2");
    field(&meta_value(conn, "seq")?);
    field(&meta_value(conn, "schema")?);
    field(&meta_value(conn, "protection")?);
    let mut stmt = conn.prepare("SELECT id, mac FROM items ORDER BY id").map_err(db_err)?;
    let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?))).map_err(db_err)?;
    for r in rows {
        let (id, mac) = r.map_err(db_err)?;
        field(id.as_bytes());
        field(&mac);
    }
    Ok(m.finalize().into_bytes().to_vec())
}

/// Bumps the counter and writes a fresh integrity record. Run at the end of every change.
fn sign_state(conn: &Connection, mac_key: &[u8]) -> Result<()> {
    let seq: i64 = String::from_utf8_lossy(&meta_value(conn, "seq")?).parse().unwrap_or(0) + 1;
    conn.execute("INSERT OR REPLACE INTO meta (key, value) VALUES ('seq', ?1)", [seq.to_string().into_bytes()]).map_err(db_err)?;
    let state = state_mac(conn, mac_key)?;
    conn.execute("INSERT OR REPLACE INTO meta (key, value) VALUES ('state', ?1)", [state]).map_err(db_err)?;
    Ok(())
}

/// Refuses the vault unless its integrity record matches the current contents. Run before every
/// read and at the start of every change, so tampering is caught everywhere, not only when listing,
/// and a later change can't bless it.
fn check_state(conn: &Connection, mac_key: &[u8]) -> Result<()> {
    let stored: Option<Vec<u8>> = conn.query_row("SELECT value FROM meta WHERE key = 'state'", [], |r| r.get(0)).optional().map_err(db_err)?;
    let expected = state_mac(conn, mac_key)?;
    if !stored.is_some_and(|s| constant_eq(&s, &expected)) {
        bail!("Keylo's vault: it was changed outside Keylo (secrets added, removed, altered or restored), so it isn't trusted.");
    }
    Ok(())
}

/// Keylo 2.0's record, kept only to verify a 2.0 vault before upgrading it.
fn legacy_manifest(conn: &Connection, mac_key: &[u8]) -> Result<Vec<u8>> {
    let mut m = <Hmac<Sha256> as hmac::KeyInit>::new_from_slice(mac_key).expect("HMAC takes any key length");
    m.update(b"keylo:vault:manifest:v1");
    let mut stmt = conn.prepare("SELECT id, mac FROM items ORDER BY id").map_err(db_err)?;
    let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?))).map_err(db_err)?;
    for r in rows {
        let (id, mac) = r.map_err(db_err)?;
        m.update(&(id.len() as u64).to_le_bytes());
        m.update(id.as_bytes());
        m.update(&mac);
    }
    Ok(m.finalize().into_bytes().to_vec())
}

/// Replaces (or adds) the item named `target` (case-insensitively) with a new row.
#[allow(clippy::too_many_arguments)]
fn put(
    conn: &Connection,
    keys: &Keys,
    target: &str,
    blob: &[u8],
    user: Option<&str>,
    comment: Option<&str>,
    attributes: &BTreeMap<String, String>,
    when: DateTime<Utc>,
) -> Result<()> {
    let id = uuid_v4();
    let d = Sealed {
        target: target.to_string(),
        user: user.map(str::to_string),
        comment: comment.map(str::to_string),
        when: when.to_rfc3339_opts(chrono::SecondsFormat::Micros, true),
        attributes: clean(attributes),
        summary: keylo_core::store::summarize(blob),
    };
    let value = seal(&keys.value, blob, format!("{VALUE_AAD}{id}").as_bytes())?;
    store_row(conn, keys, &id, &d, &value)
}

fn uuid_v4() -> String {
    let mut b = [0u8; 16];
    rand::Rng::fill_bytes(&mut rand::rng(), &mut b);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn details_of(d: &Sealed) -> CredentialDetails {
    CredentialDetails {
        target: d.target.clone(),
        user_name: d.user.clone(),
        comment: d.comment.clone(),
        last_written: parse_time(&d.when).unwrap_or_default(),
        attributes: d.attributes.clone(),
        summary: d.summary.clone(),
    }
}

fn raw_of(keys: &Keys, r: &Row, d: &Sealed) -> Result<RawCredential> {
    let blob = open(&keys.value, &r.value, format!("{VALUE_AAD}{}", r.id).as_bytes())
        .ok_or_else(|| Error::msg(format!("Keylo's vault: '{}' couldn't be decrypted.", d.target)))?;
    Ok(RawCredential {
        target: d.target.clone(),
        user_name: d.user.clone(),
        comment: d.comment.clone(),
        last_written: parse_time(&d.when).unwrap_or_default(),
        blob,
        attributes: d.attributes.clone(),
    })
}

impl CredentialStore for SqliteVault {
    fn max_blob_bytes(&self) -> usize {
        64 * 1024
    }
    fn max_attribute_bytes(&self) -> usize {
        1024
    }
    fn max_attributes(&self) -> usize {
        64
    }

    fn read(&self, target: &str) -> Result<Option<RawCredential>> {
        self.with(|o| {
            check_state(&o.conn, &o.keys.mac)?;
            match find(&o.conn, &o.keys, target)? {
                None => Ok(None),
                Some((r, d)) => raw_of(&o.keys, &r, &d).map(Some),
            }
        })
    }

    fn enumerate(&self, prefix: &str) -> Result<Vec<RawCredential>> {
        self.with(|o| {
            check_state(&o.conn, &o.keys.mac)?;
            all_under(&o.conn, &o.keys, prefix)?.iter().map(|(r, d)| raw_of(&o.keys, r, d)).collect()
        })
    }

    fn write(&self, target: &str, blob: &[u8], user_name: Option<&str>, comment: Option<&str>, attributes: &BTreeMap<String, String>) -> Result<()> {
        self.with(|o| {
            let tx = o.conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(db_err)?;
            check_state(&tx, &o.keys.mac)?;
            put(&tx, &o.keys, target, blob, user_name, comment, attributes, Utc::now())?;
            sign_state(&tx, &o.keys.mac)?;
            tx.commit().map_err(db_err)
        })
    }

    fn delete(&self, target: &str) -> Result<bool> {
        self.with(|o| {
            let tx = o.conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(db_err)?;
            check_state(&tx, &o.keys.mac)?;
            let n = tx.execute("DELETE FROM items WHERE target = ?1", [index_of(&o.keys.index, target)]).map_err(db_err)?;
            sign_state(&tx, &o.keys.mac)?;
            tx.commit().map_err(db_err)?;
            Ok(n > 0)
        })
    }

    fn enumerate_details(&self, prefix: &str) -> Result<Vec<CredentialDetails>> {
        self.with(|o| {
            check_state(&o.conn, &o.keys.mac)?;
            Ok(all_under(&o.conn, &o.keys, prefix)?.iter().map(|(_, d)| details_of(d)).collect())
        })
    }

    fn read_details(&self, target: &str) -> Result<Option<CredentialDetails>> {
        self.with(|o| {
            check_state(&o.conn, &o.keys.mac)?;
            Ok(find(&o.conn, &o.keys, target)?.map(|(_, d)| details_of(&d)))
        })
    }

    fn update_details(&self, target: &str, user_name: Option<&str>, comment: Option<&str>, attributes: &BTreeMap<String, String>) -> Result<bool> {
        self.with(|o| {
            let tx = o.conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(db_err)?;
            check_state(&tx, &o.keys.mac)?;
            let Some((r, mut d)) = find(&tx, &o.keys, target)? else { return Ok(false) };
            // The sealed value stays as it is (it's bound to the row's id, which doesn't change).
            d.user = user_name.map(str::to_string);
            d.comment = comment.map(str::to_string);
            d.attributes = clean(attributes);
            d.when = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Micros, true);
            store_row(&tx, &o.keys, &r.id, &d, &r.value)?;
            sign_state(&tx, &o.keys.mac)?;
            tx.commit().map_err(db_err)?;
            Ok(true)
        })
    }
}

/// Argon2id parameters for wrapping the vault key with a passphrase. Stored as the text
/// "argon2id,<m>,<t>,<p>" in meta `kdf`, with the salt in meta `kdf_salt`.
pub(crate) struct Kdf {
    m: u32,
    t: u32,
    p: u32,
    pub(crate) salt: Vec<u8>,
}

impl Kdf {
    /// OWASP's Argon2id baseline (19 MiB, 2 passes).
    pub(crate) fn new(salt: Vec<u8>) -> Self {
        Kdf { m: 19_456, t: 2, p: 1, salt }
    }

    pub(crate) fn spec(&self) -> String {
        format!("argon2id,{},{},{}", self.m, self.t, self.p)
    }

    pub(crate) fn parse(spec: &[u8], salt: &[u8]) -> Result<Self> {
        let spec = String::from_utf8_lossy(spec);
        let parts: Vec<&str> = spec.split(',').collect();
        let bad = || Error::msg("Keylo's vault uses a key derivation this Keylo doesn't support.");
        if parts.first() != Some(&"argon2id") || parts.len() != 4 || salt.is_empty() {
            return Err(bad());
        }
        Ok(Kdf {
            m: parts[1].parse().map_err(|_| bad())?,
            t: parts[2].parse().map_err(|_| bad())?,
            p: parts[3].parse().map_err(|_| bad())?,
            salt: salt.to_vec(),
        })
    }
}

pub(crate) fn derive_kek(passphrase: &[u8], kdf: &Kdf) -> Result<Zeroizing<Vec<u8>>> {
    use argon2::{Algorithm, Argon2, Params, Version};
    let params = Params::new(kdf.m, kdf.t, kdf.p, Some(32)).map_err(|e| Error::msg(format!("Argon2 parameters: {e}")))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = Zeroizing::new(vec![0u8; 32]);
    argon.hash_password_into(passphrase, &kdf.salt, &mut out).map_err(|e| Error::msg(format!("Argon2: {e}")))?;
    Ok(out)
}

/// Moves every secret named `prefix`… from `legacy` into `vault`: imports them in one transaction
/// (keeping a newer vault copy), reads each back, and only then deletes the original — so nothing is
/// lost if it's interrupted. For moving an earlier store (Credential Manager, the Keychain) in.
#[cfg_attr(windows, allow(dead_code))]
pub(crate) fn absorb(vault: &SqliteVault, legacy: &dyn CredentialStore, prefix: &str) -> std::result::Result<(), String> {
    let old = legacy
        .enumerate(prefix)
        .map_err(|e| format!("Couldn't read your old secrets to move them into Keylo's vault: {e}"))?;
    if old.is_empty() {
        return Ok(());
    }
    vault.import(&old).map_err(|e| format!("Couldn't move your secrets into Keylo's vault: {e}"))?;
    for c in &old {
        let copied = matches!(vault.read(&c.target), Ok(Some(v)) if v.last_written > c.last_written || same(&v, c));
        if copied {
            let _ = legacy.delete(&c.target);
        }
    }
    Ok(())
}

#[cfg_attr(windows, allow(dead_code))]
fn same(a: &RawCredential, b: &RawCredential) -> bool {
    let attrs = |c: &RawCredential| {
        c.attributes.iter().filter(|(_, v)| !v.is_empty()).map(|(k, v)| (k.clone(), v.clone())).collect::<BTreeMap<_, _>>()
    };
    a.blob.as_slice() == b.blob.as_slice() && a.user_name == b.user_name && a.comment == b.comment && attrs(a) == attrs(b)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    thread_local! {
        /// Makes a rotation on this thread fail when it reaches this row (tests only).
        static FAIL_ROTATION_AT: Cell<Option<usize>> = const { Cell::new(None) };
    }

    pub(super) fn maybe_fail_rotation(n: usize) -> Result<()> {
        if FAIL_ROTATION_AT.with(|f| f.get()) == Some(n) {
            bail!("simulated failure part-way through rotating the key");
        }
        Ok(())
    }

    /// Stands in for DPAPI: XORs with a fixed pad (tests only).
    struct TestKey;
    impl OsKey for TestKey {
        fn kind(&self) -> &'static str {
            "test"
        }
        fn protect(&self, key: &[u8]) -> Result<Vec<u8>> {
            Ok(key.iter().map(|b| b ^ 0x5a).collect())
        }
        fn unprotect(&self, stored: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
            Ok(Zeroizing::new(stored.iter().map(|b| b ^ 0x5a).collect()))
        }
    }

    fn temp(name: &str) -> (PathBuf, SqliteVault) {
        let dir = std::env::temp_dir().join(format!("keylo-sqlvault-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("keylo.db");
        (dir, SqliteVault::new(path, Box::new(TestKey)))
    }

    fn attrs(category: &str) -> BTreeMap<String, String> {
        BTreeMap::from([("KeyloCategory".to_string(), category.to_string()), ("Empty".to_string(), String::new())])
    }

    fn inline(value: &[u8]) -> Vec<u8> {
        let mut b = vec![0x01];
        b.extend_from_slice(value);
        b
    }

    #[test]
    fn values_and_details_are_sealed() {
        let (dir, v) = temp("basic");
        v.write("Keylo:github", &inline(b"ghp_secretvalue"), Some("octocat"), Some("a note"), &attrs("dev")).unwrap();
        let d = v.read_details("keylo:GITHUB").unwrap().unwrap();
        assert_eq!(d.user_name.as_deref(), Some("octocat"));
        assert_eq!(d.attribute("KeyloCategory"), Some("dev"));
        assert_eq!(d.attribute("Empty"), None);
        assert_eq!(d.summary, keylo_core::store::summarize(&inline(b"ghp_secretvalue")));
        assert_eq!(v.read("Keylo:github").unwrap().unwrap().blob.as_slice(), inline(b"ghp_secretvalue").as_slice());
        drop(v);
        // Neither the value nor any detail (name, username, note) appears in the files.
        let text = file_text(&dir);
        for plain in ["ghp_secretvalue", "Keylo:github", "octocat", "a note", "KeyloCategory"] {
            assert!(!text.contains(plain), "{plain} is readable in the vault file");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reopened_by_another_process_and_details_change_without_the_value() {
        let (dir, v) = temp("reopen");
        v.write("Keylo:a", &inline(b"one"), None, None, &attrs("x")).unwrap();
        assert!(v.update_details("Keylo:a", Some("me"), Some("n"), &attrs("y")).unwrap());
        let again = SqliteVault::new(dir.join("keylo.db"), Box::new(TestKey));
        let a = again.read("Keylo:a").unwrap().unwrap();
        assert_eq!(a.blob.as_slice(), inline(b"one").as_slice());
        assert_eq!(a.attribute("KeyloCategory"), Some("y"));
        assert_eq!(a.user_name.as_deref(), Some("me"));
        assert!(!again.update_details("Keylo:missing", None, None, &BTreeMap::new()).unwrap());
        assert_eq!(again.enumerate_details("Keylo:").unwrap().len(), 1);
        assert!(again.delete("keylo:A").unwrap());
        assert!(again.enumerate_details("Keylo:").unwrap().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn prefixes_are_literal() {
        let (dir, v) = temp("prefix");
        v.write("Test_1:a", &inline(b"x"), None, None, &BTreeMap::new()).unwrap();
        v.write("TestX1:b", &inline(b"y"), None, None, &BTreeMap::new()).unwrap();
        let found: Vec<String> = v.enumerate_details("Test_1:").unwrap().into_iter().map(|d| d.target).collect();
        assert_eq!(found, vec!["Test_1:a".to_string()]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tampering_outside_keylo_is_detected() {
        let (dir, v) = temp("tamper");
        let db = dir.join("keylo.db");
        v.write("Keylo:a", &inline(b"one"), None, None, &attrs("x")).unwrap();
        v.write("Keylo:b", &inline(b"two"), None, None, &attrs("x")).unwrap();
        drop(v);
        let (a, b) = (index_in(&db, "Keylo:a"), index_in(&db, "Keylo:b"));
        let raw = Connection::open(&db).unwrap();
        let get = |col: &str, at: &str| -> Vec<u8> { raw.query_row(&format!("SELECT {col} FROM items WHERE target = ?1"), [at], |r| r.get(0)).unwrap() };
        // Changed details: b's sealed details put on a.
        let a_details = get("details", &a);
        raw.execute("UPDATE items SET details = ?1 WHERE target = ?2", params![get("details", &b), a]).unwrap();
        let v = SqliteVault::new(db.clone(), Box::new(TestKey));
        assert!(v.read_details("Keylo:a").is_err());
        assert!(v.read("Keylo:a").is_err());
        // Swapping one row's sealed value onto another.
        raw.execute("UPDATE items SET details = ?1 WHERE target = ?2", params![a_details, a]).unwrap();
        raw.execute("UPDATE items SET value = ?1 WHERE target = ?2", params![get("value", &b), a]).unwrap();
        assert!(v.read("Keylo:a").is_err());
        // A deleted row.
        raw.execute("DELETE FROM items WHERE target = ?1", [&a]).unwrap();
        assert!(v.enumerate_details("Keylo:").is_err());
        drop(raw);
        drop(v);
        let _ = std::fs::remove_dir_all(&dir);
    }

    // --- the three attacks from the security review: each must now be refused ---

    fn derived_key_of(path: &std::path::Path, info: &[u8]) -> Vec<u8> {
        let c = Connection::open(path).unwrap();
        let blob: Vec<u8> = c.query_row("SELECT value FROM meta WHERE key = 'key'", [], |r| r.get(0)).unwrap();
        let vk = TestKey.unprotect(&blob).unwrap();
        let mut k = vec![0u8; 32];
        Hkdf::<Sha256>::new(None, &vk).expand(info, &mut k).unwrap();
        k
    }

    fn mac_key_of(path: &std::path::Path) -> Vec<u8> {
        derived_key_of(path, b"keylo:vault:mac-key:v1")
    }

    /// Where `target` is filed in the vault at `path` (its name hash).
    fn index_in(path: &std::path::Path, target: &str) -> String {
        index_of(&derived_key_of(path, b"keylo:vault:index-key:v1"), target)
    }

    /// Every file in `dir`, as text (lossy), to look for anything readable.
    fn file_text(dir: &std::path::Path) -> String {
        let mut all = Vec::new();
        for f in std::fs::read_dir(dir).unwrap() {
            all.extend(std::fs::read(f.unwrap().path()).unwrap());
        }
        String::from_utf8_lossy(&all).to_string()
    }

    #[test]
    fn removing_the_integrity_record_to_hide_a_deletion_is_refused() {
        // Attack: delete the `state` meta row so Keylo would regenerate it over the tampered rows.
        let (dir, v) = temp("reset");
        let db = dir.join("keylo.db");
        v.write("Keylo:a", &inline(b"one"), None, None, &attrs("x")).unwrap();
        v.write("Keylo:b", &inline(b"two"), None, None, &attrs("x")).unwrap();
        drop(v);
        {
            let c = Connection::open(&db).unwrap();
            c.execute("DELETE FROM meta WHERE key = 'state'", []).unwrap();
            c.execute("DELETE FROM items WHERE target = ?1", [index_in(&db, "Keylo:a")]).unwrap();
        }
        let v = SqliteVault::new(db, Box::new(TestKey));
        assert!(v.read("Keylo:b").is_err());
        assert!(v.enumerate_details("Keylo:").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rolling_one_secret_back_is_detected_on_read_and_cannot_be_healed() {
        // Attack: while Keylo has the vault open, splice an older, validly-signed copy of a rotated
        // secret back in. The read path (not only listing) must catch it, and a later write must not
        // bless it.
        let (dir, v) = temp("rollback");
        let db = dir.join("keylo.db");
        v.write("Keylo:a", &inline(b"v1"), None, None, &attrs("x")).unwrap();
        let a = index_in(&db, "Keylo:a");
        let old: (String, Vec<u8>, Vec<u8>, Vec<u8>) = {
            let c = Connection::open(&db).unwrap();
            c.query_row("SELECT id, value, mac, details FROM items WHERE target = ?1", [&a], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
                .unwrap()
        };
        v.write("Keylo:a", &inline(b"v2"), None, None, &attrs("x")).unwrap(); // rotate
        assert_eq!(v.read("Keylo:a").unwrap().unwrap().blob.as_slice(), inline(b"v2").as_slice());
        {
            let c = Connection::open(&db).unwrap();
            c.busy_timeout(Duration::from_secs(5)).unwrap();
            c.execute("DELETE FROM items WHERE target = ?1", [&a]).unwrap();
            c.execute(
                &format!("INSERT INTO items ({COLUMNS}) VALUES (?1, ?2, NULL, NULL, '', '', x'', ?3, ?4, ?5)"),
                params![old.0, a, old.1, old.2, old.3],
            )
            .unwrap();
        }
        // The same open vault now reads the tampered file: the old value is refused, not returned.
        assert!(v.read("Keylo:a").is_err());
        // And a later, unrelated write can't re-sign (heal) the tampered state.
        assert!(v.write("Keylo:c", &inline(b"x"), None, None, &BTreeMap::new()).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    const PASS: &str = "correct horse battery staple";

    #[test]
    fn a_passphrase_wraps_the_vault_and_is_required_to_open() {
        let (dir, v) = temp("pass");
        let db = dir.join("keylo.db");
        v.write("Keylo:a", &inline(b"secret"), None, None, &attrs("x")).unwrap();
        assert!(!v.has_passphrase().unwrap());
        v.set_passphrase(None, Some(PASS)).unwrap();
        assert!(v.has_passphrase().unwrap());
        assert_eq!(v.read("Keylo:a").unwrap().unwrap().blob.as_slice(), inline(b"secret").as_slice());
        // A fresh handle opens from the shared session without the passphrase...
        let riding = SqliteVault::new(db.clone(), Box::new(TestKey));
        assert!(riding.try_unlock_quietly().unwrap());
        assert_eq!(riding.read("Keylo:a").unwrap().unwrap().blob.as_slice(), inline(b"secret").as_slice());
        // ...but once locked, the passphrase is required again.
        v.lock();
        let locked = SqliteVault::new(db, Box::new(TestKey));
        assert!(!locked.try_unlock_quietly().unwrap());
        assert!(locked.read("Keylo:a").is_err());
        assert!(locked.unlock("the wrong passphrase").is_err());
        locked.unlock(PASS).unwrap();
        assert_eq!(locked.read("Keylo:a").unwrap().unwrap().blob.as_slice(), inline(b"secret").as_slice());
        let _ = std::fs::remove_dir_all(&dir);
    }

    // The finding: keylo-session.bin (the unlocked vault key, OS-sealed) stayed on disk past its
    // expiry until something happened to read it. Now any Keylo that starts deletes it, a forged
    // long-lived one is refused, and the lifetime is capped.
    #[test]
    fn an_expired_or_overlong_shared_session_is_refused_and_swept() {
        let now = 1_000_000_000i64;
        let make = |expires: i64, made: i64| {
            let mut p = SESSION_MAGIC.to_vec();
            p.extend_from_slice(&expires.to_le_bytes());
            p.extend_from_slice(&made.to_le_bytes());
            p.extend_from_slice(&[7u8; 32]);
            p
        };
        assert!(session_from(&make(now + 60_000, now), now).is_some());
        assert!(session_from(&make(now - 1, now - 60_000), now).is_none(), "expired");
        assert!(session_from(&make(now + 61 * 60_000, now), now).is_none(), "longer than Keylo writes");
        assert!(session_from(&make(now + 60_000, now + 10 * 60_000), now).is_none(), "made in the future");
        let mut old = (now + 60_000).to_le_bytes().to_vec();
        old.extend_from_slice(&[7u8; 32]);
        assert!(session_from(&old, now).is_none(), "the first format");

        let (dir, v) = temp("sweep");
        let path = dir.join("keylo.db");
        v.write("Keylo:a", &inline(b"secret"), None, None, &attrs("x")).unwrap();
        v.set_passphrase(None, Some(PASS)).unwrap();
        let session = v.session_path();
        assert!(session.is_file());
        // Rewrite it as expired (sealed as Keylo would), then start another Keylo: it's gone.
        let sealed = v.os_key.protect(&make(now, now - 60_000)).unwrap();
        std::fs::write(&session, sealed).unwrap();
        let _other = SqliteVault::new(path.clone(), Box::new(TestKey));
        assert!(!session.exists(), "an expired session is deleted when Keylo starts");
        // An unreadable one too.
        std::fs::write(&session, b"garbage").unwrap();
        v.sweep_session();
        assert!(!session.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn windows_hello_unlock_wraps_the_key_beside_the_passphrase() {
        let (dir, v) = temp("hello");
        let db = dir.join("keylo.db");
        v.write("Keylo:a", &inline(b"secret"), None, None, &attrs("x")).unwrap();
        let kek = [7u8; 32];
        // Hello needs a passphrase first, so a lost Hello key never loses the vault.
        assert!(v.set_hello(true, None, Some(&kek)).is_err());
        v.set_passphrase(None, Some(PASS)).unwrap();
        assert!(!v.has_hello().unwrap());
        v.set_hello(true, None, Some(&kek)).unwrap(); // uses the live session
        assert!(v.has_hello().unwrap());
        // Locked, a fresh handle opens with the Hello key alone — no passphrase — but not a wrong one.
        v.lock();
        let fresh = SqliteVault::new(db.clone(), Box::new(TestKey));
        assert!(!fresh.try_unlock_quietly().unwrap());
        assert!(fresh.unlock_hello(&[9u8; 32]).is_err());
        fresh.unlock_hello(&kek).unwrap();
        assert_eq!(fresh.read("Keylo:a").unwrap().unwrap().blob.as_slice(), inline(b"secret").as_slice());
        // The passphrase is still a way in; removing it removes the Hello wrap.
        fresh.lock();
        let byp = SqliteVault::new(db.clone(), Box::new(TestKey));
        byp.unlock(PASS).unwrap();
        byp.set_passphrase(Some(PASS), None).unwrap();
        assert!(!byp.has_hello().unwrap());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn absorb_moves_secrets_from_an_old_store_and_empties_it() {
        struct Legacy {
            items: Mutex<Vec<RawCredential>>,
        }
        impl CredentialStore for Legacy {
            fn max_blob_bytes(&self) -> usize {
                16 * 1024
            }
            fn max_attribute_bytes(&self) -> usize {
                1024
            }
            fn max_attributes(&self) -> usize {
                64
            }
            fn read(&self, target: &str) -> Result<Option<RawCredential>> {
                Ok(self.items.lock().unwrap().iter().find(|c| c.target.eq_ignore_ascii_case(target)).cloned())
            }
            fn enumerate(&self, prefix: &str) -> Result<Vec<RawCredential>> {
                let p = prefix.to_lowercase();
                Ok(self.items.lock().unwrap().iter().filter(|c| c.target.to_lowercase().starts_with(&p)).cloned().collect())
            }
            fn write(&self, _t: &str, _b: &[u8], _u: Option<&str>, _c: Option<&str>, _a: &BTreeMap<String, String>) -> Result<()> {
                Ok(())
            }
            fn delete(&self, target: &str) -> Result<bool> {
                let mut v = self.items.lock().unwrap();
                let before = v.len();
                v.retain(|c| !c.target.eq_ignore_ascii_case(target));
                Ok(v.len() != before)
            }
        }
        let (dir, vault) = temp("absorb");
        let cred = |t: &str, val: &[u8]| RawCredential {
            target: t.into(),
            user_name: Some("bob".into()),
            comment: None,
            last_written: Utc::now(),
            blob: Zeroizing::new(inline(val)),
            attributes: attrs("dev"),
        };
        let legacy = Legacy { items: Mutex::new(vec![cred("Keylo:a", b"one"), cred("Keylo:b", b"two")]) };
        super::absorb(&vault, &legacy, "Keylo:").unwrap();
        // The vault now has them (and read is case-insensitive)...
        assert_eq!(vault.read("Keylo:a").unwrap().unwrap().blob.as_slice(), inline(b"one").as_slice());
        assert_eq!(vault.read("keylo:B").unwrap().unwrap().user_name.as_deref(), Some("bob"));
        // ...and the old store has been emptied.
        assert!(legacy.items.lock().unwrap().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    const PASS2: &str = "a brand new passphrase for the panic button";

    fn reads(v: &SqliteVault, target: &str) -> Vec<u8> {
        v.read(target).unwrap().unwrap().blob.to_vec()
    }

    #[test]
    fn the_tpm_secret_is_stored_with_the_hello_wrap_and_goes_with_it() {
        let (dir, v) = temp("hello-tpm");
        v.write("Keylo:a", &inline(b"secret"), None, None, &attrs("x")).unwrap();
        v.set_passphrase(None, Some(PASS)).unwrap();
        v.set_hello_with(true, None, Some(&[5u8; 32]), Some(b"sealed-by-tpm")).unwrap();
        assert_eq!(v.hello_tpm().unwrap().as_deref(), Some(&b"sealed-by-tpm"[..]));
        // Re-enabling without one (no TPM) drops the old secret, so the two never mismatch.
        v.set_hello_with(true, None, Some(&[6u8; 32]), None).unwrap();
        assert_eq!(v.hello_tpm().unwrap(), None);
        v.set_hello_with(true, None, Some(&[5u8; 32]), Some(b"sealed-by-tpm")).unwrap();
        v.set_hello(false, None, None).unwrap();
        assert_eq!(v.hello_tpm().unwrap(), None, "turning Hello off removes its TPM secret");
        v.set_hello_with(true, None, Some(&[5u8; 32]), Some(b"sealed-by-tpm")).unwrap();
        v.change_passphrase(Some(PASS), Some(PASS2)).unwrap();
        assert_eq!(v.hello_tpm().unwrap(), None, "a new vault key removes the Hello wrap and its TPM secret");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn changing_the_passphrase_replaces_the_key_and_removes_hello() {
        let (dir, v) = temp("rotate-change");
        let db = dir.join("keylo.db");
        for (t, val) in [("Keylo:a", b"first-value".as_slice()), ("Keylo:b", b"two"), ("Keylo:c", b"third-value")] {
            v.write(t, &inline(val), Some("me"), Some("a-rotation-note"), &attrs("x")).unwrap();
        }
        let before_add = derived_key_of(&db, b"keylo:vault:mac-key:v1");
        // Adding a passphrase replaces the key too.
        assert_eq!(v.change_passphrase(None, Some(PASS)).unwrap(), RotateReport { hello_removed: false, security_keys_removed: 0 });
        let after_add = Connection::open(&db).unwrap();
        assert!(check_state(&after_add, &before_add).is_err(), "the old MAC key no longer verifies the vault");
        drop(after_add);
        v.set_hello(true, None, Some(&[7u8; 32])).unwrap();
        assert!(v.has_hello().unwrap());
        // Changing it: the current passphrase is checked, then the key is replaced and Hello removed.
        assert!(v.change_passphrase(Some("not the passphrase"), Some(PASS2)).is_err());
        assert_eq!(v.change_passphrase(Some(PASS), Some(PASS2)).unwrap(), RotateReport { hello_removed: true, security_keys_removed: 0 });
        assert!(!v.has_hello().unwrap());
        assert_eq!(reads(&v, "Keylo:b"), inline(b"two"));
        let d = v.read_details("keylo:C").unwrap().unwrap();
        assert_eq!((d.user_name.as_deref(), d.comment.as_deref(), d.attribute("KeyloCategory")), (Some("me"), Some("a-rotation-note"), Some("x")));
        // Locked: the old passphrase fails, the new one opens everything.
        v.lock();
        let fresh = SqliteVault::new(db.clone(), Box::new(TestKey));
        assert!(!fresh.try_unlock_quietly().unwrap());
        assert!(fresh.unlock(PASS).is_err());
        assert!(fresh.unlock_hello(&[7u8; 32]).is_err());
        fresh.unlock(PASS2).unwrap();
        for (t, val) in [("Keylo:a", b"first-value".as_slice()), ("Keylo:b", b"two"), ("Keylo:c", b"third-value")] {
            assert_eq!(reads(&fresh, t), inline(val));
        }
        fresh.write("Keylo:d", &inline(b"four"), None, None, &attrs("x")).unwrap();
        // Back to the OS key alone, by rotating: the integrity record verifies under the new MAC key.
        let before = fresh.rotate_key(None).unwrap();
        assert!(!before.hello_removed);
        assert!(!fresh.has_passphrase().unwrap());
        let c = Connection::open(&db).unwrap();
        check_state(&c, &mac_key_of(&db)).unwrap();
        drop(c);
        let again = SqliteVault::new(db, Box::new(TestKey));
        assert_eq!(again.enumerate_details("Keylo:").unwrap().len(), 4);
        // Nothing readable is left behind in the files.
        drop((v, fresh, again));
        let text = file_text(&dir);
        for plain in ["first-value", "third-value", "Keylo:a", "a-rotation-note"] {
            assert!(!text.contains(plain), "{plain} is readable in the vault file");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_copy_taken_before_rotation_opens_nothing_written_after() {
        let (dir, v) = temp("rotate-copy");
        let db = dir.join("keylo.db");
        v.write("Keylo:a", &inline(b"old-secret"), None, None, &attrs("x")).unwrap();
        v.set_passphrase(None, Some(PASS)).unwrap();
        v.lock(); // closes the file (and its WAL), so the copy is whole
        let copy_dir = dir.with_file_name(format!("{}-copy", dir.file_name().unwrap().to_string_lossy()));
        let _ = std::fs::remove_dir_all(&copy_dir);
        std::fs::create_dir_all(&copy_dir).unwrap();
        let copy = copy_dir.join("keylo.db");
        std::fs::copy(&db, &copy).unwrap();
        let old_meta: Vec<(String, Vec<u8>)> = {
            let c = Connection::open(&copy).unwrap();
            let mut st = c.prepare("SELECT key, value FROM meta WHERE key IN ('key', 'kdf', 'kdf_salt', 'guard')").unwrap();
            let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?))).unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap();
            rows
        };
        let old_row: (String, String, Vec<u8>, Vec<u8>, Vec<u8>) = {
            let c = Connection::open(&copy).unwrap();
            c.query_row("SELECT id, target, value, mac, details FROM items", [], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))).unwrap()
        };

        // The panic button: unlocked, a new passphrase, then something new is written.
        v.unlock(PASS).unwrap();
        v.rotate_key(Some(PASS2)).unwrap();
        v.write("Keylo:after", &inline(b"new-secret"), None, None, &attrs("x")).unwrap();
        v.lock();

        // The copy doesn't open with the new passphrase...
        let old = SqliteVault::new(copy.clone(), Box::new(TestKey));
        assert!(old.unlock(PASS2).is_err());
        // ...and with the old one shows only what was there when it was taken.
        old.unlock(PASS).unwrap();
        assert_eq!(reads(&old, "Keylo:a"), inline(b"old-secret"));
        assert!(old.read("Keylo:after").unwrap().is_none());
        drop(old);

        // Putting the old wrapped key back into the rotated vault opens nothing: the old key doesn't
        // verify the new integrity record.
        let rotated = std::fs::read(&db).unwrap();
        let restore = || {
            for f in ["keylo.db-wal", "keylo.db-shm"] {
                let _ = std::fs::remove_file(db.with_file_name(f));
            }
            std::fs::write(&db, &rotated).unwrap();
        };
        {
            let c = Connection::open(&db).unwrap();
            for (k, val) in &old_meta {
                c.execute("INSERT OR REPLACE INTO meta (key, value) VALUES (?1, ?2)", params![k, val]).unwrap();
            }
        }
        let spliced = SqliteVault::new(db.clone(), Box::new(TestKey));
        let err = spliced.unlock(PASS).unwrap_err().to_string();
        assert!(err.contains("changed outside Keylo"), "{err}");
        drop(spliced);
        restore();
        // Nor does an old row spliced into the rotated vault.
        {
            let c = Connection::open(&db).unwrap();
            c.execute(
                &format!("INSERT INTO items ({COLUMNS}) VALUES (?1, ?2, NULL, NULL, '', '', x'', ?3, ?4, ?5)"),
                params![old_row.0 + "0", old_row.1, old_row.2, old_row.3, old_row.4],
            )
            .unwrap();
        }
        let spliced = SqliteVault::new(db.clone(), Box::new(TestKey));
        assert!(spliced.unlock(PASS2).is_err());
        drop(spliced);
        restore();
        let good = SqliteVault::new(db, Box::new(TestKey));
        good.unlock(PASS2).unwrap();
        assert_eq!(reads(&good, "Keylo:a"), inline(b"old-secret"));
        assert_eq!(reads(&good, "Keylo:after"), inline(b"new-secret"));
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&copy_dir);
    }

    #[test]
    fn rotation_needs_an_unlocked_vault_and_other_processes_unlock_again() {
        let (dir, v) = temp("rotate-session");
        let db = dir.join("keylo.db");
        v.write("Keylo:a", &inline(b"one"), None, None, &attrs("x")).unwrap();
        v.set_passphrase(None, Some(PASS)).unwrap();
        // Another process, riding the shared session.
        let other = SqliteVault::new(db.clone(), Box::new(TestKey));
        assert!(other.try_unlock_quietly().unwrap());
        assert_eq!(reads(&other, "Keylo:a"), inline(b"one"));
        // Locked everywhere: rotating isn't possible without the key.
        v.lock();
        let locked = SqliteVault::new(db.clone(), Box::new(TestKey));
        assert!(locked.rotate_key(Some(PASS2)).is_err());
        assert!(locked.set_passphrase(None, Some(PASS2)).is_err());
        // Unlocked here, rotated without the current passphrase.
        v.unlock(PASS).unwrap();
        v.rotate_key(Some(PASS2)).unwrap();
        assert!(!v.session_path().exists(), "the shared session holding the old key is gone");
        assert_eq!(reads(&v, "Keylo:a"), inline(b"one"));
        // The other process notices the new key: it's locked, not "changed outside Keylo".
        let err = other.read("Keylo:a").err().expect("locked").to_string();
        assert!(!err.contains("changed outside"), "{err}");
        assert!(!other.try_unlock_quietly().unwrap());
        other.unlock(PASS2).unwrap();
        assert_eq!(reads(&other, "Keylo:a"), inline(b"one"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_rotation_that_fails_part_way_changes_nothing() {
        let (dir, v) = temp("rotate-atomic");
        let db = dir.join("keylo.db");
        for t in ["Keylo:a", "Keylo:b", "Keylo:c"] {
            v.write(t, &inline(t.as_bytes()), None, None, &attrs("x")).unwrap();
        }
        let file_before = {
            let c = Connection::open(&db).unwrap();
            let mut st = c.prepare("SELECT id, target, value, mac, details FROM items ORDER BY id").unwrap();
            let rows = st
                .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, Vec<u8>>(2)?, r.get::<_, Vec<u8>>(3)?, r.get::<_, Vec<u8>>(4)?)))
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            (rows, meta_value(&c, "key").unwrap(), meta_value(&c, "state").unwrap())
        };
        FAIL_ROTATION_AT.with(|f| f.set(Some(2)));
        let failed = v.rotate_key(Some(PASS));
        FAIL_ROTATION_AT.with(|f| f.set(None));
        assert!(failed.is_err());
        // Nothing changed: same rows, same key, same record, no passphrase; it still opens and reads.
        let c = Connection::open(&db).unwrap();
        let mut st = c.prepare("SELECT id, target, value, mac, details FROM items ORDER BY id").unwrap();
        let rows = st
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, Vec<u8>>(2)?, r.get::<_, Vec<u8>>(3)?, r.get::<_, Vec<u8>>(4)?)))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        assert_eq!(file_before, (rows, meta_value(&c, "key").unwrap(), meta_value(&c, "state").unwrap()));
        drop(st);
        drop(c);
        assert!(!v.has_passphrase().unwrap());
        assert_eq!(reads(&v, "Keylo:b"), inline(b"Keylo:b"));
        let fresh = SqliteVault::new(db, Box::new(TestKey));
        assert_eq!(fresh.enumerate_details("Keylo:").unwrap().len(), 3);
        // And it rotates fine afterwards.
        v.rotate_key(Some(PASS)).unwrap();
        assert_eq!(reads(&v, "Keylo:c"), inline(b"Keylo:c"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_copied_vault_without_the_passphrase_stays_sealed() {
        let (dir, v) = temp("pass-copy");
        let db = dir.join("keylo.db");
        v.write("Keylo:a", &inline(b"one"), None, None, &attrs("x")).unwrap();
        v.set_passphrase(None, Some(PASS)).unwrap();
        v.lock();
        drop(v);
        // The same OS key but no session and no passphrase: the wrapped key can't be opened.
        let attacker = SqliteVault::new(db, Box::new(TestKey));
        assert!(attacker.read("Keylo:a").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn removing_the_passphrase_returns_to_the_os_key_alone() {
        let (dir, v) = temp("pass-remove");
        let db = dir.join("keylo.db");
        v.write("Keylo:a", &inline(b"one"), None, None, &attrs("x")).unwrap();
        v.set_passphrase(None, Some(PASS)).unwrap();
        assert!(v.set_passphrase(Some("not the passphrase"), None).is_err()); // wrong current
        v.set_passphrase(Some(PASS), None).unwrap();
        assert!(!v.has_passphrase().unwrap());
        v.lock();
        let fresh = SqliteVault::new(db, Box::new(TestKey));
        assert!(fresh.try_unlock_quietly().unwrap()); // opens with the OS key, no passphrase
        assert_eq!(fresh.read("Keylo:a").unwrap().unwrap().blob.as_slice(), inline(b"one").as_slice());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_2_0_vault_is_upgraded_and_a_tampered_one_refused() {
        let (dir, v) = temp("upgrade");
        let db = dir.join("keylo.db");
        v.write("Keylo:a", &inline(b"one"), None, None, &attrs("x")).unwrap();
        drop(v);
        let mk = mac_key_of(&db);
        // Rewrite the file on disk as a 2.0 vault: a valid legacy manifest, no state record.
        let to_2_0 = |mk: &[u8]| {
            let c = Connection::open(&db).unwrap();
            let manifest = legacy_manifest(&c, mk).unwrap();
            c.execute("DELETE FROM meta WHERE key IN ('state', 'seq')", []).unwrap();
            c.execute("INSERT OR REPLACE INTO meta (key, value) VALUES ('manifest', ?1)", [manifest]).unwrap();
            c.execute("UPDATE meta SET value = CAST('1' AS BLOB) WHERE key = 'schema'", []).unwrap();
        };
        to_2_0(&mk);
        // Keylo opens it, verifies the manifest, and upgrades to the state record.
        let v = SqliteVault::new(db.clone(), Box::new(TestKey));
        assert_eq!(v.read("Keylo:a").unwrap().unwrap().blob.as_slice(), inline(b"one").as_slice());
        drop(v);
        {
            let c = Connection::open(&db).unwrap();
            let state: i64 = c.query_row("SELECT count(*) FROM meta WHERE key = 'state'", [], |r| r.get(0)).unwrap();
            let manifest: i64 = c.query_row("SELECT count(*) FROM meta WHERE key = 'manifest'", [], |r| r.get(0)).unwrap();
            assert_eq!((state, manifest), (1, 0));
        }
        // A tampered 2.0 vault (its manifest no longer matches the rows) is refused, not upgraded.
        to_2_0(&mk);
        {
            let c = Connection::open(&db).unwrap();
            c.execute("UPDATE items SET mac = x'00' WHERE target = ?1", [index_in(&db, "Keylo:a")]).unwrap();
        }
        assert!(SqliteVault::new(db, Box::new(TestKey)).read("Keylo:a").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_schema_2_vault_is_upgraded_to_sealed_details_and_scrubbed() {
        let (dir, v) = temp("upgrade-3");
        let db = dir.join("keylo.db");
        v.write("Keylo:seed", &inline(b"x"), None, None, &BTreeMap::new()).unwrap(); // makes the key
        v.delete("Keylo:seed").unwrap();
        drop(v);
        let mk = mac_key_of(&db);
        let vk = derived_key_of(&db, b"keylo:vault:value-key:v1");
        // Rewrite the file as a schema 2 vault: readable details, the schema 2 row HMAC, no details column.
        {
            let c = Connection::open(&db).unwrap();
            c.execute("ALTER TABLE items DROP COLUMN details", []).unwrap();
            let blob = inline(b"ghp_old");
            let id = uuid_v4();
            let when = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Micros, true);
            let attributes = r#"{"KeyloCategory":"dev"}"#;
            let summary = keylo_core::store::summarize(&blob);
            let value = seal(&vk, &blob, format!("{VALUE_AAD}{id}").as_bytes()).unwrap();
            let mac = mac_of(&mk, &id, "Keylo:GitHub", Some("octocat"), Some("old note"), &when, attributes, &summary, &value);
            c.execute(
                "INSERT INTO items (id, target, user_name, comment, last_written, attributes, summary, value, mac) VALUES (?1, 'Keylo:GitHub', 'octocat', 'old note', ?2, ?3, ?4, ?5, ?6)",
                params![id, when, attributes, summary, value, mac],
            )
            .unwrap();
            c.execute("UPDATE meta SET value = CAST('2' AS BLOB) WHERE key = 'schema'", []).unwrap();
            sign_state(&c, &mk).unwrap();
        }
        assert!(file_text(&dir).contains("octocat"));
        // Opening it upgrades it: everything still reads, by any case of its name...
        let v = SqliteVault::new(db.clone(), Box::new(TestKey));
        let r = v.read("keylo:github").unwrap().unwrap();
        assert_eq!((r.target.as_str(), r.user_name.as_deref(), r.comment.as_deref()), ("Keylo:GitHub", Some("octocat"), Some("old note")));
        assert_eq!(r.blob.as_slice(), inline(b"ghp_old").as_slice());
        assert_eq!(v.enumerate_details("Keylo:").unwrap().len(), 1);
        drop(v);
        // ...and the file no longer shows the old details anywhere (rows, free pages or journal).
        let text = file_text(&dir);
        for plain in ["octocat", "old note", "Keylo:GitHub", "KeyloCategory"] {
            assert!(!text.contains(plain), "{plain} is still readable after the upgrade");
        }
        let c = Connection::open(&db).unwrap();
        let schema: Vec<u8> = c.query_row("SELECT value FROM meta WHERE key = 'schema'", [], |r| r.get(0)).unwrap();
        assert_eq!(schema, b"3");
        drop(c);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn listing_filters_by_prefix_case_insensitively_in_name_order() {
        let (dir, v) = temp("order");
        for t in ["Keylo:b", "keylo:A", "Other:z", "KEYLO:c"] {
            v.write(t, &inline(b"x"), None, None, &BTreeMap::new()).unwrap();
        }
        let names: Vec<String> = v.enumerate_details("Keylo:").unwrap().into_iter().map(|d| d.target).collect();
        assert_eq!(names, vec!["keylo:A", "Keylo:b", "KEYLO:c"]);
        // Writing a name in another case replaces it, as before.
        v.write("KEYLO:B", &inline(b"y"), None, None, &BTreeMap::new()).unwrap();
        assert_eq!(v.enumerate("keylo:").unwrap().len(), 3);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn import_keeps_times_and_prefers_newer() {
        let (dir, v) = temp("import");
        let now = Utc::now();
        let at = |days: i64| now - chrono::Duration::days(days);
        let c = |t: &str, val: &[u8], days| RawCredential {
            target: t.into(),
            user_name: Some("u".into()),
            comment: None,
            last_written: at(days),
            blob: Zeroizing::new(inline(val)),
            attributes: attrs("c"),
        };
        assert_eq!(v.import(&[c("Keylo:a", b"old", 5), c("Keylo:b", b"b", 4)]).unwrap(), 2);
        assert_eq!(v.read_details("Keylo:a").unwrap().unwrap().last_written.timestamp(), at(5).timestamp());
        assert_eq!(v.import(&[c("Keylo:a", b"older", 9)]).unwrap(), 0);
        assert_eq!(v.import(&[c("Keylo:a", b"newer", 1)]).unwrap(), 1);
        assert_eq!(v.read("Keylo:a").unwrap().unwrap().blob.as_slice(), inline(b"newer").as_slice());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_newer_schema_or_another_protection_is_refused() {
        let (dir, v) = temp("refuse");
        v.write("Keylo:a", &inline(b"one"), None, None, &BTreeMap::new()).unwrap();
        drop(v);
        let raw = Connection::open(dir.join("keylo.db")).unwrap();
        raw.execute("UPDATE meta SET value = CAST('4' AS BLOB) WHERE key = 'schema'", []).unwrap();
        assert!(SqliteVault::new(dir.join("keylo.db"), Box::new(TestKey)).read("Keylo:a").is_err());
        raw.execute("UPDATE meta SET value = CAST('3' AS BLOB) WHERE key = 'schema'", []).unwrap();
        raw.execute("UPDATE meta SET value = CAST('other' AS BLOB) WHERE key = 'protection'", []).unwrap();
        assert!(SqliteVault::new(dir.join("keylo.db"), Box::new(TestKey)).read("Keylo:a").is_err());
        drop(raw);
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ---- a lost or damaged vault is never silently replaced ----

    use keylo_core::vault_marker::{self as vm, Problem};

    fn remove_db(dir: &std::path::Path) {
        for f in ["keylo.db", "keylo.db-wal", "keylo.db-shm"] {
            let _ = std::fs::remove_file(dir.join(f));
        }
    }

    #[test]
    fn a_first_run_makes_a_vault_and_its_marker() {
        let (dir, v) = temp("first-run");
        assert!(v.health().is_none(), "nothing there yet: a first run, not a problem");
        v.write("Keylo:a", &inline(b"one"), None, None, &BTreeMap::new()).unwrap();
        let m = vm::read(&dir.join("keylo.db")).expect("a marker");
        assert_eq!((m.file.as_str(), m.protection.as_str()), ("keylo.db", "test"));
        assert!(!m.mac.is_empty());
        assert!(v.health().is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_existing_vault_gets_its_marker_on_the_next_open() {
        let (dir, v) = temp("marker-upgrade");
        v.write("Keylo:a", &inline(b"one"), None, None, &BTreeMap::new()).unwrap();
        drop(v);
        // As a vault from before markers: none beside it.
        vm::remove(&dir.join("keylo.db"));
        let again = SqliteVault::new(dir.join("keylo.db"), Box::new(TestKey));
        assert_eq!(again.read("Keylo:a").unwrap().unwrap().blob.as_slice(), inline(b"one").as_slice());
        assert!(vm::exists(&dir.join("keylo.db")), "written on the first open after the update");
        // A marker that isn't this vault's (edited, or copied from elsewhere) is written again.
        let mut forged = vm::read(&dir.join("keylo.db")).unwrap();
        forged.protection = "something-else".into();
        vm::write(&dir.join("keylo.db"), &forged).unwrap();
        drop(again);
        let third = SqliteVault::new(dir.join("keylo.db"), Box::new(TestKey));
        third.read("Keylo:a").unwrap();
        assert_eq!(vm::read(&dir.join("keylo.db")).unwrap().protection, "test");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_deleted_vault_is_missing_not_new() {
        let (dir, v) = temp("deleted");
        v.write("Keylo:a", &inline(b"one"), None, None, &BTreeMap::new()).unwrap();
        drop(v);
        remove_db(&dir);
        let again = SqliteVault::new(dir.join("keylo.db"), Box::new(TestKey));
        let (p, m) = again.health().expect("a problem");
        assert_eq!(p, Problem::Missing);
        assert!(m.starts_with(vm::MISSING), "{m}");
        let e = again.read("Keylo:a").err().expect("refused").to_string();
        assert!(e.starts_with(vm::MISSING), "{e}");
        assert!(again.write("Keylo:b", &inline(b"two"), None, None, &BTreeMap::new()).is_err());
        assert!(!dir.join("keylo.db").exists(), "no new vault was made");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_emptied_vault_is_missing_too() {
        let (dir, v) = temp("emptied");
        v.write("Keylo:a", &inline(b"one"), None, None, &BTreeMap::new()).unwrap();
        drop(v);
        remove_db(&dir);
        std::fs::write(dir.join("keylo.db"), b"").unwrap();
        let again = SqliteVault::new(dir.join("keylo.db"), Box::new(TestKey));
        assert_eq!(again.health().unwrap().0, Problem::Missing);
        assert!(again.read("Keylo:a").is_err());
        assert_eq!(std::fs::metadata(dir.join("keylo.db")).unwrap().len(), 0, "the empty file wasn't filled in");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_garbage_file_is_damaged_and_never_replaced() {
        let (dir, v) = temp("garbage");
        v.write("Keylo:a", &inline(b"one"), None, None, &BTreeMap::new()).unwrap();
        drop(v);
        remove_db(&dir);
        let junk = b"definitely not an SQLite database, but it was keylo.db once".repeat(20);
        std::fs::write(dir.join("keylo.db"), &junk).unwrap();
        for with_marker in [true, false] {
            if !with_marker {
                vm::remove(&dir.join("keylo.db"));
            }
            let again = SqliteVault::new(dir.join("keylo.db"), Box::new(TestKey));
            assert_eq!(again.health().unwrap().0, Problem::Damaged, "marker: {with_marker}");
            assert!(again.read("Keylo:a").is_err());
            assert!(again.write("Keylo:b", &inline(b"two"), None, None, &BTreeMap::new()).is_err());
            assert_eq!(std::fs::read(dir.join("keylo.db")).unwrap(), junk, "never replaced");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_vault_that_lost_its_key_isnt_given_a_new_one() {
        let (dir, v) = temp("no-key");
        v.write("Keylo:a", &inline(b"one"), None, None, &BTreeMap::new()).unwrap();
        v.delete("Keylo:a").unwrap();
        drop(v);
        // Its key rows removed by hand (no secrets left, so the old check alone wouldn't catch it).
        let raw = Connection::open(dir.join("keylo.db")).unwrap();
        raw.execute("DELETE FROM meta WHERE key IN ('key', 'protection')", []).unwrap();
        drop(raw);
        let again = SqliteVault::new(dir.join("keylo.db"), Box::new(TestKey));
        assert_eq!(again.health().unwrap().0, Problem::Damaged);
        let e = again.read("Keylo:a").err().expect("refused").to_string();
        assert!(e.contains("is damaged: it has no key"), "{e}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn starting_over_keeps_the_old_file_aside() {
        let (dir, v) = temp("start-over");
        v.write("Keylo:a", &inline(b"one"), None, None, &BTreeMap::new()).unwrap();
        // Damage it: garbage over the file (the WAL goes too, as a real loss would take it).
        v.lock();
        drop(v);
        remove_db(&dir);
        std::fs::write(dir.join("keylo.db"), b"garbage garbage garbage garbage garbage garbage".repeat(10)).unwrap();
        let again = SqliteVault::new(dir.join("keylo.db"), Box::new(TestKey));
        assert!(again.health().is_some());
        let kept = again.start_over().unwrap().expect("kept");
        assert!(std::fs::read(&kept).unwrap().starts_with(b"garbage"));
        assert!(kept.file_name().unwrap().to_string_lossy().starts_with("keylo.db.damaged-"));
        // The next use makes a new, empty vault (and its marker).
        assert!(again.health().is_none());
        assert!(again.read("Keylo:a").unwrap().is_none());
        again.write("Keylo:b", &inline(b"two"), None, None, &BTreeMap::new()).unwrap();
        assert!(vm::exists(&dir.join("keylo.db")));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_new_master_key_isnt_made_while_a_vault_needs_the_old_one() {
        let (dir, v) = temp("master-key");
        let db = dir.join("keylo.db");
        assert!(may_make_master_key(&db, "the Keychain item").is_ok(), "a first run makes one");
        v.write("Keylo:a", &inline(b"one"), None, None, &BTreeMap::new()).unwrap();
        let e = may_make_master_key(&db, "the Keychain item").unwrap_err().to_string();
        assert_eq!(vm::classify(&e), Some(Problem::KeyMissing), "{e}");
        // After starting over (the old file aside), a new key may be made.
        v.start_over().unwrap();
        assert!(may_make_master_key(&db, "the Keychain item").is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
