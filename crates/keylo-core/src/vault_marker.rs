//! Remembering that a vault existed, so a lost or damaged one is never silently replaced by an empty one.
//!
//! **The marker.** Beside each vault file (`keylo.db`, a server's `vault.db`) Keylo keeps a small
//! file, `<vault file>.marker` (`keylo.db.marker`), written the first time the vault opens. It records
//! that a vault existed, how its key is protected and when it was first seen, and nothing secret. It
//! carries an HMAC under a key derived from the vault key, so when the vault opens Keylo can tell its
//! own marker from one written by something else (and writes it again).
//!
//! When the marker is there but the vault file is missing or empty, Keylo doesn't make a new vault:
//! opening reports the vault as missing ([`MISSING`]), and every entry point (the app, the keylo
//! command, the MCP server, the phone) says so. A new vault is made only when you choose to start
//! one ([`set_aside`] keeps the old file as `keylo.db.damaged-<time>`, never deleting it).
//!
//! The marker is read fail-safe: a marker that's present counts, even if it doesn't verify. So a
//! changed or forged marker can only make Keylo ask before it starts a new vault, and a deleted one
//! brings back the first-run behavior; neither loses anything. A vault set up before the marker
//! existed gets one the next time it opens.
//!
//! **Rejoining sync.** A vault started over on a device that syncs is marked ([`mark_rejoin`]): its
//! next sync brings back what this device had from the sync folder, as a joining device does, and
//! never publishes deletions for secrets it lost (see `sync`).

use std::fs;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::Result;

/// The first words of the error a vault gives when its marker says it existed but its file is gone.
pub const MISSING: &str = "Keylo's vault is missing";
/// The first words of the error when the vault exists but the operating system no longer has its key.
pub const KEY_MISSING: &str = "Keylo's vault key is missing";
/// Where the recovery steps are explained.
pub const HELP_URL: &str = "https://keylo.dev/docs/reference/troubleshooting/#when-the-vault-cant-open";
/// The file that marks a vault started over, so its next sync restores rather than deletes.
pub const REJOIN_FILE: &str = "sync-rejoin.json";

const VERSION: u32 = 1;

/// What a marker records. Nothing secret.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Marker {
    pub version: u32,
    /// The vault file's name ("keylo.db").
    pub file: String,
    /// How its key is protected ("dpapi", "keychain", "android-keystore", "passphrase"…).
    pub protection: String,
    /// When the vault was made, or (for a vault older than markers) when its marker was first written.
    pub created: DateTime<Utc>,
    /// HMAC-SHA256 (hex) over the fields above, under a key derived from the vault key.
    #[serde(default)]
    pub mac: String,
}

impl Marker {
    pub fn new(file: &str, protection: &str, created: DateTime<Utc>) -> Self {
        Marker { version: VERSION, file: file.to_string(), protection: protection.to_string(), created, mac: String::new() }
    }

    /// The bytes the HMAC covers.
    pub fn signed_bytes(&self) -> Vec<u8> {
        format!("keylo:vault-marker:v{}\0{}\0{}\0{}", self.version, self.file, self.protection, self.created.to_rfc3339()).into_bytes()
    }
}

/// The marker file for the vault at `db`: `keylo.db` → `keylo.db.marker`.
pub fn path_for(db: &Path) -> PathBuf {
    let name = db.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_else(|| "keylo.db".into());
    db.with_file_name(format!("{name}.marker"))
}

/// Whether a marker says a vault existed at `db`. Any marker file counts, readable or not.
pub fn exists(db: &Path) -> bool {
    path_for(db).exists()
}

/// The marker for `db`, when there's one that parses.
pub fn read(db: &Path) -> Option<Marker> {
    let bytes = fs::read(path_for(db)).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// Writes the marker for `db` (atomically: a temp file, then a rename).
pub fn write(db: &Path, marker: &Marker) -> Result<()> {
    let path = path_for(db);
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    let temp = path.with_extension("marker.tmp");
    fs::write(&temp, serde_json::to_vec_pretty(marker).unwrap())?;
    fs::rename(&temp, &path).inspect_err(|_| {
        let _ = fs::remove_file(&temp);
    })?;
    Ok(())
}

/// Removes the marker for `db` (only when starting over, after the old file was set aside).
pub fn remove(db: &Path) {
    let _ = fs::remove_file(path_for(db));
}

/// Whether the file at `db` is missing or empty while its marker says a vault was there.
pub fn vault_missing(db: &Path) -> bool {
    exists(db) && fs::metadata(db).map(|m| m.len() == 0).unwrap_or(true)
}

/// The error for a vault whose marker is there but whose file isn't.
pub fn missing_error(db: &Path) -> crate::Error {
    crate::Error::msg(format!(
        "{MISSING}: {} was here before, but it's gone or empty now. Keylo won't make a new one by itself, so nothing \
         on your other devices is touched. Open the Keylo app to restore it from sync or a backup, or to start a \
         new vault; on a server, run 'keylo recover'. See {HELP_URL}",
        db.display()
    ))
}

/// The error for a vault whose operating-system key is gone (`what`: "the Keychain item", …).
pub fn key_missing_error(db: &Path, what: &str) -> crate::Error {
    crate::Error::msg(format!(
        "{KEY_MISSING}: {} exists, but {what} that opens it isn't there anymore. Keylo won't make a new key by itself. \
         Open the Keylo app to restore your secrets from sync or a backup, or to start a new vault. See {HELP_URL}",
        db.display()
    ))
}

/// Moves the vault at `db` (and its SQLite side files) aside as `<name>.damaged-<time>`, and
/// removes its marker, so a new vault can be made in its place. Never deletes anything. Returns the
/// path the vault file was moved to (None when there was no file). An empty file is kept aside too:
/// Keylo promises never to delete the old file, and it's simpler to say so without an exception.
pub fn set_aside(db: &Path) -> Result<Option<PathBuf>> {
    let stamp = Utc::now().format("%Y%m%d-%H%M%S").to_string();
    let name = db.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_else(|| "keylo.db".into());
    let mut moved = None;
    let aside = |from: &Path, to: &Path| -> Result<()> {
        fs::rename(from, to).map_err(|e| {
            crate::Error::msg(format!(
                "Couldn't move {} aside ({e}). Close other Keylo windows, the keylo command and any agents using Keylo, then try again.",
                from.display()
            ))
        })
    };
    match fs::metadata(db) {
        Ok(_) => {
            let mut to = db.with_file_name(format!("{name}.damaged-{stamp}"));
            let mut n = 1;
            while to.exists() {
                n += 1;
                to = db.with_file_name(format!("{name}.damaged-{stamp}-{n}"));
            }
            aside(db, &to)?;
            moved = Some(to);
        }
        Err(_) => {}
    }
    // The journal files belong to the old file: a new vault must never pick them up.
    for side in ["-wal", "-shm", "-journal"] {
        let from = db.with_file_name(format!("{name}{side}"));
        if from.exists() {
            let to = match &moved {
                Some(m) => PathBuf::from(format!("{}{side}", m.display())),
                None => db.with_file_name(format!("{name}{side}.damaged-{stamp}")),
            };
            aside(&from, &to)?;
        }
    }
    remove(db);
    Ok(moved)
}

/// Marks this device's vault as started over: its next sync restores what it had from the sync
/// folder instead of deleting it anywhere. Only written when sync is set up here.
pub fn mark_rejoin(data_dir: &Path) -> Result<()> {
    fs::create_dir_all(data_dir)?;
    fs::write(data_dir.join(REJOIN_FILE), serde_json::to_vec(&serde_json::json!({ "since": Utc::now() })).unwrap())?;
    Ok(())
}

/// Whether the vault here was started over and hasn't synced since.
pub fn rejoin_pending(data_dir: &Path) -> bool {
    data_dir.join(REJOIN_FILE).exists()
}

/// Clears the mark once a sync has brought the vault back.
pub fn clear_rejoin(data_dir: &Path) {
    let _ = fs::remove_file(data_dir.join(REJOIN_FILE));
}

/// What's wrong with a vault, for the recovery screens.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Problem {
    /// It existed (its marker says so), but its file is gone or empty.
    Missing,
    /// Its file can't be opened or is incomplete (not a vault, no key, a key that isn't valid).
    Damaged,
    /// It was changed outside Keylo, so it isn't trusted.
    Untrusted,
    /// The operating system's (or phone's) key that opens it is gone or no longer works.
    KeyMissing,
}

/// Recognizes a vault error by its message (they cross the app and phone boundaries as text).
/// None for anything else: a wrong passphrase, a canceled check, a locked vault.
pub fn classify(message: &str) -> Option<Problem> {
    let m = message;
    if m.contains(MISSING) {
        return Some(Problem::Missing);
    }
    let key_gone = [
        KEY_MISSING,
        "its key didn't unseal",
        "KeyPermanentlyInvalidated",
        // The phone's hardware key (Android Keystore, iOS Secure Enclave or Keychain).
        "key for Keylo is missing",
        "key for Keylo was invalidated",
        "vault key didn't unwrap",
        "(-25300)",
    ];
    if key_gone.iter().any(|k| m.contains(k)) {
        return Some(Problem::KeyMissing);
    }
    if m.contains("isn't trusted") || m.contains("no integrity record") {
        return Some(Problem::Untrusted);
    }
    let vault = m.contains("Keylo's vault") || m.contains("Keylo’s vault");
    if vault && (m.contains("is damaged") || m.contains("isn't readable") || m.contains("can't be opened here")) {
        return Some(Problem::Damaged);
    }
    if m.contains("Couldn't open Keylo's vault") {
        // DPAPI (or another OS key) refusing the stored key: the account's key is gone.
        let key = ["Key not valid", "key not valid", "0x8009000B", "0x80090005", "Bad Data", "NTE_BAD"];
        if key.iter().any(|k| m.contains(k)) {
            return Some(Problem::KeyMissing);
        }
        return Some(Problem::Damaged);
    }
    if m.contains("file is not a database") || m.contains("database disk image is malformed") {
        return Some(Problem::Damaged);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp() -> PathBuf {
        let d = std::env::temp_dir().join(format!("keylo-marker-test-{}", uuid::Uuid::new_v4().simple()));
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn a_marker_round_trips_and_names_its_vault() {
        let dir = temp();
        let db = dir.join("keylo.db");
        assert_eq!(path_for(&db), dir.join("keylo.db.marker"));
        assert!(!exists(&db) && read(&db).is_none());
        let m = Marker::new("keylo.db", "dpapi", Utc::now());
        write(&db, &m).unwrap();
        assert_eq!(read(&db), Some(m));
        // Missing: the marker without the file, or with an empty one.
        assert!(vault_missing(&db));
        fs::write(&db, b"").unwrap();
        assert!(vault_missing(&db));
        fs::write(&db, b"x").unwrap();
        assert!(!vault_missing(&db));
        // A marker that doesn't parse still counts.
        fs::write(path_for(&db), b"garbage").unwrap();
        assert!(exists(&db) && read(&db).is_none());
        fs::remove_file(&db).unwrap();
        assert!(vault_missing(&db));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn setting_aside_keeps_the_old_file_and_its_journal() {
        let dir = temp();
        let db = dir.join("keylo.db");
        fs::write(&db, b"old vault").unwrap();
        fs::write(dir.join("keylo.db-wal"), b"wal").unwrap();
        write(&db, &Marker::new("keylo.db", "dpapi", Utc::now())).unwrap();
        let moved = set_aside(&db).unwrap().expect("moved");
        assert!(!db.exists() && !exists(&db) && !dir.join("keylo.db-wal").exists());
        assert_eq!(fs::read(&moved).unwrap(), b"old vault");
        assert!(moved.file_name().unwrap().to_string_lossy().starts_with("keylo.db.damaged-"));
        assert_eq!(fs::read(format!("{}-wal", moved.display())).unwrap(), b"wal");
        // Twice in the same second: a second name, nothing overwritten.
        fs::write(&db, b"second").unwrap();
        let again = set_aside(&db).unwrap().unwrap();
        assert_ne!(again, moved);
        assert_eq!(fs::read(&moved).unwrap(), b"old vault");
        // An empty file is kept aside too, never deleted.
        fs::write(&db, b"").unwrap();
        let empty = set_aside(&db).unwrap().expect("kept");
        assert!(!db.exists() && empty.exists());
        // No file at all: nothing to keep.
        assert_eq!(set_aside(&db).unwrap(), None);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn vault_errors_are_recognized() {
        let db = Path::new("keylo.db");
        assert_eq!(classify(&missing_error(db).to_string()), Some(Problem::Missing));
        assert_eq!(classify(&key_missing_error(db, "the Keychain item").to_string()), Some(Problem::KeyMissing));
        assert_eq!(classify("Keylo's vault (x) was changed outside Keylo, so it isn't trusted."), Some(Problem::Untrusted));
        assert_eq!(classify("Keylo's vault (x) is damaged: it has secrets but no key."), Some(Problem::Damaged));
        assert_eq!(classify("Couldn't open Keylo's vault (x): file is not a database"), Some(Problem::Damaged));
        assert_eq!(classify("Couldn't open Keylo's vault: Key not valid for use in specified state."), Some(Problem::KeyMissing));
        assert_eq!(classify("This phone's key for Keylo was invalidated (the screen lock was removed)."), Some(Problem::KeyMissing));
        assert_eq!(classify("This phone's key for Keylo is missing; the vault can't be opened here (-25300)."), Some(Problem::KeyMissing));
        assert_eq!(classify("Unlock with your fingerprint, face or screen lock first."), None);
        assert_eq!(classify("That passphrase doesn't unlock Keylo's vault."), None);
        assert_eq!(classify("Keylo is locked."), None);
    }

    #[test]
    fn the_rejoin_mark_comes_and_goes() {
        let dir = temp();
        assert!(!rejoin_pending(&dir));
        mark_rejoin(&dir).unwrap();
        assert!(rejoin_pending(&dir));
        clear_rejoin(&dir);
        assert!(!rejoin_pending(&dir));
        let _ = fs::remove_dir_all(dir);
    }
}
