//! Keylo on a phone (Android, iOS): the SQLite vault, with its key held by the device's hardware.
//!
//! The vault key never rests unprotected. It is wrapped by a [`HardwareKeys`] the app supplies (the
//! phone app's native layer, through keylo-ffi): an Android Keystore AES-GCM key that only works
//! after the user has proved presence (biometrics or the device PIN), or on iOS a Secure Enclave key
//! (a Keychain key behind the same check where there's no Secure Enclave, such as the Simulator).
//! Unwrapping is what unlocking is; nothing here can unlock without the user.
//!
//! Keylo's own sealed files (values too large for a vault row) use a second random key, wrapped the
//! same way and held in memory only while the vault is unlocked.
//!
//! **Re-protecting.** The app can change how its hardware key is guarded (biometrics only, or
//! biometrics with the passcode as a fallback): it makes a new hardware key with the new guard, then
//! [`MobileVault::reprotect`] wraps both keys again under it, checks they open, and only then writes
//! them. Until the app drops the old hardware key, it still opens whatever wasn't rewritten.
//!
//! There is one process and no presence prompt from Rust: the app asks the person, then unlocks.
//! So the verifier here reports that it can't prompt (the gate's approvals, desktop-only flows, fail
//! closed), there's no clipboard from Rust (the app copies, with expiry), and no process ancestry.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use keylo_core::platform::{
    AncestorProcess, CredentialStore, DataProtector, Platform, ProcessAncestry, SecureClipboard, UserVerifier, VerificationResult,
};
use keylo_core::{bail, Error, Result};
use zeroize::Zeroizing;

use crate::crypto::{open, random_key, seal};
use crate::sqlite_vault::{OsKey, SqliteVault};

/// The device's hardware-held key, implemented by the app (Android Keystore, iOS Secure Enclave or
/// Keychain). Wrapping may need, and unwrapping always needs, the user's presence: the app
/// authenticates the person just before it unlocks.
pub trait HardwareKeys: Send + Sync {
    /// How the key is held: "android-keystore", "ios-secure-enclave", "ios-keychain". Recorded in the
    /// vault, which then refuses to open under any other protection.
    fn kind(&self) -> String;
    /// Encrypts `plain` with the hardware key.
    fn wrap(&self, plain: &[u8]) -> Result<Vec<u8>>;
    /// Decrypts what [`HardwareKeys::wrap`] returned. Fails when the user hasn't authenticated, the
    /// key was invalidated, or the data was changed.
    fn unwrap(&self, wrapped: &[u8]) -> Result<Zeroizing<Vec<u8>>>;
}

/// Binds the wrapped vault key to its use, so a wrapped files key can't be passed off as it.
const VAULT_KEY_AAD: &[u8] = b"keylo:mobile:vault-key:v1";
const FILES_KEY_AAD: &[u8] = b"keylo:mobile:files-key:v1";
const FILES_KEY_FILE: &str = "files-key.bin";

/// The vault's [`OsKey`]: the hardware key, with a purpose tag inside the wrap.
struct HardwareOsKey {
    keys: Arc<dyn HardwareKeys>,
    kind: &'static str,
}

impl HardwareOsKey {
    fn wrap(&self, plain: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        let mut tagged = Zeroizing::new(aad.to_vec());
        tagged.extend_from_slice(plain);
        self.keys.wrap(&tagged)
    }

    fn unwrap(&self, wrapped: &[u8], aad: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let plain = self.keys.unwrap(wrapped)?;
        if plain.len() < aad.len() || &plain[..aad.len()] != aad {
            bail!("The device's key returned something that isn't Keylo's key.");
        }
        Ok(Zeroizing::new(plain[aad.len()..].to_vec()))
    }
}

impl OsKey for HardwareOsKey {
    fn kind(&self) -> &'static str {
        self.kind
    }
    fn protect(&self, key: &[u8]) -> Result<Vec<u8>> {
        self.wrap(key, VAULT_KEY_AAD)
    }
    fn unprotect(&self, stored: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        self.unwrap(stored, VAULT_KEY_AAD)
    }
}

/// Seals Keylo's own files under the files key, which is in memory only while unlocked.
struct FilesProtector {
    key: Mutex<Option<Zeroizing<Vec<u8>>>>,
}

impl FilesProtector {
    fn key(&self) -> Result<Zeroizing<Vec<u8>>> {
        self.key.lock().unwrap().clone().ok_or_else(|| Error::msg("Keylo is locked."))
    }
}

impl DataProtector for FilesProtector {
    fn protect(&self, data: &[u8], entropy: &[u8]) -> Result<Vec<u8>> {
        seal(&self.key()?, data, entropy)
    }
    fn unprotect(&self, data: &[u8], entropy: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        open(&self.key()?, data, entropy).ok_or_else(|| Error::msg("The protected data couldn't be decrypted."))
    }
}

/// No prompt from Rust on a phone: the app authenticates before unlocking. Anything that would ask
/// here (the desktop's approval gate) is refused.
struct NoPrompt;

impl UserVerifier for NoPrompt {
    fn verify(&self, _owner: isize, _message: &str) -> (VerificationResult, Option<String>) {
        (VerificationResult::Unavailable, Some("Approvals aren't available in Keylo for phones yet.".into()))
    }
}

/// The app copies (with an expiry, kept out of other devices' clipboards), not Rust.
struct AppClipboard;

impl SecureClipboard for AppClipboard {
    fn set_text(&self, _text: &str) -> Result<u32> {
        bail!("On a phone, Keylo's app copies values itself.")
    }
    fn clear_if_unchanged(&self, _token: u32) -> bool {
        false
    }
}

/// An app on a phone isn't started by another process worth auditing.
struct NoAncestry;

impl ProcessAncestry for NoAncestry {
    fn current(&self, _max_depth: usize) -> Vec<AncestorProcess> {
        Vec::new()
    }
}

struct Shared {
    vault: SqliteVault,
    files: FilesProtector,
    os_key: HardwareOsKey,
    dir: PathBuf,
}

/// The phone's platform: Keylo's vault under the hardware key.
pub struct MobilePlatform(Arc<Shared>);

impl Platform for MobilePlatform {
    fn name(&self) -> &str {
        if cfg!(target_os = "ios") {
            "iOS"
        } else if cfg!(target_os = "android") {
            "Android"
        } else {
            "phone"
        }
    }
    fn credentials(&self) -> &dyn CredentialStore {
        &self.0.vault
    }
    fn data_protector(&self) -> &dyn DataProtector {
        &self.0.files
    }
    fn verifier(&self) -> &dyn UserVerifier {
        &NoPrompt
    }
    fn verifier_name(&self) -> String {
        if cfg!(target_os = "ios") {
            "Face ID or your passcode".into()
        } else {
            "your fingerprint, face or screen lock".into()
        }
    }
    fn store_name(&self) -> String {
        "Keylo's vault, its key held by this phone's hardware".into()
    }
    fn file_protection_name(&self) -> String {
        "a key held by this phone's hardware".into()
    }
    fn clipboard(&self) -> &dyn SecureClipboard {
        &AppClipboard
    }
    fn processes(&self) -> &dyn ProcessAncestry {
        &NoAncestry
    }
}

/// What the app holds to lock and unlock the vault [`install`] set up.
#[derive(Clone)]
pub struct MobileVault(Arc<Shared>);

impl MobileVault {
    /// Whether a vault has been made on this phone: its file exists and holds a wrapped key (a file
    /// left by a first unlock that didn't finish doesn't count).
    pub fn exists(&self) -> bool {
        crate::sqlite_vault::is_set_up(&self.0.dir.join("keylo.db"))
    }

    /// What's wrong with the vault before unlocking, if anything: missing (it was made here, and its
    /// file is gone or empty) or damaged (not a vault, or its key gone). Problems found only by opening
    /// it (changed outside Keylo, the phone's key invalidated) come from [`MobileVault::unlock`].
    pub fn health(&self) -> Option<(keylo_core::vault_marker::Problem, String)> {
        self.0.vault.health_quietly()
    }

    /// Starts a new vault in place of a lost or damaged one: locks, moves keylo.db (and its journal)
    /// aside as `keylo.db.damaged-<time>` and the files key as `files-key.bin.damaged-<time>`, never
    /// deleting them, and marks a syncing phone so its next sync restores rather than deletes. The
    /// next [`MobileVault::unlock`] makes the new vault. Returns where the old vault file went.
    ///
    /// `new_files_key`: the phone's key is gone too, so the files key (wrapped by it) is set aside
    /// as well and a new one made. Otherwise it's kept: it still opens Keylo's other sealed files
    /// (settings signatures, the sync keys).
    pub fn start_over(&self, new_files_key: bool) -> Result<Option<PathBuf>> {
        self.lock();
        let moved = self.0.vault.start_over()?;
        let files = self.0.dir.join(FILES_KEY_FILE);
        if new_files_key && files.exists() {
            let stamp = chrono::Utc::now().format("%Y%m%d-%H%M%S");
            std::fs::rename(&files, self.0.dir.join(format!("{FILES_KEY_FILE}.damaged-{stamp}")))?;
        }
        let dev = keylo_core::sync::Device { data_dir: self.0.dir.clone(), store: keylo_core::store::SecretStore::new(Some(&self.0.dir), None) };
        keylo_core::sync::note_started_over(&dev)?;
        Ok(moved)
    }

    /// How the vault's key is held ("android-keystore", …).
    pub fn protection(&self) -> &'static str {
        self.0.os_key.kind
    }

    /// Unlocks: unwraps the vault key (and the files key) with the hardware key, creating both the
    /// first time. Call right after the user authenticated. Nothing is cached on disk.
    pub fn unlock(&self) -> Result<()> {
        // Opening the vault unwraps its key (or makes and wraps a new one).
        self.0.vault.try_unlock_quietly()?;
        let key = match load_files_key(&self.0.dir, &self.0.os_key) {
            Ok(k) => k,
            Err(e) => {
                self.0.vault.lock();
                return Err(e);
            }
        };
        *self.0.files.key.lock().unwrap() = Some(key);
        Ok(())
    }

    /// Forgets both keys. Nothing can read the vault until [`MobileVault::unlock`] again.
    pub fn lock(&self) {
        self.0.vault.lock();
        *self.0.files.key.lock().unwrap() = None;
    }

    /// Wraps the vault key and the files key again, for a new hardware key (one with a different
    /// guard: biometrics only, or not). The app has made the new key so that [`HardwareKeys::wrap`]
    /// uses it while [`HardwareKeys::unwrap`] still opens what the old one wrapped; it drops the old
    /// key once this returns. Needs the vault unlocked and the person just authenticated (the old key
    /// opens the vault key once more). Both new wraps are checked to open before either is written;
    /// on an error nothing on disk has changed.
    pub fn reprotect(&self) -> Result<()> {
        reprotect_in(&self.0.dir, &self.0.os_key, &self.0.files.key()?)
    }
}

fn vault_db_err(e: rusqlite::Error) -> Error {
    Error::msg(format!("Keylo's vault: {e}"))
}

fn reprotect_in(dir: &Path, os_key: &HardwareOsKey, files_key: &[u8]) -> Result<()> {
    use rusqlite::{Connection, OpenFlags, TransactionBehavior};

    let path = dir.join("keylo.db");
    if !crate::sqlite_vault::is_set_up(&path) {
        bail!("There's no Keylo vault on this device yet.");
    }
    let mut conn = Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX)
        .map_err(|e| Error::msg(format!("Couldn't open Keylo's vault: {e}")))?;
    conn.busy_timeout(std::time::Duration::from_secs(30)).map_err(vault_db_err)?;
    let stored = crate::sqlite_vault::meta_value(&conn, "key")?;
    if stored.is_empty() {
        bail!("Keylo's vault is damaged: its key is missing.");
    }
    // What the hardware key guards, as it is (the vault key, or with a passphrase its sealed form):
    // only the hardware wrap around it changes.
    let inner = os_key.unwrap(&stored, VAULT_KEY_AAD)?;
    let new_vault = os_key.wrap(&inner, VAULT_KEY_AAD)?;
    let new_files = os_key.wrap(files_key, FILES_KEY_AAD)?;
    // Both open again (under the new key) before anything is written.
    if os_key.unwrap(&new_vault, VAULT_KEY_AAD)?[..] != inner[..] || os_key.unwrap(&new_files, FILES_KEY_AAD)?[..] != files_key[..] {
        bail!("The new key didn't give Keylo's keys back; nothing was changed.");
    }
    let file = dir.join(FILES_KEY_FILE);
    let tmp = dir.join(format!("{FILES_KEY_FILE}.new"));
    std::fs::write(&tmp, &new_files)?;
    let tx = match conn.transaction_with_behavior(TransactionBehavior::Immediate) {
        Ok(tx) => tx,
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            return Err(vault_db_err(e));
        }
    };
    let written = tx
        .execute("UPDATE meta SET value = ?1 WHERE key = 'key'", [&new_vault])
        .and_then(|_| tx.commit());
    if let Err(e) = written {
        let _ = std::fs::remove_file(&tmp);
        return Err(vault_db_err(e));
    }
    if let Err(e) = std::fs::rename(&tmp, &file) {
        // Put the vault key's old wrap back, so the two still match the same hardware key.
        let _ = conn.execute("UPDATE meta SET value = ?1 WHERE key = 'key'", [&stored]);
        let _ = std::fs::remove_file(&tmp);
        return Err(e.into());
    }
    Ok(())
}

fn load_files_key(dir: &Path, os_key: &HardwareOsKey) -> Result<Zeroizing<Vec<u8>>> {
    let file = dir.join(FILES_KEY_FILE);
    match std::fs::read(&file) {
        Ok(wrapped) => {
            let key = os_key.unwrap(&wrapped, FILES_KEY_AAD)?;
            if key.len() != 32 {
                bail!("Keylo's files key is damaged.");
            }
            Ok(key)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let key = random_key();
            let wrapped = os_key.wrap(&key, FILES_KEY_AAD)?;
            std::fs::create_dir_all(dir)?;
            let tmp = dir.join(format!("{FILES_KEY_FILE}.tmp"));
            std::fs::write(&tmp, &wrapped)?;
            std::fs::rename(&tmp, &file)?;
            Ok(key)
        }
        Err(e) => Err(e.into()),
    }
}

/// Installs the phone platform (once per process): the vault in `data_dir`, its key held by `keys`.
/// Returns the handle to unlock and lock it. The vault starts locked.
pub fn install(data_dir: PathBuf, keys: Arc<dyn HardwareKeys>) -> MobileVault {
    let kind: &'static str = Box::leak(keys.kind().into_boxed_str());
    let os_key = HardwareOsKey { keys: keys.clone(), kind };
    let shared = Arc::new(Shared {
        vault: SqliteVault::new(data_dir.join("keylo.db"), Box::new(HardwareOsKey { keys, kind })),
        files: FilesProtector { key: Mutex::new(None) },
        os_key,
        dir: data_dir,
    });
    keylo_core::platform::install(Box::new(MobilePlatform(shared.clone())));
    MobileVault(shared)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    /// A stand-in for the hardware key: AES-GCM under a fixed key, refusing while "not authenticated".
    struct FakeKeys {
        key: Zeroizing<Vec<u8>>,
        authed: AtomicBool,
    }

    impl HardwareKeys for FakeKeys {
        fn kind(&self) -> String {
            "test-hardware".into()
        }
        fn wrap(&self, plain: &[u8]) -> Result<Vec<u8>> {
            seal(&self.key, plain, b"fake")
        }
        fn unwrap(&self, wrapped: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
            if !self.authed.load(Ordering::SeqCst) {
                bail!("not authenticated");
            }
            open(&self.key, wrapped, b"fake").ok_or_else(|| Error::msg("bad"))
        }
    }

    #[test]
    fn the_vault_key_is_wrapped_by_the_hardware_and_tagged() {
        let keys = Arc::new(FakeKeys { key: random_key(), authed: AtomicBool::new(true) });
        let os_key = HardwareOsKey { keys: keys.clone(), kind: "test-hardware" };
        let wrapped = os_key.protect(b"0123456789abcdef0123456789abcdef").unwrap();
        assert_eq!(&os_key.unprotect(&wrapped).unwrap()[..], b"0123456789abcdef0123456789abcdef");
        // A files-key wrap isn't accepted as the vault key.
        let files = os_key.wrap(b"0123456789abcdef0123456789abcdef", FILES_KEY_AAD).unwrap();
        assert!(os_key.unprotect(&files).is_err());
        // Without the user, nothing unwraps.
        keys.authed.store(false, Ordering::SeqCst);
        assert!(os_key.unprotect(&wrapped).is_err());
    }

    #[test]
    fn the_files_key_is_made_once_and_needs_the_hardware_to_reopen() {
        let dir = std::env::temp_dir().join(format!("keylo-mobile-files-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let keys = Arc::new(FakeKeys { key: random_key(), authed: AtomicBool::new(true) });
        let os_key = HardwareOsKey { keys: keys.clone(), kind: "test-hardware" };
        let first = load_files_key(&dir, &os_key).unwrap();
        assert_eq!(load_files_key(&dir, &os_key).unwrap(), first);
        let on_disk = std::fs::read(dir.join(FILES_KEY_FILE)).unwrap();
        assert!(!on_disk.windows(32).any(|w| w == &first[..]), "the files key is stored wrapped");
        keys.authed.store(false, Ordering::SeqCst);
        assert!(load_files_key(&dir, &os_key).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
    /// Two hardware keys, as the app holds them while re-protecting: `wrap` uses the next one once it
    /// exists, `unwrap` tries the current one, then the next.
    struct SwitchingKeys {
        current: Mutex<Zeroizing<Vec<u8>>>,
        next: Mutex<Option<Zeroizing<Vec<u8>>>>,
    }

    impl SwitchingKeys {
        fn open_with(key: &[u8], wrapped: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
            open(key, wrapped, b"fake")
        }
        /// Drops the old key: the next one becomes the only one.
        fn commit(&self) {
            if let Some(n) = self.next.lock().unwrap().take() {
                *self.current.lock().unwrap() = n;
            }
        }
    }

    impl HardwareKeys for SwitchingKeys {
        fn kind(&self) -> String {
            "test-hardware".into()
        }
        fn wrap(&self, plain: &[u8]) -> Result<Vec<u8>> {
            let key = self.next.lock().unwrap().clone().unwrap_or_else(|| self.current.lock().unwrap().clone());
            seal(&key, plain, b"fake")
        }
        fn unwrap(&self, wrapped: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
            if let Some(p) = Self::open_with(&self.current.lock().unwrap(), wrapped) {
                return Ok(p);
            }
            self.next.lock().unwrap().as_ref().and_then(|k| Self::open_with(k, wrapped)).ok_or_else(|| Error::msg("bad"))
        }
    }

    #[test]
    fn reprotecting_moves_both_keys_to_the_new_hardware_key() {
        let dir = std::env::temp_dir().join(format!("keylo-mobile-reprotect-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let keys = Arc::new(SwitchingKeys { current: Mutex::new(random_key()), next: Mutex::new(None) });
        let os_key = HardwareOsKey { keys: keys.clone(), kind: "test-hardware" };
        let vault = crate::sqlite_vault::SqliteVault::new(dir.join("keylo.db"), Box::new(HardwareOsKey { keys: keys.clone(), kind: "test-hardware" }));
        vault.try_unlock_quietly().unwrap();
        let files = load_files_key(&dir, &os_key).unwrap();
        vault.lock();

        // The app makes the new hardware key, then Keylo rewraps under it.
        *keys.next.lock().unwrap() = Some(random_key());
        reprotect_in(&dir, &os_key, &files).unwrap();
        assert!(!dir.join(format!("{FILES_KEY_FILE}.new")).exists());
        // The old hardware key is dropped: everything opens with the new one alone.
        keys.commit();
        assert_eq!(load_files_key(&dir, &os_key).unwrap(), files);
        let reopened = crate::sqlite_vault::SqliteVault::new(dir.join("keylo.db"), Box::new(HardwareOsKey { keys: keys.clone(), kind: "test-hardware" }));
        reopened.try_unlock_quietly().unwrap();
        reopened.lock();

        // A new key that can't give the keys back changes nothing.
        struct Broken(Arc<SwitchingKeys>);
        impl HardwareKeys for Broken {
            fn kind(&self) -> String {
                "test-hardware".into()
            }
            fn wrap(&self, plain: &[u8]) -> Result<Vec<u8>> {
                seal(&random_key(), plain, b"fake")
            }
            fn unwrap(&self, wrapped: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
                self.0.unwrap(wrapped)
            }
        }
        let before = std::fs::read(dir.join(FILES_KEY_FILE)).unwrap();
        let broken = HardwareOsKey { keys: Arc::new(Broken(keys.clone())), kind: "test-hardware" };
        assert!(reprotect_in(&dir, &broken, &files).is_err());
        assert_eq!(std::fs::read(dir.join(FILES_KEY_FILE)).unwrap(), before);
        assert_eq!(load_files_key(&dir, &os_key).unwrap(), files);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_vault_file_left_by_an_unfinished_first_unlock_is_not_a_vault() {
        let dir = std::env::temp_dir().join(format!("keylo-mobile-setup-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("keylo.db");
        assert!(!crate::sqlite_vault::is_set_up(&path));
        // The first open failed after SQLite made the file: empty, no tables.
        drop(rusqlite::Connection::open(&path).unwrap());
        assert!(path.is_file());
        assert!(!crate::sqlite_vault::is_set_up(&path));

        // It opens (and is set up) once the hardware key works.
        let keys = Arc::new(FakeKeys { key: random_key(), authed: AtomicBool::new(true) });
        let vault = crate::sqlite_vault::SqliteVault::new(path.clone(), Box::new(HardwareOsKey { keys, kind: "test-hardware" }));
        assert_eq!(vault.guard_kind().unwrap(), "none");
        vault.try_unlock_quietly().unwrap();
        assert!(crate::sqlite_vault::is_set_up(&path));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
