//! Unlock with a security key (a YubiKey or any FIDO2 key): another way into a master-passphrase
//! vault, beside the passphrase and Windows Hello / Touch ID, never instead of the passphrase.
//!
//! Each key gets its own slot in the vault ([`SecurityKeySlot`]). Adding one makes a FIDO2
//! credential on the key (not discoverable, with the `hmac-secret` extension, user verification
//! required), then asks the key for its hmac-secret output for a random per-slot input. The output
//! is 32 bytes the key computes from a secret that never leaves it, so it's stable for the life of
//! the credential and can only be had with the key, its PIN and a touch. A key derived from it
//! (HKDF-SHA256) seals a copy of the vault key, exactly as the passphrase and Hello wraps do.
//!
//! The input is used the way the WebAuthn PRF extension uses it: the key's salt is
//! SHA-256("WebAuthn PRF" || 0x00 || input). Windows' WebAuthn API makes that salt itself; over
//! USB (macOS) Keylo does. The relying party is [`RP_ID`], which isn't a web address, so no website
//! can ask the key for the same output.
//!
//! - **Windows**: Windows' WebAuthn API (webauthn.dll, [`webauthn`]), the only way an app without
//!   admin rights can reach a FIDO key. Windows shows its own dialogs, PIN included. Needs version 4
//!   of that API (Windows 11 22H2 or later) for the hmac-secret output.
//! - **macOS**: CTAP2 over USB with the `ctap-hid-fido2` crate (the `ctap` feature, [`ctap`]);
//!   Keylo asks for the key's PIN itself.
//! - **Linux**: not offered. The Linux vault has no master passphrase to replace (it opens with the
//!   desktop keyring).

#![cfg_attr(not(any(windows, feature = "ctap")), allow(dead_code))]

use hkdf::Hkdf;
use keylo_core::{bail, Error, Result};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::sqlite_vault::{SecurityKeySlot, SqliteVault, MAX_SECURITY_KEYS};
use crate::SecurityKeyInfo;

#[cfg(feature = "ctap")]
pub(crate) mod ctap;
#[cfg(windows)]
pub(crate) mod webauthn;

/// The relying party Keylo's credentials are made for. Not a domain, so no website can claim it (as
/// OpenSSH does with "ssh:"). Stored in each slot, so a later change doesn't strand existing keys.
pub(crate) const RP_ID: &str = "keylo:";
/// HKDF context for the key that seals the vault key, from the security key's output.
const HKDF_INFO: &[u8] = b"keylo-security-key:v1";
/// The longest name a key can have.
const MAX_NAME: usize = 60;

/// A FIDO2 authenticator, as Keylo uses one. The real ones are [`webauthn`] (Windows) and [`ctap`]
/// (USB); tests use a fake.
pub(crate) trait Authenticator {
    /// Makes a new credential for `rp_id` on a key: not discoverable, `hmac-secret` on, user
    /// verification (the key's PIN) required. A key holding a credential in `exclude` is refused.
    /// Returns the new credential's id.
    fn make_credential(&self, rp_id: &str, user_id: &[u8], exclude: &[Vec<u8>], pin: Option<&str>) -> Result<Vec<u8>>;

    /// One assertion for `rp_id` with user verification, allowing the credentials in `allow`, each
    /// with its PRF input. Returns the credential the key used and its PRF output (the hmac-secret
    /// output for SHA-256("WebAuthn PRF" || 0x00 || input)).
    fn prf(&self, rp_id: &str, allow: &[(Vec<u8>, [u8; 32])], pin: Option<&str>) -> Result<(Vec<u8>, Zeroizing<[u8; 32]>)>;
}

/// The hmac-secret salt for a PRF input, as WebAuthn's PRF extension defines it. (Windows computes it
/// itself; [`ctap`] and the tests use this.)
#[cfg_attr(windows, allow(dead_code))]
pub(crate) fn prf_salt(input: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"WebAuthn PRF");
    h.update([0u8]);
    h.update(input);
    h.finalize().into()
}

/// The key that seals the vault key in slot `slot_id`, from the security key's output.
fn kek(output: &[u8; 32], slot_id: &str) -> Result<Zeroizing<[u8; 32]>> {
    let mut key = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(Some(slot_id.as_bytes()), &output[..]).expand(HKDF_INFO, &mut key[..]).map_err(|_| Error::msg("HKDF failed."))?;
    Ok(key)
}

fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    rand::Rng::fill_bytes(&mut rand::rng(), &mut b);
    b
}

fn info(s: &SecurityKeySlot) -> SecurityKeyInfo {
    SecurityKeyInfo { id: s.id.clone(), name: s.name.clone(), created: s.created.clone() }
}

/// The security keys that unlock `vault`.
pub(crate) fn list(vault: &SqliteVault) -> Result<Vec<SecurityKeyInfo>> {
    Ok(vault.security_keys()?.iter().map(info).collect())
}

/// Adds a security key: makes a credential on it (a touch, and its PIN), asks it for its output (a
/// second touch), and seals the vault key under it. The vault needs a master passphrase and must be
/// unlocked, or `passphrase` given.
pub(crate) fn add(vault: &SqliteVault, key: &dyn Authenticator, name: &str, passphrase: Option<&str>, pin: Option<&str>) -> Result<SecurityKeyInfo> {
    let name = name.trim();
    let name = if name.is_empty() { "Security key" } else { name };
    if name.chars().count() > MAX_NAME {
        bail!("Use a shorter name (up to {MAX_NAME} characters).");
    }
    // Everything that can be checked first is, so nobody touches their key for nothing.
    if !vault.has_passphrase()? {
        bail!("Set a master passphrase first. A security key sits on top of it, so you can still open the vault with the passphrase if the key is ever lost.");
    }
    let existing = vault.security_keys()?;
    if existing.len() >= MAX_SECURITY_KEYS {
        bail!("This vault already has {MAX_SECURITY_KEYS} security keys. Remove one first.");
    }
    if existing.iter().any(|s| s.name.eq_ignore_ascii_case(name)) {
        bail!("A security key named \"{name}\" is already set up. Choose another name.");
    }
    vault.vault_key_now(passphrase).map_err(|_| Error::msg("Unlock the vault first (enter your master passphrase)."))?;

    let exclude = existing.iter().filter(|s| s.rp_id == RP_ID).map(|s| s.credential()).collect::<Result<Vec<_>>>()?;
    let credential = key.make_credential(RP_ID, &random::<16>(), &exclude, pin)?;
    let prf_input = random::<32>();
    let (used, output) = key.prf(RP_ID, &[(credential.clone(), prf_input)], pin)?;
    if used != credential {
        bail!("The security key answered with a different credential. Try again with only one key plugged in.");
    }
    let slot = SecurityKeySlot {
        id: hex(&random::<16>()),
        name: name.to_string(),
        created: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        rp_id: RP_ID.to_string(),
        credential_id: b64(&credential),
        prf_input: b64(&prf_input),
        wrapped: String::new(),
    };
    let key = kek(&output, &slot.id)?;
    vault.add_security_key(passphrase, slot.clone(), &key)?;
    Ok(info(&slot))
}

/// Unlocks `vault` with whichever of its security keys is plugged in (its PIN and a touch). Returns
/// the key that was used.
pub(crate) fn unlock(vault: &SqliteVault, key: &dyn Authenticator, pin: Option<&str>) -> Result<SecurityKeyInfo> {
    let slots = vault.security_keys()?;
    if slots.is_empty() {
        bail!("No security key is set up for this vault.");
    }
    // Normally one relying party; ask for each in turn if a later Keylo ever changes it.
    let mut rps: Vec<&str> = slots.iter().map(|s| s.rp_id.as_str()).collect();
    rps.sort_unstable();
    rps.dedup();
    let mut last = None;
    for rp in rps {
        let allow = slots.iter().filter(|s| s.rp_id == rp).map(|s| Ok((s.credential()?, s.prf_input()?))).collect::<Result<Vec<_>>>()?;
        match key.prf(rp, &allow, pin) {
            Ok((used, output)) => {
                let slot = slots
                    .iter()
                    .find(|s| s.rp_id == rp && s.credential().is_ok_and(|c| c == used))
                    .ok_or_else(|| Error::msg("That security key isn't set up for this vault."))?;
                let key = kek(&output, &slot.id)?;
                vault.unlock_security_key(&slot.id, &key)?;
                return Ok(info(slot));
            }
            Err(e) => last = Some(e),
        }
    }
    Err(last.unwrap_or_else(|| Error::msg("No security key is set up for this vault.")))
}

/// Removes the security key `id` from `vault`. The credential stays on the key (it's harmless
/// without the vault's slot); a key can be reset to clear it.
pub(crate) fn remove(vault: &SqliteVault, id: &str) -> Result<bool> {
    vault.remove_security_key(id)
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn b64(b: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(b)
}

/// The authenticator to use on this computer. `owner` is the window Windows' dialogs open over (0:
/// the one in front).
#[allow(unused_variables)]
pub(crate) fn authenticator(owner: isize) -> Result<Box<dyn Authenticator>> {
    #[cfg(windows)]
    return Ok(Box::new(webauthn::WebAuthn::new(owner)?));
    #[cfg(all(not(windows), feature = "ctap"))]
    return Ok(Box::new(ctap::Ctap));
    #[cfg(not(any(windows, feature = "ctap")))]
    bail!("Security keys aren't available in this build of Keylo.")
}

/// Whether security keys can unlock the vault here, and how.
pub(crate) fn support() -> crate::SecurityKeySupport {
    #[cfg(windows)]
    return match webauthn::check() {
        Ok(()) => crate::SecurityKeySupport { available: true, asks_for_pin: false, reason: None },
        Err(e) => crate::SecurityKeySupport { available: false, asks_for_pin: false, reason: Some(e.to_string()) },
    };
    #[cfg(all(not(windows), feature = "ctap"))]
    return crate::SecurityKeySupport { available: true, asks_for_pin: true, reason: None };
    #[cfg(not(any(windows, feature = "ctap")))]
    crate::SecurityKeySupport { available: false, asks_for_pin: false, reason: Some("Security keys aren't available on this system.".into()) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sqlite_vault::OsKey;
    use hmac::{Hmac, Mac};
    use std::cell::RefCell;
    use std::path::PathBuf;

    /// Stands in for DPAPI (tests only).
    struct TestKey;
    impl OsKey for TestKey {
        fn kind(&self) -> &'static str {
            "test"
        }
        fn protect(&self, key: &[u8]) -> Result<Vec<u8>> {
            Ok(key.iter().map(|b| b ^ 0x3c).collect())
        }
        fn unprotect(&self, stored: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
            Ok(Zeroizing::new(stored.iter().map(|b| b ^ 0x3c).collect()))
        }
    }

    const PASS: &str = "correct horse battery staple";
    const PIN: &str = "4831";

    /// A fake FIDO2 key: each credential's hmac-secret is HMAC-SHA-256(its own random secret, salt),
    /// deterministic like the real thing. It needs the right PIN, and only knows its own credentials.
    struct FakeKey {
        id: u8,
        credentials: RefCell<Vec<(Vec<u8>, [u8; 32])>>,
        pin: &'static str,
        /// Counts touches, to show how many times a person would touch the key.
        touches: RefCell<usize>,
    }

    impl FakeKey {
        fn new(id: u8) -> Self {
            FakeKey { id, credentials: RefCell::new(Vec::new()), pin: PIN, touches: RefCell::new(0) }
        }
        fn reset(&self) {
            self.credentials.borrow_mut().clear();
        }
    }

    impl Authenticator for FakeKey {
        fn make_credential(&self, rp_id: &str, _user: &[u8], exclude: &[Vec<u8>], pin: Option<&str>) -> Result<Vec<u8>> {
            assert_eq!(rp_id, RP_ID);
            if pin != Some(self.pin) {
                bail!("PIN invalid");
            }
            if self.credentials.borrow().iter().any(|(c, _)| exclude.contains(c)) {
                bail!("already registered");
            }
            *self.touches.borrow_mut() += 1;
            let mut cred = vec![self.id];
            cred.extend_from_slice(&random::<15>());
            self.credentials.borrow_mut().push((cred.clone(), random::<32>()));
            Ok(cred)
        }

        fn prf(&self, rp_id: &str, allow: &[(Vec<u8>, [u8; 32])], pin: Option<&str>) -> Result<(Vec<u8>, Zeroizing<[u8; 32]>)> {
            assert_eq!(rp_id, RP_ID);
            if pin != Some(self.pin) {
                bail!("PIN invalid");
            }
            let creds = self.credentials.borrow();
            let (cred, input, secret) = allow
                .iter()
                .find_map(|(c, i)| creds.iter().find(|(own, _)| own == c).map(|(_, s)| (c.clone(), *i, *s)))
                .ok_or_else(|| Error::msg("no credentials"))?;
            *self.touches.borrow_mut() += 1;
            let mut m = <Hmac<Sha256> as hmac::KeyInit>::new_from_slice(&secret).unwrap();
            m.update(&prf_salt(&input));
            Ok((cred, Zeroizing::new(m.finalize().into_bytes().into())))
        }
    }

    fn temp(name: &str) -> (PathBuf, SqliteVault) {
        let dir = std::env::temp_dir().join(format!("keylo-seckey-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("keylo.db");
        (dir, SqliteVault::new(path, Box::new(TestKey)))
    }

    fn fresh(dir: &std::path::Path) -> SqliteVault {
        SqliteVault::new(dir.join("keylo.db"), Box::new(TestKey))
    }

    fn secret_value(v: &SqliteVault) -> Vec<u8> {
        use keylo_core::platform::CredentialStore;
        v.read("Keylo:a").unwrap().unwrap().blob.to_vec()
    }

    fn with_secret_and_passphrase(name: &str) -> (PathBuf, SqliteVault) {
        use keylo_core::platform::CredentialStore;
        let (dir, v) = temp(name);
        v.write("Keylo:a", b"\x01secret", None, None, &Default::default()).unwrap();
        v.set_passphrase(None, Some(PASS)).unwrap();
        (dir, v)
    }

    #[test]
    fn the_prf_salt_matches_webauthn() {
        // SHA-256("WebAuthn PRF" || 0x00 || 32 zero bytes), computed independently.
        let expected: [u8; 32] = Sha256::digest([b"WebAuthn PRF".as_slice(), &[0u8], &[0u8; 32]].concat()).into();
        assert_eq!(prf_salt(&[0u8; 32]), expected);
        assert_ne!(prf_salt(&[1u8; 32]), expected);
    }

    #[test]
    fn a_key_needs_a_passphrase_and_an_unlocked_vault() {
        use keylo_core::platform::CredentialStore;
        let (dir, v) = temp("needs-pass");
        v.write("Keylo:a", b"\x01secret", None, None, &Default::default()).unwrap();
        let key = FakeKey::new(1);
        let e = add(&v, &key, "Blue", None, Some(PIN)).unwrap_err();
        assert!(e.to_string().contains("master passphrase"), "{e}");
        assert_eq!(*key.touches.borrow(), 0, "refused before asking for a touch");
        v.set_passphrase(None, Some(PASS)).unwrap();
        v.lock();
        let locked = fresh(&dir);
        let e = add(&locked, &key, "Blue", None, Some(PIN)).unwrap_err();
        assert!(e.to_string().contains("Unlock the vault first"), "{e}");
        assert_eq!(*key.touches.borrow(), 0);
        // With the passphrase it works even while locked.
        add(&locked, &key, "Blue", Some(PASS), Some(PIN)).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_security_key_unlocks_a_locked_vault_without_the_passphrase() {
        let (dir, v) = with_secret_and_passphrase("unlock");
        let key = FakeKey::new(1);
        let added = add(&v, &key, "  Blue YubiKey ", None, Some(PIN)).unwrap();
        assert_eq!(added.name, "Blue YubiKey");
        assert_eq!(*key.touches.borrow(), 2, "adding takes two touches: make the credential, then read its output");
        assert_eq!(list(&v).unwrap().len(), 1);
        v.lock();

        let locked = fresh(&dir);
        assert!(!locked.try_unlock_quietly().unwrap());
        // The list is readable while locked: the unlock screen needs it.
        assert_eq!(list(&locked).unwrap()[0].name, "Blue YubiKey");
        // A wrong PIN, or a key that isn't set up, opens nothing.
        assert!(unlock(&locked, &key, Some("0000")).is_err());
        assert!(unlock(&locked, &FakeKey::new(2), Some(PIN)).is_err());
        assert!(!locked.is_open());
        let used = unlock(&locked, &key, Some(PIN)).unwrap();
        assert_eq!(used.id, added.id);
        assert_eq!(secret_value(&locked), b"\x01secret");
        // Other Keylo processes follow through the shared session, as with the passphrase.
        assert!(fresh(&dir).try_unlock_quietly().unwrap());
        // The passphrase still works.
        locked.lock();
        let by_pass = fresh(&dir);
        by_pass.unlock(PASS).unwrap();
        assert_eq!(secret_value(&by_pass), b"\x01secret");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_spare_key_has_its_own_slot_and_either_one_unlocks() {
        let (dir, v) = with_secret_and_passphrase("spare");
        let main = FakeKey::new(1);
        let spare = FakeKey::new(2);
        let a = add(&v, &main, "Main", None, Some(PIN)).unwrap();
        // The same key twice is refused (by the key, through the exclude list); so is a name in use.
        assert!(add(&v, &main, "Again", None, Some(PIN)).is_err());
        assert!(add(&v, &spare, "main", None, Some(PIN)).unwrap_err().to_string().contains("already set up"));
        let b = add(&v, &spare, "Spare", None, Some(PIN)).unwrap();
        assert_ne!(a.id, b.id);
        let slots = v.security_keys().unwrap();
        assert_eq!(slots.len(), 2);
        assert_ne!(slots[0].prf_input, slots[1].prf_input, "each slot has its own input");
        assert_ne!(slots[0].wrapped, slots[1].wrapped);
        v.lock();

        let l = fresh(&dir);
        assert_eq!(unlock(&l, &spare, Some(PIN)).unwrap().id, b.id);
        l.lock();
        let l = fresh(&dir);
        assert_eq!(unlock(&l, &main, Some(PIN)).unwrap().id, a.id);

        // Removing the main key leaves the spare working.
        assert!(remove(&l, &a.id).unwrap());
        assert!(!remove(&l, &a.id).unwrap());
        l.lock();
        let l = fresh(&dir);
        assert!(unlock(&l, &main, Some(PIN)).is_err());
        assert_eq!(unlock(&l, &spare, Some(PIN)).unwrap().id, b.id);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_vault_takes_at_most_five_keys() {
        let (dir, v) = with_secret_and_passphrase("max");
        let keys: Vec<FakeKey> = (0..=MAX_SECURITY_KEYS as u8).map(FakeKey::new).collect();
        for (n, k) in keys.iter().take(MAX_SECURITY_KEYS).enumerate() {
            add(&v, k, &format!("Key {n}"), None, Some(PIN)).unwrap();
        }
        let last = keys.last().unwrap();
        assert!(add(&v, last, "One too many", None, Some(PIN)).unwrap_err().to_string().contains("already has 5"));
        assert_eq!(*last.touches.borrow(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_reset_key_or_a_moved_wrap_opens_nothing() {
        let (dir, v) = with_secret_and_passphrase("reset");
        let a = FakeKey::new(1);
        let b = FakeKey::new(2);
        add(&v, &a, "A", None, Some(PIN)).unwrap();
        add(&v, &b, "B", None, Some(PIN)).unwrap();
        // Swap the two slots' wraps: each is bound to its own slot, so neither opens.
        let mut slots = v.security_keys().unwrap();
        let (wa, wb) = (slots[0].wrapped.clone(), slots[1].wrapped.clone());
        slots[0].wrapped = wb;
        slots[1].wrapped = wa;
        {
            let conn = rusqlite::Connection::open(dir.join("keylo.db")).unwrap();
            let json = serde_json::to_vec(&slots).unwrap();
            conn.execute("UPDATE meta SET value = ?1 WHERE key = 'security_keys'", [TestKey.protect(&json).unwrap()]).unwrap();
        }
        v.lock();
        let l = fresh(&dir);
        assert!(unlock(&l, &a, Some(PIN)).is_err());
        assert!(unlock(&l, &b, Some(PIN)).is_err());
        // A key that was reset has lost the credential.
        a.reset();
        assert!(unlock(&l, &a, Some(PIN)).is_err());
        assert!(!l.is_open());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn changing_the_passphrase_rekeying_or_removing_it_removes_every_key() {
        let (dir, v) = with_secret_and_passphrase("wipe");
        let a = FakeKey::new(1);
        let b = FakeKey::new(2);
        add(&v, &a, "A", None, Some(PIN)).unwrap();
        add(&v, &b, "B", None, Some(PIN)).unwrap();
        // Changing the passphrase replaces the vault key: both slots go, and the report says so.
        let report = v.change_passphrase(Some(PASS), Some("a whole new passphrase here")).unwrap();
        assert_eq!(report.security_keys_removed, 2);
        assert!(v.security_keys().unwrap().is_empty());
        v.lock();
        let l = fresh(&dir);
        assert!(unlock(&l, &a, Some(PIN)).is_err());

        // The panic button's rekey (a new key under a new passphrase) removes them too.
        l.unlock("a whole new passphrase here").unwrap();
        add(&l, &a, "A", None, Some(PIN)).unwrap();
        let report = l.rotate_key(Some("the panic button passphrase")).unwrap();
        assert_eq!(report.security_keys_removed, 1);
        assert!(l.security_keys().unwrap().is_empty());

        // Removing the passphrase removes them as well (they sit on top of it). (The rekey ended
        // the shared session, so this add gives the passphrase.)
        add(&l, &b, "B", Some("the panic button passphrase"), Some(PIN)).unwrap();
        let report = l.change_passphrase(Some("the panic button passphrase"), None).unwrap();
        assert_eq!(report.security_keys_removed, 1);
        assert!(l.security_keys().unwrap().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn nothing_secret_is_stored_in_the_slot() {
        let (dir, v) = with_secret_and_passphrase("stored");
        let key = FakeKey::new(1);
        add(&v, &key, "A", None, Some(PIN)).unwrap();
        let slot = &v.security_keys().unwrap()[0];
        let (cred, input) = (slot.credential().unwrap(), slot.prf_input().unwrap());
        let (_, output) = key.prf(RP_ID, &[(cred, input)], Some(PIN)).unwrap();
        let json = serde_json::to_string(slot).unwrap();
        // Neither the key's output nor the key derived from it is kept.
        assert!(!json.contains(&b64(&output[..])));
        assert!(!json.contains(&b64(&kek(&output, &slot.id).unwrap()[..])));
        // And the list itself is protected by the OS key.
        let raw = rusqlite::Connection::open(dir.join("keylo.db"))
            .unwrap()
            .query_row("SELECT value FROM meta WHERE key = 'security_keys'", [], |r| r.get::<_, Vec<u8>>(0))
            .unwrap();
        assert!(!String::from_utf8_lossy(&raw).contains("credentialId"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
