//! The emergency code: a printable code that unlocks the vault when the master passphrase and
//! Windows Hello / Touch ID are all unavailable (a forgotten passphrase and a reset PIN, a cleared
//! TPM, a new fingerprint).
//!
//! **The code.** 30 random Crockford base32 symbols (150 bits) and 2 check symbols, printed as 8
//! groups of 4: `7K3M-Q9TD-…`. Reading it back ignores case, spaces and dashes, and takes the look-
//! alikes (I and L for 1, O for 0), so it's easy to type or read aloud. The check symbols (10 bits of
//! a SHA-256 of the 30) catch a typo before the vault is tried.
//!
//! **The wrap.** Like the passphrase and the Hello wrap: another copy of the vault key, kept in the
//! vault's meta (`emergency`) and protected by the OS key on top, so it opens only for this account
//! on this computer, as the passphrase does. Inside: a random salt, when it was made, and the vault
//! key sealed with AES-256-GCM under `HKDF-SHA256(salt, code, "keylo:vault:emergency-kek:v1")`, with
//! the salt in the associated data. No slow key derivation: the code is 150 random bits, not
//! something a person chose, so there's nothing to guess faster than by trying every code, and
//! stretching it would add nothing but waiting. Nothing stored here unlocks anything without the
//! code, and the code itself is never stored, logged or sent anywhere.
//!
//! **One at a time, used once.** Making a code replaces the one before. Unlocking with a code cancels
//! it in the same step, so the person is shown a new one. Replacing the vault key (setting or
//! changing the passphrase, the panic button) cancels it in the rotation's own transaction, and
//! removing the passphrase cancels it too, like the Hello wrap: a code never outlives the key it
//! wrapped. An unlock also checks the key it got against the vault's integrity record before using
//! it, so a code can't half-work.

use chrono::{DateTime, Utc};
use hkdf::Hkdf;
use rusqlite::{Connection, OpenFlags, TransactionBehavior};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::{check_state, db_err, derive_keys, has_meta_table, meta_value, SqliteVault};
use crate::crypto::{open, seal};
use keylo_core::{bail, Error, Result};

/// The meta key the wrap is kept under.
pub(super) const META: &str = "emergency";
const AAD: &[u8] = b"keylo:vault:emergency:v1:";
const KEK_INFO: &[u8] = b"keylo:vault:emergency-kek:v1";
const CHECK_TAG: &[u8] = b"keylo:emergency-code:check:v1:";
/// The stored wrap's format: this tag, the salt, when it was made (ms since 1970, LE), the sealed key.
const MAGIC: &[u8; 4] = b"KEC1";
const SALT: usize = 16;

/// Crockford's base32: no I, L, O or U.
const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
/// Random symbols in a code (5 bits each: 150 bits).
const DATA: usize = 30;
/// Check symbols after them.
const CHECK: usize = 2;
/// Symbols in a printed group.
const GROUP: usize = 4;

// ---------------------------------------------------------------------------- the code

/// A new code, formatted to print: 8 groups of 4, joined by dashes.
pub(crate) fn new_code() -> Zeroizing<String> {
    let mut raw = Zeroizing::new([0u8; DATA]);
    rand::Rng::fill_bytes(&mut rand::rng(), &mut raw[..]);
    // 256 is a multiple of 32, so the low 5 bits of a random byte are uniform.
    let data: Zeroizing<Vec<u8>> = Zeroizing::new(raw.iter().map(|b| ALPHABET[(b & 31) as usize]).collect());
    let mut all = Zeroizing::new(data.to_vec());
    all.extend_from_slice(&check_symbols(&data));
    let mut out = Zeroizing::new(String::with_capacity(DATA + CHECK + (DATA + CHECK) / GROUP));
    for (i, c) in all.iter().enumerate() {
        if i > 0 && i % GROUP == 0 {
            out.push('-');
        }
        out.push(*c as char);
    }
    out
}

/// The 2 check symbols for the 30 data symbols: the first 10 bits of a SHA-256 over them.
fn check_symbols(data: &[u8]) -> [u8; CHECK] {
    let mut h = Sha256::new();
    h.update(CHECK_TAG);
    h.update(data);
    let d = h.finalize();
    let bits = ((d[0] as u16) << 2) | ((d[1] as u16) >> 6);
    [ALPHABET[(bits >> 5) as usize], ALPHABET[(bits & 31) as usize]]
}

/// The 30 data symbols of a typed code, in canonical form (upper case, I/L read as 1, O as 0), with
/// spaces and dashes ignored. Errors say what's wrong in plain words, before the vault is tried.
pub(crate) fn parse(typed: &str) -> Result<Zeroizing<Vec<u8>>> {
    let mut symbols = Zeroizing::new(Vec::with_capacity(DATA + CHECK));
    for c in typed.chars() {
        let c = match c.to_ascii_uppercase() {
            ' ' | '-' | '\t' | '\u{2010}'..='\u{2015}' => continue,
            'I' | 'L' => '1',
            'O' => '0',
            c => c,
        };
        if !c.is_ascii() || !ALPHABET.contains(&(c as u8)) {
            bail!("That isn't an emergency code: it has a character codes don't use ('{}'). Codes use the digits 0-9 and the letters A-Z except U.", if c.is_control() { ' ' } else { c });
        }
        symbols.push(c as u8);
    }
    if symbols.len() != DATA + CHECK {
        bail!("An emergency code has {} characters (8 groups of 4). That one has {}.", DATA + CHECK, symbols.len());
    }
    if check_symbols(&symbols[..DATA]) != symbols[DATA..] {
        bail!("That emergency code has a typo. Check each group against your paper and try again.");
    }
    Ok(Zeroizing::new(symbols[..DATA].to_vec()))
}

/// The key that seals the vault key for a code (its 30 canonical data symbols) and a salt.
fn kek(data: &[u8], salt: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let mut k = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(Some(salt), data).expand(KEK_INFO, &mut k[..]).map_err(|_| Error::msg("HKDF failed."))?;
    Ok(k)
}

fn aad(salt: &[u8]) -> Vec<u8> {
    let mut a = AAD.to_vec();
    a.extend_from_slice(salt);
    a
}

/// A stored wrap, once the OS key has unsealed it.
struct Wrap<'a> {
    salt: &'a [u8],
    made_ms: i64,
    sealed: &'a [u8],
}

fn read_wrap(plain: &[u8]) -> Result<Wrap<'_>> {
    if plain.len() < 4 + SALT + 8 || &plain[..4] != MAGIC {
        bail!("Keylo's vault: its emergency code is damaged. Make a new one in Settings.");
    }
    Ok(Wrap {
        salt: &plain[4..4 + SALT],
        made_ms: i64::from_le_bytes(plain[4 + SALT..4 + SALT + 8].try_into().expect("8 bytes")),
        sealed: &plain[4 + SALT + 8..],
    })
}

// ---------------------------------------------------------------------------- the vault

impl SqliteVault {
    /// A read-only connection to the vault file, or None when there's no set-up vault yet.
    fn read_only(&self) -> Result<Option<Connection>> {
        if !self.path.is_file() {
            return Ok(None);
        }
        let conn = Connection::open_with_flags(&self.path, OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX)
            .map_err(|e| Error::msg(format!("Couldn't open Keylo's vault ({}): {e}", self.path.display())))?;
        Ok(if has_meta_table(&conn)? { Some(conn) } else { None })
    }

    fn read_write(&self) -> Result<Connection> {
        let conn = Connection::open_with_flags(&self.path, OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX)
            .map_err(|e| Error::msg(format!("Couldn't open Keylo's vault ({}): {e}", self.path.display())))?;
        conn.busy_timeout(std::time::Duration::from_secs(30)).map_err(db_err)?;
        Ok(conn)
    }

    /// Whether an emergency code is set up for this vault. Readable while it's locked.
    pub(crate) fn has_emergency_code(&self) -> Result<bool> {
        Ok(match self.read_only()? {
            Some(conn) => !meta_value(&conn, META)?.is_empty(),
            None => false,
        })
    }

    /// When the current emergency code was made, or None when there's none.
    pub(crate) fn emergency_code_made(&self) -> Result<Option<DateTime<Utc>>> {
        let Some(conn) = self.read_only()? else { return Ok(None) };
        let stored = meta_value(&conn, META)?;
        if stored.is_empty() {
            return Ok(None);
        }
        let plain = self.os_key.unprotect(&stored).map_err(|e| Error::msg(format!("Couldn't read the vault's emergency code: {e}")))?;
        let wrap = read_wrap(&plain)?;
        Ok(Some(DateTime::<Utc>::from_timestamp_millis(wrap.made_ms).unwrap_or_default()))
    }

    /// Makes a new emergency code, replacing any earlier one, and returns it to show once. Needs a
    /// master passphrase, and the vault unlocked (a live session) or `passphrase`. The key it wraps is
    /// checked against the vault first, in the same transaction that stores the wrap, so a rotation
    /// in another process can't leave it wrapping an old key.
    pub(crate) fn new_emergency_code(&self, passphrase: Option<&str>) -> Result<Zeroizing<String>> {
        if !self.path.is_file() {
            bail!("There's no Keylo vault yet.");
        }
        let mut conn = self.read_write()?;
        if meta_value(&conn, "guard")?.as_slice() != b"passphrase" {
            bail!("Set a master passphrase first. An emergency code is a way back in when the passphrase is forgotten; without one, the vault opens with your account alone.");
        }
        let vault_key = self.vault_key_now(passphrase)?;
        if vault_key.len() != 32 {
            bail!("Keylo's vault is damaged: its key isn't valid.");
        }
        let code = new_code();
        let data = parse(&code)?;
        let mut salt = [0u8; SALT];
        rand::Rng::fill_bytes(&mut rand::rng(), &mut salt);
        let sealed = seal(&kek(&data, &salt)?[..], &vault_key, &aad(&salt))?;
        let mut plain = Zeroizing::new(MAGIC.to_vec());
        plain.extend_from_slice(&salt);
        plain.extend_from_slice(&Utc::now().timestamp_millis().to_le_bytes());
        plain.extend_from_slice(&sealed);
        let stored = self.os_key.protect(&plain)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(db_err)?;
        check_state(&tx, &derive_keys(&vault_key)?.mac).map_err(|_| Error::msg("The vault's key changed while the code was being made. Unlock again and make a new one."))?;
        tx.execute("INSERT OR REPLACE INTO meta (key, value) VALUES (?1, ?2)", rusqlite::params![META, stored]).map_err(db_err)?;
        tx.commit().map_err(db_err)?;
        Ok(code)
    }

    /// Cancels the emergency code. False when there was none.
    pub(crate) fn cancel_emergency_code(&self) -> Result<bool> {
        if !self.has_emergency_code()? {
            return Ok(false);
        }
        let conn = self.read_write()?;
        Ok(conn.execute("DELETE FROM meta WHERE key = ?1", [META]).map_err(db_err)? > 0)
    }

    /// Unlocks with the emergency code `typed`, and cancels it: a code works once. Caches the session
    /// so the CLI and MCP server follow, exactly as a passphrase unlock does.
    pub(crate) fn unlock_emergency(&self, typed: &str) -> Result<()> {
        let data = parse(typed)?;
        let mut conn = self.read_write()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(db_err)?;
        let stored = meta_value(&tx, META)?;
        if stored.is_empty() {
            bail!("This vault has no emergency code. A code stops working once it's used, when the master passphrase is set, changed or removed, and when you make a new one.");
        }
        let plain = self.os_key.unprotect(&stored).map_err(|e| Error::msg(format!("Couldn't open Keylo's vault: {e}")))?;
        let wrap = read_wrap(&plain)?;
        let vault_key = open(&kek(&data, wrap.salt)?[..], wrap.sealed, &aad(wrap.salt))
            .ok_or_else(|| Error::msg("That emergency code doesn't unlock this vault. It may be an older code: only the newest one works."))?;
        if vault_key.len() != 32 {
            bail!("Keylo's vault is damaged: its key isn't valid.");
        }
        // The key must be the vault's key now, before anything is shared or cancelled.
        check_state(&tx, &derive_keys(&vault_key)?.mac)
            .map_err(|_| Error::msg("That emergency code no longer matches this vault. Unlock with your passphrase, or restore from sync or a backup."))?;
        tx.execute("DELETE FROM meta WHERE key = ?1", [META]).map_err(db_err)?;
        tx.commit().map_err(db_err)?;
        drop(conn);
        self.write_session_key(&vault_key)?;
        let mut g = self.opened.lock().unwrap();
        self.drop_if_stale(&mut g);
        if g.is_none() {
            *g = Some(self.open(None)?);
        }
        Ok(())
    }
}

/// Inside a rotation or a passphrase removal (`tx`): removes the emergency code, which wrapped the
/// key being replaced or sits on the passphrase being removed. Whether there was one.
pub(super) fn cancel_in(tx: &Connection) -> Result<bool> {
    Ok(tx.execute("DELETE FROM meta WHERE key = ?1", [META]).map_err(db_err)? > 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sqlite_vault::OsKey;
    use keylo_core::platform::CredentialStore;
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    const PASS: &str = "correct horse battery staple";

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

    fn temp(name: &str) -> (PathBuf, SqliteVault) {
        let dir = std::env::temp_dir().join(format!("keylo-emergency-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        (dir.clone(), SqliteVault::new(dir.join("keylo.db"), Box::new(TestKey)))
    }

    fn put(v: &SqliteVault, name: &str, value: &[u8]) {
        let mut blob = vec![0x01];
        blob.extend_from_slice(value);
        v.write(name, &blob, None, None, &BTreeMap::new()).unwrap();
    }

    fn reads(v: &SqliteVault, name: &str) -> Vec<u8> {
        v.read(name).unwrap().unwrap().blob[1..].to_vec()
    }

    /// A vault with a passphrase and one secret, locked, with an emergency code. Returns the code.
    fn locked_with_code(v: &SqliteVault) -> Zeroizing<String> {
        put(v, "keylo:a", b"one");
        v.set_passphrase(None, Some(PASS)).unwrap();
        let code = v.new_emergency_code(None).unwrap();
        v.lock();
        code
    }

    #[test]
    fn a_code_has_150_random_bits_in_8_groups_and_reads_back_however_typed() {
        let code = new_code();
        assert_eq!(code.len(), 8 * 4 + 7);
        assert!(code.split('-').all(|g| g.len() == 4));
        let data = parse(&code).unwrap();
        assert_eq!(data.len(), 30);
        // Lower case, spaces instead of dashes, and look-alikes all read the same.
        let typed = code.to_lowercase().replace('-', " ").replace('1', "l").replace('0', "o");
        assert_eq!(parse(&typed).unwrap(), data);
        assert_ne!(new_code(), new_code());
    }

    #[test]
    fn a_typo_is_caught_before_the_vault_is_tried() {
        let code = new_code();
        let mut caught = 0;
        // Every single-symbol change at every position: nearly all are caught (10 check bits).
        for pos in code.char_indices().filter(|(_, c)| *c != '-').map(|(i, _)| i) {
            for &a in ALPHABET.iter() {
                if a as char == code.as_bytes()[pos] as char {
                    continue;
                }
                let mut typo = code.as_bytes().to_vec();
                typo[pos] = a;
                if parse(std::str::from_utf8(&typo).unwrap()).is_err() {
                    caught += 1;
                }
            }
        }
        assert!(caught >= 32 * 31 * 99 / 100, "caught {caught} of {}", 32 * 31);
        assert!(parse("ABCD-EFGH").unwrap_err().to_string().contains("32 characters"));
        assert!(parse(&format!("{}U", &code[..code.len() - 1])).unwrap_err().to_string().contains("character"));
    }

    #[test]
    fn the_code_unlocks_once_and_is_then_cancelled() {
        let (dir, v) = temp("once");
        let code = locked_with_code(&v);
        assert!(v.has_emergency_code().unwrap());
        assert!(v.emergency_code_made().unwrap().is_some());
        // Nothing opens without it.
        assert!(!v.try_unlock_quietly().unwrap());
        // A wrong (but well-formed) code doesn't open it, and doesn't use the code up.
        assert!(v.unlock_emergency(&new_code()).is_err());
        assert!(v.has_emergency_code().unwrap());
        v.unlock_emergency(&code.to_lowercase()).unwrap();
        assert_eq!(reads(&v, "keylo:a"), b"one");
        // Used: cancelled, so it can't open the vault again.
        assert!(!v.has_emergency_code().unwrap());
        v.lock();
        assert!(v.unlock_emergency(&code).unwrap_err().to_string().contains("no emergency code"));
        // The passphrase still works.
        v.unlock(PASS).unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_new_code_replaces_the_old_one() {
        let (dir, v) = temp("replace");
        let old = locked_with_code(&v);
        v.unlock(PASS).unwrap();
        let new = v.new_emergency_code(None).unwrap();
        v.lock();
        assert!(v.unlock_emergency(&old).is_err(), "the old code no longer works");
        v.unlock_emergency(&new).unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn it_needs_a_passphrase_and_is_cancelled_when_the_key_or_passphrase_changes() {
        let (dir, v) = temp("rotate");
        put(&v, "keylo:a", b"one");
        assert!(v.new_emergency_code(None).unwrap_err().to_string().contains("master passphrase first"));
        v.set_passphrase(None, Some(PASS)).unwrap();
        let code = v.new_emergency_code(None).unwrap();
        // Changing the passphrase replaces the key: the code goes, and the report says so.
        let r = v.change_passphrase(Some(PASS), Some("another long passphrase")).unwrap();
        assert!(r.emergency_code_removed && !r.hello_removed);
        assert!(!v.has_emergency_code().unwrap());
        v.lock();
        assert!(v.unlock_emergency(&code).is_err());
        // The panic button's rotation too.
        v.unlock("another long passphrase").unwrap();
        v.new_emergency_code(None).unwrap();
        assert!(v.rotate_key(Some("a third long passphrase")).unwrap().emergency_code_removed);
        assert!(!v.has_emergency_code().unwrap());
        // And removing the passphrase. (A rotation ends the shared session: unlock again first.)
        v.lock();
        v.unlock("a third long passphrase").unwrap();
        v.new_emergency_code(None).unwrap();
        assert!(v.change_passphrase(Some("a third long passphrase"), None).unwrap().emergency_code_removed);
        assert!(!v.has_emergency_code().unwrap());
        assert_eq!(reads(&v, "keylo:a"), b"one");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_stale_wrap_never_half_works() {
        let (dir, v) = temp("stale");
        let code = locked_with_code(&v);
        // Keep the wrap of the current key, rotate (which removes it), then put the old wrap back.
        let db = dir.join("keylo.db");
        let old = meta_value(&Connection::open(&db).unwrap(), META).unwrap();
        v.unlock(PASS).unwrap();
        v.rotate_key(Some(PASS)).unwrap();
        v.lock();
        Connection::open(&db).unwrap().execute("INSERT INTO meta (key, value) VALUES (?1, ?2)", rusqlite::params![META, old]).unwrap();
        let err = v.unlock_emergency(&code).unwrap_err().to_string();
        assert!(err.contains("no longer matches"), "{err}");
        // Nothing was shared: the vault is still locked, and the stale wrap wasn't used up.
        assert!(!v.try_unlock_quietly().unwrap());
        assert!(v.has_emergency_code().unwrap());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn the_wrap_holds_neither_the_code_nor_the_key() {
        let (dir, v) = temp("opaque");
        let code = locked_with_code(&v);
        let db = dir.join("keylo.db");
        let stored = meta_value(&Connection::open(&db).unwrap(), META).unwrap();
        let plain = TestKey.unprotect(&stored).unwrap();
        let text = String::from_utf8_lossy(&plain).to_string();
        assert!(!text.contains(&code[..9]) && !text.contains(&code.replace('-', "")[..8]));
        let _ = std::fs::remove_dir_all(dir);
    }
}
