//! KeePass's own database file (`.kdbx`, and KeePass 1's `.kdb`), opened with its master password,
//! key file or both, and read straight into the password import (`pm_import`), so the preview,
//! "already there" and choices work as for a CSV. Nothing is written back to the file.
//!
//! What comes along:
//! - Each group becomes a folder, by its full path under the database's top group ("Banking/Cards").
//! - The title, user name, password, website and notes, and the entry's tags.
//! - One-time codes, in the forms KeePassXC and KeePass write them: an `otp` field with an
//!   `otpauth://` link (or KeeOtp's `key=…`), KeePass 2's `TimeOtp-*` fields, and the older
//!   `TOTP Seed` and `TOTP Settings`.
//! - KeePassXC's passkeys (`KPEX_PASSKEY_*`), each as a Passkey secret beside its login.
//! - Other fields: plain ones are added to the notes as "Name: value". Hidden (protected) ones
//!   aren't, because notes aren't encrypted everywhere: they're named as left out.
//! - Expired entries are tagged "expired".
//!
//! Left out: the recycle bin (KeePass 1's "Backup" group), the entry templates group, KeePass 1's
//! own settings (its "Meta-Info" entries), attached files (named as left out) and each entry's
//! history.

use std::io::Read;
use std::path::{Path, PathBuf};

use ::keepass::db::{fields, EntryRef, GroupRef};
use ::keepass::{Database, DatabaseKey};
use zeroize::Zeroizing;

use crate::passkey::Passkey;
use crate::pm_import::{Entry, SkippedRow};
use crate::{bail, Error, Result};

/// The most Keylo reads from a database or key file.
const MAX_FILE_BYTES: u64 = 512 * 1024 * 1024;
const MAX_KEY_FILE_BYTES: u64 = 1024 * 1024;

/// What opens a KeePass database: its master password, its key file, or both.
#[derive(Default)]
pub struct KeePassKey {
    pub password: Option<Zeroizing<String>>,
    pub key_file: Option<PathBuf>,
}

/// A KeePass database file (by its first bytes): KeePass 2's `.kdbx` or KeePass 1's `.kdb`.
pub fn is_keepass(path: &Path) -> bool {
    let mut start = [0u8; 8];
    std::fs::File::open(path).and_then(|mut f| f.read_exact(&mut start)).is_ok()
        && start[..4] == [0x03, 0xD9, 0xA2, 0x9A]
        && matches!(start[4..], [0x67, 0xFB, 0x4B, 0xB5] | [0x66, 0xFB, 0x4B, 0xB5] | [0x65, 0xFB, 0x4B, 0xB5])
}

fn open(path: &Path, key: &KeePassKey) -> Result<Database> {
    let mut db_key = DatabaseKey::new();
    if let Some(password) = key.password.as_deref() {
        // An empty password is still a password in KeePass, but only with a key file beside it.
        if !password.is_empty() || key.key_file.is_none() {
            db_key = db_key.with_password(password);
        }
    }
    if let Some(key_file) = &key.key_file {
        let file = std::fs::File::open(key_file).map_err(|e| Error::msg(format!("Couldn't open the key file {}: {e}", key_file.display())))?;
        let mut bytes = Zeroizing::new(Vec::new());
        file.take(MAX_KEY_FILE_BYTES + 1).read_to_end(&mut bytes).map_err(|e| Error::msg(format!("Couldn't read the key file {}: {e}", key_file.display())))?;
        if bytes.len() as u64 > MAX_KEY_FILE_BYTES {
            bail!("{} is too large to be a KeePass key file.", key_file.display());
        }
        db_key = db_key.with_keyfile(&mut bytes.as_slice()).map_err(|e| Error::msg(format!("Couldn't read the key file: {e}")))?;
    }
    if db_key.is_empty() {
        bail!("Enter the database's master password, or choose its key file.");
    }

    let file = std::fs::File::open(path).map_err(|e| Error::msg(format!("Couldn't open {}: {e}", path.display())))?;
    let mut data = Zeroizing::new(Vec::new());
    file.take(MAX_FILE_BYTES + 1).read_to_end(&mut data).map_err(|e| Error::msg(format!("Couldn't read {}: {e}", path.display())))?;
    if data.len() as u64 > MAX_FILE_BYTES {
        bail!("This KeePass database is too large to read.");
    }
    use ::keepass::db::DatabaseOpenError as E;
    use ::keepass::error::DatabaseKeyError as K;
    Database::parse(&data, db_key).map_err(|e| match e {
        E::Key(K::IncorrectKey) => Error::msg("The master password or key file is wrong."),
        E::Key(K::InvalidKeyFile | K::Xml(_)) => Error::msg("That key file isn't one KeePass made."),
        E::UnsupportedVersion | E::VersionParse(_) => Error::msg("This KeePass database's version isn't one Keylo can read."),
        other => Error::msg(format!("Keylo couldn't read this KeePass database: {other}")),
    })
}

/// Reads every entry of the database at `path` (see the module notes for what comes along).
pub(crate) fn read(path: &Path, key: &KeePassKey) -> Result<(String, Vec<Entry>, Vec<SkippedRow>)> {
    let db = open(path, key)?;
    let mut leave_out = Vec::new();
    if db.meta.recyclebin_enabled != Some(false) {
        leave_out.extend(db.meta.recyclebin_uuid);
    }
    leave_out.extend(db.meta.entry_templates_group);

    // KeePass 1 keeps old copies of entries in a top-level "Backup" group: its recycle bin.
    let kdb = matches!(db.config.version, ::keepass::DatabaseVersion::KDB(_));
    if kdb {
        leave_out.extend(db.root().groups().filter(|g| g.name == "Backup").map(|g| g.id().uuid()));
    }

    let mut entries = Vec::new();
    let skipped = Vec::new();
    let mut row = 0;
    walk(db.root(), "", &leave_out, &mut row, &mut entries);
    if kdb {
        // KeePass 1's own settings, stored as entries.
        entries.retain(|e| !(e.title == "Meta-Info" && e.username == "SYSTEM" && e.url == "$"));
    }
    Ok(("KeePass".into(), entries, skipped))
}

fn walk(group: GroupRef<'_>, path: &str, leave_out: &[uuid::Uuid], row: &mut usize, out: &mut Vec<Entry>) {
    for entry in group.entries() {
        *row += 1;
        out.push(entry_of(&entry, path, *row));
    }
    for child in group.groups() {
        if leave_out.contains(&child.id().uuid()) {
            continue;
        }
        // A "/" inside a group's name would read as a deeper folder.
        let name = child.name.trim().replace('/', "-");
        let child_path = match (path.is_empty(), name.is_empty()) {
            (_, true) => path.to_string(),
            (true, false) => name,
            (false, false) => format!("{path}/{name}"),
        };
        walk(child, &child_path, leave_out, row, out);
    }
}

/// Fields read into their own place, never into the notes.
const ONE_TIME_CODE_FIELDS: &[&str] = &[
    "otp",
    "TimeOtp-Secret-Base32",
    "TimeOtp-Secret",
    "TimeOtp-Secret-Hex",
    "TimeOtp-Secret-Base64",
    "TimeOtp-Period",
    "TimeOtp-Length",
    "TimeOtp-Algorithm",
    "TOTP Seed",
    "TOTP Settings",
];
const PASSKEY_PREFIX: &str = "KPEX_PASSKEY_";

fn entry_of(entry: &EntryRef<'_>, folder: &str, row: usize) -> Entry {
    let get = |name: &str| entry.get(name).unwrap_or("").to_string();
    let mut e = Entry {
        title: get(fields::TITLE).trim().to_string(),
        url: get(fields::URL).trim().to_string(),
        username: get(fields::USERNAME).trim().to_string(),
        password: Zeroizing::new(get(fields::PASSWORD)),
        totp: Zeroizing::new(one_time_code(entry).unwrap_or_default()),
        notes: Zeroizing::new(get(fields::NOTES)),
        folder: folder.to_string(),
        folder_is_path: true,
        row,
        tags: entry.tags.iter().map(|t| t.trim().to_string()).filter(|t| !t.is_empty()).collect(),
        modified: entry.times.last_modification.map(|t| t.and_utc()),
        ..Default::default()
    };
    if entry.times.expires == Some(true) && entry.times.expiry < chrono::Utc::now().naive_utc() {
        e.tags.push("expired".into());
    }

    if entry.get("KPEX_PASSKEY_PRIVATE_KEY_PEM").is_some() {
        match passkey_of(entry) {
            Ok(p) => e.passkeys.push(p),
            Err(err) => e.warnings.push(format!("Its passkey was left out: {err}")),
        }
    }

    // The other fields: plain ones into the notes; hidden ones named as left out.
    let mut extra: Vec<(&str, &str)> = Vec::new();
    let mut hidden: Vec<&str> = Vec::new();
    let mut names: Vec<&String> = entry.fields.keys().collect();
    names.sort();
    for name in names {
        if fields::KNOWN_FIELDS.contains(&name.as_str()) || ONE_TIME_CODE_FIELDS.contains(&name.as_str()) || name.starts_with(PASSKEY_PREFIX) {
            continue;
        }
        let value = &entry.fields[name];
        if value.get().trim().is_empty() {
            continue;
        }
        if value.is_protected() {
            hidden.push(name);
        } else {
            extra.push((name, value.get()));
        }
    }
    if !extra.is_empty() {
        let mut text: String = e.notes.trim_end().to_string();
        if !text.is_empty() {
            text.push_str("\n\n");
        }
        text.push_str(&extra.iter().map(|(k, v)| format!("{k}: {v}")).collect::<Vec<_>>().join("\n"));
        e.notes = Zeroizing::new(text);
    }
    if !hidden.is_empty() {
        e.warnings.push(format!("Left out (hidden fields Keylo has no place for): {}.", hidden.join(", ")));
    }
    let files: Vec<&str> = entry.attachments_named().map(|(name, _)| name).filter(|name| !name.trim().is_empty()).collect();
    if !files.is_empty() {
        e.warnings.push(format!("Attached files weren't imported: {}. Add them to Keylo yourself.", files.join(", ")));
    }

    // A bare note: nothing to sign in with.
    if e.password.is_empty() && e.totp.is_empty() && e.username.is_empty() && e.url.is_empty() && e.passkeys.is_empty() && !e.notes.trim().is_empty() {
        e.note_only = true;
    }
    e
}

/// The entry's one-time code setup, as an `otpauth://` link.
fn one_time_code(entry: &EntryRef<'_>) -> Option<String> {
    let field = |name: &str| entry.get(name).map(str::trim).filter(|v| !v.is_empty());
    let label = entry.get(fields::TITLE).map(str::trim).filter(|t| !t.is_empty()).unwrap_or("Keylo");
    let label = encode(label);

    if let Some(otp) = field("otp") {
        if otp.to_ascii_lowercase().starts_with("otpauth://") {
            return Some(otp.to_string());
        }
        // KeeOtp: key=SECRET&step=30&size=6&otpHashMode=Sha256
        let params: Vec<(&str, &str)> = otp.split('&').filter_map(|p| p.split_once('=')).collect();
        let param = |k: &str| params.iter().find(|(name, _)| name.eq_ignore_ascii_case(k)).map(|(_, v)| *v);
        if let Some(secret) = param("key") {
            let mut uri = format!("otpauth://totp/{label}?secret={}", clean_secret(secret));
            if let Some(step) = param("step").filter(|s| s.parse::<u32>().is_ok()) {
                uri.push_str(&format!("&period={step}"));
            }
            if let Some(size) = param("size").filter(|s| s.parse::<u32>().is_ok()) {
                uri.push_str(&format!("&digits={size}"));
            }
            if let Some(alg) = param("otpHashMode").and_then(algorithm) {
                uri.push_str(&format!("&algorithm={alg}"));
            }
            return Some(uri);
        }
        // A bare secret.
        return Some(format!("otpauth://totp/{label}?secret={}", clean_secret(otp)));
    }

    // KeePass 2.47 and later.
    let secret = field("TimeOtp-Secret-Base32")
        .map(clean_secret)
        .or_else(|| field("TimeOtp-Secret").map(|s| base32(s.as_bytes())))
        .or_else(|| field("TimeOtp-Secret-Hex").and_then(|h| hex::decode(h.replace(' ', "")).ok()).map(|b| base32(&b)))
        .or_else(|| {
            use base64::Engine;
            field("TimeOtp-Secret-Base64").and_then(|b| base64::engine::general_purpose::STANDARD.decode(b).ok()).map(|b| base32(&b))
        });
    if let Some(secret) = secret {
        let mut uri = format!("otpauth://totp/{label}?secret={secret}");
        if let Some(period) = field("TimeOtp-Period").filter(|s| s.parse::<u32>().is_ok()) {
            uri.push_str(&format!("&period={period}"));
        }
        if let Some(digits) = field("TimeOtp-Length").filter(|s| s.parse::<u32>().is_ok()) {
            uri.push_str(&format!("&digits={digits}"));
        }
        if let Some(alg) = field("TimeOtp-Algorithm").and_then(algorithm) {
            uri.push_str(&format!("&algorithm={alg}"));
        }
        return Some(uri);
    }

    // KeeTrayTOTP and older KeePassXC: "TOTP Seed", with "TOTP Settings" as "30;6".
    let seed = field("TOTP Seed")?;
    let mut uri = format!("otpauth://totp/{label}?secret={}", clean_secret(seed));
    if let Some((period, digits)) = field("TOTP Settings").and_then(|s| s.split_once(';')) {
        if period.trim().parse::<u32>().is_ok() {
            uri.push_str(&format!("&period={}", period.trim()));
        }
        // "S" means Steam's codes, which Keylo doesn't make: the digits are left at the default.
        if digits.trim().parse::<u32>().is_ok() {
            uri.push_str(&format!("&digits={}", digits.trim()));
        }
    }
    Some(uri)
}

fn clean_secret(s: &str) -> String {
    s.chars().filter(|c| !matches!(c, ' ' | '-')).collect::<String>().to_ascii_uppercase()
}

fn algorithm(name: &str) -> Option<&'static str> {
    match name.to_ascii_uppercase().replace('-', "").as_str() {
        "SHA1" | "HMACSHA1" => Some("SHA1"),
        "SHA256" | "HMACSHA256" => Some("SHA256"),
        "SHA512" | "HMACSHA512" => Some("SHA512"),
        _ => None,
    }
}

/// RFC 4648 base32, without padding.
fn base32(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = String::new();
    let (mut buffer, mut bits) = (0u32, 0u32);
    for &b in bytes {
        buffer = (buffer << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            out.push(ALPHABET[((buffer >> (bits - 5)) & 31) as usize] as char);
            bits -= 5;
        }
    }
    if bits > 0 {
        out.push(ALPHABET[((buffer << (5 - bits)) & 31) as usize] as char);
    }
    out
}

/// Percent-encodes a label for an `otpauth://` link.
fn encode(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// KeePassXC's passkey, from its `KPEX_PASSKEY_*` fields.
fn passkey_of(entry: &EntryRef<'_>) -> Result<Passkey> {
    use base64::Engine;
    let field = |name: &str| entry.get(name).map(str::trim).unwrap_or("");
    let b64url = |name: &str| -> Result<Vec<u8>> {
        let v = field(name);
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(v.trim_end_matches('='))
            .or_else(|_| base64::engine::general_purpose::STANDARD.decode(v))
            .map_err(|_| Error::msg(format!("its {name} isn't readable")))
    };
    let rp_id = field("KPEX_PASSKEY_RELYING_PARTY");
    if rp_id.is_empty() {
        bail!("it has no website");
    }
    let user_name = match field("KPEX_PASSKEY_USERNAME") {
        "" => entry.get(fields::USERNAME).unwrap_or("").trim(),
        name => name,
    };
    let pem = field("KPEX_PASSKEY_PRIVATE_KEY_PEM");
    let body: String = pem.lines().map(str::trim).filter(|l| !l.starts_with("-----")).collect();
    let pkcs8 = Zeroizing::new(base64::engine::general_purpose::STANDARD.decode(body).map_err(|_| Error::msg("its private key isn't readable"))?);
    Passkey::from_parts(rp_id, user_name, user_name, &b64url("KPEX_PASSKEY_USER_HANDLE")?, &b64url("KPEX_PASSKEY_CREDENTIAL_ID")?, &pkcs8)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use ::keepass::config::{DatabaseConfig, KdfConfig};

    /// A small KDBX 4 database for tests, saved with `password` (and fast key derivation).
    pub(crate) fn sample(path: &Path, password: &str, build: impl FnOnce(&mut Database)) {
        let mut config = DatabaseConfig::default();
        config.kdf_config = KdfConfig::Aes { rounds: 10 };
        let mut db = Database::with_config(config);
        build(&mut db);
        let mut file = std::fs::File::create(path).unwrap();
        db.save(&mut file, DatabaseKey::new().with_password(password)).unwrap();
    }

    fn temp(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("keylo-kp-{}-{name}", uuid::Uuid::new_v4().simple()))
    }

    fn key(password: &str) -> KeePassKey {
        KeePassKey { password: Some(Zeroizing::new(password.into())), key_file: None }
    }

    #[test]
    fn reads_groups_fields_codes_and_leaves_out_the_recycle_bin() {
        let path = temp("db.kdbx");
        sample(&path, "demo pass", |db| {
            let mut root = db.root_mut();
            root.add_entry().edit(|e| {
                e.set_unprotected(fields::TITLE, "Top");
                e.set_protected(fields::PASSWORD, "top-pw");
            });
            let mut banking = root.add_group();
            banking.name = "Banking".into();
            let mut cards = banking.add_group();
            cards.name = "Cards / Old".into();
            cards.add_entry().edit(|e| {
                e.set_unprotected(fields::TITLE, "Example Bank");
                e.set_unprotected(fields::USERNAME, "pat");
                e.set_protected(fields::PASSWORD, "s3cret!");
                e.set_unprotected(fields::URL, "https://bank.example.com");
                e.set_unprotected(fields::NOTES, "Branch 12");
                e.set_unprotected("Customer number", "778");
                e.set_protected("Security answer", "blue");
                e.set_protected("otp", "otpauth://totp/Bank?secret=JBSWY3DPEHPK3PXP");
                e.tags.push("money".into());
            });
            let mut bin = root.add_group();
            bin.name = "Recycle Bin".into();
            let bin_id = bin.id().uuid();
            bin.add_entry().edit(|e| {
                e.set_unprotected(fields::TITLE, "Deleted");
                e.set_protected(fields::PASSWORD, "gone");
            });
            db.meta.recyclebin_enabled = Some(true);
            db.meta.recyclebin_uuid = Some(bin_id);
        });
        assert!(is_keepass(&path));

        let (format, entries, skipped) = read(&path, &key("demo pass")).unwrap();
        assert_eq!(format, "KeePass");
        assert!(skipped.is_empty());
        assert_eq!(entries.len(), 2, "the recycle bin is left out");
        let top = entries.iter().find(|e| e.title == "Top").unwrap();
        assert_eq!(top.folder, "");
        let bank = entries.iter().find(|e| e.title == "Example Bank").unwrap();
        assert_eq!(bank.folder, "Banking/Cards - Old");
        assert!(bank.folder_is_path);
        assert_eq!(bank.username, "pat");
        assert_eq!(bank.password.as_str(), "s3cret!");
        assert_eq!(bank.url, "https://bank.example.com");
        assert_eq!(bank.totp.as_str(), "otpauth://totp/Bank?secret=JBSWY3DPEHPK3PXP");
        assert_eq!(bank.notes.as_str(), "Branch 12\n\nCustomer number: 778");
        assert!(!bank.notes.contains("blue"), "a hidden field never goes into the notes");
        assert!(bank.warnings.iter().any(|w| w.contains("Security answer")));
        assert_eq!(bank.tags, vec!["money".to_string()]);
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn a_wrong_password_says_so() {
        let path = temp("db.kdbx");
        sample(&path, "right", |_| {});
        let err = read(&path, &key("wrong")).err().unwrap().to_string();
        assert!(err.contains("master password or key file is wrong"), "{err}");
        let err = read(&path, &KeePassKey::default()).err().unwrap().to_string();
        assert!(err.contains("Enter the database's master password"), "{err}");
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn a_csv_is_not_keepass() {
        let path = temp("a.csv");
        std::fs::write(&path, "name,url,username,password\n").unwrap();
        assert!(!is_keepass(&path));
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn one_time_codes_in_each_form() {
        let path = temp("db.kdbx");
        sample(&path, "p", |db| {
            let mut root = db.root_mut();
            root.add_entry().edit(|e| {
                e.set_unprotected(fields::TITLE, "KeeOtp");
                e.set_protected("otp", "key=jbsw y3dp ehpk 3pxp&step=60&size=8&otpHashMode=Sha256");
            });
            root.add_entry().edit(|e| {
                e.set_unprotected(fields::TITLE, "KeePass 2");
                e.set_protected("TimeOtp-Secret-Base32", "JBSWY3DPEHPK3PXP");
                e.set_unprotected("TimeOtp-Length", "8");
                e.set_unprotected("TimeOtp-Algorithm", "HMAC-SHA-256");
            });
            root.add_entry().edit(|e| {
                e.set_unprotected(fields::TITLE, "Hex");
                e.set_protected("TimeOtp-Secret-Hex", "48656c6c6f2148656c6c");
            });
            root.add_entry().edit(|e| {
                e.set_unprotected(fields::TITLE, "Tray");
                e.set_protected("TOTP Seed", "JBSWY3DPEHPK3PXP");
                e.set_unprotected("TOTP Settings", "30;6");
            });
        });
        let (_, entries, _) = read(&path, &key("p")).unwrap();
        let code = |t: &str| entries.iter().find(|e| e.title == t).unwrap().totp.to_string();
        assert_eq!(code("KeeOtp"), "otpauth://totp/KeeOtp?secret=JBSWY3DPEHPK3PXP&period=60&digits=8&algorithm=SHA256");
        assert_eq!(code("KeePass 2"), "otpauth://totp/KeePass%202?secret=JBSWY3DPEHPK3PXP&digits=8&algorithm=SHA256");
        assert_eq!(code("Hex"), "otpauth://totp/Hex?secret=JBSWY3DPEFEGK3DM");
        assert_eq!(code("Tray"), "otpauth://totp/Tray?secret=JBSWY3DPEHPK3PXP&period=30&digits=6");
        for e in &entries {
            assert!(crate::totp::Totp::parse(&e.totp).is_ok(), "{}", e.totp.as_str());
            assert!(e.notes.is_empty(), "code fields stay out of the notes");
        }
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn keepassxc_passkeys_come_along() {
        use base64::Engine;
        let made = Passkey::generate("example.com", b"user-handle", "pat", "Pat").unwrap();
        let der = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(&made.to_fields()["private_key"]).unwrap();
        let path = temp("db.kdbx");
        sample(&path, "p", |db| {
            db.root_mut().add_entry().edit(|e| {
                e.set_unprotected(fields::TITLE, "Example");
                e.set_unprotected(fields::USERNAME, "pat");
                e.set_unprotected("KPEX_PASSKEY_RELYING_PARTY", "example.com");
                e.set_unprotected("KPEX_PASSKEY_USERNAME", "pat");
                let b64 = |b: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b);
                e.set_unprotected("KPEX_PASSKEY_CREDENTIAL_ID", b64(&made.credential_id));
                e.set_protected("KPEX_PASSKEY_USER_HANDLE", b64(&made.user_handle));
                let body = base64::engine::general_purpose::STANDARD.encode(&der);
                e.set_protected("KPEX_PASSKEY_PRIVATE_KEY_PEM", format!("-----BEGIN PRIVATE KEY-----\n{body}\n-----END PRIVATE KEY-----"));
            });
        });
        let (_, entries, _) = read(&path, &key("p")).unwrap();
        assert_eq!(entries[0].passkeys.len(), 1, "{:?}", entries[0].warnings);
        assert_eq!(entries[0].passkeys[0].rp_id, "example.com");
        assert!(entries[0].warnings.is_empty(), "{:?}", entries[0].warnings);
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn base32_matches_rfc_4648() {
        assert_eq!(base32(b""), "");
        assert_eq!(base32(b"f"), "MY");
        assert_eq!(base32(b"foobar"), "MZXW6YTBOI");
    }
}
