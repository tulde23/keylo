//! Export to a KeePass database (`.kdbx`, KDBX 4): the encrypted counterpart of the CSV export
//! (pm_export), for KeePassXC, KeePass, KeePassDX, Strongbox and any app that opens KeePass files.
//! The counterpart of the KeePass import (kdbx.rs), which reads it back the same way.
//!
//! - Each folder becomes a group, by its path ("Banking/Cards").
//! - A login's user name, password, first website, notes and tags go in KeePass's own fields; its
//!   other websites in `KP2A_URL_1`, `KP2A_URL_2`…, which KeePassXC and Keepass2Android read.
//! - A one-time code goes in `otp` as an `otpauth://` link, as KeePassXC writes it.
//! - Every other field of the secret's type is a field of its own, hidden (protected) when it's
//!   secret, so a card's number or a database's host keeps its name. Photos are attachments.
//! - So is each of its custom fields, protected when it's hidden.
//! - A passkey is an entry with KeePassXC's `KPEX_PASSKEY_*` fields, so KeePassXC can sign in
//!   with it.
//! - A plain secret's value is the password; a multi-line one (a key, a certificate) is in the
//!   notes; a binary one (a keystore, a .p12) is an attachment.
//!
//! Left out: linked secrets (their values live in that vault), and each secret's history.
//! The file is encrypted with the password the person picks (Argon2id, AES-256, ChaCha20 inside).

use std::collections::BTreeMap;
use std::path::Path;

use ::keepass::config::{DatabaseConfig, KdfConfig};
use ::keepass::db::{fields, EntryMut, GroupId, Value};
use ::keepass::{Database, DatabaseKey};
use base64::Engine;
use zeroize::Zeroizing;

use crate::category::leaf;
use crate::pm_export::{write_private, ExportSkip, PasswordExport};
use crate::refs::is_linked;
use crate::secrets::SecretInfo;
use crate::store::SecretStore;
use crate::types::{addresses, decode_text, read_fields, FieldKind, SecretTypeCatalog, SecretTypeDefinition};
use crate::{bail, passkey, Error, Result};

/// The key derivation for the file: Argon2id with 64 MiB and 10 passes, KeePassXC's own default
/// strength (about a second to open on a laptop).
pub fn default_kdf() -> KdfConfig {
    // The Argon2 version comes from the library's own default (1.3), whose type it doesn't export.
    match DatabaseConfig::default().kdf_config {
        KdfConfig::Argon2 { version, .. } | KdfConfig::Argon2id { version, .. } => KdfConfig::Argon2id { iterations: 10, memory: 64 * 1024 * 1024, parallelism: 2, version },
        other => other,
    }
}

/// Writes every secret (or those in `category` and below) to a new KeePass database at `path`,
/// locked with `password`. Overwrites `path`.
pub fn export(path: &Path, password: &str, category: Option<&str>, store: &SecretStore, types: &SecretTypeCatalog) -> Result<PasswordExport> {
    export_with(path, password, category, store, types, default_kdf())
}

pub(crate) fn export_with(path: &Path, password: &str, category: Option<&str>, store: &SecretStore, types: &SecretTypeCatalog, kdf: KdfConfig) -> Result<PasswordExport> {
    if let Some(problem) = crate::backup::check_password(password) {
        bail!("{problem}");
    }
    let category = category.map(|c| c.trim().trim_matches('/')).filter(|c| !c.is_empty());
    let mut config = DatabaseConfig::default();
    config.kdf_config = kdf;
    let mut db = Database::with_config(config);
    db.meta.database_name = Some("Keylo".into());
    db.root_mut().name = "Keylo".into();

    let mut groups: BTreeMap<String, GroupId> = BTreeMap::new();
    let mut skipped = Vec::new();
    let mut exported = 0;
    for info in store.list()? {
        let folder = info.category.clone().unwrap_or_default();
        if category.is_some_and(|c| !(folder.eq_ignore_ascii_case(c) || folder.to_lowercase().starts_with(&format!("{}/", c.to_lowercase())))) {
            continue;
        }
        if is_linked(&info) {
            skipped.push(ExportSkip { name: info.name, reason: "Linked to another vault; export it from there".into() });
            continue;
        }
        let secret = store.get(&info.name)?;
        let t = types.find(info.type_id.as_deref())?;
        let group = group_for(&mut db, &mut groups, &folder);
        let mut problem = None;
        let mut group_mut = db.group_mut(group).expect("made above");
        let mut entry = group_mut.add_entry();
        let id = entry.id();
        entry.edit(|e| {
            if let Err(p) = fill(e, &info, t.as_ref(), &secret.value) {
                problem = Some(p);
            }
        });
        match problem {
            None => exported += 1,
            Some(reason) => {
                // Take the half-made entry back out.
                if let Some(entry) = db.entry_mut(id) {
                    entry.remove();
                }
                skipped.push(ExportSkip { name: info.name, reason });
            }
        }
    }
    if let Some(c) = category {
        if exported == 0 && skipped.is_empty() {
            bail!("No secrets in the folder '{c}'.");
        }
    }

    let mut buffer = Zeroizing::new(Vec::new());
    db.save(&mut *buffer, DatabaseKey::new().with_password(password)).map_err(|e| Error::msg(format!("Couldn't write the KeePass database: {e}")))?;
    write_private(path, &buffer)?;
    Ok(PasswordExport { path: path.display().to_string(), format: "KeePass".into(), exported, skipped })
}

/// The group for a folder path, made (with its parents) the first time.
fn group_for(db: &mut Database, groups: &mut BTreeMap<String, GroupId>, folder: &str) -> GroupId {
    let mut parent = db.root().id();
    let mut path = String::new();
    for part in folder.split('/').map(str::trim).filter(|p| !p.is_empty()) {
        if !path.is_empty() {
            path.push('/');
        }
        path.push_str(&part.to_lowercase());
        parent = match groups.get(&path) {
            Some(id) => *id,
            None => {
                let mut g = db.group_mut(parent).expect("made above");
                let mut child = g.add_group();
                child.name = part.to_string();
                let id = child.id();
                groups.insert(path.clone(), id);
                id
            }
        };
    }
    parent
}

/// Fills a new entry from a secret, or says why it can't be exported.
fn fill(e: &mut EntryMut<'_>, info: &SecretInfo, t: Option<&SecretTypeDefinition>, value: &[u8]) -> std::result::Result<(), String> {
    let title = leaf(&info.name).to_string();
    e.set_unprotected(fields::TITLE, title.clone());
    e.tags = info.tags.clone();
    e.times.creation = Some(info.created_at.unwrap_or(info.updated_at).naive_utc());
    e.times.last_modification = Some(info.updated_at.naive_utc());
    let mut notes = info.notes.clone().unwrap_or_default();

    let Some(t) = t else {
        // A plain secret: text is the password (a multi-line one goes in the notes); bytes are a file.
        if let Some(u) = info.username.as_deref().filter(|u| !u.is_empty()) {
            e.set_unprotected(fields::USERNAME, u);
        }
        match decode_text(value) {
            Some(text) if !text.contains('\n') => e.set_protected(fields::PASSWORD, text),
            Some(text) => notes = join(&notes, &text),
            None => {
                let name = if title.contains('.') { title.clone() } else { format!("{title}.bin") };
                e.add_attachment(name, Value::protected(value.to_vec()));
            }
        }
        if !notes.is_empty() {
            e.set_unprotected(fields::NOTES, notes);
        }
        return Ok(());
    };

    let values = read_fields(t, info, value, false);
    let get = |id: &str| values.get(id).map(String::as_str).filter(|v| !v.trim().is_empty());

    if t.id.eq_ignore_ascii_case(passkey::TYPE_ID) {
        let p = passkey::Passkey::from_fields(&values).map_err(|e| e.to_string())?;
        let pkcs8 = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(values.get("private_key").map(|v| v.trim().trim_end_matches('=')).unwrap_or(""))
            .map_err(|_| "its private key is damaged".to_string())?;
        let pem = pem(&pkcs8);
        let b64url = |b: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b);
        e.set_unprotected(fields::USERNAME, p.user_name.clone());
        e.set_unprotected(fields::URL, format!("https://{}", p.rp_id));
        e.set_unprotected("KPEX_PASSKEY_RELYING_PARTY", p.rp_id.clone());
        e.set_unprotected("KPEX_PASSKEY_USERNAME", p.user_name.clone());
        e.set_protected("KPEX_PASSKEY_CREDENTIAL_ID", b64url(&p.credential_id));
        e.set_protected("KPEX_PASSKEY_USER_HANDLE", b64url(&p.user_handle));
        e.set_protected("KPEX_PASSKEY_PRIVATE_KEY_PEM", pem.as_str());
        if !notes.is_empty() {
            e.set_unprotected(fields::NOTES, notes);
        }
        return Ok(());
    }

    let primary = t.primary().filter(|p| p.kind == FieldKind::Password).map(|p| p.id.clone());
    let mut wrote_anything = false;
    let mut more_urls = 0;
    let mut taken: Vec<String> = fields::KNOWN_FIELDS.iter().map(|f| f.to_string()).collect();
    for f in &t.fields {
        let Some(v) = get(&f.id) else { continue };
        wrote_anything = true;
        match f.kind {
            FieldKind::Username if e.get(fields::USERNAME).is_none() => e.set_unprotected(fields::USERNAME, v),
            FieldKind::Url if e.get(fields::URL).is_none() => {
                let all = addresses(v);
                if let Some(first) = all.first() {
                    e.set_unprotected(fields::URL, *first);
                }
                for other in all.iter().skip(1) {
                    more_urls += 1;
                    e.set_unprotected(format!("KP2A_URL_{more_urls}"), *other);
                }
            }
            FieldKind::Password if Some(&f.id) == primary.as_ref() => e.set_protected(fields::PASSWORD, v),
            FieldKind::Totp if e.get("otp").is_none() => {
                let link = match crate::totp::Totp::parse(v) {
                    Ok(code) if !v.trim().to_ascii_lowercase().starts_with("otpauth://") => code.to_uri(&title),
                    _ => v.trim().to_string(),
                };
                e.set_protected("otp", link);
            }
            FieldKind::Image => {
                let (head, data) = v.split_once(',').unwrap_or(("", ""));
                let ext = head.strip_prefix("data:image/").and_then(|h| h.split(';').next()).unwrap_or("img");
                if let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(data.trim()) {
                    e.add_attachment(format!("{}.{}", f.label, if ext == "jpeg" { "jpg" } else { ext }), Value::protected(bytes));
                }
            }
            // A type's only note-like field (a secure note) is the entry's notes.
            FieldKind::SecretText if t.fields.iter().filter(|g| g.kind == FieldKind::SecretText).count() == 1 && t.fields.len() == 1 => {
                notes = join(v, &notes);
            }
            _ => {
                // Its own field, by its label (made unique if KeePass already uses the name).
                let mut name = f.label.clone();
                let mut n = 2;
                while taken.iter().any(|x| x.eq_ignore_ascii_case(&name)) {
                    name = format!("{} {n}", f.label);
                    n += 1;
                }
                taken.push(name.clone());
                if f.is_secret() {
                    e.set_protected(name, v);
                } else {
                    e.set_unprotected(name, v);
                }
            }
        }
    }
    // Its custom fields: each a field of its own, protected when it's hidden.
    for c in crate::custom_fields::read(value) {
        let mut name = c.name.clone();
        let mut n = 2;
        while taken.iter().any(|x| x.eq_ignore_ascii_case(&name)) || e.get(&name).is_some() {
            name = format!("{} {n}", c.name);
            n += 1;
        }
        taken.push(name.clone());
        wrote_anything = true;
        if c.hidden {
            e.set_protected(name, c.value.as_str());
        } else {
            e.set_unprotected(name, c.value.as_str());
        }
    }
    if !notes.trim().is_empty() {
        wrote_anything = true;
        e.set_unprotected(fields::NOTES, notes);
    }
    if !wrote_anything && info.username.as_deref().is_none_or(str::is_empty) {
        return Err("No value to export".into());
    }
    Ok(())
}

fn join(a: &str, b: &str) -> String {
    [a.trim_end(), b.trim_end()].iter().filter(|s| !s.is_empty()).copied().collect::<Vec<_>>().join("\n\n")
}

/// A PKCS#8 key as PEM, the way KeePassXC stores a passkey's private key.
fn pem(pkcs8: &[u8]) -> Zeroizing<String> {
    let b64 = Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(pkcs8));
    let mut out = Zeroizing::new(String::from("-----BEGIN PRIVATE KEY-----\n"));
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or(""));
        out.push('\n');
    }
    out.push_str("-----END PRIVATE KEY-----");
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kdbx::{self, KeePassKey};
    use crate::secrets::SecretDraft;
    use crate::testing;

    fn fast() -> KdfConfig {
        KdfConfig::Aes { rounds: 10 }
    }

    fn json(v: serde_json::Value) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(serde_json::to_vec(&v).unwrap())
    }

    /// Everything that goes out comes back through Keylo's own KeePass import.
    #[test]
    fn an_export_reads_back() {
        let dir = testing::setup();
        let store = SecretStore::new(Some(&dir), Some(&testing::prefix()));
        let save = |d: SecretDraft| store.save(&d, None).unwrap();
        save(SecretDraft {
            name: "Banking/Cards/Example Bank".into(),
            category: Some("Banking/Cards".into()),
            type_id: Some("login".into()),
            username: Some("pat".into()),
            notes: Some("Branch 12".into()),
            tags: Some(vec!["money".into()]),
            fields: [("url".to_string(), "https://bank.example.com\nhttps://m.bank.example.com".to_string())].into_iter().collect(),
            value: crate::custom_fields::set(
                &json(serde_json::json!({"password": "Sample-Bank-1", "totp": "JBSWY3DPEHPK3PXP"})),
                &[crate::custom_fields::CustomField::new("Member id", "sample-77", false), crate::custom_fields::CustomField::new("PIN", "sample-pin", true)],
            )
            .unwrap(),
            ..Default::default()
        });
        save(SecretDraft {
            name: "Home Wi-Fi".into(),
            type_id: Some("wireless_router".into()),
            fields: [("network_name".to_string(), "Sample-Home".to_string())].into_iter().collect(),
            value: json(serde_json::json!({"password": "Couch-Potato-42"})),
            ..Default::default()
        });
        save(SecretDraft { name: "deploy token".into(), value: Zeroizing::new(b"tok-123".to_vec()), ..Default::default() });
        save(SecretDraft { name: "keystore.p12".into(), value: Zeroizing::new(vec![0x30, 0x82, 0xff, 0x00]), ..Default::default() });
        let key = passkey::Passkey::generate("shop.example.com", b"user-1", "pat@example.com", "Pat").unwrap();
        let mut pk_fields = key.to_fields();
        let private = pk_fields.remove("private_key").unwrap();
        save(SecretDraft {
            name: "shop passkey".into(),
            type_id: Some(passkey::TYPE_ID.into()),
            fields: pk_fields.into_iter().filter(|(k, _)| k != "username").collect(),
            username: Some("pat@example.com".into()),
            value: json(serde_json::json!({ "private_key": private })),
            ..Default::default()
        });

        let types = SecretTypeCatalog::in_dir(&dir);
        let path = dir.join("out.kdbx");
        assert!(export_with(&path, "short", None, &store, &types, fast()).is_err(), "a weak password is refused");
        let r = export_with(&path, "correct horse battery", None, &store, &types, fast()).unwrap();
        assert_eq!(r.exported, 5, "{:?}", r.skipped);
        assert!(kdbx::is_keepass(&path));

        let key = KeePassKey { password: Some(Zeroizing::new("correct horse battery".into())), key_file: None };
        let (_, entries, _) = kdbx::read(&path, &key).unwrap();
        let get = |t: &str| entries.iter().find(|e| e.title == t).unwrap_or_else(|| panic!("{t}"));

        let bank = get("Example Bank");
        assert_eq!(bank.folder, "Banking/Cards");
        assert_eq!(bank.username, "pat");
        assert_eq!(bank.password.as_str(), "Sample-Bank-1");
        assert_eq!(bank.url, "https://bank.example.com");
        assert!(bank.totp.contains("JBSWY3DPEHPK3PXP"));
        assert!(bank.notes.contains("Branch 12"));
        assert!(bank.custom.iter().any(|f| f.name == "KP2A_URL_1" && f.value == "https://m.bank.example.com"));
        // Its custom fields come back as KeePass fields, the hidden one protected.
        assert!(bank.custom.iter().any(|f| f.name == "Member id" && f.value == "sample-77" && !f.hidden));
        assert!(bank.custom.iter().any(|f| f.name == "PIN" && f.value == "sample-pin" && f.hidden));
        assert_eq!(bank.tags, vec!["money".to_string()]);

        let wifi = get("Home Wi-Fi");
        assert_eq!(wifi.password.as_str(), "Couch-Potato-42");
        assert_eq!(wifi.username, "Sample-Home");

        assert_eq!(get("deploy token").password.as_str(), "tok-123");
        assert!(get("keystore.p12").warnings.iter().any(|w| w.contains("keystore.p12")), "the file is an attachment");

        let shop = get("shop passkey");
        assert_eq!(shop.passkeys.len(), 1);
        assert_eq!(shop.passkeys[0].rp_id, "shop.example.com");
        assert_eq!(shop.passkeys[0].credential_id, key_credential(&store));
        std::fs::remove_file(&path).ok();
    }

    fn key_credential(store: &SecretStore) -> Vec<u8> {
        let s = store.get("shop passkey").unwrap();
        base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(s.info.fields["credential_id"].trim_end_matches('=')).unwrap()
    }

    #[test]
    fn a_folder_exports_with_its_subfolders_only() {
        let dir = testing::setup();
        let store = SecretStore::new(Some(&dir), Some(&testing::prefix()));
        for (name, cat) in [("Work/a", "Work"), ("Work/Dev/b", "Work/Dev"), ("Workshop/c", "Workshop"), ("d", "")] {
            let d = SecretDraft { name: name.into(), category: (!cat.is_empty()).then(|| cat.into()), value: Zeroizing::new(b"x".to_vec()), ..Default::default() };
            store.save(&d, None).unwrap();
        }
        let types = SecretTypeCatalog::in_dir(&dir);
        let path = dir.join("work.kdbx");
        let r = export_with(&path, "correct horse battery", Some("work"), &store, &types, fast()).unwrap();
        assert_eq!(r.exported, 2);
        assert!(export_with(&path, "correct horse battery", Some("nothing"), &store, &types, fast()).is_err());
        std::fs::remove_file(&path).ok();
    }
}
