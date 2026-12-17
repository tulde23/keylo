//! Writes a backup of made-up secrets, for checking the standalone reader in tools/keylo-recover
//! against what this version of Keylo writes (CI does, on every change):
//!
//!   cargo run -p keylo-core --example sample_backup -- FILE PASSWORD
//!
//! It never opens a vault.

use std::collections::BTreeMap;
use std::path::Path;

use keylo_core::backup::{self, BackupContents, BackupSecret, CategoryBackup};
use keylo_core::secrets::SecretDraft;
use keylo_core::types::{typed_draft, SecretTypeCatalog};
use zeroize::Zeroizing;

fn secret(d: SecretDraft) -> BackupSecret {
    BackupSecret {
        name: d.name,
        category: d.category,
        username: d.username,
        notes: d.notes,
        icon: d.icon,
        color: d.color,
        value: d.value,
        type_id: d.type_id,
        fields: (!d.fields.is_empty()).then_some(d.fields),
        egress: d.egress.unwrap_or_default(),
        commands: d.commands.unwrap_or_default(),
        visibility: d.visibility,
        tags: d.tags.unwrap_or_default(),
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [file, password] = args.as_slice() else {
        eprintln!("usage: sample_backup FILE PASSWORD");
        std::process::exit(2);
    };

    let login = SecretTypeCatalog::default().find(Some("login")).unwrap().unwrap();
    let fields: BTreeMap<String, String> = [
        ("url", "https://example.com\nhttps://login.example.com"),
        ("username", "alex@example.com"),
        ("password", "Sample-Passwörd-2"),
        ("totp", "JBSWY3DPEHPK3PXP"),
    ]
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .into();
    let mut typed = typed_draft(&login, "work/example", &fields, Some("work".into()), Some("Made up.".into()), None, None).unwrap();
    typed.tags = Some(vec!["sample".into()]);
    let entry = keylo_core::history::Entry {
        field: "password".into(),
        value: "Sample-Password-1".into(),
        saved: chrono::DateTime::from_timestamp(1_790_000_000, 0).unwrap(),
        from: None,
    };
    let mut inner: BTreeMap<String, String> = serde_json::from_slice(&typed.value).unwrap();
    inner.insert(keylo_core::history::KEY.into(), serde_json::to_string(&[&entry]).unwrap());
    typed.value = Zeroizing::new(serde_json::to_vec(&inner).unwrap());

    let plain = |name: &str, value: &[u8]| SecretDraft { name: name.into(), value: Zeroizing::new(value.to_vec()), ..Default::default() };
    let contents = BackupContents {
        created_at: chrono::DateTime::parse_from_rfc3339("2026-12-17T09:00:00-05:00").unwrap(),
        secrets: vec![secret(typed), secret(plain("door-code", b"4815")), secret(plain("certificate", &[0x30, 0x82, 0x00, 0xff]))],
        categories: BTreeMap::from([("work".to_string(), CategoryBackup::default())]),
        icons: BTreeMap::new(),
        types: Vec::new(),
        accounts: BTreeMap::new(),
    };
    backup::write(&contents, Path::new(file), password, backup::DEFAULT_ITERATIONS).unwrap();
}
