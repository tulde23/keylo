//! The phone API end to end, with a stand-in for the hardware key. One test: the platform is
//! installed once per process.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use super::*;

/// The hardware key's stand-in: XOR with a fixed pad and a marker, refusing while "not authenticated"
/// (as the Keystore does outside its authentication window).
struct FakeKeys {
    authed: Arc<AtomicBool>,
    unwraps: Arc<AtomicUsize>,
}

const PAD: u8 = 0x5a;

impl PlatformKeys for FakeKeys {
    fn kind(&self) -> String {
        "test-hardware".into()
    }
    fn wrap(&self, plain: Vec<u8>) -> std::result::Result<Vec<u8>, KeyError> {
        let mut out = b"HW".to_vec();
        out.extend(plain.iter().map(|b| b ^ PAD));
        Ok(out)
    }
    fn unwrap(&self, wrapped: Vec<u8>) -> std::result::Result<Vec<u8>, KeyError> {
        self.unwraps.fetch_add(1, Ordering::SeqCst);
        if !self.authed.load(Ordering::SeqCst) {
            return Err(KeyError::Unavailable { message: "Authenticate first.".into() });
        }
        if !wrapped.starts_with(b"HW") {
            return Err(KeyError::Failed { message: "not ours".into() });
        }
        Ok(wrapped[2..].iter().map(|b| b ^ PAD).collect())
    }
}

fn input(name: &str, folder: Option<&str>, type_id: Option<&str>, fields: &[(&str, &str)]) -> SecretInput {
    SecretInput {
        name: name.into(),
        folder: folder.map(Into::into),
        type_id: type_id.map(Into::into),
        fields: fields.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(),
        notes: None,
    }
}

#[test]
fn a_phone_vault_end_to_end() {
    let dir = std::env::temp_dir().join(format!("keylo-ffi-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let authed = Arc::new(AtomicBool::new(false));
    let unwraps = Arc::new(AtomicUsize::new(0));
    let keys = || Arc::new(FakeKeys { authed: authed.clone(), unwraps: unwraps.clone() }) as Arc<dyn PlatformKeys>;

    let vault = Vault::new(dir.to_string_lossy().into(), keys()).unwrap();
    let st = vault.status();
    assert!(!st.exists && !st.unlocked);
    assert_eq!(st.protection, "test-hardware");

    // Locked: nothing is readable.
    assert!(matches!(vault.list(), Err(KeyloError::Locked)));

    // Without the person, the hardware key refuses (on first use the vault is made, which only wraps;
    // the files key is made too). Then on a later open the unwrap must fail.
    authed.store(true, Ordering::SeqCst);
    vault.unlock().unwrap();
    assert!(vault.status().exists && vault.status().unlocked);

    // The vault key is stored wrapped by the hardware key, never in the clear.
    // (WAL: the newest pages may still be in keylo.db-wal.)
    let mut db = std::fs::read(dir.join("keylo.db")).unwrap();
    db.extend(std::fs::read(dir.join("keylo.db-wal")).unwrap_or_default());
    assert!(db.windows(2).any(|w| w == b"HW"), "the wrapped key is in the vault");

    // Add a login with a one-time code, in a folder.
    let login = vault
        .add(input(
            "GitHub",
            Some("work/dev"),
            Some("login"),
            &[("username", "jo"), ("password", "hunter2"), ("url", "https://github.com"), ("totp", "JBSWY3DPEHPK3PXP")],
        ))
        .unwrap();
    assert_eq!(login.name, "work/dev/GitHub");
    assert_eq!(login.title, "GitHub");
    assert!(login.has_totp);
    assert_eq!(login.subtitle.as_deref(), Some("https://github.com"));

    // A plain secret at the top level.
    vault.add(input("pin", None, None, &[("value", "1234")])).unwrap();
    assert!(matches!(vault.add(input("pin", None, None, &[("value", "9")])), Err(KeyloError::Exists { .. })));

    // Lists and details never carry a value.
    let detail = vault.secret("work/dev/GitHub".into()).unwrap();
    let pw = detail.fields.iter().find(|f| f.def.id == "password").unwrap();
    assert!(pw.def.secret && pw.is_set && pw.value.is_none());
    let user = detail.fields.iter().find(|f| f.def.id == "username").unwrap();
    assert_eq!(user.value.as_deref(), Some("jo"));
    let otp = detail.fields.iter().find(|f| f.def.id == "totp").unwrap();
    assert!(otp.is_set && otp.value.is_none() && otp.def.kind == FieldKind::Totp);
    assert!(!format!("{:?}", vault.list().unwrap()).contains("hunter2"));

    // Explicit reveal; one-time codes.
    assert_eq!(vault.field_value("work/dev/GitHub".into(), "password".into()).unwrap(), "hunter2");
    assert_eq!(vault.field_value("pin".into(), PLAIN_FIELD.into()).unwrap(), "1234");
    let code = vault.totp("work/dev/GitHub".into(), "totp".into()).unwrap();
    assert_eq!(code.code.len(), 6);
    assert!(code.seconds_left >= 1 && code.seconds_left <= 30 && code.period == 30);

    // Search and folders.
    assert_eq!(vault.folders().unwrap(), vec!["work".to_string(), "work/dev".to_string()]);
    assert_eq!(vault.search(Some("git".into()), None).unwrap().len(), 1);
    assert_eq!(vault.search(None, Some("work".into())).unwrap().len(), 1, "a folder includes its subfolders");
    assert_eq!(vault.search(Some("hunter2".into()), None).unwrap().len(), 0, "values aren't searched");

    // Edit: rename and move; fields left out keep their values; an empty one clears.
    let mut edit = input("GitHub (work)", Some("work"), Some("login"), &[("username", "jo2"), ("url", "")]);
    edit.notes = Some("main account".into());
    let moved = vault.update("work/dev/GitHub".into(), edit).unwrap();
    assert_eq!(moved.name, "work/GitHub (work)");
    assert_eq!(vault.field_value(moved.name.clone(), "password".into()).unwrap(), "hunter2");
    let d = vault.secret(moved.name.clone()).unwrap();
    assert_eq!(d.notes.as_deref(), Some("main account"));
    assert_eq!(d.summary.username.as_deref(), Some("jo2"));
    assert!(!d.fields.iter().find(|f| f.def.id == "url").unwrap().is_set);
    assert!(vault.secret("work/dev/GitHub".into()).is_err());

    // A bad setup key is refused.
    assert!(vault.add(input("bad", None, Some("login"), &[("password", "x"), ("totp", "not base32!")])).is_err());

    // Lock: everything refuses until unlocked again, which needs the person.
    vault.lock();
    assert!(matches!(vault.secret(moved.name.clone()), Err(KeyloError::Locked)));
    authed.store(false, Ordering::SeqCst);
    assert!(matches!(vault.unlock(), Err(KeyloError::KeyUnavailable { .. })));
    assert!(!vault.status().unlocked);

    // A reloaded app hands in new keys and starts locked; the same vault opens.
    let vault = Vault::new(dir.to_string_lossy().into(), keys()).unwrap();
    assert!(!vault.status().unlocked);
    authed.store(true, Ordering::SeqCst);
    let before = unwraps.load(Ordering::SeqCst);
    vault.unlock().unwrap();
    assert!(unwraps.load(Ordering::SeqCst) > before, "unlocking unwraps with the hardware key");
    assert_eq!(vault.list().unwrap().len(), 2);

    // The types: Keylo's built-ins, then the user's own (made on another device and synced here).
    let custom = keylo_core::types::SecretTypeDefinition {
        name: "Door code".into(),
        fields: vec![keylo_core::types::FieldDefinition { label: "Code".into(), kind: CoreKind::Password, ..Default::default() }],
        ..Default::default()
    };
    SecretTypeCatalog::in_dir(&dir).save_custom(vec![custom]).unwrap();
    let all = vault.types().unwrap();
    let login = all.iter().find(|t| t.id == "login").unwrap();
    assert!(!login.custom && login.name == "Login");
    let door = all.iter().find(|t| t.name == "Door code").unwrap();
    assert!(door.custom && door.fields[0].secret);

    // Delete.
    assert!(vault.delete("pin".into()).unwrap());
    assert!(!vault.delete("pin".into()).unwrap());

    // Settings are readable while locked.
    vault.lock();
    assert_eq!(vault.settings().lock_after_seconds, 60);
    vault.set_settings(MobileSettings { lock_after_seconds: 0, clipboard_clear_seconds: 15 }).unwrap();
    assert_eq!(vault.settings().clipboard_clear_seconds, 15);

    // Another folder is refused once installed.
    assert!(Vault::new(dir.join("other").to_string_lossy().into(), keys()).is_err());

    let _ = std::fs::remove_dir_all(&dir);
}
