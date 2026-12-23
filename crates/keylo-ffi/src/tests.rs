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
        custom_fields: None,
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
    // Its icon is its type's until a folder above it has one (as on the desktop); colour likewise.
    assert_eq!(login.icon.as_deref(), Some("Person24"));
    assert_eq!(login.color, None);
    keylo_core::categories::CategoryCatalog::in_dir(&dir).set_style("work", Some("Building24"), Some("#10B981")).unwrap();
    let styled = vault.secret("work/dev/GitHub".into()).unwrap().summary;
    assert_eq!((styled.icon.as_deref(), styled.color.as_deref()), (Some("Building24"), Some("#10B981")));
    let listed = vault.list().unwrap();
    assert_eq!(listed.iter().find(|s| s.title == "GitHub").unwrap().icon.as_deref(), Some("Building24"));
    assert_eq!(vault.icon_image("Building24".into()), None);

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

    // Re-protecting the key (the app made a new hardware key): the vault opens as before.
    vault.reprotect_key().unwrap();
    vault.lock();
    assert!(matches!(vault.reprotect_key(), Err(KeyloError::Locked)));
    vault.unlock().unwrap();
    assert_eq!(vault.list().unwrap().len(), 1);

    phone_tools(&vault, &dir);
    codes_kept_apart(&vault);
    autofill(&vault);
    profile_offers(&vault, &dir);
    passkeys(&vault);
    exchange(&vault);
    folders(&vault);
    doctor(&vault);
    custom_fields(&vault);
    panic(&vault);
    edit_meta::exercise(&vault, &dir);

    // Settings are readable while locked.
    vault.lock();
    assert_eq!(vault.settings().lock_after_seconds, 60);
    assert!(!vault.settings().require_biometrics, "biometrics only is off by default");
    vault.set_settings(MobileSettings { lock_after_seconds: 0, clipboard_clear_seconds: 15, ..Default::default() }).unwrap();
    assert_eq!(vault.settings().clipboard_clear_seconds, 15);

    // Another folder is refused once installed.
    assert!(Vault::new(dir.join("other").to_string_lossy().into(), keys()).is_err());

    phone_sync(&vault, &dir);
    phone_starts_sync(&vault, &dir);
    lost_vault(&vault, &dir, &authed);

    let _ = std::fs::remove_dir_all(&dir);
}

/// A vault that goes missing or is damaged is never replaced by itself: the status says what's
/// wrong, unlocking refuses, and only "Start a new vault" makes a new one (keeping the old file).
fn lost_vault(vault: &Vault, dir: &std::path::Path, authed: &AtomicBool) {
    use std::fs;
    authed.store(true, Ordering::SeqCst);
    vault.unlock().unwrap();
    let st = vault.status();
    assert!(st.exists && st.problem.is_none());
    assert!(dir.join("keylo.db.marker").is_file(), "an opened vault leaves its marker");
    vault.lock();

    // Deleted (with its journal): missing, not a new vault.
    for f in ["keylo.db", "keylo.db-wal", "keylo.db-shm"] {
        let _ = fs::remove_file(dir.join(f));
    }
    let st = vault.status();
    assert!(!st.exists && st.problem == Some(VaultProblem::Missing), "{st:?}");
    assert!(st.problem_message.as_deref().unwrap().contains("Keylo's vault is missing"));
    assert!(vault.unlock().is_err());
    assert!(!dir.join("keylo.db").exists(), "unlocking didn't make a new vault");

    // Emptied to 0 bytes: missing too, and the empty file isn't filled in.
    fs::write(dir.join("keylo.db"), b"").unwrap();
    assert_eq!(vault.status().problem, Some(VaultProblem::Missing));
    assert!(vault.unlock().is_err());
    assert_eq!(fs::metadata(dir.join("keylo.db")).unwrap().len(), 0);

    // Garbage: damaged, never replaced (with or without the marker).
    fs::write(dir.join("keylo.db"), b"this is not a vault at all, just some bytes that used to be one").unwrap();
    assert_eq!(vault.status().problem, Some(VaultProblem::Damaged));
    assert!(vault.unlock().is_err());
    let marker = fs::read(dir.join("keylo.db.marker")).unwrap();
    fs::remove_file(dir.join("keylo.db.marker")).unwrap();
    assert_eq!(vault.status().problem, Some(VaultProblem::Damaged), "a garbage file is damaged even without a marker");
    assert!(vault.unlock().is_err());
    assert!(fs::read(dir.join("keylo.db")).unwrap().starts_with(b"this is not a vault"));
    fs::write(dir.join("keylo.db.marker"), marker).unwrap();

    // Start a new vault: the old file is kept aside, and the next unlock makes a new one.
    let kept = vault.start_new_vault().unwrap().expect("the damaged file was kept");
    assert!(fs::read(&kept).unwrap().starts_with(b"this is not a vault"));
    assert!(kept.contains("keylo.db.damaged-"));
    let st = vault.status();
    assert!(!st.exists && st.problem.is_none() && !st.unlocked);
    vault.unlock().unwrap();
    assert!(vault.status().exists && vault.list().unwrap().is_empty());
    assert!(dir.join("keylo.db.marker").is_file());
}

/// The app's sync folder, as a foreign implementation: here a folder on disk, read and written
/// through the callback interface the way the app's Drive and iCloud snapshots are.
struct TestFolder(keylo_core::sync::FsStore);

impl SyncFolder for TestFolder {
    fn location(&self) -> String {
        "Test Drive › Keylo".into()
    }
    fn list(&self, dir: String) -> std::result::Result<Vec<SyncFileInfo>, SyncFolderError> {
        use keylo_core::sync::SyncStore;
        self.0
            .list(&dir)
            .map(|v| v.into_iter().map(|f| SyncFileInfo { name: f.name, version: f.version, size: f.size }).collect())
            .map_err(|e| SyncFolderError::Failed { message: e.to_string() })
    }
    fn read(&self, path: String) -> std::result::Result<Option<Vec<u8>>, SyncFolderError> {
        use keylo_core::sync::SyncStore;
        self.0.read(&path).map_err(|e| SyncFolderError::Failed { message: e.to_string() })
    }
    fn write(&self, path: String, data: Vec<u8>) -> std::result::Result<(), SyncFolderError> {
        use keylo_core::sync::SyncStore;
        self.0.write(&path, &data).map_err(|e| SyncFolderError::Failed { message: e.to_string() })
    }
    fn delete(&self, path: String) -> std::result::Result<bool, SyncFolderError> {
        use keylo_core::sync::SyncStore;
        self.0.delete(&path).map_err(|e| SyncFolderError::Failed { message: e.to_string() })
    }
    fn create_dir(&self, dir: String) -> std::result::Result<(), SyncFolderError> {
        use keylo_core::sync::SyncStore;
        self.0.create_dir(&dir).map_err(|e| SyncFolderError::Failed { message: e.to_string() })
    }
}

fn base32_bytes(code: &str) -> Vec<u8> {
    let (mut bits, mut count, mut out) = (0u32, 0, Vec::new());
    for c in code.chars().filter(|c| *c != '-') {
        bits = (bits << 5) | b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".iter().position(|&x| x as char == c).unwrap() as u32;
        count += 5;
        if count >= 8 {
            count -= 8;
            out.push((bits >> count) as u8);
        }
    }
    out
}

/// The phone joins a desktop's sync folder, syncs both ways, and leaves.
fn phone_sync(vault: &Vault, dir: &std::path::Path) {
    use keylo_core::sync::{self as core, Device};
    let folder = dir.join("sync-folder");
    std::fs::create_dir_all(&folder).unwrap();

    // Not syncing yet; and nothing works without a folder or while locked.
    assert!(vault.sync_status().unwrap().is_none());
    assert!(matches!(vault.sync_now(), Err(KeyloError::Locked)));
    vault.unlock().unwrap();
    assert!(vault.sync_join("x".into(), "Pixel".into()).is_err());

    // A "desktop" (another data folder in this process) starts a vault in the folder.
    let desk_dir = dir.join("desktop");
    let desktop = Device { store: SecretStore::new(Some(&desk_dir), Some("keylo-ffi-desktop")), data_dir: desk_dir };
    let draft = keylo_core::secrets::SecretDraft { name: "db".into(), value: Zeroizing::new(b"pg1".to_vec()), category: Some("work".into()), ..Default::default() };
    desktop.store.save(&draft, None).unwrap();
    core::create(&desktop, &folder, "Desktop").unwrap();
    let code = core::join_code(&desktop).unwrap();

    // The phone joins from the QR code's link, through the app's folder.
    let link = format!("keylo://sync/join?code={}", code.replace('-', "%2D"));
    assert_eq!(sync_code_from_text(link.clone()).unwrap(), code);
    assert!(sync_code_from_text("hello".into()).is_err());
    vault.sync_use_folder(Arc::new(TestFolder(keylo_core::sync::FsStore::new(&folder))));
    assert!(vault.sync_connected());
    let r = vault.sync_join(link, "Pixel".into()).unwrap();
    // It waits for the desktop to approve it: nothing synced yet.
    assert!(r.waiting && r.received == 0);
    let st = vault.sync_status().unwrap().unwrap();
    assert_eq!(st.standing, "waiting");
    assert!(st.devices.iter().any(|d| d.this_device && d.standing == "waiting"));
    let phone_id = st.device_id.clone();
    let asking = core::status(&desktop).unwrap().unwrap().devices.into_iter().find(|d| d.id == phone_id).unwrap();
    assert!(asking.can_approve);
    core::approve(&desktop, &phone_id).unwrap();
    let r = vault.sync_now().unwrap();
    assert!(!r.waiting);
    assert_eq!(r.received, 1);
    assert_eq!(vault.field_value("work/db".into(), PLAIN_FIELD.into()).unwrap(), "pg1");
    // Its secrets merged in: the desktop gets the phone's.
    core::sync(&desktop).unwrap();
    assert!(desktop.store.find("work/GitHub (work)").unwrap().is_some());

    // The vault key from the code is stored sealed under the hardware-wrapped files key, never in
    // the clear.
    let raw = base32_bytes(&code);
    assert_eq!(raw.len(), 32);
    let stored = std::fs::read(dir.join("sync-trust.bin")).unwrap();
    assert!(!stored.windows(raw.len()).any(|w| w == &raw[..]));

    let st = vault.sync_status().unwrap().unwrap();
    assert_eq!((st.location.as_str(), st.device_name.as_str()), ("Test Drive › Keylo", "Pixel"));
    assert_eq!(st.standing, "trusted");
    assert_eq!(st.devices.len(), 2);
    assert!(st.devices.iter().all(|d| d.standing == "trusted" && !d.stale && !d.rolled_back));
    assert!(st.last.unwrap().ok);

    // Changes flow back to the phone.
    let draft = keylo_core::secrets::SecretDraft { name: "db".into(), value: Zeroizing::new(b"pg2".to_vec()), category: Some("work".into()), ..Default::default() };
    desktop.store.save(&draft, Some("work/db")).unwrap();
    core::sync(&desktop).unwrap();
    assert_eq!(vault.sync_now().unwrap().received, 1);
    assert_eq!(vault.field_value("work/db".into(), PLAIN_FIELD.into()).unwrap(), "pg2");
    assert_eq!(vault.sync_pending_deletions().unwrap().count, 0);

    // The backup password is the same as the desktop's.
    assert_eq!(vault.sync_backup_password().unwrap(), core::backup_password(&desktop).unwrap());

    // Rules: a tighter one applies at once; a looser one waits for review here.
    let ruled = |egress: Vec<&str>| keylo_core::secrets::SecretDraft {
        name: "db".into(),
        value: Zeroizing::new(b"pg2".to_vec()),
        category: Some("work".into()),
        egress: Some(egress.into_iter().map(String::from).collect()),
        ..Default::default()
    };
    desktop.store.save(&ruled(vec!["api.example.com"]), Some("work/db")).unwrap();
    core::sync(&desktop).unwrap();
    assert!(vault.sync_now().unwrap().held.is_empty());
    assert!(vault.held_changes().unwrap().is_empty());
    desktop.store.save(&ruled(vec!["api.example.com", "evil.example.net"]), Some("work/db")).unwrap();
    core::sync(&desktop).unwrap();
    assert_eq!(vault.sync_now().unwrap().held, ["'work/db'"]);
    let held = vault.held_changes().unwrap();
    assert_eq!(held.len(), 1, "{held:?}");
    assert_eq!((held[0].kind.as_str(), held[0].name.as_str(), held[0].from_device.as_deref()), ("secret", "work/db", Some("Desktop")));
    assert!(held[0].rules.iter().any(|r| r.rule == "Sites" && r.proposed == "api.example.com, evil.example.net"));
    assert!(held[0].changed_ms.is_some());
    assert!(vault.apply_held_change("nothing:here".into()).is_err());
    // Applied: the looser rules take effect here.
    vault.apply_held_change(held[0].id.clone()).unwrap();
    assert!(vault.held_changes().unwrap().is_empty());
    let info = SecretStore::new(Some(dir), None).find("work/db").unwrap().unwrap();
    assert!(!info.policy_tampered && info.egress.len() == 2);
    // Removed on the desktop (looser still): held again. A secret's change can't be rejected here;
    // it stays held, and blocked, until applied.
    desktop.store.save(&ruled(vec![]), Some("work/db")).unwrap();
    core::sync(&desktop).unwrap();
    vault.sync_now().unwrap();
    let held = vault.held_changes().unwrap();
    assert_eq!(held.len(), 1);
    assert!(held[0].rules.iter().any(|r| r.rule == "Sites" && r.proposed == "Any site"));
    assert!(vault.reject_held_change(held[0].id.clone()).is_err());
    assert_eq!(vault.held_changes().unwrap().len(), 1);
    let info = SecretStore::new(Some(dir), None).find("work/db").unwrap().unwrap();
    assert!(info.policy_tampered, "still blocked");
    assert_eq!(vault.field_value("work/db".into(), PLAIN_FIELD.into()).unwrap(), "pg2");
    vault.apply_held_change(held[0].id.clone()).unwrap();
    assert!(vault.held_changes().unwrap().is_empty());

    // A laptop joins with the desktop's code. Only the desktop can check that request, so the phone
    // can't approve it, but it can turn it down.
    let lap_dir = dir.join("laptop");
    let laptop = Device { store: SecretStore::new(Some(&lap_dir), Some("keylo-ffi-laptop")), data_dir: lap_dir };
    assert!(core::join(&laptop, &folder, "Laptop", &core::join_code(&desktop).unwrap()).unwrap().waiting);
    let lap_id = core::config(&laptop).unwrap().unwrap().device_id;
    assert_eq!(vault.sync_now().unwrap().requests, 0);
    let asking = vault.sync_status().unwrap().unwrap().devices.into_iter().find(|d| d.id == lap_id).unwrap();
    assert!(asking.standing == "waiting" && !asking.can_approve && asking.joined_with.as_deref() == Some("code"));
    assert!(vault.sync_approve(lap_id.clone()).is_err());
    vault.sync_remove(lap_id.clone()).unwrap();
    assert!(!folder.join("devices").join(format!("{lap_id}.keylo-sync")).exists());
    assert!(vault.sync_status().unwrap().unwrap().devices.iter().all(|d| d.id != lap_id));
    // The desktop still syncs with the phone after the key changed.
    core::sync(&desktop).unwrap();
    let draft = keylo_core::secrets::SecretDraft { name: "db".into(), value: Zeroizing::new(b"pg3".to_vec()), category: Some("work".into()), ..Default::default() };
    desktop.store.save(&draft, Some("work/db")).unwrap();
    core::sync(&desktop).unwrap();
    assert_eq!(vault.sync_now().unwrap().received, 1);
    assert_eq!(vault.field_value("work/db".into(), PLAIN_FIELD.into()).unwrap(), "pg3");

    // Activity: the desktop's reads reach the phone under All devices, and the phone can keep its
    // own to itself (what it shared is taken out of the folder).
    keylo_core::access::audit_in(&desktop.data_dir, "get", &["work/db".to_string()], None, "you (app)").unwrap();
    core::sync(&desktop).unwrap();
    vault.sync_now().unwrap();
    assert!(vault.has_shared_activity());
    let all = vault.activity(200, true).unwrap();
    assert!(all.iter().any(|e| e.device.as_deref() == Some("Desktop") && e.kind == "use" && e.secrets == ["work/db"] && e.text.starts_with("get")), "{all:?}");
    assert!(vault.activity(200, false).unwrap().iter().all(|e| e.device.is_none()));
    assert!(vault.activity_alerts().unwrap().is_empty());
    let shared_files = || {
        std::fs::read_dir(folder.join("devices")).unwrap().filter_map(|e| e.ok()).map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| n.starts_with(&phone_id) && n.ends_with(".keylo-activity")).count()
    };
    assert!(shared_files() > 0, "the phone shares its activity by default");
    assert!(!vault.activity_local_only());
    vault.set_activity_local_only(true).unwrap();
    assert!(vault.activity_local_only());
    vault.sync_now().unwrap();
    assert_eq!(shared_files(), 0);
    vault.set_activity_local_only(false).unwrap();
    assert!(!vault.activity_local_only());

    // Icons, colours, types and app only, changed on the phone, reach the desktop. App only is a
    // tighter rule, so it applies there at once.
    vault.set_secret_style("work/db".into(), Some("Database24".into()), Some("#0EA5E9".into())).unwrap();
    vault.set_folder_style("work".into(), Some("Building24".into()), None).unwrap();
    let field = |label: &str, kind: FieldKind| TypeFieldDraft { id: String::new(), label: label.into(), kind, options: vec![] };
    let spot = TypeDraft { name: "Hotspot".into(), icon: Some("Wifi24".into()), color: None, fields: vec![field("Network", FieldKind::Text), field("Password", FieldKind::Password)] };
    vault.save_type(None, spot).unwrap();
    vault.set_app_only("work/db".into(), true).unwrap();
    // Tags set on the phone: tidied, limits explained, counted, and synced with the secret.
    let tagged = vault.set_tags("work/db".into(), vec!["prod".into(), " Prod ".into(), "db".into()]).unwrap();
    assert_eq!(tagged.tags, ["prod", "db"]);
    let long = vault.set_tags("work/db".into(), vec!["x".repeat(41)]).unwrap_err().to_string();
    assert!(long.contains("up to 40"), "{long}");
    assert!(vault.tags().unwrap().iter().any(|t| t.tag == "prod" && t.count == 1));
    vault.sync_now().unwrap();
    core::sync(&desktop).unwrap();
    let db = desktop.store.find("work/db").unwrap().unwrap();
    assert_eq!((db.icon.as_deref(), db.color.as_deref()), (Some("Database24"), Some("#0EA5E9")));
    assert!(!db.policy_tampered && db.visibility.as_deref() == Some("app"), "{db:?}");
    assert_eq!(db.tags, ["prod", "db"]);
    assert_eq!(&desktop.store.get("work/db").unwrap().value[..], b"pg3");
    let work = CategoryCatalog::in_dir(&desktop.data_dir).style_of("work").cloned().unwrap();
    assert_eq!(work.icon.as_deref(), Some("Building24"));
    assert!(SecretTypeCatalog::in_dir(&desktop.data_dir).custom().unwrap().iter().any(|t| t.name == "Hotspot"));

    // Locked: the status is readable (no devices), syncing isn't.
    vault.lock();
    assert!(matches!(vault.sync_now(), Err(KeyloError::Locked)));
    let st = vault.sync_status().unwrap().unwrap();
    assert!(st.devices.is_empty() && st.device_name == "Pixel");
    vault.unlock().unwrap();

    // Rename, remember the location, leave.
    vault.sync_rename_device("Jo's Pixel".into()).unwrap();
    vault.set_sync_location(Some("{\"kind\":\"test\"}".into())).unwrap();
    assert!(vault.sync_location().is_some());
    let id = vault.sync_status().unwrap().unwrap().device_id;
    vault.sync_leave().unwrap();
    assert!(vault.sync_status().unwrap().is_none());
    assert!(vault.sync_location().is_none() && !vault.sync_connected());
    // Its file now carries the list of devices without it; the desktop takes that up and removes it.
    core::sync(&desktop).unwrap();
    assert!(!folder.join("devices").join(format!("{id}.keylo-sync")).exists());
    assert_eq!(core::status(&desktop).unwrap().unwrap().devices.len(), 1);
}

/// Sync with phones only: the phone starts a new vault in an empty folder, shows a join code,
/// approves the device that joins with it, both sync a secret, and removing that device gives the
/// vault a new key it doesn't get.
fn phone_starts_sync(vault: &Vault, dir: &std::path::Path) {
    use keylo_core::sync::{self as core, Device};
    let folder = dir.join("phone-folder");
    std::fs::create_dir_all(&folder).unwrap();
    vault.unlock().unwrap();
    assert!(vault.sync_status().unwrap().is_none());

    // Not without a folder, nor while locked.
    assert!(vault.sync_create("Pixel".into()).is_err());
    vault.sync_use_folder(Arc::new(TestFolder(keylo_core::sync::FsStore::new(&folder))));
    vault.lock();
    assert!(matches!(vault.sync_create("Pixel".into()), Err(KeyloError::Locked)));
    assert!(matches!(vault.sync_join_code(), Err(KeyloError::Locked)));
    vault.unlock().unwrap();

    // The phone starts the vault: it's the first trusted device, and its secrets go into the folder.
    let r = vault.sync_create("Pixel".into()).unwrap();
    assert!(!r.waiting && r.sent > 0, "{r:?}");
    assert!(folder.join("keylo-sync.json").exists());
    let st = vault.sync_status().unwrap().unwrap();
    assert_eq!((st.standing.as_str(), st.device_name.as_str(), st.devices.len()), ("trusted", "Pixel", 1));
    // Once is enough: this phone syncs now.
    assert!(vault.sync_create("Pixel".into()).is_err());

    // A folder that already holds a vault is refused (another device would join it instead).
    let tab_dir = dir.join("tablet");
    let tablet = Device { store: SecretStore::new(Some(&tab_dir), Some("keylo-ffi-tablet")), data_dir: tab_dir };
    assert!(core::create(&tablet, &folder, "Tablet").is_err());

    // The phone shows a join code; another device joins with it and waits.
    let code = vault.sync_join_code().unwrap();
    assert_eq!(sync_code_from_text(code.clone()).unwrap(), code);
    let draft = keylo_core::secrets::SecretDraft { name: "wifi".into(), value: Zeroizing::new(b"hunter2".to_vec()), category: Some("home".into()), ..Default::default() };
    tablet.store.save(&draft, None).unwrap();
    assert!(core::join(&tablet, &folder, "Tablet", &code).unwrap().waiting);
    let tab_id = core::config(&tablet).unwrap().unwrap().device_id;

    // The phone sees the request, can check it (the code was its own), and approves it.
    assert_eq!(vault.sync_now().unwrap().requests, 1);
    let asking = vault.sync_status().unwrap().unwrap().devices.into_iter().find(|d| d.id == tab_id).unwrap();
    assert!(asking.standing == "waiting" && asking.can_approve && asking.joined_with.as_deref() == Some("code"));
    vault.sync_approve(tab_id.clone()).unwrap();
    // The code was for one device: used up once approved.
    let again = Device { store: SecretStore::new(Some(&dir.join("again")), Some("keylo-ffi-again")), data_dir: dir.join("again") };
    assert!(core::join(&again, &folder, "Again", &code).is_err());

    // Both sync: the tablet gets the phone's secrets, the phone gets the tablet's.
    let r = core::sync(&tablet).unwrap();
    assert!(!r.waiting && r.received > 0, "{r:?}");
    assert_eq!(&tablet.store.get("work/db").unwrap().value[..], b"pg3");
    assert!(vault.sync_now().unwrap().received >= 1);
    assert_eq!(vault.field_value("home/wifi".into(), PLAIN_FIELD.into()).unwrap(), "hunter2");
    let st = vault.sync_status().unwrap().unwrap();
    assert!(st.devices.len() == 2 && st.devices.iter().all(|d| d.standing == "trusted"));
    assert_eq!(vault.sync_backup_password().unwrap(), core::backup_password(&tablet).unwrap());

    // The phone removes the tablet: a new vault key that only the phone has. The tablet reads
    // nothing new.
    vault.sync_remove(tab_id.clone()).unwrap();
    vault.update("work/db".into(), input("db", Some("work"), None, &[(PLAIN_FIELD, "pg4")])).unwrap();
    vault.sync_now().unwrap();
    let _ = core::sync(&tablet);
    assert_eq!(&tablet.store.get("work/db").unwrap().value[..], b"pg3");
    assert_ne!(vault.sync_backup_password().unwrap(), core::backup_password(&tablet).unwrap_or_default());

    vault.sync_leave().unwrap();
    assert!(vault.sync_status().unwrap().is_none());
}

/// The phone's tools: generator, pinned and recent, app-only badge, password check, backup, import and
/// sync conflicts. Runs unlocked, inside the one end-to-end test (the platform installs once).
fn phone_tools(vault: &Vault, dir: &std::path::Path) {
    // The generator clamps what it's asked for.
    assert_eq!(generate_password(4, false).chars().count(), 8);
    assert_eq!(generate_password(24, true).chars().count(), 24);
    assert!(generate_password(30, false).chars().all(|c| c.is_ascii_alphanumeric()));
    assert!(generate_passphrase(1).split(|c: char| !c.is_alphanumeric()).filter(|w| !w.is_empty()).count() >= 3);
    assert!(backup_password_problem("short".into()).is_some());

    // Pinned and recent: in order, deduplicated, and only secrets that still exist.
    vault.add(input("one", Some("tools"), Some("login"), &[("username", "a"), ("password", "Tr0ub4dor&3-horse-staple")])).unwrap();
    vault.add(input("two", Some("tools"), Some("login"), &[("username", "b"), ("password", "Tr0ub4dor&3-horse-staple")])).unwrap();
    vault.add(input("weak", Some("tools"), Some("login"), &[("username", "c"), ("password", "abc12345")])).unwrap();
    assert_eq!(vault.set_pinned("tools/two".into(), true).unwrap(), vec!["tools/two"]);
    assert_eq!(vault.set_pinned("tools/one".into(), true).unwrap(), vec!["tools/two", "tools/one"]);
    assert_eq!(vault.set_pinned("TOOLS/TWO".into(), false).unwrap(), vec!["tools/one"]);
    for n in ["tools/one", "tools/two", "tools/one"] {
        vault.opened(n.into()).unwrap();
    }
    assert_eq!(vault.recent().unwrap(), vec!["tools/one", "tools/two"]);
    vault.opened("gone".into()).unwrap();
    assert_eq!(vault.recent().unwrap(), vec!["tools/one", "tools/two"], "names that don't exist are left out");

    // App only: a credit card is by default, a login isn't.
    vault.add(input("visa", Some("tools"), Some("credit_card"), &[("number", "4111111111111111")])).unwrap();
    let list = vault.search(None, Some("tools".into())).unwrap();
    assert!(list.iter().find(|s| s.name == "tools/visa").unwrap().app_only.is_some());
    assert!(list.iter().find(|s| s.name == "tools/one").unwrap().app_only.is_none());

    // The password check: one weak password, two that share one.
    let report = vault.password_check().unwrap();
    assert!(report.weak.iter().any(|f| f.name == "tools/weak"));
    assert!(report.reused.iter().any(|g| g.iter().any(|f| f.name == "tools/one") && g.iter().any(|f| f.name == "tools/two")));

    // A backup restores, here into the same phone: everything is already there, so it's all skipped.
    let file = dir.join("phone.keylo");
    assert!(vault.backup_create(file.to_string_lossy().into(), "short".into()).is_err());
    let made = vault.backup_create(file.to_string_lossy().into(), "correct horse battery staple".into()).unwrap();
    assert!(made.secrets >= 4 && vault.last_backup_ms().is_some());
    assert!(vault.backup_preview(file.to_string_lossy().into(), "wrong password here".into()).is_err());
    let preview = vault.backup_preview(file.to_string_lossy().into(), "correct horse battery staple".into()).unwrap();
    assert_eq!(preview.secrets, made.secrets);
    assert_eq!(preview.existing, made.secrets);
    vault.delete("tools/one".into()).unwrap();
    let restored = vault.backup_restore(file.to_string_lossy().into(), "correct horse battery staple".into(), false).unwrap();
    assert_eq!(restored.added, 1);
    assert!(vault.secret("tools/one".into()).is_ok());

    // A Bitwarden-style CSV: a plan first, then the import.
    let csv = dir.join("export.csv");
    std::fs::write(&csv, "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n,,login,Example,,,,https://example.com,me@example.com,s3cret-Passw0rd!,\n").unwrap();
    let plan = vault.import_plan(csv.to_string_lossy().into(), Some("imported".into())).unwrap();
    assert_eq!(plan.items.len(), 1);
    assert_eq!(plan.imported, 0);
    assert!(vault.search(None, Some("imported".into())).unwrap().is_empty(), "a plan changes nothing");
    let done = vault.import_run(csv.to_string_lossy().into(), Some("imported".into()), false).unwrap();
    assert_eq!(done.imported, 1);
    assert_eq!(vault.search(None, Some("imported".into())).unwrap().len(), 1);

    // Importing it again with one password changed: the row says so, and the switch updates it.
    std::fs::write(&csv, "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n,,login,Example,,,,https://example.com,me@example.com,n3wer-Passw0rd!,\n,,login,Other,,,,https://other.example,me,0ther-Passw0rd!,\n").unwrap();
    let again = vault.import_plan(csv.to_string_lossy().into(), Some("imported".into())).unwrap();
    let statuses: Vec<&str> = again.items.iter().map(|i| i.status.as_str()).collect();
    assert_eq!(statuses, ["newer", "new"]);
    assert_eq!(again.items[0].matches.as_deref(), Some("imported/Example"));
    let kept = vault.import_run(csv.to_string_lossy().into(), Some("imported".into()), false).unwrap();
    assert_eq!((kept.imported, kept.updated), (1, 0), "without the switch only the new one comes in");
    vault.delete("imported/Other".into()).unwrap();
    let done = vault.import_run(csv.to_string_lossy().into(), Some("imported".into()), true).unwrap();
    assert_eq!((done.imported, done.updated), (2, 1));
    assert_eq!(vault.field_value("imported/Example".into(), "password".into()).unwrap(), "n3wer-Passw0rd!");
    assert_eq!(vault.earlier_value("imported/Example".into(), 0).unwrap(), "s3cret-Passw0rd!");
    let same = vault.import_plan(csv.to_string_lossy().into(), Some("imported".into())).unwrap();
    assert!(same.items.iter().all(|i| i.status == "same"), "{:?}", same.items.iter().map(|i| &i.status).collect::<Vec<_>>());
    vault.delete("imported/Other".into()).unwrap();

    // Sync conflicts: the name's shape, keeping the current version, and taking the copy's.
    assert_eq!(tools::conflict_of("a/b (conflict Work Laptop 2026-12-06 1420)"), Some(("a/b".into(), "Work Laptop".into(), "2026-12-06 1420".into())));
    assert_eq!(tools::conflict_of("a/b (conflict 2026-12-06 1420)"), None);
    assert_eq!(tools::conflict_of("a/b (conflict Laptop yesterday)"), None);
    vault.add(input("db", Some("tools"), None, &[(PLAIN_FIELD, "current")])).unwrap();
    vault.add(input("db (conflict Laptop 2026-12-06 1420)", Some("tools"), None, &[(PLAIN_FIELD, "from laptop")])).unwrap();
    vault.add(input("api (conflict Laptop 2026-12-06 1421)", Some("tools"), None, &[(PLAIN_FIELD, "old")])).unwrap();
    vault.add(input("api", Some("tools"), None, &[(PLAIN_FIELD, "newest")])).unwrap();
    let conflicts = vault.conflicts().unwrap();
    assert_eq!(conflicts.len(), 2);
    assert!(conflicts.iter().all(|c| c.base_exists && c.device == "Laptop"));
    vault.resolve_conflict("tools/db (conflict Laptop 2026-12-06 1420)".into(), true).unwrap();
    assert_eq!(vault.field_value("tools/db".into(), PLAIN_FIELD.into()).unwrap(), "from laptop");
    vault.resolve_conflict("tools/api (conflict Laptop 2026-12-06 1421)".into(), false).unwrap();
    assert_eq!(vault.field_value("tools/api".into(), PLAIN_FIELD.into()).unwrap(), "newest");
    assert!(vault.conflicts().unwrap().is_empty());
    assert!(vault.resolve_conflict("tools/api".into(), false).is_err());
}

/// Autofill: logins that fit an app or site, what to fill, remembering a choice, and saving a new one.
fn autofill(vault: &Vault) {
    vault.add(input("GitHub", Some("af"), Some("login"), &[("username", "octo"), ("password", "gh-Pass-123456"), ("url", "https://github.com/login")])).unwrap();
    vault.add(input("Google", Some("af"), Some("login"), &[("username", "me@gmail.com"), ("password", "g-Pass-123456"), ("url", "https://accounts.google.com")])).unwrap();
    vault.add(input("Bank app", Some("af"), Some("login"), &[("username", "acct"), ("password", "b-Pass-123456"), ("url", "androidapp://com.bank.mobile")])).unwrap();
    vault.add(input("note", Some("af"), Some("secure_note"), &[])).ok();

    let names = |m: Vec<AutofillMatch>| m.into_iter().map(|m| m.summary.name).collect::<Vec<_>>();
    assert_eq!(names(vault.autofill_matches(Some("github.com".into()), Some("com.android.chrome".into()), None).unwrap()), vec!["af/GitHub"]);
    assert_eq!(names(vault.autofill_matches(Some("mail.google.com".into()), None, None).unwrap()), vec!["af/Google"], "same site, other subdomain");
    assert_eq!(names(vault.autofill_matches(None, Some("com.github.android".into()), None).unwrap()), vec!["af/GitHub"], "guessed from the package");
    assert_eq!(names(vault.autofill_matches(None, Some("com.bank.mobile".into()), None).unwrap()), vec!["af/Bank app"]);
    assert!(vault.autofill_matches(None, Some("com.unknown.thing".into()), None).unwrap().is_empty());

    // A package-name guess is only a possible match, never the site.
    let guessed = vault.autofill_matches(None, Some("com.github.android".into()), None).unwrap();
    assert!(guessed[0].reason.starts_with("Possible match"), "{}", guessed[0].reason);
    // A choice is remembered for the app (its package and signing certificate) and comes first.
    vault.autofill_remember("af/Google".into(), None, Some("com.unknown.thing".into()), Some("cert-A".into())).unwrap();
    let m = vault.autofill_matches(None, Some("com.unknown.thing".into()), Some("cert-A".into())).unwrap();
    assert_eq!(m[0].summary.name, "af/Google");
    assert_eq!(m[0].reason, "You chose it here before");
    // Another app with the same package name but another certificate isn't that app.
    assert!(vault.autofill_matches(None, Some("com.unknown.thing".into()), Some("cert-B".into())).unwrap().is_empty());
    assert!(vault.autofill_matches(None, Some("com.unknown.thing".into()), None).unwrap().is_empty());
    // Without a certificate nothing is remembered.
    vault.autofill_remember("af/GitHub".into(), None, Some("com.other.thing".into()), None).unwrap();
    assert!(!vault.lists().autofill.keys().any(|k| k.starts_with("app:com.other.thing")));

    // The index the autofill service matches while locked: addresses and picks, no passwords.
    let index = vault.autofill_index().unwrap();
    let gh = index.logins.iter().find(|l| l.name == "af/GitHub").unwrap();
    assert_eq!((gh.title.as_str(), gh.username.as_deref(), gh.hosts.clone()), ("GitHub", Some("octo"), vec!["github.com".to_string()]));
    assert_eq!(index.logins.iter().find(|l| l.name == "af/Bank app").unwrap().apps, vec!["com.bank.mobile"]);
    assert!(index.picks.iter().any(|p| p.key == "app:com.unknown.thing#cert-A" && p.names == ["af/Google"]));
    let google = index.logins.iter().find(|l| l.name == "af/Google").unwrap();
    assert_eq!((google.hosts.clone(), google.sites.clone()), (vec!["accounts.google.com".to_string()], vec!["google.com".to_string()]));

    // Shared hosts: one person's github.io page isn't another's site.
    vault.add(input("Pages", Some("af"), Some("login"), &[("username", "me"), ("password", "pg-Pass-123456"), ("url", "https://victim.github.io/admin")])).unwrap();
    assert!(vault.autofill_matches(Some("evil.github.io".into()), None, None).unwrap().is_empty(), "another owner's page on github.io");
    assert_eq!(names(vault.autofill_matches(Some("docs.victim.github.io".into()), None, None).unwrap()), vec!["af/Pages"]);
    vault.delete("af/Pages".into()).unwrap();
    assert!(!index.logins.iter().any(|l| l.name == "af/note"));
    // An app-only login is left out of the index, but still matches in Keylo's own fill screen.
    vault.add(input("Payroll", Some("afprivate"), Some("login"), &[("username", "me"), ("password", "p-Pass-123456"), ("url", "https://payroll.example.org")])).unwrap();
    keylo_core::categories::CategoryCatalog::in_dir(&vault.dir).set_app_only("afprivate", true).unwrap();
    assert!(!vault.autofill_index().unwrap().logins.iter().any(|l| l.name == "afprivate/Payroll"));
    assert_eq!(names(vault.autofill_matches(Some("payroll.example.org".into()), None, None).unwrap()), vec!["afprivate/Payroll"]);

    // Only Logins and Passwords: an API key for the same site is never offered, searched or filled.
    vault.add(input("GitHub token", Some("af"), Some("api_key"), &[("key_id", "octo"), ("secret", "ghp_123456"), ("endpoint", "https://github.com")])).unwrap();
    vault.add(input("Router", Some("af"), Some("password"), &[("password", "r-Pass-123456"), ("url", "https://router.example.net")])).unwrap();
    assert_eq!(names(vault.autofill_matches(Some("github.com".into()), None, None).unwrap()), vec!["af/GitHub"]);
    assert_eq!(names(vault.autofill_matches(Some("router.example.net".into()), None, None).unwrap()), vec!["af/Router"]);
    assert!(!vault.autofill_index().unwrap().logins.iter().any(|l| l.name == "af/GitHub token"));
    let found: Vec<String> = vault.autofill_search("github".into()).unwrap().into_iter().map(|s| s.name).collect();
    assert!(found.contains(&"af/GitHub".to_string()) && !found.contains(&"af/GitHub token".to_string()));
    assert!(vault.autofill_values("af/GitHub token".into()).is_err());
    assert_eq!(vault.autofill_values("af/Router".into()).unwrap().password.as_deref(), Some("r-Pass-123456"));

    // A Web profile goes into the index with its plain fields, never its private notes.
    vault.add(input("Home", Some("af"), Some("web_profile"), &[("full_name", "Alex Sample"), ("city", "Springfield"), ("postal_code", "12345"), ("notes", "gate code 4321")])).unwrap();
    let index = vault.autofill_index().unwrap();
    let home = index.profiles.iter().find(|p| p.name == "af/Home").unwrap();
    let get = |f: &str| home.values.iter().find(|v| v.field == f).map(|v| v.value.as_str());
    assert_eq!((home.title.as_str(), get("full_name"), get("city"), get("postal_code")), ("Home", Some("Alex Sample"), Some("Springfield"), Some("12345")));
    assert_eq!(get("notes"), None);
    assert!(vault.autofill_values("af/Home".into()).is_err(), "a profile isn't a login");
    // A profile saves with plain fields alone; a login still needs its password.
    vault.add(input("Work", Some("af"), Some("web_profile"), &[("full_name", "Alex Sample"), ("company", "Sample Co")])).unwrap();
    assert!(vault.autofill_index().unwrap().profiles.iter().any(|p| p.name == "af/Work"));
    assert!(vault.add(input("No password", Some("af"), Some("login"), &[("username", "alex")])).is_err());

    let v = vault.autofill_values("af/GitHub".into()).unwrap();
    assert_eq!((v.username.as_deref(), v.password.as_deref()), (Some("octo"), Some("gh-Pass-123456")));

    // Saving a new login names it after the site and links it to the app.
    let saved = vault.autofill_save("example.com".into(), Some("new@example.com".into()), "n-Pass-123456".into(), Some("www.example.com".into()), None, None, Some("af".into())).unwrap();
    assert_eq!(saved.name, "af/example.com");
    let again = vault.autofill_save("example.com".into(), None, "x-Pass-123456".into(), Some("example.com".into()), None, None, Some("af".into())).unwrap();
    assert_eq!(again.name, "af/example.com 2");
    assert_eq!(names(vault.autofill_matches(Some("example.com".into()), None, None).unwrap())[0], "af/example.com 2", "the newest choice first");
    assert!(vault.autofill_save("x".into(), None, String::new(), None, None, None, None).is_err());

    // A site on your own network keeps its scheme: http://localhost, not https://localhost.
    let local = vault.autofill_save("localhost".into(), Some("tomsmith".into()), "first-Pass-1".into(), Some("http://localhost".into()), None, None, Some("af".into())).unwrap();
    assert_eq!(vault.secret(local.name.clone()).unwrap().fields.iter().find(|f| f.def.id == "url").and_then(|f| f.value.clone()).as_deref(), Some("http://localhost"));
    assert_eq!(names(vault.autofill_matches(Some("localhost".into()), None, None).unwrap()), vec![local.name.clone()], "matched by site, as before");

    // Signing in again: the same password is already saved; another one updates the login.
    let offer = |user: &str, pw: &str| vault.autofill_save_offer(Some(user.into()), pw.into(), Some("http://localhost".into()), Some("com.android.chrome".into()), None).unwrap();
    let same = offer("tomsmith", "first-Pass-1");
    assert_eq!((same.kind.as_str(), same.same.map(|s| s.name)), ("same", Some(local.name.clone())));
    let changed = offer("TomSmith", "second-Pass-2");
    assert_eq!(changed.kind, "update");
    assert_eq!(names(changed.logins.into_iter().map(|summary| AutofillMatch { summary, reason: String::new() }).collect()), vec![local.name.clone()]);
    assert_eq!(offer("someone-else", "second-Pass-2").kind, "save", "another account is a new login");
    let updated = vault.autofill_update(local.name.clone(), Some("tomsmith".into()), "second-Pass-2".into(), Some("http://localhost".into()), Some("com.android.chrome".into()), None).unwrap();
    assert_eq!(updated.name, local.name, "no new login");
    assert_eq!(vault.autofill_values(local.name.clone()).unwrap().password.as_deref(), Some("second-Pass-2"));
    let history = vault.earlier_values(local.name.clone()).unwrap();
    assert_eq!(history.len(), 1);
    assert_eq!((history[0].field.as_str(), history[0].label.as_str()), ("password", "Password"));
    assert_eq!(vault.earlier_value(local.name.clone(), 0).unwrap(), "first-Pass-1", "the old password is kept");
    assert!(vault.earlier_value(local.name.clone(), 1).is_err());
    assert_eq!(offer("tomsmith", "second-Pass-2").kind, "same");
    // Updating with the same password again changes nothing.
    vault.autofill_update(local.name.clone(), None, "second-Pass-2".into(), None, None, None).unwrap();
    assert_eq!(vault.earlier_values(local.name.clone()).unwrap().len(), 1);
    // Two logins for the site and username: both are offered, to pick from.
    let twin = vault.add(input("localhost twin", Some("af"), Some("login"), &[("username", "tomsmith"), ("password", "twin-Pass-3"), ("url", "http://localhost:9000")])).unwrap();
    assert_eq!(offer("tomsmith", "third-Pass-3").logins.len(), 2);
    vault.delete(twin.name).unwrap();
    // Only logins: an API key can't take a password this way.
    vault.add(input("Local key", Some("af"), Some("api_key"), &[("key_id", "k"), ("secret", "s-123456"), ("endpoint", "http://localhost")])).unwrap();
    assert!(vault.autofill_update("af/Local key".into(), None, "x".into(), None, None, None).is_err());
    vault.delete("af/Local key".into()).unwrap();
    vault.delete(local.name).unwrap();

    // Related sites: a Google login is offered on youtube.com, with why; the index lists the sites.
    let m = vault.autofill_matches(Some("www.youtube.com".into()), None, None).unwrap();
    assert_eq!(names(m.clone()), vec!["af/Google"]);
    assert_eq!(m[0].reason, "Shares a login with google.com");
    let google = vault.autofill_index().unwrap().logins.into_iter().find(|l| l.name == "af/Google").unwrap();
    assert!(google.related.contains(&"youtube.com".to_string()) && !google.related.contains(&"google.com".to_string()));
    // A known app whose package doesn't read as its site: still only a possible match.
    vault.add(input("Bank of America", Some("af"), Some("login"), &[("username", "alex"), ("password", "boa-Pass-123456"), ("url", "https://www.bankofamerica.com")])).unwrap();
    let m = vault.autofill_matches(None, Some("com.infonow.bofa".into()), None).unwrap();
    assert_eq!(names(m.clone()), vec!["af/Bank of America"]);
    assert!(m[0].reason.starts_with("Possible match"), "{}", m[0].reason);
    assert!(vault.autofill_index().unwrap().known_apps.iter().any(|a| a.package == "com.infonow.bofa" && a.site == "bankofamerica.com"));

    // A login with no website: never matched, listed with a suggestion, found as the closest login.
    vault.add(input("Chase checking", Some("af"), Some("login"), &[("username", "alex"), ("password", "ch-Pass-123456")])).unwrap();
    assert!(vault.autofill_matches(Some("secure.chase.com".into()), None, None).unwrap().is_empty());
    let missing = vault.logins_without_website().unwrap();
    let chase = missing.iter().find(|n| n.name == "af/Chase checking").expect("listed");
    assert_eq!((chase.suggested_url.as_deref(), chase.suggested_site.as_deref()), (Some("https://chase.com"), Some("Chase")));
    let close = |d: Option<&str>, app: Option<&str>, label: Option<&str>| -> Vec<String> {
        vault.autofill_closest(d.map(Into::into), app.map(Into::into), label.map(Into::into)).unwrap().into_iter().map(|s| s.name).collect()
    };
    assert_eq!(close(Some("secure.chase.com"), None, None), vec!["af/Chase checking"]);
    assert_eq!(close(None, Some("com.unknownco.app"), Some("Chase Mobile")), vec!["af/Chase checking"]);
    assert!(close(Some("nothing-like.example"), None, None).is_empty());
    // Picking it saves the site, so it fits there next time.
    vault.autofill_add_site("af/Chase checking".into(), Some("secure.chase.com".into()), None).unwrap();
    assert_eq!(names(vault.autofill_matches(Some("chase.com".into()), None, None).unwrap()), vec!["af/Chase checking"]);
    assert!(!vault.logins_without_website().unwrap().iter().any(|n| n.name == "af/Chase checking"));
    assert_eq!(vault.autofill_values("af/Chase checking".into()).unwrap().password.as_deref(), Some("ch-Pass-123456"));
    // The check's one pass.
    vault.add(input("Amex", Some("af"), Some("login"), &[("username", "alex"), ("password", "ax-Pass-123456")])).unwrap();
    let n = vault.add_websites(vec![WebsiteToAdd { name: "af/Amex".into(), url: "https://americanexpress.com".into() }]).unwrap();
    assert_eq!(n, 1);
    assert_eq!(names(vault.autofill_matches(Some("global.americanexpress.com".into()), None, None).unwrap()), vec!["af/Amex"]);

    // Forgiving search: nicknames, typos, ranking and "did you mean".
    let found = |q: &str| vault.search(Some(q.into()), Some("af".into())).unwrap().into_iter().map(|s| s.name).collect::<Vec<_>>();
    assert_eq!(found("bofa"), vec!["af/Bank of America"]);
    assert_eq!(found("githbu")[0], "af/GitHub");
    assert_eq!(vault.search_suggestion("githbuu".into(), None).unwrap().as_deref(), Some("github"));
    assert_eq!(vault.search_suggestion("github".into(), None).unwrap(), None);

    // Cards: listed with brand and last four, filled with the expiry split.
    vault.add(input("Visa", Some("cards"), Some("credit_card"), &[("number", "4242 4242 4242 4242"), ("cardholder", "Ada Lovelace"), ("expiry", "4/29"), ("cvv", "123"), ("brand", "Visa")])).unwrap();
    let cards = vault.autofill_cards(None).unwrap();
    let visa = cards.iter().find(|c| c.summary.name == "cards/Visa").expect("the card is listed");
    assert_eq!((visa.brand.as_deref(), visa.last4.as_deref()), (Some("Visa"), Some("4242")));
    assert!(cards.iter().all(|c| c.summary.type_id.as_deref() == Some("credit_card")));
    assert!(vault.autofill_cards(Some("nothing-like-it".into())).unwrap().is_empty());
    let card = vault.autofill_card("cards/Visa".into()).unwrap();
    assert_eq!(card.number, "4242424242424242");
    assert_eq!((card.expiry_month.as_deref(), card.expiry_year.as_deref()), (Some("04"), Some("2029")));
    assert_eq!((card.cardholder.as_deref(), card.security_code.as_deref()), (Some("Ada Lovelace"), Some("123")));
    assert!(vault.autofill_card("af/GitHub".into()).is_err(), "only cards fill a payment form");
}

fn passkeys(vault: &Vault) {
    use base64::Engine;
    const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    // b64url("challenge-1") and b64url("user-77"): what a website sends.
    let create = r#"{"rp":{"id":"Example.com","name":"Example"},"user":{"id":"dXNlci03Nw","name":"ada@example.com","displayName":"Ada"},
        "challenge":"Y2hhbGxlbmdlLTE","pubKeyCredParams":[{"type":"public-key","alg":-7}]}"#;
    let cert = [0x5au8; 32];
    let app_origin = format!("android:apk-key-hash:{}", B64.encode(cert));
    let caller = |origin: &str, package: &str, asset_links: Option<String>, confirmed: bool| PasskeyCaller {
        origin: origin.into(),
        client_data_hash: None,
        package_name: Some(package.into()),
        asset_links,
        confirmed,
    };
    let info = vault.passkey_request_info(create.into(), true).unwrap();
    assert_eq!((info.rp_id.as_str(), info.user_name.as_deref()), ("example.com", Some("ada@example.com")));

    // The attack: any app asks for a site's passkey. Without the site's asset links listing it, or
    // the person's say-so, Keylo refuses.
    let stranger = caller(&app_origin, "com.evil.app", None, false);
    assert!(!vault.passkey_caller_trusted("example.com".into(), stranger.clone()));
    let refused = vault.passkey_create(create.into(), stranger.clone(), None).unwrap_err().to_string();
    assert!(refused.contains("can't confirm this app"), "{refused}");
    // The site's asset links list another app: still no.
    let fp = |c: &[u8]| c.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":");
    let links = serde_json::json!([{"relation": ["delegate_permission/common.get_login_creds"],
        "target": {"namespace": "android_app", "package_name": "com.example.app", "sha256_cert_fingerprints": [fp(&cert)]}}]).to_string();
    assert!(!vault.passkey_caller_trusted("example.com".into(), caller(&app_origin, "com.evil.app", Some(links.clone()), false)));
    // They list this app: yes, with nothing to confirm.
    assert!(vault.passkey_caller_trusted("example.com".into(), caller(&app_origin, "com.example.app", Some(links.clone()), false)));
    let app = caller(&app_origin, "com.example.app", Some(links), false);

    let made = vault.passkey_create(create.into(), app.clone(), Some("Passkeys".into())).unwrap();
    assert_eq!(made.summary.name, "Passkeys/example.com");
    assert!(made.summary.app_only.is_some(), "a passkey never reaches an agent");
    let reply: serde_json::Value = serde_json::from_str(&made.response_json).unwrap();
    assert!(reply["response"]["clientDataJSON"].is_string(), "Keylo makes clientDataJSON for an app");
    let id = reply["id"].as_str().unwrap().to_string();

    // Not from a website that isn't the site.
    let elsewhere = PasskeyCaller { origin: "https://evil.net".into(), client_data_hash: Some(B64.encode([7u8; 32])), package_name: None, asset_links: None, confirmed: false };
    assert!(vault.passkey_create(create.into(), elsewhere.clone(), None).is_err());
    // A site that says "not again" for the passkey it has.
    let again = create.replace(r#""pubKeyCredParams""#, &format!(r#""excludeCredentials":[{{"type":"public-key","id":"{id}"}}],"pubKeyCredParams""#));
    assert!(matches!(vault.passkey_create(again, app.clone(), Some("Passkeys".into())), Err(KeyloError::Exists { .. })));

    let get = format!(r#"{{"rpId":"example.com","challenge":"Y2hhbGxlbmdlLTI","allowCredentials":[{{"type":"public-key","id":"{id}"}}]}}"#);
    let found = vault.passkey_matches(get.clone()).unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!((found[0].user_name.as_str(), found[0].credential_id.as_str()), ("ada@example.com", id.as_str()));
    assert!(vault.passkey_matches(r#"{"rpId":"other.com","challenge":"AA"}"#.into()).unwrap().is_empty());
    assert_eq!(vault.passkey_entries().unwrap().len(), 1);

    let browser = PasskeyCaller { origin: "https://login.example.com".into(), client_data_hash: Some(B64.encode([9u8; 32])), package_name: None, asset_links: None, confirmed: false };
    assert!(vault.passkey_caller_trusted("example.com".into(), browser.clone()));
    // An app the person confirmed is remembered for that site and certificate only.
    let other_cert = format!("android:apk-key-hash:{}", B64.encode([0x77u8; 32]));
    let confirmed = caller(&other_cert, "com.partner.app", None, true);
    vault.passkey_get(found[0].name.clone(), get.clone(), confirmed).unwrap();
    assert!(vault.passkey_caller_trusted("example.com".into(), caller(&other_cert, "com.partner.app", None, false)));
    assert!(vault.passkey_get(found[0].name.clone(), get.clone(), caller(&other_cert, "com.partner.app", None, false)).is_ok());
    assert!(!vault.passkey_caller_trusted("other.com".into(), caller(&other_cert, "com.partner.app", None, false)), "only for that site");
    assert!(!vault.passkey_caller_trusted("example.com".into(), caller(&app_origin, "com.partner.app", None, false)), "only that certificate");
    let signed: serde_json::Value = serde_json::from_str(&vault.passkey_get(found[0].name.clone(), get.clone(), browser).unwrap()).unwrap();
    assert_eq!(signed["id"].as_str(), Some(id.as_str()));
    assert_eq!(signed["response"]["userHandle"].as_str(), Some("dXNlci03Nw"));
    assert!(signed["response"]["clientDataJSON"].is_null(), "a browser keeps its own clientDataJSON");
    assert!(vault.passkey_get(found[0].name.clone(), get.clone(), elsewhere).is_err());
    assert!(vault.passkey_get("af/GitHub".into(), get, app).is_err(), "only passkeys sign in");

    // iOS asks with the request's parts and wants raw bytes back.
    let made = vault.passkey_register("shop.test".into(), "bo@shop.test".into(), b"user-9".to_vec(), vec![3u8; 32], Vec::new(), Some("Passkeys".into())).unwrap();
    assert_eq!(made.summary.name, "Passkeys/shop.test");
    assert_eq!(made.credential_id.len(), 16);
    assert_eq!(made.attestation_object[0], 0xa3, "a CBOR map of fmt, attStmt and authData");
    assert!(vault.passkey_register("shop.test".into(), "bo".into(), b"u".to_vec(), vec![3u8; 32], Vec::new(), None).unwrap().summary.name == "shop.test");
    assert!(matches!(
        vault.passkey_register("shop.test".into(), "bo".into(), b"u".to_vec(), vec![3u8; 32], vec![made.credential_id.clone()], None),
        Err(KeyloError::Exists { .. })
    ));
    assert!(vault.passkey_register("shop.test".into(), "bo".into(), b"u".to_vec(), vec![3u8; 31], Vec::new(), None).is_err(), "a hash is 32 bytes");

    let id = B64.encode(&made.credential_id);
    let mine = vault.passkeys_for_site("shop.test".into(), vec![id.clone()]).unwrap();
    assert_eq!(mine.len(), 1);
    assert_eq!((mine[0].user_handle.as_str(), mine[0].name.as_str()), (B64.encode(b"user-9").as_str(), "Passkeys/shop.test"));
    assert_eq!(vault.passkeys_for_site("shop.test".into(), Vec::new()).unwrap().len(), 2);

    let signed = vault.passkey_assert(mine[0].name.clone(), "shop.test".into(), vec![4u8; 32], vec![made.credential_id.clone()]).unwrap();
    assert_eq!((signed.credential_id, signed.user_handle), (made.credential_id.clone(), b"user-9".to_vec()));
    assert_eq!(signed.authenticator_data.len(), 37, "rp hash, flags, counter");
    assert!(!signed.signature.is_empty());
    assert!(vault.passkey_assert(mine[0].name.clone(), "other.test".into(), vec![4u8; 32], Vec::new()).is_err(), "only for its own site");
    assert!(vault.passkey_assert(mine[0].name.clone(), "shop.test".into(), vec![4u8; 32], vec![vec![1u8; 16]]).is_err(), "not one the site asked for");
}

/// Credential exchange: what the phone hands another app, and back in.
fn exchange(vault: &Vault) {
    let out = vault.exchange_export().unwrap();
    assert!(out.logins >= 1 && out.passkeys >= 1, "{} logins, {} passkeys", out.logins, out.passkeys);
    let doc: serde_json::Value = serde_json::from_str(&out.json).unwrap();
    assert_eq!(doc["exporterDisplayName"], "Keylo");
    // In again: everything's already there, so nothing new unless replacing.
    let plan = vault.exchange_import_plan(out.json.clone(), None).unwrap();
    assert!(!plan.items.is_empty());
    let again = vault.exchange_import(out.json, None, false).unwrap();
    assert_eq!(again.imported, 0);
}

fn profile_offers(vault: &Vault, dir: &std::path::Path) {
    assert!(vault.profile_offer(Some("balanced".into())).is_none(), "nothing chosen elsewhere");
    // A computer chose Relaxed (the file arrives by sync): offered as looser, once.
    let p = serde_json::json!({ "level": "relaxed", "usage": "all", "device": "Desk", "at": "2026-12-10T10:00:00Z" });
    std::fs::write(dir.join(keylo_core::profile::SYNC_FILE), p.to_string()).unwrap();
    let o = vault.profile_offer(Some("balanced".into())).unwrap();
    assert!(o.looser && o.device == "Desk" && o.level == "relaxed");
    assert!(vault.profile_offer(Some("relaxed".into())).is_none(), "already the same here");
    vault.dismiss_profile_offer().unwrap();
    assert!(vault.profile_offer(Some("balanced".into())).is_none(), "set aside");
    // What the phone publishes isn't offered back to it, and carries no usage choice.
    vault.publish_profile("careful".into()).unwrap();
    assert!(vault.profile_offer(Some("balanced".into())).is_none());
    let mine = keylo_core::profile::proposal(dir).unwrap();
    assert_eq!((mine.level.as_str(), mine.usage), ("careful", None));
}

/// "Keep 2FA codes separate" on the phone: the finding, the one-tap removal, and the setting refusing
/// a code in a login with a password (codes already saved stay).
fn codes_kept_apart(vault: &Vault) {
    const KEY: &str = "JBSWY3DPEHPK3PXP";
    let gmail = [("username", "alex@gmail.com"), ("password", "pw-123456"), ("url", "https://mail.google.com"), ("totp", KEY)];
    vault.add(input("Gmail", Some("Mail"), Some("login"), &gmail)).unwrap();
    let found = vault.codes_beside_passwords().unwrap();
    assert!(found.iter().any(|c| c.name == "Mail/Gmail" && c.why == "Email"), "{found:?}");

    let on = MobileSettings { keep_codes_separate: true, ..vault.settings() };
    vault.set_settings(on).unwrap();
    let e = vault.add(input("Proton", Some("Mail"), Some("login"), &[("password", "pw"), ("url", "https://proton.me"), ("totp", KEY)])).unwrap_err();
    assert!(e.to_string().contains("keep 2FA codes separate"), "{e}");
    // Editing the login that already had its code keeps it.
    vault.update("Mail/Gmail".into(), input("Gmail", Some("Mail"), Some("login"), &[("password", "pw-654321")])).unwrap();
    assert!(vault.secret("Mail/Gmail".into()).unwrap().summary.has_totp);

    // The refusal points to the phone's own switch, not "open Keylo".
    assert!(e.to_string().contains("go to Settings → 2FA codes") && !e.to_string().contains("open Keylo"), "{e}");
    vault.remove_code("Mail/Gmail".into()).unwrap();
    assert!(!vault.secret("Mail/Gmail".into()).unwrap().summary.has_totp);
    assert!(!vault.codes_beside_passwords().unwrap().iter().any(|c| c.name == "Mail/Gmail"));
    // Its code lives in an authenticator now: the check doesn't ask for one here.
    let off = MobileSettings { keep_codes_separate: false, ..vault.settings() };
    vault.set_settings(off).unwrap();
    assert!(!vault.password_check().unwrap().no_codes.iter().any(|n| n == "Mail/Gmail"));
    let on = MobileSettings { keep_codes_separate: true, ..vault.settings() };
    vault.set_settings(on).unwrap();
    vault.delete("Mail/Gmail".into()).unwrap();
    let off = MobileSettings { keep_codes_separate: false, ..vault.settings() };
    vault.set_settings(off).unwrap();
}

/// Folders managed on the phone: made empty, renamed with their secrets, moved, and deleted keeping
/// what's inside or with it.
fn folders(vault: &Vault) {
    let has = |p: &str| vault.folders().unwrap().iter().any(|f| f == p);
    vault.create_folder("Trips/2027".into()).unwrap();
    assert!(has("Trips") && has("Trips/2027"), "an empty folder shows, with its parent");
    vault.add(input("Airline", Some("Trips/2027"), None, &[("value", "x")])).unwrap();
    vault.add(input("Hotel", Some("Trips"), None, &[("value", "y")])).unwrap();

    // Rename: the folder and everything in it.
    assert_eq!(vault.rename_folder("Trips/2027".into(), "Trips/Japan".into()).unwrap(), 1);
    assert!(has("Trips/Japan") && !has("Trips/2027"));
    assert!(vault.list().unwrap().iter().any(|s| s.name == "Trips/Japan/Airline"));

    // What a delete would touch.
    let held = vault.folder_contents("Trips".into()).unwrap();
    assert_eq!((held.secrets, held.subfolders, held.has_rules), (2, 1, false));

    // Delete keeping what's inside: it moves up a level.
    vault.delete_folder("Trips".into(), false).unwrap();
    let names: Vec<String> = vault.list().unwrap().into_iter().map(|s| s.name).collect();
    assert!(names.contains(&"Hotel".to_string()) && names.contains(&"Japan/Airline".to_string()), "{names:?}");
    assert!(!has("Trips"));

    // Its look: a description and a pin, as the desktop sets them.
    vault.set_folder_description("Japan".into(), Some(" Trip logins ".into())).unwrap();
    vault.set_folder_pinned("Japan".into(), true).unwrap();
    let d = vault.folder_details("Japan".into()).unwrap();
    assert_eq!((d.description.as_deref(), d.pinned), (Some("Trip logins"), true));
    assert_eq!(vault.pinned_folders().unwrap(), ["Japan"]);
    assert!(vault.set_folder_description("Japan".into(), Some("x".repeat(d.description_max as usize + 1))).is_err());

    // A sub-folder shows the look of the folder above it until it has its own.
    vault.create_folder("Japan/Rail".into()).unwrap();
    vault.set_folder_style("Japan".into(), Some("Globe24".into()), Some("#10B981".into())).unwrap();
    let look = |p: &str| vault.folder_looks().unwrap().into_iter().find(|l| l.path == p).unwrap();
    assert_eq!((look("Japan/Rail").icon.as_deref(), look("Japan/Rail").color.as_deref()), (Some("Globe24"), Some("#10B981")));
    vault.set_folder_style("Japan/Rail".into(), Some("Phone24".into()), None).unwrap();
    assert_eq!(look("Japan/Rail").icon.as_deref(), Some("Phone24"));

    // Select → Move to folder…: several secrets into a folder, keeping their names.
    vault.add(input("Lounge", None, None, &[("value", "z")])).unwrap();
    let names = vec!["Hotel".to_string(), "Lounge".to_string()];
    let plan = vault.plan_move_secrets(names.clone(), "Japan/Rail".into()).unwrap();
    assert_eq!((plan.moving, plan.needs_approval), (2, false));
    assert_eq!(vault.move_secrets(names, "Japan/Rail".into()).unwrap(), 2);
    let all: Vec<String> = vault.list().unwrap().into_iter().map(|s| s.name).collect();
    assert!(all.contains(&"Japan/Rail/Hotel".to_string()) && all.contains(&"Japan/Rail/Lounge".to_string()), "{all:?}");
    // A name already taken there stops the move before anything moves.
    vault.add(input("Hotel", None, None, &[("value", "w")])).unwrap();
    assert!(vault.plan_move_secrets(vec!["Hotel".into()], "Japan/Rail".into()).is_err());
    assert!(vault.move_secrets(vec!["Hotel".into()], "Japan/Rail".into()).is_err());
    vault.delete("Hotel".into()).unwrap();
    // Back to the top level ("").
    assert_eq!(vault.move_secrets(vec!["Japan/Rail/Lounge".into()], String::new()).unwrap(), 1);
    vault.delete("Lounge".into()).unwrap();
    assert_eq!(vault.move_secrets(vec!["Japan/Rail/Hotel".into()], String::new()).unwrap(), 1);

    // An icon picture made on the phone: saved once, by content, and usable as a folder's icon.
    use base64::Engine;
    let png = base64::engine::general_purpose::STANDARD.encode([b"\x89PNG\r\n\x1a\n".as_slice(), &[0u8; 32]].concat());
    let icon = vault.save_icon_image(png.clone()).unwrap();
    assert!(icon.starts_with("img") && icon.len() == 35, "{icon}");
    assert_eq!(vault.save_icon_image(png).unwrap(), icon);
    assert!(vault.save_icon_image(base64::engine::general_purpose::STANDARD.encode(b"GIF89a")).is_err(), "PNG only");
    vault.set_folder_style("Japan".into(), Some(icon.clone()), None).unwrap();
    assert_eq!(look("Japan").icon.as_deref(), Some(icon.as_str()));
    assert!(vault.icon_image(icon).is_some());

    // Delete with everything in it.
    assert_eq!(vault.delete_folder("Japan".into(), true).unwrap(), 1);
    assert!(!vault.list().unwrap().iter().any(|s| s.name == "Japan/Airline"));
    vault.delete("Hotel".into()).unwrap();
}

/// The panic plan on the phone: an exposed email ranks the account itself first and lists the
/// login that signs in with it; marks are kept until the plan ends.
fn panic(vault: &Vault) {
    vault.add(input("Mailbox", Some("Panic"), Some("email_account"), &[("username", "me@example.com"), ("password", "pw-one-xyz")])).unwrap();
    vault.add(input("Shop", Some("Panic"), Some("login"), &[("username", "me@example.com"), ("password", "pw-two-xyz")])).unwrap();
    assert!(vault.panic_emails().unwrap().contains(&"me@example.com".to_string()));
    let preview = vault.panic_preview("email".into(), Some("me@example.com".into())).unwrap();
    let names: Vec<&str> = preview.accounts.iter().map(|a| a.name.as_str()).collect();
    assert!(names.contains(&"Panic/Mailbox") && names.contains(&"Panic/Shop"), "{names:?}");
    assert!(preview.started.is_none() && vault.panic_plan().unwrap().is_none(), "a preview saves nothing");
    assert!(vault.panic_preview("email".into(), None).is_err());

    let plan = vault.panic_start("email".into(), Some("me@example.com".into())).unwrap();
    assert!(plan.started.is_some() && plan.done == 0);
    vault.panic_mark("Panic/Shop".into(), true).unwrap();
    assert_eq!(vault.panic_plan().unwrap().unwrap().done, 1);
    vault.panic_set_kind("Panic/Shop".into(), Some("bank".into())).unwrap();
    let shop = vault.panic_plan().unwrap().unwrap().accounts.into_iter().find(|a| a.name == "Panic/Shop").unwrap();
    assert!(shop.kind_chosen && shop.kind == "bank");
    vault.panic_finish().unwrap();
    assert!(vault.panic_plan().unwrap().is_none());
    vault.delete("Panic/Mailbox".into()).unwrap();
    vault.delete("Panic/Shop".into()).unwrap();
}

/// Doctor on the phone: two copies of the same secret are found, combined into one, and a
/// "not duplicates" choice is remembered.
fn doctor(vault: &Vault) {
    vault.add(input("Router", Some("Home"), None, &[("value", "same-value")])).unwrap();
    vault.add(input("Router", Some("Old"), None, &[("value", "same-value")])).unwrap();
    let report = vault.doctor_scan().unwrap();
    let g = report.groups.iter().find(|g| g.members.iter().any(|m| m.name == "Home/Router")).expect("the copies are found");
    assert_eq!(g.section, "safe");
    let other = g.members.iter().map(|m| m.name.clone()).find(|n| *n != g.keeper).unwrap();
    // A preview shows the result and changes nothing; secret fields stay hidden.
    let preview = vault.doctor_merge_preview(g.keeper.clone(), vec![other.clone()], Default::default()).unwrap();
    assert_eq!(preview.removed, [other.clone()]);
    assert!(preview.fields.iter().all(|f| !f.secret || f.value.is_none()));
    assert!(vault.list().unwrap().iter().any(|s| s.name == other), "a preview deletes nothing");
    let merged = vault.doctor_merge(g.keeper.clone(), vec![other.clone()], Default::default()).unwrap();
    assert_eq!(merged.removed, [other]);
    assert!(!vault.list().unwrap().iter().any(|s| s.name == merged.removed[0]));

    vault.add(input("Wifi", Some("Home"), None, &[("value", "a")])).unwrap();
    vault.add(input("Wifi", Some("Cabin"), None, &[("value", "a")])).unwrap();
    vault.doctor_dismiss(vec!["Home/Wifi".into(), "Cabin/Wifi".into()]).unwrap();
    let after = vault.doctor_scan().unwrap();
    assert!(!after.groups.iter().any(|g| g.members.iter().any(|m| m.name == "Cabin/Wifi")));
    assert!(after.dismissed >= 1);
    for n in ["Home/Wifi", "Cabin/Wifi", &merged.keeper] {
        vault.delete(n.into()).unwrap();
    }
}

fn custom_fields(vault: &Vault) {
    let field = |name: &str, value: Option<&str>, hidden: bool| CustomFieldRecord { name: name.into(), value: value.map(Into::into), hidden };

    let mut new = input("Forum", None, Some("login"), &[("username", "pat"), ("password", "sample-pw")]);
    new.custom_fields = Some(vec![field("Member id", Some("sample-1"), false), field("PIN", Some("sample-2"), true)]);
    let saved = vault.add(new).unwrap();

    // The detail lists them in order; a hidden one without its value, read like a password.
    let d = vault.secret(saved.name.clone()).unwrap();
    assert_eq!(d.custom_fields.iter().map(|f| (f.name.as_str(), f.value.as_deref(), f.hidden)).collect::<Vec<_>>(), [("Member id", Some("sample-1"), false), ("PIN", None, true)]);
    assert_eq!(vault.field_value(saved.name.clone(), "pin".into()).unwrap(), "sample-2");
    assert_eq!(vault.field_value(saved.name.clone(), "password".into()).unwrap(), "sample-pw", "type fields come first");

    // An edit that leaves them out keeps them; one that sends a hidden one without its value keeps
    // that value; an empty list clears them.
    vault.update(saved.name.clone(), input("Forum", None, Some("login"), &[("password", "sample-pw-2")])).unwrap();
    assert_eq!(vault.secret(saved.name.clone()).unwrap().custom_fields.len(), 2);
    let mut edit = input("Forum", None, Some("login"), &[]);
    edit.custom_fields = Some(vec![field("PIN", None, true), field("Locker", Some("sample-3"), false)]);
    vault.update(saved.name.clone(), edit).unwrap();
    assert_eq!(vault.field_value(saved.name.clone(), "PIN".into()).unwrap(), "sample-2");
    assert_eq!(vault.secret(saved.name.clone()).unwrap().custom_fields.iter().map(|f| f.name.as_str()).collect::<Vec<_>>(), ["PIN", "Locker"]);
    let mut clear = input("Forum", None, Some("login"), &[]);
    clear.custom_fields = Some(Vec::new());
    vault.update(saved.name.clone(), clear).unwrap();
    assert!(vault.secret(saved.name.clone()).unwrap().custom_fields.is_empty());

    // A plain secret can't have them.
    let mut plain = input("token", None, None, &[(crate::PLAIN_FIELD, "x")]);
    plain.custom_fields = Some(vec![field("Note", Some("y"), false)]);
    assert!(vault.add(plain).is_err());
    vault.delete(saved.name).unwrap();
}
