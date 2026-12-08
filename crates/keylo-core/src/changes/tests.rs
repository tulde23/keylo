use std::fs;
use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use super::*;
use crate::access::audit_path_in;
use crate::categories::CategoryCatalog;
use crate::config::KeyloConfig;
use crate::secrets::SecretDraft;
use crate::store::SecretStore;
use crate::testing;

fn setup() -> (SecretStore, PathBuf) {
    let dir = testing::setup();
    (SecretStore::new(Some(&dir), Some(&testing::prefix())), dir)
}

fn raw_log(dir: &Path) -> String {
    fs::read_to_string(audit_path_in(dir)).unwrap_or_default()
}

/// The change entries in the log, oldest first.
fn changes(dir: &Path) -> Vec<serde_json::Value> {
    raw_log(dir).lines().filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok()).filter(is_change).collect()
}

fn strs(v: &serde_json::Value, k: &str) -> Vec<String> {
    v[k].as_array().map(|a| a.iter().filter_map(|s| s.as_str().map(str::to_string)).collect()).unwrap_or_default()
}

fn draft(name: &str, value: &str) -> SecretDraft {
    SecretDraft { name: name.into(), value: Zeroizing::new(value.as_bytes().to_vec()), ..Default::default() }
}

#[test]
fn add_and_update_record_field_names_never_values() {
    let (store, dir) = setup();
    let _me = acting_as("you (test)");
    let mut d = draft("dev/api", "s3cr3t-VALUE-one");
    d.username = Some("alice-user".into());
    d.notes = Some("private-note-text".into());
    store.save(&d, None).unwrap();

    let mut d2 = draft("dev/api", "s3cr3t-VALUE-two");
    d2.username = Some("alice-user".into());
    d2.notes = Some("another-note-text".into());
    store.save(&d2, Some("dev/api")).unwrap();

    // A typed secret: its secret fields are named by id.
    let login = crate::types::built_in().into_iter().find(|t| t.id == "login").unwrap();
    let fields = std::collections::BTreeMap::from([("password".to_string(), "pw-AAA-111".to_string()), ("url".to_string(), "https://a.example".to_string())]);
    store.save(&crate::types::typed_draft(&login, "web", &fields, Some("dev".into()), None, None, None).unwrap(), None).unwrap();
    let fields = std::collections::BTreeMap::from([("password".to_string(), "pw-BBB-222".to_string()), ("url".to_string(), "https://a.example".to_string())]);
    store.save(&crate::types::typed_draft(&login, "web", &fields, Some("dev".into()), None, None, None).unwrap(), Some("dev/web")).unwrap();

    let log = raw_log(&dir);
    for secret in ["s3cr3t", "VALUE", "alice-user", "private-note", "another-note", "pw-AAA", "pw-BBB", "a.example"] {
        assert!(!log.contains(secret), "{secret} leaked into the audit log: {log}");
    }
    let c = changes(&dir);
    assert_eq!(c.len(), 4, "{c:?}");
    assert_eq!((c[0]["operation"].as_str(), strs(&c[0], "secrets")), (Some("add"), vec!["dev/api".to_string()]));
    assert_eq!(strs(&c[0], "fields"), ["notes", "username", "value"]);
    assert_eq!(c[0]["via"], "you (test)");
    assert_eq!(c[0]["kind"], "change");
    assert_eq!(c[1]["operation"], "update");
    assert_eq!(strs(&c[1], "fields"), ["notes", "value"]);
    assert_eq!(strs(&c[3], "fields"), ["password"]);

    // A save that changes nothing records nothing.
    store.save(&d2, Some("dev/api")).unwrap();
    assert_eq!(changes(&dir).len(), 4);
}

#[test]
fn a_rename_by_edit_is_one_entry_and_rules_alone_are_a_policy_update() {
    let (store, dir) = setup();
    store.save(&draft("a/key", "v"), None).unwrap();
    store.save(&draft("a/key2", "v"), Some("a/key")).unwrap();
    let mut d = draft("a/key2", "v");
    d.egress = Some(vec!["api.example.com".into()]);
    store.save(&d, Some("a/key2")).unwrap();
    let c = changes(&dir);
    assert_eq!(c[1]["operation"], "move");
    assert_eq!(c[1]["moves"], serde_json::json!([["a/key", "a/key2"]]));
    assert_eq!(c[2]["operation"], "policy-update");
    assert_eq!(strs(&c[2], "fields"), ["egress"]);
}

#[test]
fn delete_is_recorded() {
    let (store, dir) = setup();
    store.save(&draft("dev/gone", "v"), None).unwrap();
    assert!(store.delete("dev/gone").unwrap());
    let c = changes(&dir);
    assert_eq!((c[1]["operation"].as_str(), strs(&c[1], "secrets")), (Some("delete"), vec!["dev/gone".to_string()]));
    // Deleting nothing records nothing.
    assert!(!store.delete("dev/gone").unwrap());
    assert_eq!(changes(&dir).len(), 2);
}

#[test]
fn folder_changes_and_a_folder_delete_with_its_secrets_are_recorded() {
    let (store, dir) = setup();
    let mut catalog = CategoryCatalog::in_dir(&dir);
    catalog.create("Work", None, None).unwrap();
    catalog.set_style("Work", Some("Key24"), Some("#112233")).unwrap();
    catalog.set_description("Work", Some("work things")).unwrap();
    catalog.set_egress("Work", &["api.example.com".into()]).unwrap();
    catalog.set_commands("Work", &["git".into()]).unwrap();
    for i in 0..3 {
        store.save(&draft(&format!("Work/s{i}"), "v"), None).unwrap();
    }
    let before = changes(&dir).len();
    catalog.delete(&store, "Work", None, true).unwrap();

    let c = changes(&dir);
    let ops: Vec<&str> = c.iter().map(|v| v["operation"].as_str().unwrap()).collect();
    assert_eq!(&ops[..5], ["folder-create", "folder-style", "folder-description", "folder-policy", "folder-policy"]);
    assert_eq!(strs(&c[0], "folders"), ["Work"]);
    assert_eq!(strs(&c[1], "fields"), ["color", "icon"]);
    assert_eq!(strs(&c[3], "fields"), ["egress"]);
    assert_eq!(strs(&c[4], "fields"), ["commands"]);
    assert!(!raw_log(&dir).contains("work things"));
    // The delete: one summary for the folder and its three secrets.
    assert_eq!(c.len(), before + 1, "{c:?}");
    let d = c.last().unwrap();
    assert_eq!(d["operation"], "folder-delete");
    assert_eq!(d["count"], 4);
    assert_eq!(d["counts"], serde_json::json!({ "delete": 3, "folder-delete": 1 }));
    assert_eq!(strs(d, "topFolders"), ["Work"]);
    assert_eq!(strs(d, "secrets"), ["Work/s0", "Work/s1", "Work/s2"]);
}

#[test]
fn access_keys_and_settings_are_recorded() {
    let dir = testing::setup();
    let mut config = KeyloConfig::default();
    let (mut key, _token) = crate::access::create("ci", None);
    key.categories = vec!["dev".into()];
    let id = key.id.clone();
    config.access_keys.push(key);
    config.save_to(&dir).unwrap();

    assert!(crate::access::grant(&mut config, &id, &["dev/api".to_string()]));
    config.save_to(&dir).unwrap();
    config.session_minutes = 42;
    config.save_to(&dir).unwrap();
    config.access_keys.clear();
    config.save_to(&dir).unwrap();

    let c = changes(&dir);
    let ops: Vec<&str> = c.iter().map(|v| v["operation"].as_str().unwrap()).collect();
    assert_eq!(ops, ["key-create", "key-grant", "settings", "key-revoke"]);
    assert_eq!(c[0]["target"], format!("ci ({id})"));
    assert_eq!(strs(&c[0], "folders"), ["dev"]);
    assert_eq!(strs(&c[1], "secrets"), ["dev/api"]);
    assert_eq!(strs(&c[2], "fields"), ["sessionMinutes"]);
    // No key material in the log.
    assert!(!raw_log(&dir).contains("\"hash\""));
    // Key entries aren't uses of a key: no keyId.
    assert!(c.iter().all(|v| v.get("keyId").is_none()));
}

#[test]
fn an_import_is_one_summary_entry() {
    let (store, dir) = setup();
    let types = crate::types::SecretTypeCatalog::in_dir(&dir);
    let src = dir.join("src");
    fs::create_dir_all(src.join("prod")).unwrap();
    fs::write(src.join("token"), "tok-VALUE").unwrap();
    fs::write(src.join("prod").join("db.txt"), "db-VALUE").unwrap();
    let r = crate::import::import(&store, &types, &[src.display().to_string()], &crate::import::ImportOptions::new()).unwrap();
    assert_eq!(r.imported.len(), 2);
    let c = changes(&dir);
    assert_eq!(c.len(), 1, "{c:?}");
    assert_eq!(c[0]["operation"], "import");
    assert_eq!(c[0]["count"], 2);
    assert_eq!(c[0]["counts"], serde_json::json!({ "add": 2 }));
    assert_eq!(strs(&c[0], "topFolders"), ["prod"]);
    assert!(!raw_log(&dir).contains("VALUE"));
}

#[test]
fn a_bulk_entry_lists_at_most_max_paths() {
    let dir = testing::setup();
    let batch = Batch::begin(&dir, "import");
    for i in 0..(MAX_PATHS + 7) {
        record(&dir, Change::new("add").secret(&format!("bulk/s{i}")));
    }
    batch.finish();
    let c = changes(&dir);
    assert_eq!(c.len(), 1);
    assert_eq!(c[0]["count"], MAX_PATHS + 7);
    assert_eq!(strs(&c[0], "secrets").len(), MAX_PATHS);
    assert_eq!(c[0]["truncated"], 7);
}

#[test]
fn a_sync_writes_one_summary_naming_the_device() {
    use crate::sync::{approve, create, join, join_code, status, sync, Device};
    let device = || {
        let dir = testing::setup();
        Device { store: SecretStore::new(Some(&dir), Some(&testing::prefix())), data_dir: dir }
    };
    let folder = std::env::temp_dir().join(format!("keylo-sync-test-{}", uuid::Uuid::new_v4().simple()));
    fs::create_dir_all(&folder).unwrap();
    let (a, b) = (device(), device());
    a.store.save(&draft("dev/one", "v1"), None).unwrap();
    a.store.save(&draft("dev/two", "v2"), None).unwrap();
    create(&a, &folder, "Desktop").unwrap();
    join(&b, &folder, "Laptop", &join_code(&a).unwrap()).unwrap();
    approve(&a, &status(&b).unwrap().unwrap().device_id).unwrap();
    sync(&b).unwrap();

    let c = changes(&b.data_dir);
    assert_eq!(c.len(), 1, "{c:?}");
    assert_eq!(c[0]["operation"], "sync-apply");
    assert_eq!(c[0]["via"], "sync from Desktop");
    assert_eq!(c[0]["counts"], serde_json::json!({ "add": 2 }));
    assert_eq!(strs(&c[0], "secrets"), ["dev/one", "dev/two"]);

    // Edits and deletions on the desktop: one more summary on the laptop; a sync with nothing new
    // writes nothing.
    a.store.save(&draft("dev/one", "v1b"), Some("dev/one")).unwrap();
    a.store.delete("dev/two").unwrap();
    sync(&a).unwrap();
    sync(&b).unwrap();
    sync(&b).unwrap();
    let c = changes(&b.data_dir);
    assert_eq!(c.len(), 2, "{c:?}");
    assert_eq!(c[1]["counts"], serde_json::json!({ "delete": 1, "update": 1 }));
    assert_eq!(strs(&c[1], "fields"), ["value"]);
    assert!(!raw_log(&b.data_dir).contains("v1b"));
}

#[test]
fn an_audit_failure_never_fails_the_write_and_is_retried() {
    let (store, dir) = setup();
    // The log can't be opened (a folder where the file should be).
    fs::create_dir_all(audit_path_in(&dir)).unwrap();
    store.save(&draft("dev/kept", "v"), None).unwrap();
    assert!(store.find("dev/kept").unwrap().is_some());
    assert_eq!(pending_in(&dir), 1);

    // Once the log can be written, the change waiting is written first.
    fs::remove_dir_all(audit_path_in(&dir)).unwrap();
    store.delete("dev/kept").unwrap();
    assert_eq!(pending_in(&dir), 0);
    let ops: Vec<String> = changes(&dir).iter().map(|v| v["operation"].as_str().unwrap().to_string()).collect();
    assert_eq!(ops, ["add", "delete"]);
}

#[test]
fn describe_reads_changes_uses_and_unknown_operations() {
    let change = serde_json::json!({ "operation": "update", "secrets": ["dev/api"], "via": "you (cli)", "kind": "change", "fields": ["value"] });
    assert_eq!(describe(&change), "change update: dev/api [value] — you (cli)");
    let use_ = serde_json::json!({ "operation": "run", "secrets": ["a"], "via": "access key", "key": "ci" });
    assert_eq!(describe(&use_), "use    run: a — access key (ci)");
    let odd = serde_json::json!({ "operation": "something-new", "kind": "change" });
    assert_eq!(describe(&odd), "change something-new — ");
}
