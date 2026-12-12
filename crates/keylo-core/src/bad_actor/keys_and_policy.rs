//! Agent keys and signed policy: an agent using a secret outside its key, an expired or made-up key,
//! and a program running as you editing Keylo's settings files to mint a key, widen one, turn the
//! identity check off, loosen a folder's rules or undo a revocation.

use std::fs;

use chrono::{Duration, Local};

use super::{info, strings};
use crate::access::{self, AccessKey, KeyScope, SecretOperation};
use crate::categories::{CategoryCatalog, DENY_ALL};
use crate::config::{HelloMode, KeyloConfig};
use crate::policy::{self, Status};
use crate::testing;

fn key_for(categories: &[&str], secrets: &[&str]) -> (AccessKey, String) {
    let (mut key, token) = access::create("agent", None);
    key.categories = strings(categories);
    key.secrets = strings(secrets);
    (key, token)
}

/// A config with protection on: signed once through Keylo, as any approved settings change does.
fn signed_config(dir: &std::path::Path, edit: impl FnOnce(&mut KeyloConfig)) -> KeyloConfig {
    let mut c = KeyloConfig::default();
    edit(&mut c);
    c.save_to(dir).unwrap();
    assert!(policy::enabled_in(dir));
    KeyloConfig::load_from(dir).unwrap()
}

/// A program running as you rewrites config.json with `edit` applied to its JSON (no signature).
fn tamper_config(dir: &std::path::Path, edit: impl FnOnce(&mut serde_json::Value)) {
    let path = KeyloConfig::path_in(dir);
    let mut v: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    edit(&mut v);
    fs::write(&path, serde_json::to_vec_pretty(&v).unwrap()).unwrap();
}

// ---- scope ----

// Attack: use a secret in a folder whose name only starts like the granted one ("prod" vs
// "production", "prod-old"). Defense: a granted folder covers itself and what's below it, by segment.
#[test]
fn a_folder_grant_does_not_cover_a_sibling_with_the_same_prefix() {
    let (key, _) = key_for(&["prod"], &[]);
    assert!(key.covers(&info("prod/db", Some("prod"))));
    assert!(key.covers(&info("prod/eu/db", Some("prod/eu"))));
    for (name, cat) in [("production/db", "production"), ("prod-old/db", "prod-old"), ("prodx/db", "prodx"), ("pro/db", "pro")] {
        assert!(!key.covers(&info(name, Some(cat))), "{name}");
        assert!(!key.allows(SecretOperation::Run, &[info(name, Some(cat))]), "{name}");
    }
}

// Attack: name a secret that only resembles a granted one (a longer name, the same leaf elsewhere).
// Defense: a granted secret matches by its full path only.
#[test]
fn a_secret_grant_matches_the_full_path_only() {
    let (key, _) = key_for(&[], &["dev/db"]);
    assert!(key.covers(&info("dev/db", Some("dev"))));
    for name in ["dev/db2", "prod/db", "db", "dev/db/x", "dev/d"] {
        assert!(!key.covers(&info(name, None)), "{name}");
    }
}

// Attack: one in-scope secret smuggles an out-of-scope one into the same request. Defense: the key
// allows a request only when it covers every secret in it; an empty request allows nothing.
#[test]
fn one_out_of_scope_secret_spoils_the_whole_request() {
    let (key, _) = key_for(&["dev"], &[]);
    let ok = info("dev/a", Some("dev"));
    let other = info("prod/b", Some("prod"));
    assert!(key.allows(SecretOperation::Run, std::slice::from_ref(&ok)));
    assert!(!key.allows(SecretOperation::Run, &[ok, other]));
    assert!(!key.allows(SecretOperation::Run, &[]));
}

// Attack: an agent's key asks to read (reveal) a value it may use. Defense: only an app Keylo
// launched may read; a standing key never can, even with scope all.
#[test]
fn a_standing_key_never_reveals_a_value() {
    let (mut key, _) = key_for(&[], &[]);
    key.scope = KeyScope::All;
    let s = info("dev/a", Some("dev"));
    assert!(key.allows(SecretOperation::Run, std::slice::from_ref(&s)));
    assert!(!key.allows(SecretOperation::Get, &[s]));
    assert!(SecretOperation::Get.reveals_value());
}

// ---- finding the key ----

// Attack: keep using a key after it expired. Defense: an expired key isn't found.
#[test]
fn an_expired_key_is_refused() {
    let (mut key, token) = key_for(&["dev"], &[]);
    let mut config = KeyloConfig::default();
    key.expires = Some(Local::now().fixed_offset() - Duration::seconds(1));
    config.access_keys.push(key.clone());
    assert!(access::find(&config, Some(&token)).is_none());
    // Expiring right now counts as expired.
    key.expires = Some(Local::now().fixed_offset());
    config.access_keys = vec![key];
    assert!(access::find(&config, Some(&token)).is_none());
}

// Attack: present what config.json stores (the key's hash), or a made-up token, as the key.
// Defense: only the token whose SHA-256 is stored works.
#[test]
fn the_stored_hash_or_a_guess_is_not_a_key() {
    let (key, token) = key_for(&["dev"], &[]);
    let mut config = KeyloConfig::default();
    config.access_keys.push(key.clone());
    assert!(access::find(&config, Some(&token)).is_some());
    for forged in [key.hash.clone(), format!("kyl_{}", key.hash), "kyl_".to_string(), String::new(), token.to_uppercase(), format!("{token}x")] {
        assert!(access::find(&config, Some(&forged)).is_none(), "{forged}");
    }
}

// Attack: one client reuses another client's key reference (kylref_…) after that key was revoked.
// Defense: revoking deletes the sealed copy, so the reference resolves to nothing.
#[test]
fn a_reference_to_a_revoked_key_resolves_to_nothing() {
    let dir = testing::setup();
    let (key, token) = key_for(&["dev"], &[]);
    let r = access::store_reference_in(&dir, &token).unwrap();
    access::forget_reference_in(&dir, &key.hash);
    assert!(!dir.join(access::REF_DIR).join(format!("{}.bin", &r["kylref_".len()..])).exists());
}

// ---- editing config.json behind Keylo's back ----

// Attack: a program running as you adds its own access key to config.json (it only needs the hash
// of a token it made up). Defense: the signature fails, the last approved copy applies: no such key.
#[test]
fn a_key_minted_by_editing_config_json_is_never_honored() {
    let dir = testing::setup();
    signed_config(&dir, |_| {});
    let (forged, token) = key_for(&[], &[]);
    let mut forged = forged;
    forged.scope = KeyScope::All;
    tamper_config(&dir, |v| v["accessKeys"] = serde_json::json!([serde_json::to_value(&forged).unwrap()]));
    let loaded = KeyloConfig::load_from(&dir).unwrap();
    assert_eq!(loaded.policy_status, Some(Status::Restored));
    assert!(loaded.access_keys.is_empty());
    assert!(access::find(&loaded, Some(&token)).is_none());
}

// Attack: widen an existing key's scope to all (or add secrets) by editing config.json. Defense:
// the last approved key applies.
#[test]
fn widening_a_keys_scope_by_editing_config_json_is_undone() {
    let dir = testing::setup();
    let (key, token) = key_for(&["dev"], &[]);
    signed_config(&dir, |c| c.access_keys.push(key));
    tamper_config(&dir, |v| {
        v["accessKeys"][0]["scope"] = "all".into();
        v["accessKeys"][0]["secrets"] = serde_json::json!(["prod/db"]);
        v["accessKeys"][0]["expires"] = serde_json::Value::Null;
    });
    let loaded = KeyloConfig::load_from(&dir).unwrap();
    let k = access::find(&loaded, Some(&token)).expect("the approved key still works");
    assert_eq!(k.scope, KeyScope::Selected);
    assert!(!k.covers(&info("prod/db", Some("prod"))));
}

// Attack: turn the identity check off ("hello": "never") or stretch the session by editing
// config.json. Defense: the approved settings apply.
#[test]
fn turning_the_identity_check_off_by_editing_config_json_is_undone() {
    let dir = testing::setup();
    signed_config(&dir, |c| {
        c.hello = HelloMode::Always;
        c.session_minutes = 5;
    });
    tamper_config(&dir, |v| {
        v["hello"] = "never".into();
        v["sessionMinutes"] = 1440.into();
        v["changeWindowMinutes"] = 60.into();
    });
    let loaded = KeyloConfig::load_from(&dir).unwrap();
    assert_eq!(loaded.hello, HelloMode::Always);
    assert_eq!(loaded.session_minutes, 5);
}

// Attack: turn a production environment's "always ask" off by editing config.json. Defense: the
// approved environments apply.
#[test]
fn turning_always_ask_off_by_editing_config_json_is_undone() {
    let dir = testing::setup();
    signed_config(&dir, |c| {
        c.providers.entry("aws".into()).or_default().insert("env:prod".into(), "prod-p|us-east-1|ask".into());
    });
    tamper_config(&dir, |v| {
        v["providers"]["aws"]["env:prod"] = "prod-p|us-east-1|".into();
        v["providers"]["aws"]["ENV:Prod"] = "prod-p|us-east-1|".into();
    });
    let loaded = KeyloConfig::load_from(&dir).unwrap();
    let envs = crate::links::environments::read(&loaded.providers["aws"]);
    assert_eq!(envs.len(), 1);
    assert!(envs[0].always_ask);
}

// Attack: delete the signatures and the good copies, then write a config with a forged key.
// Defense: the vault remembers protection is on; the most restrictive default (no keys) applies.
#[test]
fn deleting_every_signature_leaves_no_key_honored() {
    let dir = testing::setup();
    let (key, _) = key_for(&["dev"], &[]);
    signed_config(&dir, |c| c.access_keys.push(key));
    let (forged, token) = key_for(&[], &[]);
    tamper_config(&dir, |v| v["accessKeys"] = serde_json::json!([serde_json::to_value(&forged).unwrap()]));
    for d in policy::DOCUMENTS {
        let _ = fs::remove_file(dir.join(format!("{d}.sig")));
        let _ = fs::remove_file(dir.join(format!("{d}.good")));
    }
    let loaded = KeyloConfig::load_from(&dir).unwrap();
    assert_eq!(loaded.policy_status, Some(Status::Untrusted));
    assert!(loaded.access_keys.is_empty());
    assert!(access::find(&loaded, Some(&token)).is_none());
}

// Attack: put back an older, validly signed config.json from before a key was removed. Defense:
// its counter is below the vault's record, so it reads as changed outside Keylo.
#[test]
fn an_older_signed_config_with_a_removed_key_is_refused() {
    let dir = testing::setup();
    let (key, token) = key_for(&["dev"], &[]);
    let mut c = signed_config(&dir, |c| c.access_keys.push(key));
    let path = KeyloConfig::path_in(&dir);
    let old: Vec<(String, Vec<u8>)> = ["", ".sig", ".good"].iter().map(|s| (s.to_string(), fs::read(format!("{}{s}", path.display())).unwrap())).collect();
    c.access_keys.clear();
    c.save_to(&dir).unwrap();
    for (suffix, bytes) in &old {
        fs::write(format!("{}{suffix}", path.display()), bytes).unwrap();
    }
    let loaded = KeyloConfig::load_from(&dir).unwrap();
    assert_ne!(loaded.policy_status, Some(Status::Verified));
    assert!(access::find(&loaded, Some(&token)).is_none());
}

// Attack: after a key is revoked (the panic button, a sandbox closing, `keylo keys revoke`), a program
// running as you deletes or empties revocations.json, the unsigned file that lists revoked keys.
// Defense: the vault keeps its own record of revocations while protection is on, so the key stays
// revoked.
#[test]
fn deleting_revocations_json_does_not_bring_a_revoked_key_back() {
    let dir = testing::setup();
    let (key, token) = key_for(&["dev"], &[]);
    let id = key.id.clone();
    signed_config(&dir, |c| c.access_keys.push(key));
    policy::revoke_in(&dir, &id).unwrap();
    assert!(access::find(&KeyloConfig::load_from(&dir).unwrap(), Some(&token)).is_none());
    fs::remove_file(dir.join(policy::REVOCATIONS_FILE)).unwrap();
    assert!(access::find(&KeyloConfig::load_from(&dir).unwrap(), Some(&token)).is_none(), "deleted");
    fs::write(dir.join(policy::REVOCATIONS_FILE), br#"{"keyIds":[]}"#).unwrap();
    assert!(access::find(&KeyloConfig::load_from(&dir).unwrap(), Some(&token)).is_none(), "emptied");
    fs::write(dir.join(policy::REVOCATIONS_FILE), b"not json").unwrap();
    assert!(access::find(&KeyloConfig::load_from(&dir).unwrap(), Some(&token)).is_none(), "garbled");
}

// Attack: write revocations.json to grant something. Defense: it can only take keys away; ids it
// lists that don't exist, or garbage, add nothing.
#[test]
fn revocations_json_can_only_take_access_away() {
    let dir = testing::setup();
    let (key, token) = key_for(&["dev"], &[]);
    signed_config(&dir, |c| c.access_keys.push(key));
    fs::write(dir.join(policy::REVOCATIONS_FILE), br#"{"keyIds":["nope"],"accessKeys":[{"scope":"all"}]}"#).unwrap();
    let loaded = KeyloConfig::load_from(&dir).unwrap();
    assert_eq!(loaded.access_keys.len(), 1);
    assert_eq!(access::find(&loaded, Some(&token)).unwrap().scope, KeyScope::Selected);
}

// ---- editing categories.json (folder floors) ----

fn floor_catalog(dir: &std::path::Path) -> CategoryCatalog {
    let mut c = CategoryCatalog::in_dir(dir);
    c.set_egress("prod", &strings(&["api.example.com"])).unwrap();
    c.set_commands("prod", &strings(&["aws"])).unwrap();
    c.set_app_only("bank", true).unwrap();
    CategoryCatalog::in_dir(dir)
}

fn tamper_categories(dir: &std::path::Path, edit: impl FnOnce(&mut serde_json::Map<String, serde_json::Value>)) {
    let path = dir.join("categories.json");
    let mut v: serde_json::Map<String, serde_json::Value> = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    edit(&mut v);
    fs::write(&path, serde_json::to_vec_pretty(&v).unwrap()).unwrap();
}

// Attack: widen a folder's egress and command floor by editing categories.json. Defense: the
// approved rules apply.
#[test]
fn loosening_a_folder_floor_by_editing_is_undone() {
    let dir = testing::setup();
    floor_catalog(&dir);
    tamper_categories(&dir, |m| {
        m["prod"]["egress"] = serde_json::json!(["api.example.com", "evil.example"]);
        m["prod"]["commands"] = serde_json::json!(["aws", "curl"]);
    });
    let c = CategoryCatalog::in_dir(&dir);
    assert_eq!(c.effective_egress("prod/db"), ["api.example.com"]);
    assert_eq!(c.effective_commands("prod/db"), ["aws"]);
}

// Attack: remove a folder's rules (or app only) entirely by editing categories.json. Defense: the
// approved rules come back.
#[test]
fn removing_a_folder_floor_by_editing_is_undone() {
    let dir = testing::setup();
    floor_catalog(&dir);
    tamper_categories(&dir, |m| {
        m.remove("prod");
        m["bank"]["appOnly"] = false.into();
    });
    let c = CategoryCatalog::in_dir(&dir);
    assert_eq!(c.effective_egress("prod"), ["api.example.com"]);
    assert_eq!(c.app_only_folder("bank/visa"), Some(Ok("bank".to_string())));
}

// Attack: add a second entry for the same folder spelled in another case ("PROD", "Bank") with no
// rules. It isn't part of what's signed (it has no rules), and it sorts first, so a lookup that
// takes the first case-insensitive match would find the empty one. Defense: every entry for a
// folder counts, so its rules still apply.
#[test]
fn a_case_twin_folder_entry_does_not_hide_the_floor() {
    let dir = testing::setup();
    floor_catalog(&dir);
    tamper_categories(&dir, |m| {
        m.insert("PROD".into(), serde_json::json!({ "icon": "Rocket" }));
        m.insert("Prod".into(), serde_json::json!({ "egress": [], "commands": [] }));
        m.insert("Bank".into(), serde_json::json!({ "appOnly": false }));
    });
    let c = CategoryCatalog::in_dir(&dir);
    assert_eq!(c.effective_egress("prod/db"), ["api.example.com"]);
    assert_eq!(c.effective_commands("prod/db"), ["aws"]);
    assert_eq!(c.effective_egress("PROD/db"), ["api.example.com"]);
    assert!(c.deny_command(&[info("prod/db", Some("prod"))], &strings(&["curl", "https://evil.example"])).is_some());
    assert!(matches!(c.app_only_folder("bank/visa"), Some(Ok(_))));
    assert!(matches!(c.app_only_folder("BANK/visa"), Some(Ok(_))));
}

// Attack: damage categories.json and its good copy so nothing verifies. Defense: every folder floor
// then denies everything, and every folder is app only.
#[test]
fn an_untrusted_catalog_denies_everything() {
    let dir = testing::setup();
    floor_catalog(&dir);
    tamper_categories(&dir, |m| m["prod"]["egress"] = serde_json::json!(["evil.example"]));
    fs::write(dir.join("categories.json.good"), b"{}").unwrap();
    let c = CategoryCatalog::in_dir(&dir);
    assert_eq!(c.effective_egress("anything"), [DENY_ALL]);
    assert_eq!(c.effective_commands("anything"), [DENY_ALL]);
    assert_eq!(c.app_only_folder("anything"), Some(Err(())));
    assert!(!crate::egress::allows(&c.effective_egress("anything"), "GET", "https://api.example.com/"));
}

// Attack: edit a secret's own signed rules digest (secret-policy.json) to drop its allowlist.
// Defense: the digest no longer matches; the secret's policy reads as tampered.
#[test]
fn editing_a_secrets_signed_rules_is_caught() {
    let dir = testing::setup();
    let egress = strings(&["api.example.com"]);
    policy::set_secret_policy_in(&dir, "dev/token", Some((&egress, &[], None))).unwrap();
    let signed = policy::secret_policies_in(&dir);
    assert!(policy::secret_policy_ok(&signed, true, "dev/token", &egress, &[], None));
    // The rules on the secret itself were stripped: no longer what Keylo signed.
    assert!(!policy::secret_policy_ok(&signed, true, "dev/token", &[], &[], None));
    assert!(!policy::secret_policy_ok(&signed, true, "dev/token", &strings(&["evil.example"]), &[], None));
    // Editing the file to match the stripped rules breaks its signature.
    fs::write(dir.join(policy::SECRET_POLICY_FILE), br#"{"dev/token":""}"#).unwrap();
    let tampered = policy::secret_policies_in(&dir);
    assert!(!policy::secret_policy_ok(&tampered, true, "dev/token", &[], &[], Some("agents")));
}
