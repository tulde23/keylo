use super::*;
use crate::access::{AccessKey, KeyScope};
use crate::secrets::SecretDraft;
use crate::testing;
use zeroize::Zeroizing;

fn setup() -> (SecretStore, PathBuf) {
    let dir = testing::setup();
    (SecretStore::new(Some(&dir), Some(&testing::prefix())), dir)
}

fn add(store: &SecretStore, path: &str, value: &str) {
    let draft = SecretDraft { name: path.into(), value: Zeroizing::new(value.as_bytes().to_vec()), ..Default::default() };
    store.save(&draft, None).unwrap();
}

fn add_with_egress(store: &SecretStore, path: &str, egress: &[&str]) {
    let draft = SecretDraft {
        name: path.into(),
        value: Zeroizing::new(b"v".to_vec()),
        egress: Some(egress.iter().map(|s| s.to_string()).collect()),
        ..Default::default()
    };
    store.save(&draft, None).unwrap();
}

fn value(store: &SecretStore, path: &str) -> Option<String> {
    store.find(path).unwrap()?;
    Some(String::from_utf8(store.get(path).unwrap().value.to_vec()).unwrap())
}

fn names(store: &SecretStore) -> Vec<String> {
    store.list().unwrap().into_iter().map(|s| s.name).collect()
}

fn key(secrets: &[&str], categories: &[&str]) -> AccessKey {
    AccessKey {
        id: "k1".into(),
        name: "agent".into(),
        hash: "x".into(),
        scope: KeyScope::Selected,
        categories: categories.iter().map(|s| s.to_string()).collect(),
        secrets: secrets.iter().map(|s| s.to_string()).collect(),
        created: chrono::Local::now().fixed_offset(),
        expires: None,
        sandboxed: false,
        changes: Default::default(),
        app: None,
        codes: vec![],
    }
}

fn save_key(dir: &Path, k: AccessKey) {
    let mut config = KeyloConfig::default();
    config.access_keys.push(k);
    config.save_to(dir).unwrap();
}

fn grants(dir: &Path) -> (Vec<String>, Vec<String>) {
    let c = KeyloConfig::load_from(dir).unwrap();
    (c.access_keys[0].secrets.clone(), c.access_keys[0].categories.clone())
}

fn mv(store: &SecretStore, dir: &Path, request: Request) -> Result<Outcome> {
    let r = Relocator::new(store, dir).audited("you (test)");
    let plan = r.plan(&request)?;
    r.apply(&plan)?.into_result()
}

fn audit_lines(dir: &Path) -> Vec<serde_json::Value> {
    std::fs::read_to_string(crate::access::audit_path_in(dir))
        .unwrap_or_default()
        .lines()
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect()
}

#[test]
fn moving_a_secret_rewrites_every_reference() {
    let (store, dir) = setup();
    add(&store, "orbit/app-store", "asc");
    add(&store, "orbit/other", "o");
    save_key(&dir, key(&["orbit/app-store", "orbit/other"], &[]));
    HeadlessPlan::in_dir(&dir).add("orbit/app-store", true).unwrap();
    let activity = Activity::in_dir(&dir);
    activity.set_pinned("orbit/app-store", true).unwrap();
    activity.record_use("orbit/app-store", "copied").unwrap();
    let profile = sandbox_profiles::SandboxProfile { name: "ios".into(), secrets: vec!["orbit/app-store".into()], ..Default::default() };
    sandbox_profiles::save_to(&dir, &[profile]).unwrap();

    let out = mv(&store, &dir, Request::secret("orbit/app-store", "AppStore/connect-key")).unwrap();

    assert_eq!(out.moved, vec![("orbit/app-store".to_string(), "AppStore/connect-key".to_string())]);
    assert_eq!(names(&store), ["AppStore/connect-key", "orbit/other"]);
    assert_eq!(value(&store, "AppStore/connect-key").as_deref(), Some("asc"));
    assert_eq!(store.find("AppStore/connect-key").unwrap().unwrap().category.as_deref(), Some("AppStore"));
    // Grants, the headless set, pins, recent uses and sandbox profiles follow it.
    assert_eq!(grants(&dir).0, ["AppStore/connect-key", "orbit/other"]);
    assert_eq!(HeadlessPlan::in_dir(&dir).names(), ["AppStore/connect-key"]);
    assert_eq!(activity.pins(), ["AppStore/connect-key"]);
    assert!(activity.recent(10).iter().all(|u| u.name != "orbit/app-store"), "the move isn't a use, and the old name is gone");
    assert_eq!(sandbox_profiles::load_from(&dir)[0].secrets, ["AppStore/connect-key"]);
    assert_eq!(out.references.grants, 1);
    assert_eq!(out.references.headless, 1);
    assert_eq!(out.references.pins, 1);
    assert_eq!(out.references.sandbox_entries, 1);
    // One audit line per moved secret: [old, new]. (The log also has the changes the move made to
    // references, and the setup's own changes.)
    let log: Vec<serde_json::Value> = audit_lines(&dir).into_iter().filter(|v| v["operation"] == AUDIT_OPERATION).collect();
    assert_eq!(log.len(), 1);
    assert_eq!(log[0]["kind"], "change");
    assert_eq!(log[0]["via"], "you (test)");
    assert_eq!(log[0]["operation"], AUDIT_OPERATION);
    assert_eq!(log[0]["secrets"], serde_json::json!(["orbit/app-store", "AppStore/connect-key"]));
    // The grant still covers the secret at its new path.
    let config = KeyloConfig::load_from(&dir).unwrap();
    assert!(config.access_keys[0].covers(&store.find("AppStore/connect-key").unwrap().unwrap()));
}

#[test]
fn the_plan_counts_what_will_change_before_anything_does() {
    let (store, dir) = setup();
    add(&store, "orbit/play", "p");
    save_key(&dir, key(&["orbit/play"], &[]));
    HeadlessPlan::in_dir(&dir).add("orbit/play", false).unwrap();
    let plan = Relocator::new(&store, &dir).plan(&Request::secret("orbit/play", "GooglePlay/play")).unwrap();
    assert_eq!(plan.renames, vec![Rename { from: "orbit/play".into(), to: "GooglePlay/play".into(), replaces: false }]);
    assert_eq!((plan.references.grants, plan.references.headless), (1, 1));
    assert!(plan.needs_approval, "rewriting a grant is a signed change");
    // Planning changed nothing.
    assert_eq!(names(&store), ["orbit/play"]);
    assert_eq!(grants(&dir).0, ["orbit/play"]);
}

#[test]
fn a_plain_move_needs_no_approval() {
    let (store, dir) = setup();
    add(&store, "a/x", "v");
    let plan = Relocator::new(&store, &dir).plan(&Request::secret("a/x", "b/x")).unwrap();
    assert!(!plan.needs_approval);
}

#[test]
fn moving_a_folder_moves_its_subtree_settings_and_folder_grants() {
    let (store, dir) = setup();
    add(&store, "orbit/app-store/key", "k");
    add(&store, "orbit/app-store/issuer", "i");
    add(&store, "orbit/play", "p");
    let mut catalog = CategoryCatalog::in_dir(&dir);
    catalog.create("orbit/app-store", Some("Cloud24"), Some("#112233")).unwrap();
    catalog.set_pinned("orbit/app-store", true).unwrap();
    catalog.set_egress("orbit/app-store", &["api.appstoreconnect.apple.com".into()]).unwrap();
    catalog.set_description("orbit/app-store", Some("App Store Connect API key")).unwrap();
    save_key(&dir, key(&["orbit/app-store/key"], &["orbit/app-store", "orbit"]));
    let profile = sandbox_profiles::SandboxProfile { name: "ios".into(), categories: vec!["orbit/app-store".into()], ..Default::default() };
    sandbox_profiles::save_to(&dir, &[profile]).unwrap();

    let plan = Relocator::new(&store, &dir).plan(&Request::folder("orbit/app-store", "AppStore")).unwrap();
    assert_eq!(plan.renames.len(), 2);
    assert!(plan.needs_approval, "the folder carries allowlists");
    assert_eq!((plan.references.folder_entries, plan.references.folder_rules, plan.references.folder_grants), (1, 1, 1));

    let out = mv(&store, &dir, Request::folder("orbit/app-store", "AppStore")).unwrap();
    assert_eq!(out.moved.len(), 2);
    assert_eq!(names(&store), ["AppStore/issuer", "AppStore/key", "orbit/play"]);
    // The folder's style, pin and allowlist moved with it.
    let all = CategoryCatalog::in_dir(&dir).all(&store.list().unwrap());
    let moved = all.iter().find(|c| c.name == "AppStore").unwrap();
    assert_eq!((moved.own_icon.as_deref(), moved.pinned), (Some("Cloud24"), true));
    assert_eq!(moved.own_egress, ["api.appstoreconnect.apple.com"]);
    assert_eq!(moved.description.as_deref(), Some("App Store Connect API key"));
    assert!(!all.iter().any(|c| c.name == "orbit/app-store"));
    assert_eq!(CategoryCatalog::in_dir(&dir).effective_egress("AppStore"), ["api.appstoreconnect.apple.com"]);
    // Grants: the secret grant and the folder grant follow; the parent's stays.
    let (secrets, categories) = grants(&dir);
    assert_eq!(secrets, ["AppStore/key"]);
    assert_eq!(categories, ["AppStore", "orbit"]);
    assert_eq!(sandbox_profiles::load_from(&dir)[0].categories, ["AppStore"]);
}

#[test]
fn renaming_a_folder_through_the_catalog_rewrites_references_too() {
    let (store, dir) = setup();
    add(&store, "prod/db", "v");
    save_key(&dir, key(&["prod/db"], &["prod"]));
    Activity::in_dir(&dir).set_pinned("prod/db", true).unwrap();
    let mut catalog = CategoryCatalog::in_dir(&dir);
    assert_eq!(catalog.rename(&store, "prod", "production").unwrap(), 1);
    assert_eq!(grants(&dir), (vec!["production/db".to_string()], vec!["production".to_string()]));
    assert_eq!(Activity::in_dir(&dir).pins(), ["production/db"]);
}

#[test]
fn several_secrets_into_a_folder_take_its_spelling() {
    let (store, dir) = setup();
    add(&store, "orbit/a", "1");
    add(&store, "misc/b", "2");
    add(&store, "Archive/existing", "3");
    let out = mv(&store, &dir, Request::into_folder(&["orbit/a".into(), "misc/b".into()], "archive/")).unwrap();
    assert_eq!(out.moved.len(), 2);
    assert_eq!(names(&store), ["Archive/a", "Archive/b", "Archive/existing"]);
    // And to the top level.
    mv(&store, &dir, Request::into_folder(&["Archive/a".into()], "")).unwrap();
    assert!(store.find("a").unwrap().is_some());
}

#[test]
fn a_taken_name_is_refused_unless_overwriting() {
    let (store, dir) = setup();
    add(&store, "a/key", "new");
    add(&store, "b/key", "old");
    add_with_egress(&store, "c/key", &["api.example.com"]);
    store.sign_all_policies().unwrap();

    let e = mv(&store, &dir, Request::secret("a/key", "b/key")).unwrap_err();
    assert!(matches!(e, Error::Exists(ref n) if n == "b/key"), "{e}");
    assert_eq!(value(&store, "a/key").as_deref(), Some("new"), "nothing changed");
    assert_eq!(value(&store, "b/key").as_deref(), Some("old"));

    // Several at once name them all.
    add(&store, "b/key2", "x");
    add(&store, "a/key2", "y");
    let e = mv(&store, &dir, Request::into_folder(&["a/key".into(), "a/key2".into()], "b")).unwrap_err().to_string();
    assert!(e.contains("'b/key'") && e.contains("'b/key2'"), "{e}");

    // Overwriting replaces it: one copy, the moved value.
    let out = mv(&store, &dir, Request::secret("a/key", "b/key").overwrite(true)).unwrap();
    assert_eq!(out.moved.len(), 1);
    assert_eq!(value(&store, "b/key").as_deref(), Some("new"));
    assert!(store.find("a/key").unwrap().is_none());

    // Overwriting a secret with signed rules drops them: the moved secret has none and isn't tampered.
    mv(&store, &dir, Request::secret("b/key", "c/key").overwrite(true)).unwrap();
    let info = store.find("c/key").unwrap().unwrap();
    assert!(!info.policy_tampered && info.egress.is_empty(), "{info:?}");
    assert!(!policy::secret_policies_in(&dir).0.contains_key("c/key"));
}

#[test]
fn a_secrets_signed_rules_move_with_it() {
    let (store, dir) = setup();
    add_with_egress(&store, "a/api", &["api.example.com"]);
    store.sign_all_policies().unwrap();
    let plan = Relocator::new(&store, &dir).plan(&Request::secret("a/api", "b/api")).unwrap();
    assert_eq!(plan.references.secret_rules, 1);
    assert!(plan.needs_approval);
    mv(&store, &dir, Request::secret("a/api", "b/api")).unwrap();
    let info = store.find("b/api").unwrap().unwrap();
    assert!(!info.policy_tampered);
    assert_eq!(info.egress, ["api.example.com"]);
    let map = policy::secret_policies_in(&dir).0;
    assert!(map.contains_key("b/api") && !map.contains_key("a/api"));
}

#[test]
fn leaving_a_folder_floor_needs_approval() {
    let (store, dir) = setup();
    add(&store, "prod/key", "v");
    CategoryCatalog::in_dir(&dir).set_egress("prod", &["api.example.com".into()]).unwrap();
    let plan = Relocator::new(&store, &dir).plan(&Request::secret("prod/key", "misc/key")).unwrap();
    assert_eq!(plan.references.floor_changes, 1);
    assert!(plan.needs_approval);
    // Within the same floor it doesn't.
    let plan = Relocator::new(&store, &dir).plan(&Request::secret("prod/key", "prod/key2")).unwrap();
    assert!(!plan.needs_approval);
}

#[test]
fn leaving_an_app_only_folder_needs_approval() {
    let (store, dir) = setup();
    add(&store, "personal/passport", "v");
    CategoryCatalog::in_dir(&dir).set_app_only("personal", true).unwrap();
    let plan = Relocator::new(&store, &dir).plan(&Request::secret("personal/passport", "misc/passport")).unwrap();
    assert_eq!(plan.references.floor_changes, 1);
    assert!(plan.needs_approval);
}

#[test]
fn case_only_renames_work_for_secrets_and_folders() {
    let (store, dir) = setup();
    add(&store, "aws/key", "v");
    add(&store, "aws/other", "o");
    save_key(&dir, key(&["aws/key"], &["aws"]));
    CategoryCatalog::in_dir(&dir).create("aws", Some("Cloud24"), None).unwrap();

    mv(&store, &dir, Request::secret("aws/key", "aws/KEY")).unwrap();
    assert_eq!(names(&store), ["aws/KEY", "aws/other"]);
    assert_eq!(grants(&dir).0, ["aws/KEY"]);

    mv(&store, &dir, Request::folder("aws", "AWS")).unwrap();
    assert_eq!(names(&store), ["AWS/KEY", "AWS/other"]);
    assert_eq!(value(&store, "AWS/other").as_deref(), Some("o"));
    assert_eq!(grants(&dir).1, ["AWS"]);
    let all = CategoryCatalog::in_dir(&dir).all(&store.list().unwrap());
    assert_eq!(all.len(), 1);
    assert_eq!((all[0].name.as_str(), all[0].own_icon.as_deref()), ("AWS", Some("Cloud24")));
}

#[test]
fn invalid_moves_are_refused_before_anything_changes() {
    let (store, dir) = setup();
    add(&store, "a/b/key", "v");
    add(&store, "a/x", "x");
    add(&store, "c/y", "y");
    let r = Relocator::new(&store, &dir);
    let err = |req: Request| r.plan(&req).unwrap_err().to_string();

    assert!(err(Request::folder("a", "a/b/c")).contains("into itself"));
    assert!(err(Request::folder("a", "a/new")).contains("into itself"));
    assert!(err(Request::folder("nope", "x")).contains("no folder"));
    assert!(matches!(r.plan(&Request::secret("a/missing", "b/x")), Err(Error::NotFound(_))));
    assert!(err(Request::secret("a/x", "b//x")).contains("empty parts"));
    assert!(err(Request::secret("a/x", "b/*")).contains("'*'"));
    // The same secret twice, and two secrets onto one path.
    let twice = Request { secrets: vec![("a/x".into(), "p/x".into()), ("a/x".into(), "q/x".into())], ..Default::default() };
    assert!(err(twice).contains("twice"));
    let clash = Request { secrets: vec![("a/x".into(), "z/k".into()), ("c/y".into(), "z/k".into())], ..Default::default() };
    assert!(err(clash).contains("both move"));
    // A target that is itself being moved away.
    let chain = Request { secrets: vec![("a/x".into(), "c/y".into()), ("c/y".into(), "d/y".into())], ..Default::default() };
    assert!(err(chain).contains("being moved too"));
    // A folder and a secret inside it in one move.
    let nested = Request { folders: vec![("a".into(), "n".into())], secrets: vec![("a/x".into(), "m/x".into())], overwrite: false };
    assert!(err(nested).contains("twice"));
    assert_eq!(names(&store), ["a/b/key", "a/x", "c/y"]);
}

#[test]
fn a_move_that_fails_part_way_reports_what_moved_and_loses_nothing() {
    let (store, dir) = setup();
    for leaf in ["one", "two", "three"] {
        add(&store, &format!("src/{leaf}"), leaf);
    }
    save_key(&dir, key(&["src/one", "src/two"], &["src"]));
    CategoryCatalog::in_dir(&dir).set_egress("src", &["api.example.com".into()]).unwrap();

    let r = Relocator::new(&store, &dir);
    let plan = r.plan(&Request::folder("src", "dst")).unwrap();
    // Secrets move in path order: one, three, two. Fail the second.
    assert_eq!(plan.renames.iter().map(|r| r.from.as_str()).collect::<Vec<_>>(), ["src/one", "src/three", "src/two"]);
    FAIL_ON.with(|f| *f.borrow_mut() = Some("src/three".into()));
    let out = r.apply(&plan).unwrap();
    FAIL_ON.with(|f| *f.borrow_mut() = None);

    assert_eq!(out.moved, vec![("src/one".to_string(), "dst/one".to_string())]);
    let failed = out.failed.clone().unwrap();
    assert_eq!((failed.from.as_str(), failed.to.as_str()), ("src/three", "dst/three"));
    assert_eq!(out.skipped, vec![("src/two".to_string(), "dst/two".to_string())]);
    // Every secret exists exactly once, with its value.
    assert_eq!(names(&store), ["dst/one", "src/three", "src/two"]);
    assert_eq!(value(&store, "dst/one").as_deref(), Some("one"));
    assert_eq!(value(&store, "src/three").as_deref(), Some("three"));
    // References follow what moved only; the folder's rules and grant now cover both sides.
    let (secrets, categories) = grants(&dir);
    assert_eq!(secrets, ["dst/one", "src/two"]);
    assert_eq!(categories, ["src", "dst"]);
    let catalog = CategoryCatalog::in_dir(&dir);
    assert_eq!(catalog.effective_egress("src"), ["api.example.com"]);
    assert_eq!(catalog.effective_egress("dst"), ["api.example.com"]);

    let e = out.into_result().unwrap_err().to_string();
    assert!(e.contains("'src/three'") && e.contains("simulated failure") && e.contains("'src/one' moved to 'dst/one'") && e.contains("1 more"), "{e}");

    // Running the move again finishes it.
    mv(&store, &dir, Request::folder("src", "dst")).unwrap();
    assert_eq!(names(&store), ["dst/one", "dst/three", "dst/two"]);
    assert_eq!(CategoryCatalog::in_dir(&dir).effective_egress("dst"), ["api.example.com"]);
    assert!(!CategoryCatalog::in_dir(&dir).all(&store.list().unwrap()).iter().any(|c| c.name == "src"));
}

#[test]
fn an_empty_folder_moves_its_settings() {
    let (store, dir) = setup();
    CategoryCatalog::in_dir(&dir).create("empty", Some("Cloud24"), None).unwrap();
    let out = mv(&store, &dir, Request::folder("empty", "Other/empty")).unwrap();
    assert!(out.moved.is_empty());
    let all = CategoryCatalog::in_dir(&dir).all(&[]);
    assert_eq!(all.iter().map(|c| c.name.as_str()).collect::<Vec<_>>(), ["Other/empty"]);
}

#[test]
fn a_rename_by_edit_rewrites_references() {
    let (store, dir) = setup();
    add(&store, "a/key", "v");
    save_key(&dir, key(&["a/key"], &[]));
    HeadlessPlan::in_dir(&dir).add("a/key", false).unwrap();
    assert!(rename_needs_approval(&dir, "a/key", "a/key2"));
    let draft = SecretDraft { name: "a/key2".into(), value: Zeroizing::new(b"v2".to_vec()), ..Default::default() };
    store.save(&draft, Some("a/key")).unwrap();
    let (refs, warnings) = after_rename(&dir, "a/key", "a/key2");
    assert!(warnings.is_empty(), "{warnings:?}");
    assert_eq!((refs.grants, refs.headless), (1, 1));
    assert_eq!(grants(&dir).0, ["a/key2"]);
    assert_eq!(HeadlessPlan::in_dir(&dir).names(), ["a/key2"]);
}
