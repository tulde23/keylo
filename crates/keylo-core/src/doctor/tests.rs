use super::*;
use crate::access::{AccessKey, KeyScope};
use crate::testing;
use zeroize::Zeroizing;

fn setup() -> (SecretStore, PathBuf) {
    let dir = testing::setup();
    (SecretStore::new(Some(&dir), Some(&testing::prefix())), dir)
}

fn login(store: &SecretStore, name: &str, url: &str, user: &str, password: &str, totp: Option<&str>) {
    let t = SecretTypeCatalog::default().find(Some("login")).unwrap().unwrap();
    let mut f = BTreeMap::new();
    f.insert("url".to_string(), url.to_string());
    f.insert("username".to_string(), user.to_string());
    f.insert("password".to_string(), password.to_string());
    if let Some(t) = totp {
        f.insert("totp".to_string(), t.to_string());
    }
    let draft = types::typed_draft(&t, name, &f, crate::category::parent(name).map(str::to_string), None, None, None).unwrap();
    store.save(&draft, None).unwrap();
}

fn plain(store: &SecretStore, name: &str, value: &str) {
    let draft = SecretDraft { name: name.into(), value: Zeroizing::new(value.as_bytes().to_vec()), ..Default::default() };
    store.save(&draft, None).unwrap();
}

fn key(secrets: &[&str]) -> AccessKey {
    AccessKey {
        id: "k1".into(),
        name: "Claude Code".into(),
        hash: "x".into(),
        scope: KeyScope::Selected,
        categories: vec![],
        secrets: secrets.iter().map(|s| s.to_string()).collect(),
        created: chrono::Local::now().fixed_offset(),
        expires: None,
        sandboxed: false,
        changes: Default::default(),
        app: None,
        codes: vec![],
    }
}

fn scan_of(store: &SecretStore, dir: &Path) -> Report {
    scan(store, &SecretTypeCatalog::in_dir(dir), dir).unwrap()
}

fn names(g: &Group) -> Vec<&str> {
    let mut v: Vec<&str> = g.members.iter().map(|m| m.name.as_str()).collect();
    v.sort();
    v
}

#[test]
fn sites_match_by_base_domain_and_username_ignoring_case() {
    assert_eq!(site_key("https://www.github.com/login").as_deref(), Some("github.com"));
    assert_eq!(site_key("github.com").as_deref(), Some("github.com"));
    assert_eq!(site_key("https://acme.slack.com/").as_deref(), Some("slack.com"));
    assert_eq!(site_key("http://192.168.1.1:8080/x").as_deref(), Some("192.168.1.1"));
    assert_eq!(site_key("https://foo.co.uk/a").as_deref(), Some("foo.co.uk"));

    let (s, dir) = setup();
    login(&s, "personal/github", "https://github.com", "octocat", "pw-1", None);
    login(&s, "imported/GitHub.com", "https://www.github.com/login", " OctoCat ", "pw-1", None);
    login(&s, "work/github", "https://github.com", "someone-else", "pw-2", None);
    let r = scan_of(&s, &dir);
    let same: Vec<&Group> = r.groups.iter().filter(|g| g.kind == Kind::Same).collect();
    assert_eq!(same.len(), 1, "{:?}", r.groups.iter().map(|g| (&g.kind, names(g))).collect::<Vec<_>>());
    assert_eq!(names(same[0]), ["imported/GitHub.com", "personal/github"]);
    assert_eq!(same[0].section, "safe");
    assert!(same[0].rows.iter().any(|row| row.label == "Password" && !row.differs && row.values.iter().all(|v| v == "Same")));
    assert_eq!((r.safe, r.extra), (1, 1));
}

#[test]
fn different_passwords_are_worth_a_look_and_values_never_leave() {
    let (s, dir) = setup();
    login(&s, "aws/prod-admin", "https://signin.aws.amazon.com", "admin", "new-secret-pw", None);
    login(&s, "work/AWS console", "https://console.aws.amazon.com", "admin", "old-secret-pw", None);
    let r = scan_of(&s, &dir);
    assert_eq!(r.groups.len(), 1);
    let g = &r.groups[0];
    assert_eq!((g.kind, g.section.as_str()), (Kind::Newer, "check"));
    let pw = g.rows.iter().find(|row| row.label == "Password").unwrap();
    assert!(pw.differs && pw.values.iter().all(|v| v.starts_with("Changed ")));
    let text = serde_json::to_string(&r).unwrap();
    assert!(!text.contains("secret-pw"), "no value is ever in the report");
}

#[test]
fn same_value_secrets_group_and_different_accounts_keep_apart() {
    let (s, dir) = setup();
    plain(&s, "stripe/live-key", "sk_live_123");
    plain(&s, "payments/stripe", "sk_live_123");
    plain(&s, "other/key", "sk_live_456");
    login(&s, "Slack", "https://acme.slack.com", "jo@acme.com", "a", None);
    login(&s, "Slack (2)", "https://friends.slack.com", "jo@gmail.com", "b", None);
    let r = scan_of(&s, &dir);
    let same = r.groups.iter().find(|g| g.kind == Kind::Same).unwrap();
    assert_eq!(names(same), ["payments/stripe", "stripe/live-key"]);
    let apart = r.groups.iter().find(|g| g.kind == Kind::Apart).unwrap();
    assert_eq!(names(apart), ["Slack", "Slack (2)"]);
    let mut to: Vec<&str> = apart.renames.iter().map(|n| n.to.as_str()).collect();
    to.sort();
    assert_eq!(to, ["Slack (acme)", "Slack (friends)"]);
    assert_eq!((r.safe, r.check, r.apart), (1, 0, 1));

    // Once they have clear names, they're no longer look-alikes.
    for n in &apart.renames {
        crate::relocate::Relocator::new(&s, &dir).apply(&crate::relocate::Relocator::new(&s, &dir).plan(&crate::relocate::Request::secret(&n.from, &n.to)).unwrap()).unwrap();
    }
    assert_eq!(scan_of(&s, &dir).apart, 0);
    assert_eq!(base_name("Slack (2)"), "slack");
    assert_eq!(base_name("slack 3"), "slack");
    assert_eq!(base_name("Slack (acme)"), "slack (acme)");
}

#[test]
fn not_duplicates_is_remembered() {
    let (s, dir) = setup();
    plain(&s, "a/token", "same");
    plain(&s, "b/token", "same");
    assert_eq!(scan_of(&s, &dir).groups.len(), 1);
    dismiss(&dir, &["B/token".into(), "a/token".into()]).unwrap();
    let r = scan_of(&s, &dir);
    assert!(r.groups.is_empty());
    assert_eq!(r.dismissed, 1);
    // A third copy makes it a new set: suggested again.
    plain(&s, "c/token", "same");
    assert_eq!(scan_of(&s, &dir).groups.len(), 1);
}

#[test]
fn keeper_is_the_one_with_rules() {
    let (s, dir) = setup();
    plain(&s, "a/token", "same");
    plain(&s, "b/token", "same");
    let mut config = KeyloConfig::default();
    config.access_keys.push(key(&["b/token"]));
    config.save_to(&dir).unwrap();
    let r = scan_of(&s, &dir);
    assert_eq!(r.groups[0].keeper, "b/token");
    assert_eq!(r.groups[0].users.len(), 1);
    assert_eq!(r.groups[0].users[0].direct, ["b/token"]);
}

#[test]
fn merge_copies_fields_keeps_history_and_repoints_references() {
    let (s, dir) = setup();
    let types = SecretTypeCatalog::in_dir(&dir);
    login(&s, "aws/prod-admin", "https://signin.aws.amazon.com", "admin", "newer", None);
    login(&s, "work/aws", "https://console.aws.amazon.com", "admin", "older", Some("JBSWY3DPEHPK3PXP"));
    let mut config = KeyloConfig::default();
    config.access_keys.push(key(&["work/aws", "aws/prod-admin"]));
    let mut other = key(&["work/aws"]);
    other.id = "k2".into();
    config.access_keys.push(other);
    config.save_to(&dir).unwrap();
    HeadlessPlan::in_dir(&dir).add("work/aws", true).unwrap();

    let out = merge(&s, &types, &dir, "aws/prod-admin", &["work/aws".into()]).unwrap();
    assert_eq!(out.removed, ["work/aws"]);
    assert_eq!(out.kept_in_history, 1);
    assert!(out.copied.iter().any(|c| c == "One-time code"), "{:?}", out.copied);
    assert!(!s.exists("work/aws").unwrap());

    let kept = s.get("aws/prod-admin").unwrap();
    let t = types.find(Some("login")).unwrap().unwrap();
    let fields = types::read_fields(&t, &kept.info, &kept.value, false);
    assert_eq!(fields["password"], "newer");
    assert!(fields.contains_key("totp"));
    assert!(!fields.contains_key(crate::history::KEY), "history never shows as a field");
    let h = crate::history::list(&s, "aws/prod-admin").unwrap();
    assert_eq!(h.len(), 1);
    assert_eq!(h[0].from.as_deref(), Some("work/aws"));
    assert_eq!(&*crate::history::value(&s, "aws/prod-admin", 0).unwrap(), "older");

    let config = KeyloConfig::load_from(&dir).unwrap();
    assert_eq!(config.access_keys[0].secrets, ["aws/prod-admin"], "one entry, not two");
    assert_eq!(config.access_keys[1].secrets, ["aws/prod-admin"]);
    assert_eq!(HeadlessPlan::in_dir(&dir).names(), ["aws/prod-admin"]);

    // An ordinary edit afterwards keeps the earlier values.
    let mut f = fields.clone();
    f.insert("password".into(), "newest".into());
    let draft = types::typed_draft(&t, "aws/prod-admin", &f, Some("aws".into()), None, None, None).unwrap();
    s.save(&draft, Some("aws/prod-admin")).unwrap();
    assert_eq!(crate::history::list(&s, "aws/prod-admin").unwrap().len(), 1);

    // The audit log has the merge.
    let log = std::fs::read_to_string(crate::access::audit_path_in(&dir)).unwrap();
    assert!(log.contains("\"merge\""), "{log}");
}

#[test]
fn merge_refuses_to_lose_a_plain_value() {
    let (s, dir) = setup();
    plain(&s, "a", "one");
    plain(&s, "b", "two");
    let e = merge(&s, &SecretTypeCatalog::in_dir(&dir), &dir, "a", &["b".into()]).unwrap_err();
    assert!(e.to_string().contains("different value"), "{e}");
    assert!(s.exists("b").unwrap(), "nothing changed");
}

#[test]
fn matcher_finds_logins_and_values() {
    let (s, dir) = setup();
    login(&s, "github", "https://github.com", "octocat", "pw", None);
    plain(&s, "token", "abc");
    let m = Matcher::build(&s, &SecretTypeCatalog::in_dir(&dir)).unwrap();
    assert_eq!(m.login("https://www.github.com/x", "OctoCat").len(), 1);
    assert!(m.login("https://github.com", "other").is_empty());
    assert_eq!(m.value(b"abc", ""), ["token"]);
    assert!(m.taken("GITHUB"));
}
