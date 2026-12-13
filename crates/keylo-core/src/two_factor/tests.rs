use super::*;
use crate::testing;

const KEY: &str = "JBSWY3DPEHPK3PXP";

fn setup() -> (SecretStore, std::path::PathBuf) {
    let dir = testing::setup();
    (SecretStore::new(Some(&dir), Some(&testing::prefix())), dir)
}

fn login_draft(name: &str, url: &str, password: &str, totp: Option<&str>) -> SecretDraft {
    let t = SecretTypeCatalog::default().find(Some("login")).unwrap().unwrap();
    let mut f = BTreeMap::new();
    if !url.is_empty() {
        f.insert("url".to_string(), url.to_string());
    }
    f.insert("username".to_string(), "alex".to_string());
    if !password.is_empty() {
        f.insert("password".to_string(), password.to_string());
    }
    if let Some(k) = totp {
        f.insert("totp".to_string(), k.to_string());
    }
    types::typed_draft(&t, crate::category::leaf(name), &f, crate::category::parent(name).map(str::to_string), None, None, None).unwrap()
}

fn login(store: &SecretStore, name: &str, url: &str, totp: Option<&str>) -> SecretInfo {
    store.save(&login_draft(name, url, "pw-1234567", totp), None).unwrap()
}

fn turn_on(dir: &Path) {
    let mut c = KeyloConfig::load_from(dir).unwrap_or_default();
    set_keep_separate(&mut c, true);
    crate::policy::write(&KeyloConfig::path_in(dir), serde_json::to_string(&c).unwrap().as_bytes()).unwrap();
}

fn why(store: &SecretStore, dir: &Path, name: &str, url: &str) -> Option<HighValue> {
    let info = login(store, name, url, None);
    high_value(&info, &AccountSettings::load(dir))
}

#[test]
fn important_accounts_are_a_short_explicit_list() {
    let (store, dir) = setup();
    assert_eq!(why(&store, &dir, "Mail/Gmail", "https://accounts.google.com"), Some(HighValue::Email));
    assert_eq!(why(&store, &dir, "Mail/Outlook", "https://login.live.com"), Some(HighValue::Email));
    assert_eq!(why(&store, &dir, "Money/Chase", "https://secure.chase.com/login"), Some(HighValue::Finance));
    assert_eq!(why(&store, &dir, "Money/Fidelity", "https://fidelity.com"), Some(HighValue::Finance));
    assert_eq!(why(&store, &dir, "Cloud/AWS root", "https://console.aws.amazon.com/"), Some(HighValue::Cloud));
    assert_eq!(why(&store, &dir, "Cloud/Azure", "https://portal.azure.com"), Some(HighValue::Cloud));
    assert_eq!(why(&store, &dir, "Cloud/GCP", "https://console.cloud.google.com"), Some(HighValue::Cloud));
    assert_eq!(why(&store, &dir, "Dev/GitHub", "https://github.com/login"), Some(HighValue::CodeHosting));
    assert_eq!(why(&store, &dir, "Dev/GitLab", "gitlab.com"), Some(HighValue::CodeHosting));
    assert_eq!(why(&store, &dir, "Domains/Namecheap", "https://www.namecheap.com"), Some(HighValue::Domains));
    assert_eq!(why(&store, &dir, "Domains/Cloudflare", "https://dash.cloudflare.com"), Some(HighValue::Domains));
    assert_eq!(why(&store, &dir, "Dropbox", "https://www.dropbox.com"), Some(HighValue::Sync));
    assert_eq!(why(&store, &dir, "1Password", "https://my.1password.com"), Some(HighValue::PasswordManager));

    // Everyday sites aren't, even big ones, and even when the name sounds important.
    assert_eq!(why(&store, &dir, "Shopping/Amazon", "https://www.amazon.com"), None, "amazon.com isn't the AWS console");
    assert_eq!(why(&store, &dir, "Netflix", "https://netflix.com"), None);
    assert_eq!(why(&store, &dir, "Reddit", "https://reddit.com"), None);
    assert_eq!(why(&store, &dir, "Forum", "https://forum.example.org"), None);
    assert_eq!(why(&store, &dir, "Banking/Recipes", "https://recipes.example.com"), None, "a folder name doesn't make a known website important");
    assert_eq!(why(&store, &dir, "Not github", "https://github.com.example.net"), None, "only the real host or hosts under it");
}

#[test]
fn your_own_choices_win() {
    let (store, dir) = setup();
    let gh = login(&store, "Dev/GitHub", "https://github.com", None);
    let shop = login(&store, "Shop", "https://shop.example.com", None);
    let mut settings = AccountSettings::load(&dir);
    settings.set_not_important(&gh.name, true).unwrap();
    settings.set_kind(&shop.name, Some(AccountKind::Bank)).unwrap();
    let settings = AccountSettings::load(&dir);
    assert_eq!(high_value(&gh, &settings), None, "Not important is never flagged");
    assert_eq!(high_value(&shop, &settings), Some(HighValue::Finance), "a kind you chose counts");
}

#[test]
fn doctor_lists_important_logins_with_a_code_beside_the_password() {
    let (store, dir) = setup();
    login(&store, "Mail/Gmail", "https://mail.google.com", Some(KEY));
    login(&store, "Dev/GitHub", "https://github.com", Some(KEY));
    login(&store, "Fun/Reddit", "https://reddit.com", Some(KEY)); // not important
    login(&store, "Money/Chase", "https://chase.com", None); // no code
    // A code with no password (an authenticator-only entry) isn't the problem.
    store.save(&login_draft("Money/Fidelity", "https://fidelity.com", "", Some(KEY)), None).unwrap();
    // A login with a passkey for its site has a better way in already.
    login(&store, "Domains/Namecheap", "https://namecheap.com", Some(KEY));
    let pk = SecretTypeCatalog::default().find(Some(crate::passkey::TYPE_ID)).unwrap().unwrap();
    let fields = crate::passkey::Passkey::generate("www.namecheap.com", b"user", "alex", "Alex").unwrap().to_fields();
    store.save(&types::typed_draft(&pk, "Namecheap passkey", &fields, Some("Domains".into()), None, None, None).unwrap(), None).unwrap();

    let found = beside_passwords(&store, &SecretTypeCatalog::in_dir(&dir), &dir).unwrap();
    let names: Vec<(&str, HighValue)> = found.iter().map(|f| (f.name.as_str(), f.why)).collect();
    assert_eq!(names, [("Mail/Gmail", HighValue::Email), ("Dev/GitHub", HighValue::CodeHosting)]);
    assert_eq!(found[0].why_label, "Email");

    // It's in the Doctor's report too.
    let report = crate::doctor::scan(&store, &SecretTypeCatalog::in_dir(&dir), &dir).unwrap();
    assert_eq!(report.codes_beside.len(), 2);

    // Marked "Not important": set aside.
    AccountSettings::load(&dir).set_not_important("Dev/GitHub", true).unwrap();
    let found = beside_passwords(&store, &SecretTypeCatalog::in_dir(&dir), &dir).unwrap();
    assert_eq!(found.len(), 1);
}

#[test]
fn removing_the_code_keeps_everything_else() {
    let (store, dir) = setup();
    login(&store, "Mail/Gmail", "https://mail.google.com", Some(KEY));
    let types = SecretTypeCatalog::in_dir(&dir);
    let info = remove_code(&store, &types, "Mail/Gmail").unwrap();
    assert!(!info.fields.contains_key("totp"), "no code marker left");
    let s = store.get("Mail/Gmail").unwrap();
    let t = types.find(Some("login")).unwrap().unwrap();
    let f = types::read_fields(&t, &s.info, &s.value, false);
    assert_eq!(f.get("password").map(String::as_str), Some("pw-1234567"));
    assert_eq!(f.get("url").map(String::as_str), Some("https://mail.google.com"));
    assert!(!f.contains_key("totp"));
    assert!(remove_code(&store, &types, "Mail/Gmail").is_err(), "nothing left to remove");
    assert!(beside_passwords(&store, &types, &dir).unwrap().is_empty());
}

#[test]
fn removing_the_code_drops_earlier_codes_too() {
    let (store, dir) = setup();
    let mut d = login_draft("Mail/Gmail", "https://mail.google.com", "pw-1234567", Some(KEY));
    let older = vec![
        crate::history::Entry { field: "totp".into(), value: "GEZDGNBVGY3TQOJQ".into(), saved: chrono::Utc::now(), from: None },
        crate::history::Entry { field: "password".into(), value: "old-pw".into(), saved: chrono::Utc::now(), from: None },
    ];
    d.value = crate::history::push(&d.value, older).unwrap();
    store.save(&d, None).unwrap();
    remove_code(&store, &SecretTypeCatalog::in_dir(&dir), "Mail/Gmail").unwrap();
    let earlier = crate::history::read(&store.get("Mail/Gmail").unwrap().value);
    assert_eq!(earlier.len(), 1);
    assert_eq!(earlier[0].field, "password");
}

#[test]
fn the_setting_is_off_by_default_and_on_in_paranoid() {
    let mut c = KeyloConfig::default();
    assert!(!keep_separate(&c));
    assert!(crate::profile::apply(&mut c, "paranoid"));
    assert!(keep_separate(&c));
    assert!(crate::profile::apply(&mut c, "careful"));
    assert!(!keep_separate(&c));
    set_keep_separate(&mut c, true);
    assert_eq!(crate::profile::level_of(&c), None, "turning it on by hand makes the profile Custom");
}

#[test]
fn the_setting_refuses_a_new_code_in_a_login_with_a_password() {
    let (store, dir) = setup();
    // Off: saves as always.
    save_checked(&store, &login_draft("A", "https://a.example", "pw-1", Some(KEY)), None).unwrap();

    turn_on(&dir);
    assert!(keep_separate_in(&dir));
    let e = save_checked(&store, &login_draft("Mail/Gmail", "https://gmail.com", "pw-1", Some(KEY)), None).unwrap_err().to_string();
    assert!(e.contains("keep 2FA codes separate") && e.contains("authenticator app") && e.contains("Mail/Gmail"), "{e}");
    assert!(store.find("Mail/Gmail").unwrap().is_none(), "nothing saved");

    // Without a password, or without a code, it's fine.
    save_checked(&store, &login_draft("Codes/Gmail", "https://gmail.com", "", Some(KEY)), None).unwrap();
    save_checked(&store, &login_draft("Mail/Gmail", "https://gmail.com", "pw-1", None), None).unwrap();
    // Adding a code to it later is refused.
    assert!(save_checked(&store, &login_draft("Mail/Gmail", "https://gmail.com", "pw-1", Some(KEY)), Some("Mail/Gmail")).is_err());

    // A code saved before the setting stays, and editing the login keeps it.
    save_checked(&store, &login_draft("A", "https://a.example", "pw-2", Some(KEY)), Some("A")).unwrap();
    // But changing it to another key is a new code.
    assert!(save_checked(&store, &login_draft("A", "https://a.example", "pw-2", Some("GEZDGNBVGY3TQOJQ")), Some("A")).is_err());
}

#[test]
fn the_phones_own_setting_counts_too() {
    let (_store, dir) = setup();
    assert!(!keep_separate_in(&dir));
    std::fs::write(dir.join("mobile-settings.json"), r#"{"lockAfterSeconds":60,"keepCodesSeparate":true}"#).unwrap();
    assert!(keep_separate_in(&dir));
}

#[test]
fn import_leaves_the_code_out_and_says_so() {
    let (store, dir) = setup();
    turn_on(&dir);
    let csv = dir.join("bw.csv");
    std::fs::write(
        &csv,
        format!(
            "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n\
             Work,,login,GitHub,,,0,https://github.com,octo,pw,otpauth://totp/GitHub:octo?secret={KEY}\n\
             Work,,login,Codes only,,,0,https://example.com,octo,,otpauth://totp/X:octo?secret={KEY}\n"
        ),
    )
    .unwrap();
    let r = crate::pm_import::import(&csv, None, false, &store).unwrap();
    assert_eq!(r.imported, 2);
    let gh = r.items.iter().find(|i| i.name.ends_with("GitHub")).unwrap();
    assert!(!gh.has_one_time_code);
    assert!(gh.warnings.iter().any(|w| w == IMPORT_NOTE), "{:?}", gh.warnings);
    let saved = store.get(&crate::store::compose_path(gh.category.as_deref(), &gh.name).unwrap()).unwrap();
    assert!(!saved.info.fields.contains_key("totp"), "the code wasn't saved");
    let only = r.items.iter().find(|i| i.name.ends_with("Codes only")).unwrap();
    assert!(only.has_one_time_code, "a code with no password comes in");
}

#[test]
fn code_fields_are_recognized_for_typed_and_linked_secrets() {
    let (store, dir) = setup();
    let info = login(&store, "Dev/GitHub", "https://github.com", Some(KEY));
    let t = SecretTypeCatalog::in_dir(&dir).find(Some("login")).unwrap().unwrap();
    assert!(is_code_field(Some(&t), &info, Some("totp")));
    assert!(is_code_field(Some(&t), &info, Some("TOTP")));
    assert!(!is_code_field(Some(&t), &info, None), "the main value is the password");
    assert!(!is_code_field(Some(&t), &info, Some("password")));
    assert!(!is_code_field(Some(&t), &info, Some("username")));
    assert!(!is_code_field(None, &info, Some("totp")), "a plain secret has no code");
    assert!(crate::links::is_code_field("totp") && crate::links::is_code_field("one_time_password") && crate::links::is_code_field("one_time_password_2"));
    assert!(!crate::links::is_code_field("password") && !crate::links::is_code_field("api_token"));
}

#[test]
fn linked_codes_come_through_as_codes_never_keys() {
    let link = crate::links::Link {
        target: crate::links::LinkTarget { provider: "bitwarden".into(), item_id: "x".into(), vault_id: None, location: None },
        title: "GitHub".into(),
        r#where: None,
        fields: vec![
            crate::links::LinkedField::new("password", "Password", true),
            crate::links::LinkedField::new("totp", "One-time code", true),
            crate::links::LinkedField::new("authy", "Authenticator", true),
            crate::links::LinkedField::new("note", "Note", true),
        ],
        only_field: None,
        environment_names: Default::default(),
    };
    let mut values: BTreeMap<String, String> = [
        ("password".to_string(), "hunter2".to_string()),
        ("totp".to_string(), KEY.to_string()),
        ("authy".to_string(), "123456".to_string()),
        ("note".to_string(), format!("otpauth://totp/X?secret={KEY}")),
        ("weird".to_string(), "not a key".to_string()),
    ]
    .into();
    crate::links::codes_not_keys(&link, &mut values);
    let code = crate::totp::Totp::parse(KEY).unwrap().now().code;
    assert_eq!(values["totp"], code, "the key became today's code");
    assert_eq!(values["authy"], "123456", "already a code");
    assert_eq!(values["note"], code, "an otpauth link anywhere is a key");
    assert_eq!(values["password"], "hunter2");
    assert_eq!(values["weird"], "not a key", "not a code field");
    assert!(link.is_code_field("authy"), "labelled as one");

    let mut bad: BTreeMap<String, String> = [("totp".to_string(), "steam://ABCDE".to_string())].into();
    crate::links::codes_not_keys(&link, &mut bad);
    assert!(bad.is_empty(), "a key Keylo can't read never passes through");
}

#[test]
fn a_code_grant_is_by_name_and_separate_from_the_login() {
    let mut config = KeyloConfig::default();
    let (key, _) = crate::access::create("Claude Code", None);
    let id = key.id.clone();
    config.access_keys.push(key);
    assert!(crate::access::grant(&mut config, &id, &[format!("Dev/GitHub{}", crate::access::CODE_SUFFIX)]));
    let k = &config.access_keys[0];
    assert_eq!(k.codes, ["Dev/GitHub"]);
    assert!(k.secrets.is_empty(), "allowing the code doesn't allow the login");
    let (store, _dir) = setup();
    let gh = login(&store, "Dev/GitHub", "https://github.com", Some(KEY));
    assert!(k.covers_code(&gh) && !k.covers(&gh));

    // Every secret, or the login itself, doesn't cover the code.
    let (mut all, _) = crate::access::create("All", None);
    all.scope = crate::access::KeyScope::All;
    all.secrets = vec!["Dev/GitHub".into()];
    assert!(all.covers(&gh) && !all.covers_code(&gh));
}

#[test]
fn a_code_grant_follows_a_rename() {
    let mut config = KeyloConfig::default();
    let (mut key, _) = crate::access::create("Claude Code", None);
    key.codes = vec!["Dev/GitHub".into()];
    config.access_keys.push(key);
    crate::migrate::rewrite_grants(&mut config, &[("Dev/GitHub".into(), "Work/GitHub".into())]);
    assert_eq!(config.access_keys[0].codes, ["Work/GitHub"]);
}

#[test]
fn agents_get_a_code_only_when_allowed_by_name_and_always_asked() {
    let (store, dir) = setup();
    let gh = login(&store, "Dev/GitHub", "https://github.com", Some(KEY));
    let codes = [(&gh, "totp")];

    // A key that covers the login, its folder, or everything doesn't cover the code.
    for scope in ["login", "folder", "all"] {
        let (mut k, _) = crate::access::create("Claude Code", None);
        match scope {
            "login" => k.secrets = vec!["Dev/GitHub".into()],
            "folder" => k.categories = vec!["Dev".into()],
            _ => k.scope = crate::access::KeyScope::All,
        }
        assert!(k.covers(&gh));
        match agent_code_answer(&k, false, &codes) {
            CodeAnswer::Refuse { why, message } => {
                assert_eq!(why, "one-time code not allowed for this key");
                assert!(message.contains("request_access") && message.contains("Dev/GitHub:totp") && message.contains("Each use still asks"), "{message}");
            }
            other => panic!("{scope}: {other:?}"),
        }
    }

    // Allowed by name: the person is asked, every time (the answer never says "allowed").
    let (mut k, _) = crate::access::create("Claude Code", None);
    k.codes = vec!["dev/github".into()];
    assert_eq!(agent_code_answer(&k, false, &codes), CodeAnswer::Ask);
    assert_eq!(agent_code_answer(&k, false, &codes), CodeAnswer::Ask, "still asks the second time");
    // A sealed agent can't ask, so it never gets one, even allowed.
    assert!(matches!(agent_code_answer(&k, true, &codes), CodeAnswer::Refuse { .. }));
    k.sandboxed = true;
    assert!(matches!(agent_code_answer(&k, false, &codes), CodeAnswer::Refuse { .. }));
    // Nothing to do with codes: as before.
    assert_eq!(agent_code_answer(&k, false, &[]), CodeAnswer::AsBefore);

    // An app Keylo starts uses its logins' codes as before.
    let (mut launch, _) = crate::access::create("E*TRADE Pro", None);
    launch.secrets = vec!["Dev/GitHub".into()];
    launch.app = Some(crate::access::AppLaunch { id: "etrade".into(), pid: 1 });
    assert_eq!(agent_code_answer(&launch, false, &codes), CodeAnswer::AsBefore);

    // What a use reads is the current code, never the setup key.
    let t = SecretTypeCatalog::in_dir(&dir).find(Some("login")).unwrap().unwrap();
    let s = store.get("Dev/GitHub").unwrap();
    let used = types::read_fields(&t, &s.info, &s.value, true);
    assert_eq!(used["totp"], crate::totp::Totp::parse(KEY).unwrap().now().code);
    assert!(!used.values().any(|v| v.contains(KEY)), "no field holds the key");
}
