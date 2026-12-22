//! Bitwarden through its CLI (`bw`), signed in with `bw login` and unlocked with `bw unlock`,
//! whose session key Keylo finds in BW_SESSION (Keylo never asks for the master password).
//!
//! Linking: secrets point at items by id; values are read with `bw get item` each time they're
//! used. Logins give username, password, one-time code key and website; cards, identities and SSH
//! keys their own fields; every item its notes and custom fields.
//!
//! Pushing: copies Keylo secrets into a folder as Login items, marked with a "keylo" custom field
//! so later pushes update them; items Keylo didn't create are never touched. Items go to `bw
//! create` / `bw edit` on stdin, base64-encoded as `bw encode` would, so values never appear on a
//! command line.

use std::collections::BTreeMap;
use std::sync::Arc;

use base64::Engine;
use serde_json::{json, Value};
use zeroize::Zeroizing;

use super::process::{Output, Runner};
use super::*;
use crate::types::{self, SecretTypeCatalog};

/// The custom field that marks items Keylo pushed.
const MARKER: &str = "keylo";
const MARKER_VALUE: &str = "managed";

pub struct Bitwarden {
    runner: Arc<dyn Runner>,
}

/// How to install the Bitwarden CLI on this OS.
pub fn install_hint() -> &'static str {
    if cfg!(windows) {
        "winget install Bitwarden.CLI"
    } else if cfg!(target_os = "macos") {
        "brew install bitwarden-cli"
    } else {
        "npm install -g @bitwarden/cli (or see https://bitwarden.com/help/cli/)"
    }
}

fn not_installed() -> String {
    format!("The Bitwarden CLI (bw) isn't installed. To install it: {}", install_hint())
}

const SIGNED_OUT: &str = "The Bitwarden CLI isn't signed in. Run: bw login";
const LOCKED: &str = "Bitwarden is locked. Run: bw unlock, then set BW_SESSION to the key it prints and start Keylo from that terminal.";

/// A bw failure as a message, with the fix for the usual causes (signed out, locked).
fn explain(out: &Output) -> Error {
    if out.code.is_none() {
        return Error::msg(not_installed());
    }
    let text = format!("{}\n{}", out.stderr, out.stdout);
    let lower = text.to_lowercase();
    if lower.contains("not logged in") {
        return Error::msg(SIGNED_OUT);
    }
    if lower.contains("vault is locked") || lower.contains("master password") || lower.contains("session key") {
        return Error::msg(LOCKED);
    }
    let line = text.lines().map(str::trim).find(|l| !l.is_empty()).unwrap_or("the bw command failed");
    Error::msg(format!("Bitwarden: {line}"))
}

fn encode(item: &Value) -> Zeroizing<String> {
    let text = Zeroizing::new(item.to_string());
    Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(text.as_bytes()))
}

impl Bitwarden {
    pub fn new(runner: Arc<dyn Runner>) -> Self {
        Bitwarden { runner }
    }

    /// Runs `bw ARGS --nointeraction` (never a password prompt Keylo can't answer).
    fn bw(&self, args: &[&str], stdin: Option<&str>) -> Result<Value> {
        let mut all: Vec<String> = args.iter().map(|a| a.to_string()).collect();
        all.push("--nointeraction".into());
        let out = self.runner.run("bw", &all, stdin)?;
        if !out.ok() {
            return Err(explain(&out));
        }
        if out.stdout.trim().is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_str(&out.stdout).map_err(|e| Error::msg(format!("Bitwarden returned something unexpected: {e}")))
    }

    fn folders(&self) -> Result<Vec<(String, String)>> {
        Ok(self
            .bw(&["list", "folders"], None)?
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|f| Some((f["id"].as_str()?.to_string(), f["name"].as_str().unwrap_or("").to_string())))
            .collect())
    }

    /// The folder's id, if there's a folder with this name.
    fn find_folder(&self, name: &str) -> Result<Option<String>> {
        Ok(self.folders()?.into_iter().find(|(_, n)| eq_ic(n, name)).map(|(id, _)| id))
    }

    /// A Keylo-pushed item with this name in the folder, as stored.
    fn find_pushed(&self, name: &str, folder_id: &str) -> Result<Option<Value>> {
        let found = self.bw(&["list", "items", "--folderid", folder_id, "--search", name], None)?;
        Ok(found.as_array().into_iter().flatten().find(|i| i["name"].as_str() == Some(name) && is_pushed(i)).cloned())
    }

    /// The signed-in state from `bw status`: "unauthenticated", "locked" or "unlocked", and the email.
    fn state(&self) -> Result<(String, Option<String>)> {
        let v = self.bw(&["status"], None)?;
        Ok((v["status"].as_str().unwrap_or("").to_string(), v["userEmail"].as_str().map(str::to_string)))
    }
}

fn is_pushed(item: &Value) -> bool {
    item["fields"].as_array().into_iter().flatten().any(|f| f["name"].as_str() == Some(MARKER) && f["value"].as_str() == Some(MARKER_VALUE))
}

fn kind_name(item: &Value) -> Option<&'static str> {
    match item["type"].as_i64()? {
        1 => Some("Login"),
        2 => Some("Secure note"),
        3 => Some("Card"),
        4 => Some("Identity"),
        5 => Some("SSH key"),
        _ => None,
    }
}

/// An item's fields with stable ids and their values: the parts of its kind (login, card,
/// identity, SSH key), its notes, then its custom fields by name (de-duplicated in order).
pub(crate) fn fields(item: &Value) -> Vec<(LinkedField, Option<String>)> {
    let mut out = Vec::new();
    let mut ids = UniqueIds::default();
    let mut add = |id: &str, label: &str, secret: bool, value: &Value| {
        let value = match value {
            Value::String(s) => Some(s.clone()),
            Value::Number(n) => Some(n.to_string()),
            _ => None,
        };
        out.push((LinkedField { id: ids.take(id), label: label.into(), secret }, value));
    };
    let parts: &[(&str, &str, &str, bool)] = match item["type"].as_i64() {
        Some(1) => &[("username", "username", "Username", false), ("password", "password", "Password", true), ("totp", "totp", "One-time code", true)],
        Some(3) => &[
            ("cardholderName", "cardholder", "Cardholder", false),
            ("brand", "brand", "Brand", false),
            ("number", "number", "Number", true),
            ("expMonth", "exp_month", "Expiry month", false),
            ("expYear", "exp_year", "Expiry year", false),
            ("code", "code", "Security code", true),
        ],
        Some(4) => &[
            ("firstName", "first_name", "First name", false),
            ("lastName", "last_name", "Last name", false),
            ("email", "email", "Email", false),
            ("phone", "phone", "Phone", false),
            ("username", "username", "Username", false),
            ("company", "company", "Company", false),
            ("ssn", "ssn", "Social Security number", true),
            ("passportNumber", "passport_number", "Passport number", true),
            ("licenseNumber", "license_number", "License number", true),
        ],
        Some(5) => &[("privateKey", "private_key", "Private key", true), ("publicKey", "public_key", "Public key", false), ("keyFingerprint", "fingerprint", "Fingerprint", false)],
        _ => &[],
    };
    let section = match item["type"].as_i64() {
        Some(1) => "login",
        Some(3) => "card",
        Some(4) => "identity",
        Some(5) => "sshKey",
        _ => "",
    };
    for (key, id, label, secret) in parts {
        add(id, label, *secret, &item[section][*key]);
    }
    if let Some(uri) = item["login"]["uris"].as_array().and_then(|u| u.first()).map(|u| &u["uri"]) {
        add("website", "Website", false, uri);
    }
    if !item["notes"].is_null() || item["type"].as_i64() == Some(2) {
        add("notes", "Notes", true, &item["notes"]);
    }
    for f in item["fields"].as_array().into_iter().flatten() {
        let name = f["name"].as_str().unwrap_or("").trim();
        // 3 = a "linked" field, which only points at another field of the item.
        if name.is_empty() || name == MARKER || f["type"].as_i64() == Some(3) {
            continue;
        }
        // 0 text, 1 hidden, 2 boolean: text fields often hold keys, so only booleans stay visible.
        let secret = f["type"].as_i64() != Some(2) && !looks_public(&FieldDefinition::id_for(name));
        add(&FieldDefinition::id_for(name), name, secret, &f["value"]);
    }
    out
}

impl VaultProvider for Bitwarden {
    fn program(&self) -> &'static str {
        "bw"
    }

    fn not_installed(&self) -> String {
        not_installed()
    }

    fn id(&self) -> &'static str {
        "bitwarden"
    }

    fn display_name(&self) -> &'static str {
        "Bitwarden"
    }

    fn setting_descriptions(&self) -> Vec<(&'static str, &'static str)> {
        vec![("folder", "Folder to push into (required), e.g. Keylo; made if it's missing")]
    }

    fn search(&self, query: Option<&str>, _settings: &Settings) -> Result<Vec<LinkedItemSummary>> {
        let mut args = vec!["list", "items"];
        let query = query.map(str::trim).filter(|q| !q.is_empty());
        if let Some(q) = query {
            args.extend(["--search", q]);
        }
        let items = self.bw(&args, None)?;
        let folders: BTreeMap<String, String> = self.folders().unwrap_or_default().into_iter().collect();
        let mut found: Vec<LinkedItemSummary> = items
            .as_array()
            .into_iter()
            .flatten()
            .filter(|i| i["deletedDate"].is_null())
            .filter_map(|i| {
                let folder = i["folderId"].as_str();
                Some(LinkedItemSummary {
                    item_id: i["id"].as_str()?.to_string(),
                    title: i["name"].as_str().unwrap_or("(untitled)").to_string(),
                    vault_id: folder.map(str::to_string),
                    vault_name: folder.and_then(|f| folders.get(f).cloned()),
                    location: None,
                    category: kind_name(i).map(str::to_string),
                })
            })
            .collect();
        found.sort_by_key(|s| s.title.to_lowercase());
        Ok(found)
    }

    fn describe(&self, target: &LinkTarget, _settings: &Settings) -> Result<Vec<LinkedField>> {
        Ok(fields(&self.bw(&["get", "item", &target.item_id], None)?).into_iter().map(|(f, _)| f).collect())
    }

    fn resolve(&self, target: &LinkTarget, _settings: &Settings) -> Result<BTreeMap<String, String>> {
        Ok(fields(&self.bw(&["get", "item", &target.item_id], None)?)
            .into_iter()
            .filter_map(|(f, v)| v.filter(|v| !v.is_empty()).map(|v| (f.id, v)))
            .collect())
    }

    fn push_configured(&self, settings: &Settings) -> bool {
        setting(settings, "folder").is_some()
    }

    fn status(&self, settings: &Settings) -> ProviderStatus {
        let not_ready = |message: String| ProviderStatus { ready: false, message };
        let Some(folder) = setting(settings, "folder") else {
            return not_ready("Set a folder: keylo provider set bitwarden folder Keylo".into());
        };
        match self.state() {
            Err(e) => not_ready(e.to_string()),
            Ok((s, _)) if s == "unauthenticated" => not_ready(SIGNED_OUT.into()),
            Ok((s, _)) if s == "locked" => not_ready(LOCKED.into()),
            Ok((_, email)) => ProviderStatus {
                ready: true,
                message: format!("Ready ({}, folder '{folder}')", email.as_deref().unwrap_or("signed in")),
            },
        }
    }

    fn preview(&self, secret_name: &str, settings: &Settings) -> PushPreview {
        let folder = setting(settings, "folder").unwrap_or("");
        let exists = (|| -> Result<bool> {
            match self.find_folder(folder)? {
                None => Ok(false),
                Some(id) => Ok(self.find_pushed(secret_name, &id)?.is_some()),
            }
        })();
        PushPreview { target: format!("the “{folder}” folder in Bitwarden"), exists: exists.ok() }
    }

    fn push(&self, secret: &Secret, settings: &Settings) -> PushResult {
        let info = &secret.info;
        let result = (|| -> Result<String> {
            let Some(folder) = setting(settings, "folder") else { bail!("No Bitwarden folder set.") };
            let folder_id = match self.find_folder(folder)? {
                Some(id) => id,
                None => {
                    let made = self.bw(&["create", "folder"], Some(&encode(&json!({ "name": folder }))))?;
                    made["id"].as_str().ok_or_else(|| Error::msg("Bitwarden didn't return the new folder."))?.to_string()
                }
            };

            // Typed secrets: the main field is the password; a one-time code field the login's key;
            // a website the login's address; the others go along as custom fields.
            let t = SecretTypeCatalog::default().find(info.type_id.as_deref())?;
            let typed = t.as_ref().map(|t| types::read_fields(t, info, &secret.value, true));
            let raw = t.as_ref().map(|t| types::read_fields(t, info, &secret.value, false));
            let value = match (&t, &typed) {
                (Some(t), Some(f)) => Some(t.primary().and_then(|p| f.get(&p.id)).cloned().unwrap_or_default()),
                _ => types::decode_text(&secret.value),
            };
            let Some(value) = value.map(Zeroizing::new) else { bail!("Binary values can't be stored in a Bitwarden item.") };

            let mut username = info.username.clone();
            let (mut totp, mut uris) = (None, vec![]);
            let mut custom = vec![json!({"name": MARKER, "value": MARKER_VALUE, "type": 0})];
            if let (Some(t), Some(typed)) = (&t, &typed) {
                let primary = t.primary().map(|p| p.id.clone());
                for f in t.fields.iter().filter(|f| Some(&f.id) != primary.as_ref()) {
                    let Some(text) = typed.get(&f.id) else { continue };
                    match f.kind {
                        FieldKind::Username => username = username.or(Some(text.clone())),
                        FieldKind::Totp => totp = raw.as_ref().and_then(|r| r.get(&f.id)).cloned(),
                        FieldKind::Url if uris.is_empty() => uris.push(json!({"match": null, "uri": text})),
                        _ => custom.push(json!({"name": f.label, "value": text, "type": if f.is_secret() { 1 } else { 0 }})),
                    }
                }
            }
            let login = json!({"uris": uris, "username": username, "password": value.as_str(), "totp": totp});

            match self.find_pushed(&info.name, &folder_id)? {
                Some(mut existing) => {
                    existing["notes"] = json!(info.notes);
                    existing["login"] = login;
                    existing["fields"] = Value::Array(custom);
                    let id = existing["id"].as_str().unwrap_or("").to_string();
                    let encoded = encode(&existing);
                    self.bw(&["edit", "item", &id], Some(&encoded))?;
                    Ok(format!("Updated in '{folder}'"))
                }
                None => {
                    let item = json!({
                        "organizationId": null,
                        "collectionIds": null,
                        "folderId": folder_id,
                        "type": 1,
                        "name": info.name,
                        "notes": info.notes,
                        "favorite": false,
                        "fields": custom,
                        "login": login,
                        "reprompt": 0,
                    });
                    let encoded = encode(&item);
                    self.bw(&["create", "item"], Some(&encoded))?;
                    Ok(format!("Created in '{folder}'"))
                }
            }
        })();
        match result {
            Ok(message) => PushResult { name: info.name.clone(), succeeded: true, message },
            Err(e) => PushResult { name: info.name.clone(), succeeded: false, message: e.to_string() },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::process::fake::{fail, ok, on_a_command_line, Fake};
    use super::super::tests::secret;
    use super::*;

    // Shapes from `bw list items`, `bw get item`, `bw list folders` and `bw status`.
    const ITEMS: &str = r#"[
      {"object":"item","id":"2f1b3a8e-0001","organizationId":null,"folderId":"f-work","type":1,"reprompt":0,
       "name":"GitHub","notes":"recovery codes in the safe","favorite":false,
       "fields":[{"name":"API token","value":"ghp_token","type":1,"linkedId":null},
                 {"name":"Team","value":"core","type":0,"linkedId":null},
                 {"name":"Admin","value":"true","type":2,"linkedId":null}],
       "login":{"fido2Credentials":[],"uris":[{"match":null,"uri":"https://github.com/login"}],
                "username":"octo","password":"hunter2","totp":"JBSWY3DPEHPK3PXP","passwordRevisionDate":null},
       "collectionIds":[],"revisionDate":"2026-11-02T10:00:00.000Z","creationDate":"2026-01-02T10:00:00.000Z","deletedDate":null},
      {"object":"item","id":"2f1b3a8e-0002","organizationId":null,"folderId":null,"type":3,"reprompt":0,
       "name":"Visa","notes":null,"favorite":false,
       "card":{"cardholderName":"Jo Doe","brand":"Visa","number":"4111111111111111","expMonth":"12","expYear":"2029","code":"123"},
       "collectionIds":[],"revisionDate":"2026-11-02T10:00:00.000Z","deletedDate":null}
    ]"#;
    const FOLDERS: &str = r#"[{"object":"folder","id":"f-work","name":"Work"},{"object":"folder","id":null,"name":"No Folder"}]"#;

    fn answer(args: &[String], _stdin: Option<&str>) -> Output {
        let a: Vec<&str> = args.iter().map(String::as_str).collect();
        match a.as_slice() {
            ["status", ..] => ok(r#"{"serverUrl":"https://vault.bitwarden.com","lastSync":"2026-12-01T09:00:00.000Z","userEmail":"jo@example.com","userId":"u1","status":"unlocked"}"#),
            ["list", "folders", ..] => ok(FOLDERS),
            ["list", "items", "--folderid", ..] => ok("[]"),
            ["list", "items", ..] => ok(ITEMS),
            ["get", "item", "2f1b3a8e-0001", ..] => {
                let v: Value = serde_json::from_str(ITEMS).unwrap();
                ok(&v[0].to_string())
            }
            ["get", "item", ..] => fail(1, "Not found."),
            ["create", "item", ..] => ok(r#"{"object":"item","id":"new-1","name":"x"}"#),
            _ => ok("{}"),
        }
    }

    #[test]
    fn search_names_folders_and_kinds() {
        let fake = Fake::new("bw", answer);
        let bw = Bitwarden::new(fake.clone());
        let found = bw.search(Some("git"), &Settings::new()).unwrap();
        assert_eq!(found.len(), 2);
        assert_eq!((found[0].title.as_str(), found[0].vault_name.as_deref(), found[0].category.as_deref()), ("GitHub", Some("Work"), Some("Login")));
        assert_eq!(found[1].category.as_deref(), Some("Card"));
        assert!(fake.find(&["list", "items", "--search", "git", "--nointeraction"]).is_some());
    }

    #[test]
    fn login_fields_and_values() {
        let bw = Bitwarden::new(Fake::new("bw", answer));
        let target = LinkTarget { provider: "bitwarden".into(), item_id: "2f1b3a8e-0001".into(), vault_id: None, location: None };
        let described = bw.describe(&target, &Settings::new()).unwrap();
        let ids: Vec<&str> = described.iter().map(|f| f.id.as_str()).collect();
        assert_eq!(ids, ["username", "password", "totp", "website", "notes", "api_token", "team", "admin"]);
        assert!(!described[0].secret && described[1].secret && described[5].secret && !described[7].secret);
        let values = bw.resolve(&target, &Settings::new()).unwrap();
        assert_eq!(values["password"], "hunter2");
        assert_eq!(values["totp"], "JBSWY3DPEHPK3PXP");
        assert_eq!(values["website"], "https://github.com/login");
        assert_eq!(values["api_token"], "ghp_token");
    }

    #[test]
    fn card_fields() {
        let items: Value = serde_json::from_str(ITEMS).unwrap();
        let f = fields(&items[1]);
        let number = f.iter().find(|(f, _)| f.id == "number").unwrap();
        assert!(number.0.secret);
        assert_eq!(number.1.as_deref(), Some("4111111111111111"));
        assert!(!f.iter().any(|(f, _)| f.id == "notes"));
    }

    #[test]
    fn locked_and_signed_out_say_what_to_run() {
        let locked = Bitwarden::new(Fake::new("bw", |_: &[String], _: Option<&str>| fail(1, "Vault is locked.")));
        let e = locked.search(None, &Settings::new()).unwrap_err().to_string();
        assert!(e.contains("bw unlock") && e.contains("BW_SESSION"), "{e}");
        let out = Bitwarden::new(Fake::new("bw", |_: &[String], _: Option<&str>| fail(1, "You are not logged in.")));
        assert!(out.search(None, &Settings::new()).unwrap_err().to_string().contains("bw login"));
        let missing = Bitwarden::new(Fake::new("bw", |_: &[String], _: Option<&str>| Output::default()));
        assert!(missing.search(None, &Settings::new()).unwrap_err().to_string().contains("isn't installed"));

        let mut s = Settings::new();
        s.insert("folder".into(), "Keylo".into());
        let st = Bitwarden::new(Fake::new("bw", |_: &[String], _: Option<&str>| ok(r#"{"status":"locked"}"#))).status(&s);
        assert!(!st.ready && st.message.contains("bw unlock"));
        assert!(Bitwarden::new(Fake::new("bw", answer)).status(&s).ready);
    }

    #[test]
    fn push_creates_a_marked_login_through_stdin() {
        let fake = Fake::new("bw", answer);
        let bw = Bitwarden::new(fake.clone());
        let mut s = Settings::new();
        s.insert("folder".into(), "work".into());
        let r = bw.push(&secret("deploy-key", Some("me"), "s3cret-value"), &s);
        assert!(r.succeeded, "{}", r.message);
        let (_, stdin) = fake.find(&["create", "item"]).unwrap();
        let decoded = base64::engine::general_purpose::STANDARD.decode(stdin.unwrap()).unwrap();
        let item: Value = serde_json::from_slice(&decoded).unwrap();
        assert_eq!(item["login"]["password"], "s3cret-value");
        assert_eq!(item["login"]["username"], "me");
        assert_eq!(item["folderId"], "f-work");
        assert!(is_pushed(&item));
        assert!(!on_a_command_line(&fake, "s3cret-value"));
        assert!(!on_a_command_line(&fake, &base64::engine::general_purpose::STANDARD.encode("s3cret")));
    }
}
