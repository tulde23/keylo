//! The FIDO Alliance's Credential Exchange Format (CXF 1.0): how password managers hand each other
//! logins, passkeys, one-time codes and notes, through the phone's own secure transfer (iOS 26's
//! credential exchange, Android's Credential Manager import). It never goes through a file.
//!
//! Keylo writes logins (a "basic-auth" credential, its one-time code as "totp" and its notes as a
//! "note"), passkeys and secure notes; folders become collections. It reads the same kinds back
//! through the password import (`pm_import`), so the preview, folders and "already there" work as
//! for a CSV, along with cards, Wi-Fi networks and API keys (as Keylo's types for them) and each
//! item's tags. Other kinds (addresses, ID documents…) are listed as not imported.

use std::collections::{BTreeMap, HashMap};

use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use base64::Engine;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::passkey::{self, Passkey};
use crate::pm_import::{Entry, SkippedRow};
use crate::store::SecretStore;
use crate::types::{read_fields, SecretTypeCatalog};
use crate::{bail, Error, Result};

/// Who made the export, as CXF names the exporter.
pub const EXPORTER_RP_ID: &str = "keylo.dev";
pub const EXPORTER_NAME: &str = "Keylo";

/// An export, and what's in it.
pub struct Exported {
    pub json: Zeroizing<String>,
    pub logins: usize,
    pub passkeys: usize,
    pub notes: usize,
    /// Secrets of other kinds, which CXF has no place for in Keylo's export.
    pub left_out: usize,
}

/// A stable id for one of Keylo's secrets or folders: the same each export, as CXF asks.
fn id_for(kind: &str, name: &str) -> String {
    let digest = Sha256::digest(format!("keylo-cxf:{kind}:{}", name.to_lowercase()).as_bytes());
    B64.encode(&digest[..16])
}

fn field(kind: &str, value: &str) -> Value {
    json!({ "fieldType": kind, "value": value })
}

fn leaf(name: &str) -> &str {
    name.rsplit('/').next().unwrap_or(name)
}

/// Every login, passkey and secure note in the store, as CXF JSON.
pub fn export(store: &SecretStore) -> Result<Exported> {
    let types = SecretTypeCatalog::default();
    let mut items: Vec<Value> = Vec::new();
    let mut folders: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let (mut logins, mut passkeys, mut notes, mut left_out) = (0, 0, 0, 0);

    for info in store.list()? {
        let kind = info.type_id.clone().unwrap_or_default().to_lowercase();
        if !matches!(kind.as_str(), "login" | "note" | passkey::TYPE_ID) {
            left_out += 1;
            continue;
        }
        let Some(t) = types.find(Some(&kind))? else {
            left_out += 1;
            continue;
        };
        let secret = store.get(&info.name)?;
        let fields = read_fields(&t, &secret.info, &secret.value, false);
        let get = |k: &str| fields.get(k).map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
        let id = id_for("item", &info.name);
        let mut item = json!({ "id": id, "title": leaf(&info.name), "credentials": [] });
        if let Some(ts) = i64::try_from(info.updated_at.timestamp()).ok().filter(|t| *t > 0) {
            item["modifiedAt"] = json!(ts);
        }
        let mut credentials: Vec<Value> = Vec::new();
        match kind.as_str() {
            "login" => {
                let mut auth = json!({ "type": "basic-auth" });
                if let Some(u) = get("username") {
                    auth["username"] = field("string", &u);
                }
                if let Some(p) = fields.get("password").filter(|p| !p.is_empty()) {
                    auth["password"] = field("concealed-string", p);
                }
                credentials.push(auth);
                if let Some(code) = get("totp").and_then(|t| crate::totp::Totp::parse(&t).ok()) {
                    let mut totp = json!({
                        "type": "totp",
                        "secret": code.secret_base32().as_str(),
                        "period": code.period,
                        "digits": code.digits,
                        "algorithm": format!("{:?}", code.algorithm).to_lowercase(),
                    });
                    if let Some(a) = &code.account {
                        totp["username"] = json!(a);
                    }
                    if let Some(i) = &code.issuer {
                        totp["issuer"] = json!(i);
                    }
                    credentials.push(totp);
                }
                if let Some(n) = info.notes.as_deref().map(str::trim).filter(|n| !n.is_empty()) {
                    credentials.push(json!({ "type": "note", "content": field("string", n) }));
                }
                let url = get("url").unwrap_or_default();
                let urls: Vec<String> = crate::types::addresses(&url).into_iter().map(str::to_string).collect();
                if !urls.is_empty() {
                    item["scope"] = json!({ "urls": urls, "androidApps": [] });
                }
                logins += 1;
            }
            "note" => {
                let text = fields.get("note").filter(|n| !n.trim().is_empty());
                if text.is_none() && crate::custom_fields::read(&secret.value).is_empty() {
                    continue;
                }
                if let Some(text) = text {
                    credentials.push(json!({ "type": "note", "content": field("string", text) }));
                }
                notes += 1;
            }
            _ => {
                let p = Passkey::from_fields(&fields)?;
                let key = fields.get("private_key").cloned().unwrap_or_default();
                credentials.push(json!({
                    "type": "passkey",
                    "credentialId": B64.encode(&p.credential_id),
                    "rpId": p.rp_id,
                    "username": p.user_name,
                    "userDisplayName": if p.display_name.is_empty() { p.user_name.clone() } else { p.display_name.clone() },
                    "userHandle": B64.encode(&p.user_handle),
                    "key": key.trim_end_matches('='),
                }));
                item["scope"] = json!({ "urls": [format!("https://{}", p.rp_id)], "androidApps": [] });
                passkeys += 1;
            }
        }
        // Its custom fields: CXF's own custom-fields credential, a hidden one concealed.
        let custom = crate::custom_fields::read(&secret.value);
        if !custom.is_empty() {
            let list: Vec<Value> = custom
                .iter()
                .map(|c| json!({ "id": id_for("field", &format!("{}:{}", info.name, c.name)), "fieldType": if c.hidden { "concealed-string" } else { "string" }, "value": c.value, "label": c.name }))
                .collect();
            credentials.push(json!({ "type": "custom-fields", "fields": list }));
        }
        item["credentials"] = Value::Array(credentials);
        if let Some(folder) = info.category.as_deref().filter(|c| !c.is_empty()) {
            folders.entry(folder.to_string()).or_default().push(id);
        }
        items.push(item);
    }

    let collections: Vec<Value> = folders
        .into_iter()
        .map(|(folder, ids)| {
            json!({
                "id": id_for("folder", &folder),
                "title": folder,
                "items": ids.into_iter().map(|id| json!({ "item": id })).collect::<Vec<_>>(),
            })
        })
        .collect();
    let doc = json!({
        "version": { "major": 1, "minor": 0 },
        "exporterRpId": EXPORTER_RP_ID,
        "exporterDisplayName": EXPORTER_NAME,
        "timestamp": chrono::Utc::now().timestamp(),
        "accounts": [{
            "id": id_for("account", "keylo"),
            "username": "",
            "email": "",
            "collections": collections,
            "items": items,
        }],
    });
    Ok(Exported { json: Zeroizing::new(doc.to_string()), logins, passkeys, notes, left_out })
}

/// A CXF export as the password import's entries: one per item, with its passkeys.
pub(crate) fn read(json: &str) -> Result<(String, Vec<Entry>, Vec<SkippedRow>)> {
    let doc: Value = serde_json::from_str(json).map_err(|_| Error::msg("The other app's export isn't one Keylo can read."))?;
    if doc["version"]["major"].as_u64() != Some(1) {
        bail!("The other app's export is in a newer format than Keylo reads. Update Keylo, then try again.");
    }
    let format = doc["exporterDisplayName"].as_str().map(str::trim).filter(|s| !s.is_empty()).unwrap_or("Another app").to_string();
    let text = |v: &Value| v.as_str().unwrap_or("").to_string();
    // An EditableField's value ({"fieldType": …, "value": …}), or a plain string.
    let value = |v: &Value| v.get("value").and_then(Value::as_str).or_else(|| v.as_str()).unwrap_or("").to_string();

    let mut entries = Vec::new();
    let mut skipped = Vec::new();
    let mut row = 0;
    for account in doc["accounts"].as_array().into_iter().flatten() {
        // Each item's folder: the collection (and its parents) that lists it.
        let mut folder_of: HashMap<String, String> = HashMap::new();
        fn walk(c: &Value, parent: &str, out: &mut HashMap<String, String>) {
            let title = c["title"].as_str().unwrap_or("").trim();
            let path = if parent.is_empty() { title.to_string() } else if title.is_empty() { parent.to_string() } else { format!("{parent}/{title}") };
            for linked in c["items"].as_array().into_iter().flatten() {
                if let Some(id) = linked["item"].as_str() {
                    out.entry(id.to_string()).or_insert_with(|| path.clone());
                }
            }
            for sub in c["subCollections"].as_array().into_iter().flatten() {
                walk(sub, &path, out);
            }
        }
        for c in account["collections"].as_array().into_iter().flatten() {
            walk(c, "", &mut folder_of);
        }

        for item in account["items"].as_array().into_iter().flatten() {
            row += 1;
            let title = text(&item["title"]).trim().to_string();
            let tags: Vec<String> = item["tags"].as_array().into_iter().flatten().filter_map(Value::as_str).map(str::to_string).collect();
            let mut e = Entry {
                title: title.clone(),
                url: item["scope"]["urls"].as_array().and_then(|u| u.iter().find_map(Value::as_str)).unwrap_or("").trim().to_string(),
                // Its collection; without one, its first tag (as 1Password's CSV does).
                folder: item["id"].as_str().and_then(|id| folder_of.get(id)).cloned().or_else(|| tags.first().cloned()).unwrap_or_default(),
                folder_is_path: true,
                row,
                tags,
                ..Default::default()
            };
            // Another kind Keylo has a type for: its fields, by the type's field ids.
            let mut typed: Option<(&'static str, crate::pm_import::TypedFields)> = None;
            fn put(typed: &mut Option<(&'static str, crate::pm_import::TypedFields)>, type_id: &'static str, k: &str, v: String) {
                let t = typed.get_or_insert_with(|| (type_id, Default::default()));
                if t.0 == type_id && !v.trim().is_empty() && !t.1 .0.contains_key(k) {
                    t.1 .0.insert(k.to_string(), v.trim().to_string());
                }
            }
            let mut notes: Vec<String> = Vec::new();
            let mut custom: Vec<crate::pm_import::CustomField> = Vec::new();
            let mut has_login = false;
            for c in item["credentials"].as_array().into_iter().flatten() {
                match c["type"].as_str().unwrap_or("") {
                    "basic-auth" => {
                        has_login = true;
                        if e.username.is_empty() {
                            e.username = value(&c["username"]).trim().to_string();
                        }
                        if e.password.is_empty() {
                            e.password = Zeroizing::new(value(&c["password"]));
                        }
                    }
                    "generated-password" if e.password.is_empty() => {
                        has_login = true;
                        e.password = Zeroizing::new(value(&c["password"]));
                    }
                    "totp" => {
                        let secret = text(&c["secret"]).replace([' ', '-'], "");
                        if !secret.is_empty() {
                            has_login = true;
                            let alg = text(&c["algorithm"]).to_uppercase();
                            let alg = if matches!(alg.as_str(), "SHA256" | "SHA512") { alg } else { "SHA1".into() };
                            let digits = c["digits"].as_u64().unwrap_or(6);
                            let period = c["period"].as_u64().unwrap_or(30);
                            e.totp = Zeroizing::new(format!("otpauth://totp/Keylo?secret={secret}&algorithm={alg}&digits={digits}&period={period}"));
                        }
                    }
                    // Fields the app had no place for: kept as custom fields (a concealed one stays
                    // hidden), each named after its section when it has one.
                    "custom-fields" => {
                        let section = text(&c["label"]).trim().to_string();
                        for f in c["fields"].as_array().into_iter().flatten() {
                            let label = text(&f["label"]).trim().to_string();
                            let name = match (section.is_empty(), label.is_empty()) {
                                (true, _) => label,
                                (false, true) => section.clone(),
                                (false, false) => format!("{section} \u{2013} {label}"),
                            };
                            let raw = match &f["value"] {
                                Value::String(v) => v.clone(),
                                Value::Bool(b) => b.to_string(),
                                Value::Number(n) => n.to_string(),
                                _ => String::new(),
                            };
                            let kind = text(&f["fieldType"]);
                            let shown = match kind.as_str() {
                                "boolean" => if raw.eq_ignore_ascii_case("true") { "Yes".to_string() } else { "No".to_string() },
                                _ => raw,
                            };
                            custom.push(crate::pm_import::CustomField::new(&name, &shown, kind == "concealed-string"));
                        }
                    }
                    "note" => {
                        let n = value(&c["content"]);
                        if !n.trim().is_empty() {
                            notes.push(n);
                        }
                    }
                    "passkey" => {
                        let bytes = |k: &str| B64.decode(text(&c[k]).trim().trim_end_matches('=').replace('+', "-").replace('/', "_"));
                        let made = match (bytes("credentialId"), bytes("userHandle"), bytes("key")) {
                            (Ok(id), Ok(handle), Ok(key)) => {
                                let key = Zeroizing::new(key);
                                Passkey::from_parts(&text(&c["rpId"]), &text(&c["username"]), &text(&c["userDisplayName"]), &handle, &id, &key)
                            }
                            _ => Err(Error::msg("A value in it is damaged.")),
                        };
                        match made {
                            Ok(p) => e.passkeys.push(p),
                            Err(err) => skipped.push(SkippedRow { row, title: format!("{title} (passkey)"), reason: err.to_string() }),
                        }
                    }
                    "credit-card" if typed.as_ref().is_none_or(|t| t.0 == "credit_card") => {
                        put(&mut typed, "credit_card", "number", value(&c["number"]));
                        put(&mut typed, "credit_card", "cardholder", value(&c["fullName"]));
                        put(&mut typed, "credit_card", "cvv", value(&c["verificationNumber"]));
                        put(&mut typed, "credit_card", "pin", value(&c["pin"]));
                        put(&mut typed, "credit_card", "brand", crate::pm_import::card_brand(&value(&c["cardType"])).to_string());
                        // "YYYY-MM"
                        if let Some((y, m)) = value(&c["expiryDate"]).split_once('-') {
                            put(&mut typed, "credit_card", "expiry", crate::pm_import::expiry(m, y));
                        }
                    }
                    "wifi" if typed.as_ref().is_none_or(|t| t.0 == "wireless_router") => {
                        put(&mut typed, "wireless_router", "network_name", value(&c["ssid"]));
                        put(&mut typed, "wireless_router", "password", value(&c["passphrase"]));
                        let security = match value(&c["networkSecurityType"]).as_str() {
                            "unsecured" => "Open",
                            "wpa-personal" => "WPA",
                            "wpa2-personal" => "WPA2",
                            "wpa3-personal" => "WPA3",
                            "wep" => "WEP",
                            _ => "",
                        };
                        put(&mut typed, "wireless_router", "security", security.to_string());
                    }
                    "api-key" if typed.as_ref().is_none_or(|t| t.0 == "api_key") => {
                        put(&mut typed, "api_key", "secret", value(&c["key"]));
                        put(&mut typed, "api_key", "key_id", value(&c["username"]));
                        put(&mut typed, "api_key", "endpoint", value(&c["url"]));
                    }
                    other => {
                        let kind = match other {
                            "credit-card" => "card".to_string(),
                            "" => "credential Keylo doesn't know".to_string(),
                            k => k.replace('-', " "),
                        };
                        skipped.push(SkippedRow { row, title: title.clone(), reason: format!("Not imported: it's a {kind}, and only logins, passkeys and notes are") });
                    }
                }
            }
            e.notes = Zeroizing::new(notes.join("\n\n"));
            if let Some((type_id, fields)) = typed {
                if fields.0.is_empty() {
                    if !has_login && e.passkeys.is_empty() && e.notes.trim().is_empty() && custom.is_empty() {
                        skipped.push(SkippedRow { row, title: title.clone(), reason: format!("Not imported: it's a {} with nothing in it", type_id.replace('_', " ")) });
                    }
                } else if !has_login && e.passkeys.is_empty() {
                    e.typed = Some((type_id.to_string(), fields));
                    crate::pm_import::push_with_custom_fields(&mut entries, e, custom);
                    continue;
                } else {
                    // A login with a card in it, say: the login comes in, the rest is named as left out.
                    e.warnings.push(format!("Left out: its {} (bring it in on its own).", type_id.replace('_', " ")));
                }
            }
            if !has_login && e.passkeys.is_empty() {
                if e.notes.trim().is_empty() && custom.iter().all(|f| f.value.trim().is_empty()) {
                    continue;
                }
                e.note_only = true;
            }
            crate::pm_import::push_with_custom_fields(&mut entries, e, custom);
        }
    }
    Ok((format, entries, skipped))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pm_import::{import_cxf, plan_cxf};
    use crate::testing;
    use crate::types::typed_draft;

    fn store() -> SecretStore {
        let dir = testing::setup();
        SecretStore::new(Some(&dir), Some(&testing::prefix()))
    }

    fn add(s: &SecretStore, type_id: &str, name: &str, category: Option<&str>, fields: &[(&str, &str)], notes: Option<&str>) {
        let t = SecretTypeCatalog::default().find(Some(type_id)).unwrap().unwrap();
        let f: BTreeMap<String, String> = fields.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        let d = typed_draft(&t, name, &f, category.map(str::to_string), notes.map(str::to_string), None, None).unwrap();
        s.save(&d, None).unwrap();
    }

    const KEY: &str = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";

    #[test]
    fn keylo_to_keylo_keeps_logins_passkeys_and_notes() {
        let from = store();
        add(&from, "login", "github", Some("Work/Cloud"), &[("username", "octo"), ("password", "pw1"), ("url", "https://github.com/login"), ("totp", KEY)], Some("main account"));
        add(&from, "note", "wifi", None, &[("note", "in the drawer")], None);
        add(&from, "api_key", "stripe", None, &[("secret", "sk_x")], None);
        let pk = Passkey::generate("example.com", b"user-1", "ada", "Ada").unwrap();
        let pk_fields: Vec<(String, String)> = pk.to_fields().into_iter().collect();
        let refs: Vec<(&str, &str)> = pk_fields.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        add(&from, passkey::TYPE_ID, "example.com", Some("Passkeys"), &refs, None);

        let out = export(&from).unwrap();
        assert_eq!((out.logins, out.passkeys, out.notes, out.left_out), (1, 1, 1, 1));
        let doc: Value = serde_json::from_str(&out.json).unwrap();
        assert_eq!(doc["version"]["major"], 1);
        assert_eq!(doc["exporterRpId"], EXPORTER_RP_ID);
        let items = doc["accounts"][0]["items"].as_array().unwrap();
        let gh = items.iter().find(|i| i["title"] == "github").unwrap();
        let types: Vec<&str> = gh["credentials"].as_array().unwrap().iter().map(|c| c["type"].as_str().unwrap()).collect();
        assert_eq!(types, ["basic-auth", "totp", "note"]);
        assert_eq!(gh["credentials"][0]["password"]["fieldType"], "concealed-string");
        assert_eq!(gh["credentials"][1]["secret"], KEY);
        assert_eq!(gh["scope"]["urls"][0], "https://github.com/login");
        let ids: Vec<&str> = items.iter().map(|i| i["id"].as_str().unwrap()).collect();
        assert_eq!(export(&from).unwrap().json.contains(ids[0]), true, "ids stay the same between exports");
        let work = doc["accounts"][0]["collections"].as_array().unwrap().iter().find(|c| c["title"] == "Work/Cloud").unwrap();
        assert_eq!(work["items"][0]["item"], gh["id"]);

        let to = store();
        let plan = plan_cxf(&out.json, Some("From Keylo"), &to).unwrap();
        assert_eq!(plan.format, "Keylo");
        assert!(to.list().unwrap().is_empty(), "a plan writes nothing");
        let r = import_cxf(&out.json, Some("From Keylo"), false, &to).unwrap();
        assert_eq!(r.imported, 3, "{:?}", r.skipped.iter().map(|x| &x.reason).collect::<Vec<_>>());
        // Inside the folder chosen for the import, with its own folders under it.
        let got = to.get("From Keylo/Work/Cloud/github").unwrap();
        assert_eq!(got.info.username.as_deref(), Some("octo"));
        assert_eq!(got.info.notes.as_deref(), Some("main account"));
        assert!(String::from_utf8_lossy(&got.value).contains("pw1"));
        let t = SecretTypeCatalog::default().find(Some("login")).unwrap().unwrap();
        let f = read_fields(&t, &got.info, &got.value, false);
        assert_eq!(crate::totp::Totp::parse(&f["totp"]).unwrap().now().code, crate::totp::Totp::parse(KEY).unwrap().now().code);
        assert_eq!(to.find("From Keylo/wifi").unwrap().unwrap().type_id.as_deref(), Some("note"));
        let pk_back = to.get("From Keylo/Passkeys/example.com passkey").unwrap();
        let pt = SecretTypeCatalog::default().find(Some(passkey::TYPE_ID)).unwrap().unwrap();
        let back = Passkey::from_fields(&read_fields(&pt, &pk_back.info, &pk_back.value, false)).unwrap();
        assert_eq!(back.public_key_cose().unwrap(), pk.public_key_cose().unwrap());
    }

    #[test]
    fn custom_fields_go_both_ways() {
        let from = store();
        let t = SecretTypeCatalog::default().find(Some("login")).unwrap().unwrap();
        let f: BTreeMap<String, String> = [("username".to_string(), "pat".to_string()), ("password".to_string(), "sample-pw".to_string())].into();
        let mut d = typed_draft(&t, "forum", &f, None, None, None, None).unwrap();
        d.value = crate::custom_fields::set(&d.value, &[crate::custom_fields::CustomField::new("Member id", "sample-1", false), crate::custom_fields::CustomField::new("PIN", "sample-2", true)]).unwrap();
        from.save(&d, None).unwrap();
        let out = export(&from).unwrap();
        let doc: Value = serde_json::from_str(&out.json).unwrap();
        let forum = &doc["accounts"][0]["items"][0];
        let custom = forum["credentials"].as_array().unwrap().iter().find(|c| c["type"] == "custom-fields").unwrap();
        assert_eq!(custom["fields"][1]["fieldType"], "concealed-string");
        let to = store();
        import_cxf(&out.json, None, false, &to).unwrap();
        let back = crate::custom_fields::read(&to.get("forum").unwrap().value);
        assert_eq!(back, crate::custom_fields::read(&from.get("forum").unwrap().value));
    }

    #[test]
    fn reads_other_apps_exports() {
        // As iOS's ASExportedCredentialData encodes it, plus kinds Keylo doesn't take.
        let pk = Passkey::generate("shop.test", b"u-2", "bo", "Bo").unwrap();
        let f = pk.to_fields();
        let json = json!({
            "version": { "major": 1, "minor": 0 },
            "exporterRpId": "apple.com", "exporterDisplayName": "Passwords", "timestamp": 1_700_000_000,
            "accounts": [{
                "id": "BA", "username": "me", "email": "me@x.test",
                "collections": [{ "id": "Cg", "title": "Shopping", "items": [{ "item": "BQ" }],
                    "subCollections": [{ "id": "Cw", "title": "Online", "items": [{ "item": "Bg" }] }] }],
                "items": [
                    { "id": "BQ", "title": "Shop", "creationAt": null, "modifiedAt": null,
                      "scope": { "urls": ["https://shop.test/login"], "androidApps": [] },
                      "credentials": [
                        { "type": "passkey", "credentialId": f["credential_id"], "rpId": "shop.test", "username": "bo",
                          "userDisplayName": "Bo", "userHandle": f["user_handle"], "key": f["private_key"] },
                        { "type": "basic-auth", "username": { "fieldType": "string", "value": "bo" },
                          "password": { "fieldType": "concealed-string", "value": "pw2" } } ] },
                    { "id": "Bg", "title": "Card", "credentials": [{ "type": "credit-card", "number": { "fieldType": "string", "value": "4111" } }] },
                    { "id": "Bw", "title": "Thoughts", "credentials": [{ "type": "note", "content": { "fieldType": "string", "value": "hello" } }] },
                    { "id": "CA", "title": "Wifi", "credentials": [{ "type": "wifi" }] }
                ]
            }]
        });
        let to = store();
        let r = import_cxf(&json.to_string(), None, false, &to).unwrap();
        assert_eq!(r.format, "Passwords");
        assert_eq!(r.imported, 4);
        assert!(to.exists("Shopping/Shop").unwrap() && to.exists("Shopping/Shop passkey").unwrap());
        assert!(to.exists("Thoughts").unwrap());
        let card = to.find("Shopping/Online/Card").unwrap().unwrap();
        assert_eq!((card.type_id.as_deref(), card.tags.clone()), (Some("credit_card"), vec!["passwords".to_string()]));
        assert!(r.skipped.iter().any(|x| x.title == "Wifi" && x.reason.contains("wireless router")), "{:?}", r.skipped);

        let newer = json!({ "version": { "major": 2, "minor": 0 }, "accounts": [] });
        assert!(plan_cxf(&newer.to_string(), None, &to).unwrap_err().to_string().contains("newer"));
        assert!(plan_cxf("not json", None, &to).is_err());
    }
}
