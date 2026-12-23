//! Exports from Proton Pass, Dashlane and Enpass, read through the password import
//! ([`crate::pm_import`]) so the preview, "already there" and choices work as for any other export.
//!
//! - **Proton Pass:** its unencrypted export (a zip holding `Proton Pass/data.json`, or that JSON
//!   file alone) keeps vaults, folders, item kinds and extra fields, so it's the one to choose. Its
//!   CSV works too: cards and identities come in from the JSON Proton writes into their note.
//! - **Dashlane:** its CSV export, a zip of `credentials.csv`, `securenotes.csv`, `payments.csv`,
//!   `ids.csv` and `personalInfo.csv`, or one of those files alone.
//! - **Enpass:** its JSON export. Enpass's CSV has no header, folders or kinds, so it isn't read.
//!
//! Logins, notes, cards, bank accounts, SSH keys and Wi-Fi networks become the matching Keylo type.
//! Kinds Keylo has no type for (an identity, a passport…) come in as secure notes with each field as
//! a custom field, so nothing is lost. Items in the trash aren't imported.

use std::collections::HashMap;
use std::io::Read;
use std::path::Path;

use serde_json::Value;
use zeroize::Zeroizing;

use crate::pm_import::{card_brand, expiry, push_with_custom_fields, CustomField, Entry, SkippedRow, TypedFields};
use crate::{bail, Error, Result};

/// What a reader found: the app's name, the items, and the rows it left out.
pub(crate) type Export = (String, Vec<Entry>, Vec<SkippedRow>);

/// The most a file inside an export may hold (an export of tens of thousands of items is well under).
const MAX_PART_BYTES: u64 = 256 * 1024 * 1024;

pub(crate) const PROTON: &str = "Proton Pass";
pub(crate) const DASHLANE: &str = "Dashlane";
pub(crate) const ENPASS: &str = "Enpass";

const PROTON_DATA: &str = "Proton Pass/data.json";
const DASHLANE_FILES: [&str; 5] = ["credentials.csv", "securenotes.csv", "payments.csv", "ids.csv", "personalInfo.csv"];

// ------------------------------------------------------------------------------------- detection

/// Which of these apps a zip export comes from.
pub(crate) fn zip_format(path: &Path) -> Option<&'static str> {
    let file = std::fs::File::open(path).ok()?;
    let zip = zip::ZipArchive::new(file).ok()?;
    let names = entry_names(&zip);
    if names.iter().any(|n| n == PROTON_DATA || n == "Proton Pass/data.pgp") {
        return Some(PROTON);
    }
    names.iter().any(|n| DASHLANE_FILES.contains(&base_name(n))).then_some(DASHLANE)
}

fn entry_names<R: Read + std::io::Seek>(zip: &zip::ZipArchive<R>) -> Vec<String> {
    zip.file_names().filter_map(|n| n.ok().map(|n| n.into_owned())).collect()
}

/// Which of these apps a JSON export comes from.
pub(crate) fn json_format(doc: &Value) -> Option<&'static str> {
    if doc["vaults"].is_object() && (doc["version"].is_string() || doc["userId"].is_string()) {
        Some(PROTON)
    } else if doc["items"].is_array() && doc["folders"].is_array() && doc.get("encrypted").is_none() {
        Some(ENPASS)
    } else {
        None
    }
}

/// Which of these apps a CSV comes from, by its header (lowercase names).
pub(crate) fn csv_format(names: &[String]) -> Option<&'static str> {
    let has = |n: &str| names.iter().any(|x| x == n);
    if has("type") && has("name") && has("note") && has("totp") && (has("createtime") || has("vault")) {
        return Some(PROTON);
    }
    dashlane_kind(names).map(|_| DASHLANE)
}

fn base_name(name: &str) -> &str {
    name.rsplit(['/', '\\']).next().unwrap_or(name)
}

// ------------------------------------------------------------------------------------- reading

/// A zip export (Proton Pass or Dashlane).
pub(crate) fn read_zip(path: &Path) -> Result<Export> {
    let file = std::fs::File::open(path).map_err(|e| Error::msg(format!("Couldn't open {}: {e}", path.display())))?;
    let mut zip = zip::ZipArchive::new(file).map_err(|_| Error::msg(format!("{} isn't an export Keylo can read.", path.display())))?;
    if zip.by_name("Proton Pass/data.pgp").is_ok() {
        bail!("This Proton Pass export is encrypted. In Proton Pass, export it again without encryption.");
    }
    if let Ok(entry) = zip.by_name(PROTON_DATA) {
        let text = read_part(entry)?;
        let doc: Value = serde_json::from_str(text.trim_start_matches('\u{feff}')).map_err(|_| unreadable(PROTON))?;
        return read_proton_json(&doc);
    }
    // Dashlane: each CSV in the zip, in a fixed order, numbered on from the last.
    let mut out: Export = (DASHLANE.into(), Vec::new(), Vec::new());
    let names = entry_names(&zip);
    let mut found = false;
    for want in DASHLANE_FILES {
        let Some(name) = names.iter().find(|n| base_name(n) == want) else { continue };
        let entry = zip.by_name(name).map_err(|_| unreadable(DASHLANE))?;
        let text = read_part(entry)?;
        let first = out.1.len() + out.2.len();
        read_dashlane_csv(&text, first, &mut out)?;
        found = true;
    }
    if !found {
        bail!("{} isn't an export Keylo can read.", path.display());
    }
    Ok(out)
}

/// A JSON export (Proton Pass or Enpass), already parsed.
pub(crate) fn read_json(doc: &Value) -> Result<Export> {
    match json_format(doc) {
        Some(PROTON) => read_proton_json(doc),
        Some(ENPASS) => read_enpass(doc),
        _ => bail!("This JSON file isn't an export Keylo can read."),
    }
}

/// A CSV export (Proton Pass, or one of Dashlane's files).
pub(crate) fn read_csv(path: &Path, format: &str) -> Result<Export> {
    let text = Zeroizing::new(std::fs::read_to_string(path).map_err(|e| Error::msg(format!("Couldn't open {}: {e}", path.display())))?);
    let mut out: Export = (format.into(), Vec::new(), Vec::new());
    if format == PROTON {
        read_proton_csv(&text, &mut out)?;
    } else {
        read_dashlane_csv(&text, 0, &mut out)?;
    }
    Ok(out)
}

fn read_part<R: Read>(entry: zip::read::ZipFile<'_, R>) -> Result<Zeroizing<String>> {
    if entry.size() > MAX_PART_BYTES {
        bail!("This export is too large to read.");
    }
    let mut text = Zeroizing::new(String::new());
    entry.take(MAX_PART_BYTES).read_to_string(&mut text).map_err(|_| Error::msg("Couldn't read the export."))?;
    Ok(text)
}

fn unreadable(app: &str) -> Error {
    Error::msg(format!("This {app} export couldn't be read."))
}

fn s(v: &Value) -> String {
    match v {
        Value::String(s) => s.trim().to_string(),
        Value::Number(n) => n.to_string(),
        _ => String::new(),
    }
}

/// "zipOrPostalCode" → "Zip or postal code"; "account_holder" → "Account holder".
fn label(key: &str) -> String {
    let mut out = String::new();
    for (i, c) in key.chars().enumerate() {
        if c == '_' {
            out.push(' ');
        } else if c.is_uppercase() && i > 0 {
            out.push(' ');
            out.extend(c.to_lowercase());
        } else if i == 0 {
            out.extend(c.to_uppercase());
        } else {
            out.push(c);
        }
    }
    out
}

fn typed(type_id: &str, pairs: &[(&str, String)]) -> Option<(String, TypedFields)> {
    let mut f = TypedFields::default();
    for (k, v) in pairs {
        if !v.trim().is_empty() {
            f.0.insert(k.to_string(), v.trim().to_string());
        }
    }
    Some((type_id.to_string(), f))
}

// ------------------------------------------------------------------------------------- Proton Pass

/// Proton's identity fields that are ID numbers: hidden.
const PROTON_HIDDEN: [&str; 3] = ["socialSecurityNumber", "passportNumber", "licenseNumber"];

fn read_proton_json(doc: &Value) -> Result<Export> {
    if doc["encrypted"].as_bool() == Some(true) {
        bail!("This Proton Pass export is encrypted. In Proton Pass, export it again without encryption.");
    }
    let Some(vaults) = doc["vaults"].as_object() else { return Err(unreadable(PROTON)) };
    let mut entries = Vec::new();
    let mut skipped = Vec::new();
    let mut row = 0;
    for vault in vaults.values() {
        let vault_name = s(&vault["name"]);
        // Folders inside a vault, by id: (parent id, name).
        let folders: HashMap<String, (String, String)> = vault["folders"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|f| (s(&f["folderId"]), (s(&f["parentFolderId"]), s(&f["name"]))))
            .collect();
        let folder_path = |id: &str| {
            let mut parts = Vec::new();
            let mut at = id.to_string();
            while let Some((parent, name)) = folders.get(&at) {
                if parts.len() > 16 {
                    break;
                }
                parts.push(name.clone());
                at = parent.clone();
            }
            parts.push(vault_name.clone());
            parts.reverse();
            parts.into_iter().filter(|p| !p.is_empty()).collect::<Vec<_>>().join("/")
        };
        for item in vault["items"].as_array().into_iter().flatten() {
            row += 1;
            let data = &item["data"];
            let title = s(&data["metadata"]["name"]);
            if item["state"].as_i64() == Some(2) {
                skipped.push(SkippedRow { row, title, reason: "Not imported: it's in Proton Pass's trash".into() });
                continue;
            }
            let mut e = Entry {
                title: title.clone(),
                notes: Zeroizing::new(data["metadata"]["note"].as_str().unwrap_or("").to_string()),
                folder: folder_path(item["folderId"].as_str().unwrap_or("")),
                folder_is_path: true,
                row,
                modified: item["modifyTime"].as_i64().and_then(|t| chrono::DateTime::from_timestamp(t, 0)),
                ..Default::default()
            };
            if item["pinned"].as_bool() == Some(true) {
                e.tags.push("pinned".into());
            }
            let content = &data["content"];
            let mut custom = Vec::new();
            match data["type"].as_str().unwrap_or("") {
                "login" => {
                    let user = s(&content["itemUsername"]);
                    let email = s(&content["itemEmail"]);
                    if user.is_empty() {
                        e.username = email;
                    } else {
                        e.username = user;
                        if !email.is_empty() {
                            custom.push(CustomField::new("Email", &email, false));
                        }
                    }
                    e.password = Zeroizing::new(content["password"].as_str().unwrap_or("").to_string());
                    e.totp = Zeroizing::new(s(&content["totpUri"]));
                    let mut urls: Vec<String> = content["urls"].as_array().into_iter().flatten().map(s).filter(|u| !u.is_empty()).collect();
                    for u in content["autofillUrls"].as_array().into_iter().flatten().map(|u| s(&u["url"])) {
                        if !u.is_empty() && !urls.contains(&u) {
                            urls.push(u);
                        }
                    }
                    let mut urls = urls.into_iter();
                    e.url = urls.next().unwrap_or_default();
                    for u in urls {
                        custom.push(CustomField::new("Other website", &u, false));
                    }
                    if content["passkeys"].as_array().is_some_and(|p| !p.is_empty()) {
                        e.warnings.push("Its passkey isn't imported: Proton Pass's export can't be used to sign in elsewhere.".into());
                    }
                }
                // An email alias: a note with its address (it has no password to fill).
                "alias" => {
                    e.note_only = true;
                    e.tags.push("alias".into());
                    custom.push(CustomField::new("Alias", &s(&item["aliasEmail"]), false));
                }
                "note" => e.note_only = true,
                "creditCard" => e.typed = proton_card(content),
                "sshKey" => {
                    e.typed = typed("ssh_key", &[("private_key", s(&content["privateKey"])), ("public_key", s(&content["publicKey"]))]);
                }
                "wifi" => {
                    e.typed = typed("wireless_router", &[("network_name", s(&content["ssid"])), ("password", s(&content["password"]))]);
                }
                "identity" => {
                    e.typed = proton_identity(content, &mut custom);
                    for key in ["extraPersonalDetails", "extraAddressDetails", "extraContactDetails", "extraWorkDetails"] {
                        custom.extend(proton_extra(&content[key], &mut e));
                    }
                }
                "custom" => e.note_only = true,
                other => {
                    let kind = if other.is_empty() { "an item with no kind".to_string() } else { format!("a kind of item Keylo doesn't know ({other})") };
                    skipped.push(SkippedRow { row, title, reason: format!("Not imported: it's {kind}") });
                    continue;
                }
            }
            for section in content["sections"].as_array().into_iter().chain(content["extraSections"].as_array()).flatten() {
                custom.extend(proton_extra(&section["sectionFields"], &mut e));
            }
            custom.extend(proton_extra(&data["extraFields"], &mut e));
            if item["files"].as_array().is_some_and(|f| !f.is_empty()) {
                e.warnings.push("Its attached files aren't imported. Add them to Keylo yourself.".into());
            }
            if e.note_only && e.notes.trim().is_empty() && custom.is_empty() {
                e.notes = Zeroizing::new(title);
            }
            push_with_custom_fields(&mut entries, e, custom);
        }
    }
    Ok((PROTON.into(), entries, skipped))
}

/// Proton's extra fields: text and hidden ones as custom fields, a one-time code as the login's own
/// code (or a hidden field when it has one).
fn proton_extra(fields: &Value, e: &mut Entry) -> Vec<CustomField> {
    let mut out = Vec::new();
    for f in fields.as_array().into_iter().flatten() {
        let name = s(&f["fieldName"]);
        let data = &f["data"];
        match f["type"].as_str().unwrap_or("text") {
            "totp" => {
                let uri = s(&data["totpUri"]);
                if uri.is_empty() {
                    continue;
                }
                if e.totp.trim().is_empty() && !e.note_only && e.typed.is_none() {
                    e.totp = Zeroizing::new(uri);
                } else {
                    out.push(CustomField::new(if name.is_empty() { "One-time code" } else { &name }, &uri, true));
                }
            }
            "timestamp" => {
                let when = data["timestamp"].as_i64().and_then(|t| chrono::DateTime::from_timestamp(t, 0)).map(|d| d.format("%Y-%m-%d").to_string());
                if let Some(when) = when {
                    out.push(CustomField::new(&name, &when, false));
                }
            }
            kind => out.push(CustomField::new(&name, data["content"].as_str().unwrap_or(""), kind == "hidden")),
        }
    }
    out
}

/// An identity: names and the address go in the Identity type's fields, the rest (ID numbers
/// hidden) in custom fields.
fn proton_identity(c: &Value, custom: &mut Vec<CustomField>) -> Option<(String, TypedFields)> {
    const PLACED: [&str; 9] = ["firstName", "middleName", "lastName", "streetAddress", "city", "stateOrProvince", "zipOrPostalCode", "countryOrRegion", "note"];
    let address = ["streetAddress", "city", "stateOrProvince", "zipOrPostalCode", "countryOrRegion"].map(|k| s(&c[k])).into_iter().filter(|p| !p.is_empty()).collect::<Vec<_>>().join(", ");
    let (mut first, last) = (s(&c["firstName"]), s(&c["lastName"]));
    if first.is_empty() && last.is_empty() {
        first = s(&c["fullName"]);
    }
    for (k, v) in c.as_object().into_iter().flatten() {
        let v = s(v);
        if !v.is_empty() && !PLACED.contains(&k.as_str()) && !(k == "fullName" && first == v) {
            custom.push(CustomField::new(&label(k), &v, PROTON_HIDDEN.contains(&k.as_str())));
        }
    }
    typed("identity", &[("first_name", first), ("middle_name", s(&c["middleName"])), ("last_name", last), ("address", address)])
}

fn proton_card(c: &Value) -> Option<(String, TypedFields)> {
    // "YYYY-MM".
    let exp = s(&c["expirationDate"]);
    let exp = match exp.split_once('-') {
        Some((y, m)) if !y.is_empty() && !m.is_empty() => expiry(m, y),
        _ => exp,
    };
    typed(
        "credit_card",
        &[
            ("number", s(&c["number"])),
            ("cardholder", s(&c["cardholderName"])),
            ("expiry", exp),
            ("cvv", s(&c["verificationNumber"])),
            ("pin", s(&c["pin"])),
        ],
    )
}

/// Proton's CSV: type,name,url,[autofillUrls,]email,username,password,note,totp,createTime,modifyTime,vault.
fn read_proton_csv(text: &str, out: &mut Export) -> Result<()> {
    let mut reader = csv::ReaderBuilder::new().flexible(true).from_reader(text.trim_start_matches('\u{feff}').as_bytes());
    let headers: Vec<String> = reader.headers().map_err(|_| unreadable(PROTON))?.iter().map(|h| h.trim().to_lowercase()).collect();
    let col = |n: &str| headers.iter().position(|h| h == n);
    let [ty, name, url, email, user, pass, note, totp, modified, vault] =
        ["type", "name", "url", "email", "username", "password", "note", "totp", "modifytime", "vault"].map(col);
    for (i, record) in reader.records().enumerate() {
        let row = i + 1;
        let Ok(r) = record else {
            out.2.push(SkippedRow { row, title: String::new(), reason: "Unreadable row".into() });
            continue;
        };
        let get = |c: Option<usize>| c.and_then(|c| r.get(c)).unwrap_or("").to_string();
        let title = get(name).trim().to_string();
        let mut e = Entry {
            title: title.clone(),
            folder: get(vault).trim().to_string(),
            folder_is_path: true,
            row,
            modified: get(modified).trim().parse::<i64>().ok().and_then(|t| chrono::DateTime::from_timestamp(t, 0)),
            ..Default::default()
        };
        let mut custom = Vec::new();
        let note_text = get(note);
        match get(ty).trim() {
            "login" | "" => {
                let (u, m) = (get(user).trim().to_string(), get(email).trim().to_string());
                if u.is_empty() {
                    e.username = m;
                } else {
                    e.username = u;
                    if !m.is_empty() {
                        custom.push(CustomField::new("Email", &m, false));
                    }
                }
                e.password = Zeroizing::new(get(pass));
                e.totp = Zeroizing::new(get(totp).trim().to_string());
                let urls = get(url);
                let mut urls = urls.split(", ").map(str::trim).filter(|u| !u.is_empty());
                e.url = urls.next().unwrap_or("").to_string();
                for u in urls {
                    custom.push(CustomField::new("Other website", u, false));
                }
                e.notes = Zeroizing::new(note_text);
            }
            "alias" => {
                e.note_only = true;
                e.tags.push("alias".into());
                custom.push(CustomField::new("Alias", get(email).trim(), false));
                e.notes = Zeroizing::new(note_text);
            }
            "creditCard" | "identity" => {
                // Proton writes the whole item into the note, as JSON.
                let doc: Value = serde_json::from_str(&note_text).unwrap_or(Value::Null);
                e.typed = if get(ty).trim() == "creditCard" { proton_card(&doc) } else { proton_identity(&doc, &mut custom) };
                // Not JSON after all: keep the note as it is.
                e.notes = Zeroizing::new(if doc.is_object() { doc["note"].as_str().unwrap_or("").to_string() } else { note_text });
            }
            _ => {
                e.note_only = true;
                e.password = Zeroizing::new(String::new());
                e.notes = Zeroizing::new(note_text);
                let p = get(pass);
                if !p.is_empty() {
                    custom.push(CustomField::new("Password", &p, true));
                }
            }
        }
        if e.note_only && e.notes.trim().is_empty() && custom.iter().all(|c| c.value.trim().is_empty()) {
            e.notes = Zeroizing::new(title);
        }
        push_with_custom_fields(&mut out.1, e, custom);
    }
    Ok(())
}

// ------------------------------------------------------------------------------------- Dashlane

#[derive(Clone, Copy, PartialEq)]
enum DashKind {
    Credentials,
    Notes,
    Payments,
    Ids,
    Personal,
}

/// Which Dashlane file a header is, by its first columns (as Dashlane writes them).
fn dashlane_kind(names: &[String]) -> Option<DashKind> {
    let first = |n: &[&str]| names.len() >= n.len() && names.iter().zip(n).all(|(a, b)| a == b);
    if first(&["username", "username2", "username3", "title", "password"]) {
        Some(DashKind::Credentials)
    } else if first(&["type", "account_name", "account_holder"]) {
        Some(DashKind::Payments)
    } else if first(&["type", "number", "name"]) {
        Some(DashKind::Ids)
    } else if first(&["type", "title", "first_name"]) {
        Some(DashKind::Personal)
    } else if names.len() == 2 && first(&["title", "note"]) {
        Some(DashKind::Notes)
    } else {
        None
    }
}

/// One of Dashlane's CSV files; rows are numbered on from `first`.
fn read_dashlane_csv(text: &str, first: usize, out: &mut Export) -> Result<()> {
    let mut reader = csv::ReaderBuilder::new().flexible(true).from_reader(text.trim_start_matches('\u{feff}').as_bytes());
    let headers: Vec<String> = reader.headers().map_err(|_| unreadable(DASHLANE))?.iter().map(|h| h.trim().to_lowercase()).collect();
    let Some(kind) = dashlane_kind(&headers) else { return Ok(()) };
    for (i, record) in reader.records().enumerate() {
        let row = first + i + 1;
        let Ok(r) = record else {
            out.2.push(SkippedRow { row, title: String::new(), reason: "Unreadable row".into() });
            continue;
        };
        let fields: HashMap<&str, String> = headers.iter().map(String::as_str).zip(r.iter().map(str::to_string)).collect();
        let get = |n: &str| fields.get(n).map(|v| v.trim().to_string()).unwrap_or_default();
        let mut custom = Vec::new();
        let mut e = Entry { row, ..Default::default() };
        match kind {
            DashKind::Credentials => {
                e.title = get("title");
                e.username = get("username");
                e.password = Zeroizing::new(fields.get("password").cloned().unwrap_or_default());
                e.url = get("url");
                e.notes = Zeroizing::new(fields.get("note").cloned().unwrap_or_default());
                e.folder = get("category");
                let code = if get("otpurl").is_empty() { get("otpsecret") } else { get("otpurl") };
                if !code.is_empty() {
                    e.totp = Zeroizing::new(if code.to_ascii_lowercase().starts_with("otpauth://") {
                        code
                    } else {
                        format!("otpauth://totp/Keylo?secret={}", code.replace([' ', '-'], ""))
                    });
                }
                for (n, l) in [("username2", "Second username"), ("username3", "Third username")] {
                    custom.push(CustomField::new(l, &get(n), false));
                }
            }
            DashKind::Notes => {
                e.title = get("title");
                e.notes = Zeroizing::new(fields.get("note").cloned().unwrap_or_default());
                e.note_only = true;
            }
            DashKind::Payments => {
                e.title = [get("name"), get("account_name")].into_iter().find(|t| !t.is_empty()).unwrap_or_default();
                e.notes = Zeroizing::new(get("note"));
                match get("type").as_str() {
                    "credit_card" | "payment_card" => {
                        e.typed = typed(
                            "credit_card",
                            &[
                                ("number", get("cc_number")),
                                ("cardholder", get("account_holder")),
                                ("expiry", if get("expiration_month").is_empty() { String::new() } else { expiry(&get("expiration_month"), &get("expiration_year")) }),
                                ("cvv", get("code")),
                                ("brand", card_brand(&get("issuing_bank")).to_string()),
                            ],
                        );
                        if card_brand(&get("issuing_bank")).is_empty() {
                            custom.push(CustomField::new("Issuing bank", &get("issuing_bank"), false));
                        }
                    }
                    "bank" => {
                        e.typed = typed(
                            "bank_account",
                            &[
                                ("account_number", get("account_number")),
                                ("account_holder", get("account_holder")),
                                ("bank", get("issuing_bank")),
                                ("routing_number", get("routing_number")),
                            ],
                        );
                    }
                    other => {
                        out.2.push(SkippedRow { row, title: e.title, reason: format!("Not imported: it's a payment of a kind Keylo doesn't know ({other})") });
                        continue;
                    }
                }
                custom.push(CustomField::new("Country", &get("country"), false));
            }
            DashKind::Ids | DashKind::Personal => {
                // An ID document, or one piece of personal information: a note with its fields.
                e.note_only = true;
                let what = get("type");
                e.title = if kind == DashKind::Ids {
                    [get("name"), what.clone()].into_iter().find(|t| !t.is_empty()).unwrap_or_default()
                } else {
                    [get("item_name"), get("title"), what.clone()].into_iter().find(|t| !t.is_empty()).unwrap_or_default()
                };
                for (n, v) in headers.iter().zip(r.iter()) {
                    if n != "type" && !v.trim().is_empty() {
                        custom.push(CustomField::new(&label(n), v.trim(), kind == DashKind::Ids && n == "number"));
                    }
                }
                if !what.is_empty() {
                    e.tags.push(what);
                }
            }
        }
        if e.title.is_empty() {
            e.title = e.url.clone();
        }
        if e.note_only && e.notes.trim().is_empty() && custom.iter().all(|c| c.value.trim().is_empty()) {
            e.notes = Zeroizing::new(e.title.clone());
        }
        push_with_custom_fields(&mut out.1, e, custom);
    }
    Ok(())
}

// ------------------------------------------------------------------------------------- Enpass

/// Enpass fields still to place: (type, label, value, sensitive).
type EnpassField = (String, String, Zeroizing<String>, bool);

/// The first field of one of `types`, taken out of `fields` (empty: none).
fn take(fields: &mut Vec<EnpassField>, types: &[&str]) -> String {
    match fields.iter().position(|f| types.contains(&f.0.as_str())) {
        Some(i) => fields.remove(i).2.trim().to_string(),
        None => String::new(),
    }
}

fn read_enpass(doc: &Value) -> Result<Export> {
    // Folders by uuid: (parent uuid, title).
    let folders: HashMap<String, (String, String)> =
        doc["folders"].as_array().into_iter().flatten().map(|f| (s(&f["uuid"]), (s(&f["parent_uuid"]), s(&f["title"])))).collect();
    let path_of = |id: &str| {
        let mut parts = Vec::new();
        let mut at = id.to_string();
        while let Some((parent, title)) = folders.get(&at) {
            if parts.len() > 16 {
                break;
            }
            parts.push(title.clone());
            at = parent.clone();
        }
        parts.reverse();
        parts.into_iter().filter(|p| !p.is_empty()).collect::<Vec<_>>().join("/")
    };
    let mut entries = Vec::new();
    let mut skipped = Vec::new();
    for (i, item) in doc["items"].as_array().into_iter().flatten().enumerate() {
        let row = i + 1;
        let title = s(&item["title"]);
        if item["trashed"].as_i64().unwrap_or(0) != 0 {
            skipped.push(SkippedRow { row, title, reason: "Not imported: it's in Enpass's trash".into() });
            continue;
        }
        let item_folders: Vec<String> = item["folders"].as_array().into_iter().flatten().map(|f| path_of(&s(f))).filter(|p| !p.is_empty()).collect();
        let mut e = Entry {
            title: title.clone(),
            notes: Zeroizing::new(item["note"].as_str().unwrap_or("").to_string()),
            folder: item_folders.first().cloned().unwrap_or_default(),
            folder_is_path: true,
            row,
            tags: item_folders.iter().skip(1).cloned().collect(),
            modified: item["updated_at"].as_i64().and_then(|t| chrono::DateTime::from_timestamp(t, 0)),
            ..Default::default()
        };
        if item["archived"].as_i64().unwrap_or(0) != 0 {
            e.tags.push("archived".into());
        }
        if item["attachments"].as_array().is_some_and(|a| !a.is_empty()) {
            e.warnings.push("Its attached files aren't imported. Add them to Keylo yourself.".into());
        }
        // Fields still to place: (type, label, value, sensitive).
        let mut fields: Vec<EnpassField> = item["fields"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|f| f["deleted"].as_i64().unwrap_or(0) == 0 && f["type"].as_str() != Some("section"))
            .map(|f| (s(&f["type"]), s(&f["label"]), Zeroizing::new(f["value"].as_str().map(str::to_string).unwrap_or_else(|| s(&f["value"]))), f["sensitive"].as_i64().unwrap_or(0) != 0))
            .filter(|f| !f.2.trim().is_empty())
            .collect();
        let has_password = fields.iter().any(|f| f.0 == "password");
        let template = s(&item["template_type"]);
        let category = template.split('.').next().unwrap_or("").to_string();
        match (category.as_str(), template.as_str()) {
            ("creditcard", _) => {
                let brand = take(&mut fields, &["ccType"]);
                e.typed = typed(
                    "credit_card",
                    &[
                        ("number", take(&mut fields, &["ccNumber"])),
                        ("cardholder", take(&mut fields, &["ccName"])),
                        ("expiry", take(&mut fields, &["ccExpiry"])),
                        ("cvv", take(&mut fields, &["ccCvc"])),
                        ("pin", take(&mut fields, &["ccPin"])),
                        ("brand", card_brand(&brand).to_string()),
                    ],
                );
                if !brand.is_empty() && card_brand(&brand).is_empty() {
                    fields.push(("text".into(), "Card type".into(), Zeroizing::new(brand), false));
                }
            }
            (_, "finance.bankaccount") => {
                e.typed = typed("bank_account", &[("account_number", take(&mut fields, &["numeric"])), ("bank", take(&mut fields, &["ccBankname"]))]);
            }
            ("note", _) => e.note_only = true,
            (c, _) if c == "login" || c == "password" || (c != "identity" && has_password) => {
                e.username = take(&mut fields, &["username"]);
                if e.username.is_empty() {
                    e.username = take(&mut fields, &["email"]);
                }
                e.password = Zeroizing::new(take(&mut fields, &["password"]));
                e.url = take(&mut fields, &["url"]);
                let code = take(&mut fields, &["totp"]);
                if !code.is_empty() {
                    e.totp = Zeroizing::new(if code.to_ascii_lowercase().starts_with("otpauth://") {
                        code
                    } else {
                        format!("otpauth://totp/Keylo?secret={}", code.replace([' ', '-'], ""))
                    });
                }
            }
            _ => e.note_only = true,
        }
        let custom = fields
            .iter()
            .map(|(ty, label, value, sensitive)| {
                let name = if label.is_empty() { ty.as_str() } else { label.as_str() };
                CustomField::new(name, value, *sensitive || matches!(ty.as_str(), "password" | "pin" | "totp" | "ccPin" | "ccCvc" | "ccTxnpassword"))
            })
            .collect::<Vec<_>>();
        if e.note_only && e.notes.trim().is_empty() && custom.is_empty() {
            e.notes = Zeroizing::new(title);
        }
        push_with_custom_fields(&mut entries, e, custom);
    }
    Ok((ENPASS.into(), entries, skipped))
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::path::PathBuf;

    use crate::pm_import::{detect, import, plan, ImportedLogin, PasswordImport};
    use crate::store::SecretStore;
    use crate::testing;

    fn store() -> SecretStore {
        let dir = testing::setup();
        SecretStore::new(Some(&dir), Some(&testing::prefix()))
    }

    fn file(ext: &str, content: &[u8]) -> PathBuf {
        let p = std::env::temp_dir().join(format!("keylo-pmf-{}.{ext}", uuid::Uuid::new_v4().simple()));
        std::fs::write(&p, content).unwrap();
        p
    }

    fn zip_file(parts: &[(&str, &str)]) -> PathBuf {
        let mut buf = std::io::Cursor::new(Vec::new());
        {
            let mut z = zip::ZipWriter::new(&mut buf);
            let opts = zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
            for (name, text) in parts {
                z.start_file(*name, opts).unwrap();
                z.write_all(text.as_bytes()).unwrap();
            }
            z.finish().unwrap();
        }
        file("zip", &buf.into_inner())
    }

    fn item<'a>(p: &'a PasswordImport, name: &str) -> &'a ImportedLogin {
        p.items.iter().find(|i| i.name == name).unwrap_or_else(|| panic!("no {name} in {:?}", p.items.iter().map(|i| &i.name).collect::<Vec<_>>()))
    }

    fn custom(s: &SecretStore, name: &str) -> Vec<(String, String, bool)> {
        let secret = s.get(name).unwrap();
        crate::custom_fields::read(&secret.value).into_iter().map(|f| (f.name.clone(), f.value.clone(), f.hidden)).collect()
    }

    fn proton_json() -> String {
        serde_json::json!({
            "version": "1.30.0", "userId": "u1", "encrypted": false,
            "vaults": { "s1": { "name": "Personal",
                "folders": [{ "folderId": "f1", "parentFolderId": null, "name": "Work" }],
                "items": [
                    { "itemId": "1", "folderId": "f1", "state": 1, "modifyTime": 1706621831, "pinned": true,
                      "data": { "type": "login", "metadata": { "name": "GitHub", "note": "my note" },
                        "extraFields": [{ "fieldName": "Recovery", "type": "hidden", "data": { "content": "sample-rec" } },
                                        { "fieldName": "Member", "type": "text", "data": { "content": "sample-m1" } }],
                        "content": { "itemEmail": "pat@example.com", "itemUsername": "octocat", "password": "sample-pw",
                                     "urls": ["https://github.com/login", "https://gist.github.com/"],
                                     "totpUri": "otpauth://totp/GitHub?secret=JBSWY3DPEHPK3PXP", "passkeys": [] } } },
                    { "itemId": "2", "state": 1, "data": { "type": "note", "metadata": { "name": "Locker", "note": "12-34-56" }, "extraFields": [], "content": {} } },
                    { "itemId": "3", "state": 1, "data": { "type": "creditCard", "metadata": { "name": "Visa", "note": "" }, "extraFields": [],
                        "content": { "cardholderName": "Pat Sample", "cardType": 0, "number": "4111111111111111", "verificationNumber": "123",
                                     "expirationDate": "2030-01", "pin": "1234" } } },
                    { "itemId": "4", "state": 1, "data": { "type": "identity", "metadata": { "name": "Me", "note": "" }, "extraFields": [],
                        "content": { "fullName": "Pat Sample", "firstName": "Pat", "lastName": "Sample", "city": "Springfield",
                                     "streetAddress": "1 Main St", "socialSecurityNumber": "000-00-0000", "extraPersonalDetails": [] } } },
                    { "itemId": "5", "state": 1, "aliasEmail": "shop.123@passmail.net",
                      "data": { "type": "alias", "metadata": { "name": "Shop alias", "note": "" }, "extraFields": [] } },
                    { "itemId": "6", "state": 2, "data": { "type": "login", "metadata": { "name": "Old", "note": "" }, "extraFields": [], "content": {} } },
                    { "itemId": "7", "state": 1, "data": { "type": "wifi", "metadata": { "name": "Home Wi-Fi", "note": "" }, "extraFields": [],
                        "content": { "ssid": "HomeNet", "password": "sample-wifi", "security": 2, "sections": [] } } }
                ] } }
        })
        .to_string()
    }

    #[test]
    fn proton_pass_zip_keeps_folders_kinds_and_fields() {
        let s = store();
        let f = zip_file(&[("Proton Pass/data.json", &proton_json())]);
        assert_eq!(detect(&f).as_deref(), Some("Proton Pass"));
        let p = plan(&f, None, &s).unwrap();
        assert_eq!(p.format, "Proton Pass");
        assert_eq!(p.skipped.len(), 1, "the trashed item");
        assert_eq!(item(&p, "Visa").type_id, "credit_card");
        assert_eq!(item(&p, "Me").type_id, "identity");
        assert_eq!(item(&p, "Home Wi-Fi").type_id, "wireless_router");
        assert_eq!(item(&p, "Locker").type_id, "note");
        assert_eq!(item(&p, "Shop alias").type_id, "note");
        let gh = item(&p, "GitHub");
        assert_eq!(gh.username.as_deref(), Some("octocat"));
        assert!(gh.has_one_time_code);
        assert_eq!(gh.category.as_deref(), Some("Personal/Work"));
        assert!(gh.tags.iter().any(|t| t == "pinned") && gh.tags.iter().any(|t| t == "proton-pass"), "{:?}", gh.tags);

        let r = import(&f, None, false, &s).unwrap();
        assert_eq!(r.imported, 6);
        let fields = custom(&s, "Personal/Work/GitHub");
        assert!(fields.contains(&("Email".into(), "pat@example.com".into(), false)), "{fields:?}");
        assert!(fields.contains(&("Other website".into(), "https://gist.github.com/".into(), false)));
        assert!(fields.contains(&("Recovery".into(), "sample-rec".into(), true)));
        let visa = s.get("Personal/Visa").unwrap();
        assert_eq!(visa.info.fields.get("expiry").map(String::as_str), Some("01/30"));
        let me = s.get("Personal/Me").unwrap();
        assert_eq!(me.info.fields.get("first_name").map(String::as_str), Some("Pat"));
        assert!(custom(&s, "Personal/Me").contains(&("Social security number".into(), "000-00-0000".into(), true)));
        assert!(custom(&s, "Personal/Shop alias").contains(&("Alias".into(), "shop.123@passmail.net".into(), false)));
    }

    #[test]
    fn proton_pass_json_alone_and_encrypted_zip() {
        let s = store();
        let f = file("json", proton_json().as_bytes());
        assert_eq!(detect(&f).as_deref(), Some("Proton Pass"));
        assert_eq!(plan(&f, None, &s).unwrap().items.len(), 6);
        let f = zip_file(&[("Proton Pass/data.pgp", "-----BEGIN PGP MESSAGE-----")]);
        assert!(plan(&f, None, &s).unwrap_err().to_string().contains("encrypted"));
    }

    #[test]
    fn proton_pass_csv() {
        let s = store();
        let card = serde_json::json!({ "cardholderName": "Pat Sample", "number": "4111111111111111", "expirationDate": "2031-12", "note": "card note" }).to_string();
        let csv = format!(
            "type,name,url,email,username,password,note,totp,createTime,modifyTime,vault\n\
             login,GitHub,\"https://github.com/, https://gist.github.com/\",pat@example.com,,sample-pw,,,1706621831,1706621831,Personal\n\
             note,Locker,,,,,12-34-56,,1706621831,1706621831,Personal\n\
             creditCard,Visa,,,,,\"{}\",,1706621831,1706621831,Work\n",
            card.replace('"', "\"\"")
        );
        let f = file("csv", csv.as_bytes());
        assert_eq!(detect(&f).as_deref(), Some("Proton Pass"));
        let p = plan(&f, None, &s).unwrap();
        assert_eq!(item(&p, "GitHub").username.as_deref(), Some("pat@example.com"), "the email, when there's no username");
        assert_eq!(item(&p, "GitHub").url.as_deref(), Some("https://github.com/"));
        assert_eq!(item(&p, "Locker").type_id, "note");
        assert_eq!(item(&p, "Visa").type_id, "credit_card");
        import(&f, None, false, &s).unwrap();
        let visa = s.get("Work/Visa").unwrap();
        assert_eq!(visa.info.fields.get("expiry").map(String::as_str), Some("12/31"));
        assert_eq!(s.find("Work/Visa").unwrap().unwrap().notes.as_deref(), Some("card note"));
    }

    #[test]
    fn dashlane_zip_and_single_files() {
        let s = store();
        let f = zip_file(&[
            ("credentials.csv", "username,username2,username3,title,password,note,url,category,otpUrl\npat,pat2,,GitHub,sample-pw,,https://github.com,Work,otpauth://totp/GitHub?secret=JBSWY3DPEHPK3PXP\n"),
            ("securenotes.csv", "title,note\nLocker,12-34-56\n"),
            ("payments.csv", "type,account_name,account_holder,cc_number,code,expiration_month,expiration_year,routing_number,account_number,country,issuing_bank,note,name\n\
                payment_card,,Pat Sample,4111111111111111,123,1,2030,,,US,Visa,,My Visa\n\
                bank,Checking,Pat Sample,,,,,021000021,12345678,US,Big Bank,,\n"),
            ("ids.csv", "type,number,name,issue_date,expiration_date,place_of_issue,state\npassport,X1234567,Pat Sample,2020-01-01,2030-01-01,US,\n"),
        ]);
        assert_eq!(detect(&f).as_deref(), Some("Dashlane"));
        let p = plan(&f, None, &s).unwrap();
        assert!(p.skipped.is_empty());
        let gh = item(&p, "GitHub");
        assert_eq!((gh.username.as_deref(), gh.has_one_time_code, gh.category.as_deref()), (Some("pat"), true, Some("Work")));
        assert_eq!(item(&p, "Locker").type_id, "note");
        assert_eq!(item(&p, "My Visa").type_id, "credit_card");
        assert_eq!(item(&p, "Checking").type_id, "bank_account");
        assert_eq!(item(&p, "Pat Sample").type_id, "note");
        import(&f, None, false, &s).unwrap();
        assert!(custom(&s, "Work/GitHub").contains(&("Second username".into(), "pat2".into(), false)));
        assert_eq!(s.get("My Visa").unwrap().info.fields.get("expiry").map(String::as_str), Some("01/30"));
        assert!(custom(&s, "Pat Sample").contains(&("Number".into(), "X1234567".into(), true)));

        // One file on its own, with the older otpSecret column.
        let f = file("csv", b"username,username2,username3,title,password,note,url,category,otpSecret\nme,,,Forum,sample-pw2,,https://forum.example,,JBSWY3DPEHPK3PXP\n");
        assert_eq!(detect(&f).as_deref(), Some("Dashlane"));
        assert!(item(&plan(&f, None, &s).unwrap(), "Forum").has_one_time_code);
    }

    #[test]
    fn enpass_json() {
        let s = store();
        let json = serde_json::json!({
            "folders": [{ "uuid": "p", "parent_uuid": "", "title": "Work" }, { "uuid": "c", "parent_uuid": "p", "title": "Cloud" }],
            "items": [
                { "title": "AWS", "category": "login", "template_type": "login.default", "folders": ["c"], "note": "n1", "trashed": 0, "archived": 0,
                  "fields": [
                    { "type": "username", "label": "Username", "value": "admin", "sensitive": 0, "deleted": 0 },
                    { "type": "email", "label": "E-mail", "value": "pat@example.com", "sensitive": 0, "deleted": 0 },
                    { "type": "password", "label": "Password", "value": "sample-pw", "sensitive": 1, "deleted": 0 },
                    { "type": "url", "label": "Website", "value": "https://aws.amazon.com", "sensitive": 0, "deleted": 0 },
                    { "type": "totp", "label": "One-time code", "value": "JBSWY3DPEHPK3PXP", "sensitive": 1, "deleted": 0 },
                    { "type": "section", "label": "ADDITIONAL DETAILS", "value": "", "sensitive": 0, "deleted": 0 },
                    { "type": "text", "label": "Security question", "value": "sample-answer", "sensitive": 1, "deleted": 0 },
                    { "type": "text", "label": "Gone", "value": "sample-old", "sensitive": 0, "deleted": 1 }] },
                { "title": "Visa", "category": "creditcard", "template_type": "creditcard.default", "trashed": 0,
                  "fields": [
                    { "type": "ccName", "label": "Cardholder", "value": "Pat Sample", "sensitive": 0, "deleted": 0 },
                    { "type": "ccNumber", "label": "Number", "value": "4111111111111111", "sensitive": 0, "deleted": 0 },
                    { "type": "ccCvc", "label": "CVC", "value": "123", "sensitive": 1, "deleted": 0 },
                    { "type": "ccExpiry", "label": "Expiry date", "value": "01/30", "sensitive": 0, "deleted": 0 },
                    { "type": "ccType", "label": "Type", "value": "Visa", "sensitive": 0, "deleted": 0 }] },
                { "title": "Locker", "category": "note", "template_type": "note.default", "note": "12-34-56", "trashed": 0, "fields": [] },
                { "title": "Passport", "category": "travel", "template_type": "travel.passport", "trashed": 0,
                  "fields": [{ "type": "text", "label": "Passport number", "value": "X1234567", "sensitive": 1, "deleted": 0 }] },
                { "title": "Old", "category": "login", "template_type": "login.default", "trashed": 1, "fields": [] }
            ]
        });
        let f = file("json", json.to_string().as_bytes());
        assert_eq!(detect(&f).as_deref(), Some("Enpass"));
        let p = plan(&f, None, &s).unwrap();
        assert_eq!(p.skipped.len(), 1);
        let aws = item(&p, "AWS");
        assert_eq!((aws.username.as_deref(), aws.has_one_time_code, aws.category.as_deref()), (Some("admin"), true, Some("Work/Cloud")));
        assert_eq!(item(&p, "Visa").type_id, "credit_card");
        assert_eq!(item(&p, "Locker").type_id, "note");
        assert_eq!(item(&p, "Passport").type_id, "note");
        import(&f, None, false, &s).unwrap();
        let fields = custom(&s, "Work/Cloud/AWS");
        assert!(fields.contains(&("E-mail".into(), "pat@example.com".into(), false)), "{fields:?}");
        assert!(fields.contains(&("Security question".into(), "sample-answer".into(), true)));
        assert!(!fields.iter().any(|f| f.0 == "Gone" || f.0 == "ADDITIONAL DETAILS"));
        let visa = s.get("Visa").unwrap();
        assert_eq!(visa.info.fields.get("brand").map(String::as_str), Some("Visa"));
        assert!(custom(&s, "Passport").contains(&("Passport number".into(), "X1234567".into(), true)));
    }
}
