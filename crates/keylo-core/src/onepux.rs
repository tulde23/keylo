//! 1Password's own export, 1PUX: a zip with the whole account in `export.data` (JSON). Unlike
//! 1Password's CSV it keeps vaults and each item's kind, so the import keeps them too: each vault
//! becomes a folder, each item becomes the Keylo type that matches its category (a login, a card, a
//! bank account, a server…), and its tags are kept. Categories Keylo has no type for (a passport,
//! a membership…) come in as secure notes with every field written out, so nothing is lost.
//!
//! Read through the password import (`pm_import`), so the preview, "already there" and choices work
//! as for a CSV. Attached files aren't read (a Document item is listed as not imported).

use std::io::Read;
use std::path::Path;

use serde_json::Value;
use zeroize::Zeroizing;

use crate::pm_import::{card_brand, expiry, Entry, SkippedRow, TypedFields};
use crate::{bail, Error, Result};

/// The most `export.data` Keylo reads (an export of tens of thousands of items is well under this).
const MAX_DATA_BYTES: u64 = 256 * 1024 * 1024;

/// A zip file (by its first bytes): a 1PUX export, if it holds `export.data`.
pub(crate) fn is_zip(path: &Path) -> bool {
    let mut start = [0u8; 4];
    std::fs::File::open(path).and_then(|mut f| f.read_exact(&mut start)).is_ok() && start == *b"PK\x03\x04"
}

/// Whether a zip is a 1PUX export.
pub(crate) fn detect(path: &Path) -> bool {
    let Ok(file) = std::fs::File::open(path) else { return false };
    zip::ZipArchive::new(file).is_ok_and(|mut z| z.by_name("export.data").is_ok())
}

fn export_data(path: &Path) -> Result<Zeroizing<String>> {
    let not_1pux = || Error::msg(format!("{} isn't an export Keylo can read. In 1Password, export as 1PUX or CSV.", path.display()));
    let file = std::fs::File::open(path).map_err(|e| Error::msg(format!("Couldn't open {}: {e}", path.display())))?;
    let mut zip = zip::ZipArchive::new(file).map_err(|_| not_1pux())?;
    let entry = zip.by_name("export.data").map_err(|_| not_1pux())?;
    if entry.size() > MAX_DATA_BYTES {
        bail!("This 1Password export is too large to read.");
    }
    let mut text = Zeroizing::new(String::new());
    entry.take(MAX_DATA_BYTES).read_to_string(&mut text).map_err(|_| not_1pux())?;
    Ok(text)
}

/// 1Password's category ids.
mod category {
    pub const LOGIN: &str = "001";
    pub const CREDIT_CARD: &str = "002";
    pub const SECURE_NOTE: &str = "003";
    pub const PASSWORD: &str = "005";
    pub const DOCUMENT: &str = "006";
    pub const SOFTWARE_LICENSE: &str = "100";
    pub const BANK_ACCOUNT: &str = "101";
    pub const DATABASE: &str = "102";
    pub const WIRELESS_ROUTER: &str = "109";
    pub const SERVER: &str = "110";
    pub const EMAIL_ACCOUNT: &str = "111";
    pub const API_CREDENTIAL: &str = "112";
    pub const SSH_KEY: &str = "114";
    pub const CRYPTO_WALLET: &str = "115";
}

/// Keylo's type for a 1Password category, and where each of its fields comes from: 1Password field
/// ids or titles, folded (lowercase, letters and digits only), first found wins.
type FieldMap = &'static [(&'static str, &'static [&'static str])];

fn mapping(category: &str) -> Option<(&'static str, FieldMap)> {
    use category::*;
    Some(match category {
        PASSWORD => ("password", &[("password", &["password"]), ("url", &["url", "website"])]),
        CREDIT_CARD => (
            "credit_card",
            &[
                ("number", &["ccnum", "number", "cardnumber"]),
                ("cardholder", &["cardholder", "cardholdername"]),
                ("expiry", &["expiry", "expirydate", "expires"]),
                ("cvv", &["cvv", "verificationnumber", "securitycode"]),
                ("pin", &["pin"]),
                ("brand", &["type", "cardtype", "brand"]),
            ],
        ),
        BANK_ACCOUNT => (
            "bank_account",
            &[
                ("account_number", &["accountno", "accountnumber"]),
                ("account_holder", &["owner", "nameonaccount", "accountholder"]),
                ("bank", &["bankname", "bank"]),
                ("routing_number", &["routingno", "routingnumber", "sortcode"]),
                ("iban", &["iban"]),
                ("swift", &["swift", "bic"]),
                ("pin", &["telephonepin", "pin"]),
            ],
        ),
        DATABASE => (
            "database",
            &[
                ("engine", &["databasetype", "type"]),
                ("host", &["hostname", "server", "host"]),
                ("port", &["port"]),
                ("database", &["database"]),
                ("username", &["username"]),
                ("password", &["password"]),
                ("connection_string", &["connectionstring", "connectionoptions", "options"]),
            ],
        ),
        SERVER => (
            "server",
            &[
                ("url", &["url"]),
                ("username", &["username"]),
                ("password", &["password"]),
                ("admin_url", &["adminconsoleurl", "adminconsole"]),
            ],
        ),
        EMAIL_ACCOUNT => (
            "email_account",
            &[
                ("email", &["popusername", "username", "email"]),
                ("password", &["poppassword", "password"]),
                ("imap_server", &["popserver", "server"]),
                ("imap_port", &["popport", "portnumber"]),
                ("smtp_server", &["smtpserver"]),
                ("smtp_port", &["smtpport"]),
            ],
        ),
        API_CREDENTIAL => (
            "api_key",
            &[("key_id", &["username"]), ("secret", &["credential", "apikey", "key"]), ("endpoint", &["hostname", "host", "url"])],
        ),
        SSH_KEY => ("ssh_key", &[("private_key", &["privatekey"]), ("public_key", &["publickey"]), ("passphrase", &["passphrase", "password"])]),
        SOFTWARE_LICENSE => (
            "software_license",
            &[
                ("license_key", &["regcode", "licensekey"]),
                ("licensed_to", &["regname", "licensedto"]),
                ("version", &["productversion", "version"]),
                ("download_url", &["downloadlink", "downloadpage"]),
            ],
        ),
        WIRELESS_ROUTER => (
            "wireless_router",
            &[
                ("network_name", &["networkname"]),
                ("password", &["wirelesspassword"]),
                ("security", &["wirelesssecurity"]),
                ("admin_url", &["server", "serveripaddress"]),
                ("admin_password", &["password", "basestationpassword"]),
            ],
        ),
        CRYPTO_WALLET => (
            "crypto_wallet",
            &[
                ("recovery_phrase", &["recoveryphrase", "seedphrase"]),
                ("password", &["password", "walletpassword"]),
                ("address", &["walletaddress", "address"]),
                ("network", &["network"]),
            ],
        ),
        _ => return None,
    })
}

fn fold(s: &str) -> String {
    s.chars().filter(|c| c.is_alphanumeric()).flat_map(char::to_lowercase).collect()
}

/// One field of an item: its id and title (folded, for matching), its title as shown, and its value
/// as text.
struct Field {
    id: String,
    title: String,
    label: String,
    value: Zeroizing<String>,
    /// A one-time code setup ("otpauth://…" or a bare secret).
    totp: bool,
}

/// A field's value as text. 1Password wraps each in an object naming its kind:
/// `{"concealed": "…"}`, `{"monthYear": 202612}`, `{"sshKey": {"privateKey": "…"}}`…
fn value_text(v: &Value) -> Option<(String, &'static str)> {
    let (kind, inner) = v.as_object()?.iter().next()?;
    let text = match kind.as_str() {
        "monthYear" => {
            let n = inner.as_u64()?;
            return Some((expiry(&(n % 100).to_string(), &(n / 100).to_string()), "monthYear"));
        }
        "date" => {
            let t = inner.as_i64()?;
            return Some((chrono::DateTime::from_timestamp(t, 0)?.format("%Y-%m-%d").to_string(), "date"));
        }
        "email" => inner.as_str().map(str::to_string).or_else(|| inner["email_address"].as_str().map(str::to_string))?,
        "address" => ["street", "city", "state", "zip", "country"]
            .iter()
            .filter_map(|k| inner[*k].as_str().map(str::trim).filter(|s| !s.is_empty()))
            .collect::<Vec<_>>()
            .join(", "),
        "sshKey" => inner["privateKey"].as_str().unwrap_or("").to_string(),
        "file" | "reference" => return None,
        _ => match inner {
            Value::String(s) => s.clone(),
            Value::Number(n) => n.to_string(),
            Value::Bool(b) => b.to_string(),
            _ => return None,
        },
    };
    let kind = match kind.as_str() {
        "concealed" => "concealed",
        "totp" => "totp",
        "sshKey" => "sshKey",
        _ => "text",
    };
    Some((text, kind))
}

/// An item's fields: its login fields, then every section's.
fn fields_of(details: &Value) -> Vec<Field> {
    let mut out = Vec::new();
    for f in details["loginFields"].as_array().into_iter().flatten() {
        let value = f["value"].as_str().unwrap_or("");
        let designation = f["designation"].as_str().unwrap_or("");
        let name = f["name"].as_str().unwrap_or("");
        let id = if designation.is_empty() { name } else { designation };
        if value.is_empty() || id.is_empty() {
            continue;
        }
        out.push(Field {
            id: fold(id),
            title: fold(name),
            label: name.to_string(),
            value: Zeroizing::new(value.to_string()),
            totp: false,
        });
    }
    for section in details["sections"].as_array().into_iter().flatten() {
        for f in section["fields"].as_array().into_iter().flatten() {
            let Some((value, kind)) = value_text(&f["value"]) else { continue };
            if value.trim().is_empty() {
                continue;
            }
            let label = f["title"].as_str().unwrap_or("").to_string();
            out.push(Field {
                id: fold(f["id"].as_str().unwrap_or("")),
                title: fold(&label),
                label,
                value: Zeroizing::new(value),
                totp: kind == "totp",
            });
            // An SSH key's public half sits in the same value.
            if kind == "sshKey" {
                if let Some(public) = f["value"]["sshKey"]["metadata"]["publicKey"].as_str().filter(|p| !p.trim().is_empty()) {
                    out.push(Field {
                        id: "publickey".into(),
                        title: "publickey".into(),
                        label: "Public key".into(),
                        value: Zeroizing::new(public.trim().to_string()),
                        totp: false,
                    });
                }
            }
        }
    }
    out
}

/// A one-time code field's setup as Keylo stores it: an otpauth:// address.
fn totp_uri(v: &str) -> String {
    let v = v.trim();
    if v.to_ascii_lowercase().starts_with("otpauth://") {
        v.to_string()
    } else {
        format!("otpauth://totp/Keylo?secret={}", v.replace([' ', '-'], ""))
    }
}

/// A typed field's value in the form Keylo's type has it (its option lists, for example).
fn shape(keylo_field: &str, value: &str) -> String {
    let folded = fold(value);
    match keylo_field {
        "brand" => card_brand(value).to_string(),
        "engine" => match folded.as_str() {
            "postgresql" | "postgres" => "postgres",
            "mysql" | "mariadb" => "mysql",
            "sqlserver" | "mssql" => "sqlserver",
            "mongodb" | "mongo" => "mongodb",
            "redis" => "redis",
            _ => "other",
        }
        .to_string(),
        "security" => match folded.as_str() {
            f if f.starts_with("wpa3") => "WPA3",
            f if f.starts_with("wpa2") => "WPA2",
            f if f.starts_with("wpa") => "WPA",
            f if f.starts_with("wep") => "WEP",
            "none" | "open" => "Open",
            _ => return value.to_string(),
        }
        .to_string(),
        _ => value.to_string(),
    }
}

/// A 1PUX export as the password import's entries.
pub(crate) fn read(path: &Path) -> Result<(String, Vec<Entry>, Vec<SkippedRow>)> {
    let text = export_data(path)?;
    read_data(&text)
}

pub(crate) fn read_data(text: &str) -> Result<(String, Vec<Entry>, Vec<SkippedRow>)> {
    let doc: Value = serde_json::from_str(text).map_err(|_| Error::msg("This 1Password export is damaged: Keylo can't read it."))?;
    let Some(accounts) = doc["accounts"].as_array() else {
        bail!("This doesn't look like a 1Password export: it has no accounts.");
    };
    let mut entries = Vec::new();
    let mut skipped = Vec::new();
    let mut row = 0;
    for account in accounts {
        for vault in account["vaults"].as_array().into_iter().flatten() {
            let vault_name = vault["attrs"]["name"].as_str().unwrap_or("").trim().to_string();
            for item in vault["items"].as_array().into_iter().flatten() {
                row += 1;
                if item["state"].as_str() == Some("deleted") || item["trashed"].as_bool() == Some(true) {
                    continue;
                }
                let overview = &item["overview"];
                let details = &item["details"];
                let title = overview["title"].as_str().unwrap_or("").trim().to_string();
                let mut tags: Vec<String> = overview["tags"].as_array().into_iter().flatten().filter_map(Value::as_str).map(str::to_string).collect();
                if item["state"].as_str() == Some("archived") {
                    tags.push("archived".into());
                }
                let url = overview["url"]
                    .as_str()
                    .filter(|u| !u.trim().is_empty())
                    .or_else(|| overview["urls"].as_array().and_then(|u| u.iter().find_map(|u| u["url"].as_str())))
                    .unwrap_or("")
                    .trim()
                    .to_string();
                let mut e = Entry {
                    title: title.clone(),
                    url,
                    notes: Zeroizing::new(details["notesPlain"].as_str().unwrap_or("").to_string()),
                    folder: vault_name.clone(),
                    folder_is_path: true,
                    row,
                    tags,
                    modified: item["updatedAt"].as_i64().and_then(|t| chrono::DateTime::from_timestamp(t, 0)),
                    ..Default::default()
                };
                let fields = fields_of(details);
                let category = item["categoryUuid"].as_str().unwrap_or("");
                let mut used = vec![false; fields.len()];
                let mut take = |pred: &dyn Fn(&Field) -> bool| -> Option<String> {
                    let i = fields.iter().enumerate().position(|(i, f)| !used[i] && pred(f))?;
                    used[i] = true;
                    Some(fields[i].value.to_string())
                };

                match category {
                    category::LOGIN => {
                        e.username = take(&|f| f.id == "username").unwrap_or_default().trim().to_string();
                        e.password = Zeroizing::new(take(&|f| f.id == "password").unwrap_or_default());
                        if let Some(code) = take(&|f| f.totp) {
                            e.totp = Zeroizing::new(totp_uri(&code));
                        }
                    }
                    category::DOCUMENT => {
                        skipped.push(SkippedRow { row, title, reason: "Not imported: it's a document (a file). Add the file to Keylo yourself.".into() });
                        continue;
                    }
                    category::SECURE_NOTE => e.note_only = true,
                    other => match mapping(other) {
                        Some((type_id, map)) => {
                            let mut typed = TypedFields::default();
                            if type_id == "password" {
                                if let Some(p) = details["password"].as_str().filter(|p| !p.is_empty()) {
                                    typed.0.insert("password".into(), p.to_string());
                                }
                                if !e.url.is_empty() {
                                    typed.0.insert("url".into(), e.url.clone());
                                }
                            }
                            for (keylo, from) in map.iter() {
                                if typed.0.contains_key(*keylo) {
                                    continue;
                                }
                                if let Some(v) = take(&|f| from.iter().any(|w| f.id == *w || f.title == *w)) {
                                    typed.0.insert(keylo.to_string(), shape(keylo, &v));
                                }
                            }
                            if type_id == "server" && !typed.0.contains_key("url") && !e.url.is_empty() {
                                typed.0.insert("url".into(), e.url.clone());
                            }
                            e.typed = Some((type_id.to_string(), typed));
                        }
                        // A kind Keylo has no type for (an identity, a passport, a membership…): a
                        // secure note with each field written out.
                        None => e.note_only = true,
                    },
                }

                // What's left: written into a note's text; for anything else, named as left out
                // (a hidden value is never put in the notes, which aren't encrypted everywhere).
                let rest: Vec<&Field> = fields.iter().zip(&used).filter(|(_, u)| !**u).map(|(f, _)| f).collect();
                if e.note_only {
                    let mut lines: Vec<String> = rest.iter().map(|f| format!("{}: {}", if f.label.is_empty() { "Field" } else { &f.label }, f.value.as_str())).collect();
                    if !e.notes.trim().is_empty() {
                        lines.push(String::new());
                        lines.push(e.notes.trim().to_string());
                    }
                    e.notes = Zeroizing::new(lines.join("\n").trim().to_string());
                    if e.notes.is_empty() {
                        e.notes = Zeroizing::new(title.clone());
                    }
                } else if !rest.is_empty() {
                    let names: Vec<&str> = rest.iter().map(|f| if f.label.is_empty() { "a field" } else { f.label.as_str() }).collect();
                    e.warnings.push(format!("Left out (Keylo has no place for it): {}.", names.join(", ")));
                }
                entries.push(e);
            }
        }
    }
    Ok(("1Password".into(), entries, skipped))
}

/// A 1PUX `export.data` for tests: one account, the given vaults with their items.
#[cfg(test)]
pub(crate) fn sample(vaults: &[(&str, Vec<Value>)]) -> String {
    let vaults: Vec<Value> = vaults.iter().map(|(name, items)| serde_json::json!({ "attrs": { "name": name }, "items": items })).collect();
    serde_json::json!({ "accounts": [{ "attrs": { "name": "Me" }, "vaults": vaults }] }).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn item(category: &str, title: &str, tags: &[&str], details: Value) -> Value {
        json!({ "uuid": title, "categoryUuid": category, "state": "active", "overview": { "title": title, "url": "", "tags": tags }, "details": details })
    }

    #[test]
    fn vaults_become_folders_and_kinds_become_types() {
        let data = sample(&[
            (
                "Personal",
                vec![
                    json!({ "categoryUuid": "001", "state": "active",
                        "overview": { "title": "GitHub", "url": "https://github.com", "tags": ["dev", "Work/Code"] },
                        "details": { "loginFields": [
                            { "designation": "username", "name": "username", "fieldType": "T", "value": "octocat" },
                            { "designation": "password", "name": "password", "fieldType": "P", "value": "pw-1" }],
                          "sections": [{ "fields": [
                            { "id": "TOTP_1", "title": "one-time password", "value": { "totp": "JBSWY3DPEHPK3PXP" } },
                            { "id": "q1", "title": "Security question", "value": { "concealed": "blue" } }] }],
                          "notesPlain": "my notes" } }),
                    item("002", "Visa", &[], json!({ "sections": [{ "fields": [
                        { "id": "cardholder", "title": "cardholder name", "value": { "string": "Alex Doe" } },
                        { "id": "type", "title": "type", "value": { "creditCardType": "visa" } },
                        { "id": "ccnum", "title": "number", "value": { "creditCardNumber": "4111111111111111" } },
                        { "id": "cvv", "title": "verification number", "value": { "concealed": "123" } },
                        { "id": "expiry", "title": "expiry date", "value": { "monthYear": 202907 } }] }] })),
                ],
            ),
            (
                "Work",
                vec![
                    item("003", "Wi-Fi notes", &[], json!({ "notesPlain": "router in the closet" })),
                    item("106", "Passport", &[], json!({ "sections": [{ "fields": [
                        { "id": "number", "title": "number", "value": { "string": "X123" } }] }] })),
                    item("006", "Scan", &[], json!({})),
                    json!({ "categoryUuid": "005", "state": "archived", "overview": { "title": "Old pin", "url": "https://bank.example", "tags": [] },
                        "details": { "password": "1234" } }),
                ],
            ),
        ]);
        let (format, entries, skipped) = read_data(&data).unwrap();
        assert_eq!(format, "1Password");
        assert_eq!(skipped.len(), 1, "the document");

        let gh = &entries[0];
        assert_eq!((gh.folder.as_str(), gh.username.as_str(), gh.password.as_str()), ("Personal", "octocat", "pw-1"));
        assert!(gh.totp.starts_with("otpauth://totp/Keylo?secret=JBSWY3DPEHPK3PXP"));
        assert_eq!(gh.tags, ["dev", "Work/Code"]);
        assert_eq!(gh.warnings, ["Left out (Keylo has no place for it): Security question."]);

        let (type_id, f) = entries[1].typed.as_ref().unwrap();
        assert_eq!(type_id, "credit_card");
        assert_eq!(f.0.get("number").map(String::as_str), Some("4111111111111111"));
        assert_eq!(f.0.get("brand").map(String::as_str), Some("Visa"));
        assert_eq!(f.0.get("expiry").map(String::as_str), Some("07/29"));
        assert_eq!(f.0.get("cardholder").map(String::as_str), Some("Alex Doe"));

        assert!(entries[2].note_only && entries[2].folder == "Work");
        assert!(entries[3].note_only, "a passport comes in as a note");
        assert_eq!(entries[3].notes.as_str(), "number: X123");

        let (type_id, f) = entries[4].typed.as_ref().unwrap();
        assert_eq!((type_id.as_str(), f.0.get("password").map(String::as_str)), ("password", Some("1234")));
        assert_eq!(entries[4].tags, ["archived"]);
    }
}

/// Adversarial tests: a 1PUX file is an untrusted zip. Keylo reads only `export.data` from it, in
/// memory, with a size limit; it never extracts anything.
#[cfg(test)]
mod bad_actor {
    use super::*;
    use std::io::Write;
    use zip::write::SimpleFileOptions;

    fn zip_of(entries: &[(&str, &[u8])], method: zip::CompressionMethod) -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!("keylo-1pux-bad-{}.1pux", uuid::Uuid::new_v4().simple()));
        let mut z = zip::ZipWriter::new(std::fs::File::create(&path).unwrap());
        for (name, data) in entries {
            z.start_file(*name, SimpleFileOptions::default().compression_method(method)).unwrap();
            z.write_all(data).unwrap();
        }
        z.finish().unwrap();
        path
    }

    fn one_login() -> String {
        sample(&[("Personal", vec![serde_json::json!({ "categoryUuid": "001", "state": "active", "overview": { "title": "Site", "url": "https://a.example", "tags": [] }, "details": { "loginFields": [{ "designation": "password", "value": "pw" }] } })])])
    }

    // Attack: export.data declares a size far past the limit (a zip bomb announcing itself, or a lie
    // to make Keylo reserve memory). Defense: refused before anything is decompressed.
    #[test]
    fn an_entry_declaring_a_huge_size_is_refused() {
        let path = zip_of(&[("export.data", one_login().as_bytes())], zip::CompressionMethod::Stored);
        let mut data = std::fs::read(&path).unwrap();
        // The uncompressed size in the central directory entry (offset 24 from its signature).
        let cd = data.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
        data[cd + 24..cd + 28].copy_from_slice(&0x7FFF_FFF0u32.to_le_bytes());
        std::fs::write(&path, &data).unwrap();
        let e = read(&path).err().expect("refused").to_string();
        assert!(e.contains("too large") || e.contains("isn't an export"), "{e}");
    }

    // Attack: a small zip whose export.data inflates far beyond what it holds (a zip bomb), declared
    // honestly. Defense: an entry over the limit is refused by its size (here a limit-sized check on
    // a 300 MB entry of zeros, compressed to well under a megabyte, without inflating it).
    #[test]
    fn a_zip_bomb_entry_is_refused_by_its_size() {
        let path = std::env::temp_dir().join(format!("keylo-1pux-bomb-{}.1pux", uuid::Uuid::new_v4().simple()));
        {
            let mut z = zip::ZipWriter::new(std::fs::File::create(&path).unwrap());
            z.start_file("export.data", SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated).large_file(true)).unwrap();
            let chunk = vec![b' '; 1 << 20];
            for _ in 0..(MAX_DATA_BYTES >> 20) + 8 {
                z.write_all(&chunk).unwrap();
            }
            z.finish().unwrap();
        }
        assert!(std::fs::metadata(&path).unwrap().len() < 2 * 1024 * 1024, "a bomb: small on disk");
        let started = std::time::Instant::now();
        let e = read(&path).err().expect("refused").to_string();
        assert!(e.contains("too large"), "{e}");
        assert!(started.elapsed() < std::time::Duration::from_secs(5), "refused without inflating it");

        // The same bomb, its declared size lowered to look harmless: reading stops at the limit (or
        // at the declared size), so memory stays bounded and it's refused.
        let mut data = std::fs::read(&path).unwrap();
        let cd = data.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
        data[cd + 24..cd + 28].copy_from_slice(&1000u32.to_le_bytes());
        let lie = path.with_extension("lie.1pux");
        std::fs::write(&lie, &data).unwrap();
        let started = std::time::Instant::now();
        assert!(read(&lie).is_err());
        assert!(started.elapsed() < std::time::Duration::from_secs(5), "it isn't inflated in full");
    }

    // Attack: zip entries named to escape a folder ("../", absolute, Windows drive) beside a valid
    // export. Defense: nothing is extracted; only export.data is read, in memory.
    #[test]
    fn traversal_entry_names_are_never_extracted() {
        let m = format!("keylo-escape-{}", uuid::Uuid::new_v4().simple());
        let names = [format!("../../{m}"), format!("..\\..\\{m}"), format!("/tmp/{m}"), format!("C:/{m}")];
        let data = one_login();
        let mut entries: Vec<(&str, &[u8])> = names.iter().map(|n| (n.as_str(), b"pwned".as_slice())).collect();
        entries.push(("export.data", data.as_bytes()));
        let path = zip_of(&entries, zip::CompressionMethod::Deflated);
        let (_, items, _) = read(&path).unwrap();
        assert_eq!(items.len(), 1);
        let tmp = std::env::temp_dir();
        for place in [tmp.join(&m), tmp.parent().unwrap_or(&tmp).join(&m), std::path::PathBuf::from(format!("/tmp/{m}"))] {
            assert!(!place.exists(), "{}", place.display());
        }
    }

    // Attack: export.data nested far deeper than any export. Defense: a clean error (the JSON depth
    // limit), no stack overflow.
    #[test]
    fn deeply_nested_export_data_fails_cleanly() {
        let depth = 100_000;
        let data = format!("{{\"accounts\":{}{}}}", "[".repeat(depth), "]".repeat(depth));
        assert!(read_data(&data).is_err());
        let path = zip_of(&[("export.data", data.as_bytes())], zip::CompressionMethod::Deflated);
        assert!(read(&path).is_err());
    }

    // Attack: not a zip at all, a zip without export.data, or export.data that isn't UTF-8.
    // Defense: a clean "isn't an export" error.
    #[test]
    fn broken_or_foreign_zips_fail_cleanly() {
        let no_data = zip_of(&[("other.txt", b"x".as_slice())], zip::CompressionMethod::Stored);
        assert!(read(&no_data).is_err());
        let binary = zip_of(&[("export.data", [0xFFu8, 0xFE, 0x00, 0x80].as_slice())], zip::CompressionMethod::Stored);
        assert!(read(&binary).is_err());
        let mut cut = std::fs::read(zip_of(&[("export.data", one_login().as_bytes())], zip::CompressionMethod::Deflated)).unwrap();
        cut.truncate(cut.len() / 2);
        let p = std::env::temp_dir().join(format!("keylo-1pux-cut-{}.1pux", uuid::Uuid::new_v4().simple()));
        std::fs::write(&p, &cut).unwrap();
        assert!(read(&p).is_err());
    }
}
