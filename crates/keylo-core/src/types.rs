//! Secret types (login, API key, database…) with named fields, built-in plus the user's own from
//! types.json. Secret fields live in the encrypted value as a JSON object; the others are item
//! attributes, so they can be searched and shown without unlocking.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::secrets::{Secret, SecretDraft, SecretInfo};
use crate::{bail, eq_ic, paths, Error, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum FieldKind {
    /// Plain text, readable without unlocking (an attribute, max 256 bytes).
    #[default]
    Text,
    /// The account name / key id; stored as the item's own user name. At most one per type.
    Username,
    Url,
    Number,
    /// Secret, single line. The first secret field is the type's main value.
    Password,
    /// Secret, multi-line (private keys, notes, certificates).
    SecretText,
    /// A two-factor setup key (an otpauth:// link or base32 key). Secret; where the value is used
    /// (`derive`), it's the current one-time code (see crate::totp).
    Totp,
    /// A photo (a scan of an ID card): secret, stored as a `data:image/…;base64,` URL. Only PNG,
    /// JPEG, WebP and GIF, checked from the bytes (see [`check_image`]).
    Image,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct FieldDefinition {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub kind: FieldKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub options: Option<Vec<String>>,
}

impl FieldDefinition {
    fn new(id: &str, label: &str, kind: FieldKind) -> Self {
        FieldDefinition { id: id.into(), label: label.into(), kind, options: None }
    }

    pub fn is_secret(&self) -> bool {
        matches!(self.kind, FieldKind::Password | FieldKind::SecretText | FieldKind::Totp | FieldKind::Image)
    }

    /// "Host name" → "host_name".
    pub fn id_for(label: &str) -> String {
        let mut id: String = label
            .trim()
            .to_lowercase()
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
            .collect();
        while id.contains("__") {
            id = id.replace("__", "_");
        }
        id.trim_matches('_').to_string()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct SecretTypeDefinition {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub color: Option<String>,
    #[serde(default)]
    pub fields: Vec<FieldDefinition>,
    #[serde(skip)]
    pub is_built_in: bool,
}

impl SecretTypeDefinition {
    /// The main value: the first secret field, a text one before any photo.
    pub fn primary(&self) -> Option<&FieldDefinition> {
        self.fields.iter().find(|f| f.is_secret() && f.kind != FieldKind::Image).or_else(|| self.fields.iter().find(|f| f.is_secret()))
    }

    pub fn username_field(&self) -> Option<&FieldDefinition> {
        self.fields.iter().find(|f| f.kind == FieldKind::Username)
    }

    pub fn field(&self, id: &str) -> Option<&FieldDefinition> {
        self.fields.iter().find(|f| eq_ic(&f.id, id))
    }

    /// Checks a custom type before saving.
    pub fn problem(&self) -> Option<String> {
        let n = &self.name;
        if n.trim().is_empty() {
            return Some("A type needs a name.".into());
        }
        if self.fields.is_empty() {
            return Some(format!("'{n}' needs at least one field."));
        }
        if self.primary().is_none() {
            return Some(format!("'{n}' needs at least one secret field (Password, Secret text or Photo)."));
        }
        if self.fields.iter().filter(|f| f.kind == FieldKind::Username).count() > 1 {
            return Some(format!("'{n}' can have only one Username field."));
        }
        if self.fields.len() > 40 {
            return Some(format!("'{n}' has too many fields (max 40)."));
        }
        if let Some(f) = self.fields.iter().find(|f| f.id.is_empty()) {
            let hint = if f.label.is_empty() { String::new() } else { format!(" ('{}' has no letters or digits)", f.label) };
            return Some(format!("Every field in '{n}' needs a label{hint}."));
        }
        for (i, f) in self.fields.iter().enumerate() {
            if self.fields[..i].iter().any(|g| g.id == f.id) {
                return Some(format!("'{n}' has two fields called '{}'.", f.id));
            }
        }
        None
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct Style {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub color: Option<String>,
}

pub fn built_in() -> Vec<SecretTypeDefinition> {
    use FieldKind::*;
    let t = |id: &str, name: &str, icon: &str, fields: Vec<FieldDefinition>| SecretTypeDefinition {
        id: id.into(),
        name: name.into(),
        icon: Some(icon.into()),
        color: None,
        fields,
        is_built_in: true,
    };
    let f = FieldDefinition::new;
    let mut engine = f("engine", "Engine", Text);
    engine.options = Some(["postgres", "mysql", "sqlserver", "mongodb", "redis", "other"].map(String::from).to_vec());
    let mut security = f("security", "Security", Text);
    security.options = Some(["WPA3", "WPA2", "WPA", "WEP", "Open"].map(String::from).to_vec());
    let mut brand = f("brand", "Brand", Text);
    brand.options = Some(["Visa", "Mastercard", "American Express", "Discover", "Other"].map(String::from).to_vec());
    vec![
        t(
            "login",
            "Login",
            "Person24",
            vec![f("username", "Username", Username), f("password", "Password", Password), f("url", "Website", Url), f("totp", "One-time code", Totp)],
        ),
        t("api_key", "API key", "Key24", vec![f("key_id", "Key ID", Username), f("secret", "Secret", Password), f("endpoint", "Endpoint", Url)]),
        // Issuer, audience and expiry are read from the token when it's saved (crate::jwt), so they show
        // without unlocking and the password check can warn before it runs out.
        t(
            crate::jwt::TYPE_ID,
            "JWT",
            "Shield24",
            vec![
                f("token", "Token", Password),
                f("refresh_token", "Refresh token", Password),
                f(crate::jwt::ISSUER_FIELD, "Issuer", Text),
                f(crate::jwt::AUDIENCE_FIELD, "Audience", Text),
                f(crate::jwt::EXPIRES_FIELD, "Expires", Text),
                f("endpoint", "Endpoint", Url),
            ],
        ),
        t(
            "database",
            "Database",
            "Database24",
            vec![
                engine,
                f("host", "Host", Text),
                f("port", "Port", Number),
                f("database", "Database", Text),
                f("username", "Username", Username),
                f("password", "Password", Password),
                f("connection_string", "Connection string", SecretText),
            ],
        ),
        t(
            "ssh_key",
            "SSH key",
            "Server24",
            vec![
                f("username", "Username", Username),
                f("private_key", "Private key", SecretText),
                f("passphrase", "Passphrase", Password),
                f("host", "Host", Text),
                f("public_key", "Public key", Text),
            ],
        ),
        t("note", "Secure note", "Note24", vec![f("note", "Note", SecretText)]),
        // A passkey (crate::passkey): made and used by Keylo when a site asks, never typed in. The
        // private key is its secret value; a passkey is always app-only (crate::visibility).
        t(
            crate::passkey::TYPE_ID,
            "Passkey",
            "Fingerprint24",
            vec![
                f("username", "Username", Username),
                f("rp_id", "Website", Text),
                f("display_name", "Display name", Text),
                f("private_key", "Private key", SecretText),
                f("user_handle", "Account id", Text),
                f("credential_id", "Passkey id", Text),
            ],
        ),
        // After 1Password's categories.
        t("password", "Password", "LockClosed24", vec![f("password", "Password", Password), f("url", "Website", Url)]),
        t(
            "server",
            "Server",
            "Cloud24",
            vec![
                f("url", "URL", Url),
                f("username", "Username", Username),
                f("password", "Password", Password),
                f("admin_url", "Admin console", Url),
            ],
        ),
        t(
            "email_account",
            "Email account",
            "Mail24",
            vec![
                f("email", "Email address", Username),
                f("password", "Password", Password),
                f("imap_server", "IMAP server", Text),
                f("imap_port", "IMAP port", Number),
                f("smtp_server", "SMTP server", Text),
                f("smtp_port", "SMTP port", Number),
            ],
        ),
        t(
            "software_license",
            "Software license",
            "Apps24",
            vec![
                f("license_key", "License key", SecretText),
                f("licensed_to", "Licensed to", Username),
                f("product", "Product", Text),
                f("version", "Version", Text),
                f("download_url", "Download page", Url),
            ],
        ),
        t(
            "wireless_router",
            "Wireless router",
            "Wifi24",
            vec![
                f("network_name", "Network name", Username),
                f("password", "Wi-Fi password", Password),
                security,
                f("admin_url", "Router admin page", Url),
                f("admin_password", "Router admin password", Password),
            ],
        ),
        t(
            "crypto_wallet",
            "Crypto wallet",
            "Wallet24",
            vec![
                f("recovery_phrase", "Recovery phrase", SecretText),
                f("password", "Password", Password),
                f("address", "Wallet address", Text),
                f("network", "Network", Text),
            ],
        ),
        t("document", "Document", "Document24", vec![f("contents", "Contents", SecretText), f("file_name", "File name", Text)]),
        t(
            "credit_card",
            "Credit card",
            "Payment24",
            vec![
                f("number", "Card number", Password),
                f("cardholder", "Cardholder", Username),
                f("expiry", "Expiry (MM/YY)", Text),
                f("cvv", "Security code", Password),
                f("pin", "PIN", Password),
                brand,
            ],
        ),
        t(
            "identity",
            "Identity",
            "ContactCard24",
            vec![
                f("first_name", "First name", Text),
                f("middle_name", "Middle name", Text),
                f("last_name", "Last name", Text),
                f("address", "Address", Text),
                f("license_front", "Driver's license or ID (front)", Image),
                f("license_back", "Driver's license or ID (back)", Image),
                f("passport", "Passport", Image),
                f("ssn_card", "Social Security card", Image),
            ],
        ),
        // What a browser's address form asks for, filled without unlocking: every field but the
        // notes is plain Text (readable while Keylo is locked). Not for ID numbers: that's Identity.
        t(
            "web_profile",
            "Web profile",
            "Globe24",
            vec![
                f("full_name", "Full name", Text),
                f("email", "Email", Text),
                f("phone", "Phone", Text),
                f("company", "Company", Text),
                f("address_line1", "Address", Text),
                f("address_line2", "Address line 2", Text),
                f("city", "City", Text),
                f("region", "State or region", Text),
                f("postal_code", "ZIP or postal code", Text),
                f("country", "Country", Text),
                f("notes", "Private notes", SecretText),
            ],
        ),
        t(
            "bank_account",
            "Bank account",
            "Building24",
            vec![
                f("account_number", "Account number", Password),
                f("account_holder", "Account holder", Username),
                f("bank", "Bank", Text),
                f("routing_number", "Routing number / sort code", Text),
                f("iban", "IBAN", Password),
                f("swift", "SWIFT / BIC", Text),
                f("pin", "PIN", Password),
            ],
        ),
    ]
}

#[derive(Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct TypesFile {
    #[serde(default)]
    custom: Vec<SecretTypeDefinition>,
    #[serde(default)]
    built_in_styles: BTreeMap<String, Style>,
}

/// Built-in types plus the user's own (types.json, which also holds styles for built-in types).
pub struct SecretTypeCatalog {
    path: PathBuf,
}

impl Default for SecretTypeCatalog {
    fn default() -> Self {
        SecretTypeCatalog { path: paths::data_dir().join("types.json") }
    }
}

impl SecretTypeCatalog {
    pub fn in_dir(dir: &std::path::Path) -> Self {
        SecretTypeCatalog { path: dir.join("types.json") }
    }

    fn read(&self) -> Result<TypesFile> {
        if !self.path.exists() {
            return Ok(TypesFile::default());
        }
        serde_json::from_str(&fs::read_to_string(&self.path)?).map_err(|e| Error::msg(format!("types.json is invalid: {e}")))
    }

    fn write(&self, file: &TypesFile) -> Result<()> {
        if let Some(dir) = self.path.parent() {
            fs::create_dir_all(dir)?;
        }
        let before = self.read().unwrap_or_default();
        fs::write(&self.path, serde_json::to_string_pretty(file).unwrap())?;
        // Audit which types changed (by id): definitions, or a built-in's style.
        let mut changed: Vec<String> = Vec::new();
        let custom = |f: &TypesFile, id: &str| f.custom.iter().find(|t| t.id == id).and_then(|t| serde_json::to_value(t).ok());
        for id in before.custom.iter().chain(file.custom.iter()).map(|t| t.id.clone()) {
            if custom(&before, &id) != custom(file, &id) && !changed.contains(&id) {
                changed.push(id);
            }
        }
        let style = |f: &TypesFile, id: &str| f.built_in_styles.get(id).and_then(|s| serde_json::to_value(s).ok());
        for id in before.built_in_styles.keys().chain(file.built_in_styles.keys()) {
            if style(&before, id) != style(file, id) && !changed.contains(id) {
                changed.push(id.clone());
            }
        }
        if let (false, Some(dir)) = (changed.is_empty(), self.path.parent()) {
            let mut c = crate::changes::Change::new("types");
            c.targets = changed;
            crate::changes::record(dir, c);
        }
        Ok(())
    }

    pub fn custom(&self) -> Result<Vec<SecretTypeDefinition>> {
        Ok(self.read()?.custom)
    }

    /// Built-in types with the user's icon and colour applied.
    pub fn built_in_styled(&self) -> Result<Vec<SecretTypeDefinition>> {
        let styles = self.read()?.built_in_styles;
        Ok(built_in()
            .into_iter()
            .map(|mut b| {
                if let Some((_, s)) = styles.iter().find(|(k, _)| eq_ic(k, &b.id)) {
                    if s.icon.is_some() {
                        b.icon = s.icon.clone();
                    }
                    b.color = s.color.clone();
                }
                b
            })
            .collect())
    }

    /// Built-in types, then the user's. A custom type with a built-in's id (made before that
    /// built-in existed, in either build) takes its place: its secrets use its fields.
    pub fn all(&self) -> Result<Vec<SecretTypeDefinition>> {
        let custom = self.custom()?;
        let mut all: Vec<SecretTypeDefinition> =
            self.built_in_styled()?.into_iter().filter(|b| !custom.iter().any(|c| eq_ic(&c.id, &b.id))).collect();
        all.extend(custom);
        Ok(all)
    }

    /// Icon and colour for built-in types (their fields are fixed).
    pub fn save_built_in_styles(&self, styles: &BTreeMap<String, Style>) -> Result<()> {
        let defaults = built_in();
        let mut file = self.read()?;
        file.built_in_styles = styles
            .iter()
            .filter_map(|(id, s)| {
                let b = defaults.iter().find(|b| &b.id == id)?;
                (s.color.is_some() || s.icon != b.icon).then(|| (id.clone(), s.clone()))
            })
            .collect();
        self.write(&file)
    }

    pub fn find(&self, id: Option<&str>) -> Result<Option<SecretTypeDefinition>> {
        let Some(id) = id else { return Ok(None) };
        Ok(self.all()?.into_iter().find(|t| eq_ic(&t.id, id)))
    }

    /// Find by id or display name ("login", "API key").
    pub fn resolve(&self, id_or_name: &str) -> Result<Option<SecretTypeDefinition>> {
        Ok(self.all()?.into_iter().find(|t| eq_ic(&t.id, id_or_name) || eq_ic(&t.name, id_or_name)))
    }

    /// Replaces the custom types. Ids are derived from names and must not clash with built-ins.
    pub fn save_custom(&self, mut types: Vec<SecretTypeDefinition>) -> Result<()> {
        let defaults = built_in();
        // Custom types that already had a built-in's id keep it (see `all`); new ones can't take one.
        let existing: Vec<String> = self.custom()?.into_iter().map(|t| t.id).collect();
        for t in types.iter_mut() {
            t.name = t.name.trim().to_string();
            if t.id.is_empty() {
                t.id = FieldDefinition::id_for(&t.name);
            }
            for f in t.fields.iter_mut() {
                f.label = f.label.trim().to_string();
                // Ids are fixed once set (secrets store data under them); relabeling keeps the id.
                if f.id.is_empty() {
                    f.id = FieldDefinition::id_for(&f.label);
                }
                if f.options.as_ref().is_some_and(Vec::is_empty) {
                    f.options = None;
                }
            }
            if let Some(p) = t.problem() {
                return Err(Error::Keylo(p));
            }
            if t.id.is_empty() {
                bail!("'{}' needs letters or digits in its name.", t.name);
            }
            if let Some(b) = defaults.iter().find(|b| b.id == t.id && !existing.iter().any(|e| eq_ic(e, &t.id))) {
                bail!("'{}' clashes with the built-in type '{}'.", t.name, b.name);
            }
        }
        for (i, t) in types.iter().enumerate() {
            if types[..i].iter().any(|u| u.id == t.id) {
                bail!("Two types are called '{}'.", t.name);
            }
        }
        let mut file = self.read()?;
        file.custom = types;
        self.write(&file)
    }
}

/// Builds the draft for a typed secret: the Username field becomes the item's user name, other
/// non-secret fields attributes, secret fields the (JSON) value. Empty fields are dropped.
/// The addresses in a website field: one per line, trimmed, blank lines skipped. Most hold one.
pub fn addresses(value: &str) -> Vec<&str> {
    value.lines().map(str::trim).filter(|a| !a.is_empty()).collect()
}

pub fn typed_draft(
    t: &SecretTypeDefinition,
    name: &str,
    fields: &BTreeMap<String, String>,
    category: Option<String>,
    notes: Option<String>,
    icon: Option<String>,
    color: Option<String>,
) -> Result<SecretDraft> {
    if let Some(unknown) = fields.keys().find(|k| t.field(k).is_none()) {
        let ids: Vec<&str> = t.fields.iter().map(|f| f.id.as_str()).collect();
        bail!("'{}' has no field '{unknown}'. Fields: {}.", t.name, ids.join(", "));
    }

    let mut username = None;
    let mut visible = BTreeMap::new();
    let mut secret = BTreeMap::new();
    for f in &t.fields {
        let Some(v) = fields.iter().find(|(k, _)| eq_ic(k, &f.id)).map(|(_, v)| v).filter(|v| !v.is_empty()) else {
            continue;
        };
        if f.kind == FieldKind::Totp {
            crate::totp::Totp::parse(v).map_err(|e| Error::msg(format!("{}: {e}", f.label)))?;
        }
        if f.kind == FieldKind::Image {
            check_image(v).map_err(|e| Error::msg(format!("{}: {e}", f.label)))?;
        }
        if f.kind == FieldKind::Username {
            username = Some(v.trim().to_string());
        } else if f.is_secret() {
            secret.insert(f.id.clone(), v.clone());
            // A one-time code field also leaves a visible marker, so lists can show that a login has
            // two-factor codes without decrypting it. The key itself is only in the value.
            if f.kind == FieldKind::Totp || f.kind == FieldKind::Image {
                visible.insert(f.id.clone(), TOTP_MARKER.into());
            }
        } else if f.kind == FieldKind::Url {
            // A website field may list several addresses, one per line (a login used on more than one
            // site or sign-in page). Kept tidy: trimmed, no blank lines, no repeats.
            let mut list: Vec<&str> = Vec::new();
            for a in addresses(v) {
                if !list.iter().any(|x| eq_ic(x, a)) {
                    list.push(a);
                }
            }
            if !list.is_empty() {
                visible.insert(f.id.clone(), list.join("\n"));
            }
        } else {
            visible.insert(f.id.clone(), v.trim().to_string());
        }
    }

    if t.id == crate::jwt::TYPE_ID {
        fill_from_token(t, &secret, &mut visible);
    }
    if secret.is_empty() {
        secret.insert(FIELDS_HASH.into(), fields_hash(username.as_deref(), &visible));
    }
    Ok(SecretDraft {
        tags: None,
        visibility: None,
        name: name.to_string(),
        value: Zeroizing::new(serde_json::to_vec(&secret).unwrap()),
        category,
        username,
        notes,
        icon,
        color,
        type_id: Some(t.id.clone()),
        fields: visible,
        egress: None,
        commands: None,
    })
}

/// A JWT secret saved with its token: the issuer, audience and expiry the token carries go in its
/// visible fields (the token's own word beats what was typed, since it's what the token really says).
/// Saved without the token (an edit that kept it), the fields stay as they were sent.
fn fill_from_token(t: &SecretTypeDefinition, secret: &BTreeMap<String, String>, visible: &mut BTreeMap<String, String>) {
    let Some(claims) = t.fields.iter().filter(|f| f.is_secret()).find_map(|f| secret.get(&f.id)).and_then(|v| crate::jwt::claims(v)) else {
        return;
    };
    let mut put = |id: &str, value: Option<String>| {
        if t.field(id).is_none() {
            return;
        }
        // What the token doesn't say, the person may fill in. A visible field holds at most 256 bytes:
        // a longer audience list is cut at a character.
        if let Some(v) = value {
            let mut end = v.len().min(256);
            while !v.is_char_boundary(end) {
                end -= 1;
            }
            visible.insert(id.to_string(), v[..end].to_string());
        }
    };
    put(crate::jwt::ISSUER_FIELD, claims.issuer);
    put(crate::jwt::AUDIENCE_FIELD, claims.audience);
    put(crate::jwt::EXPIRES_FIELD, claims.expires.map(crate::jwt::format_expiry));
}

/// The largest photo a Photo field holds (the apps shrink photos well below this).
pub const MAX_IMAGE_BYTES: usize = 1536 * 1024;

/// Checks a Photo field's value: a `data:image/png|jpeg|webp|gif;base64,` URL whose bytes really are
/// that kind of picture (so nothing else, such as key material, can pass for one), at most
/// [`MAX_IMAGE_BYTES`].
pub fn check_image(value: &str) -> Result<()> {
    use base64::Engine;
    let (head, data) = value.split_once(',').ok_or_else(|| Error::msg("that isn't a photo"))?;
    let expected = match head {
        "data:image/png;base64" => "PNG image",
        "data:image/jpeg;base64" => "JPEG image",
        "data:image/webp;base64" => "WebP image",
        "data:image/gif;base64" => "GIF image",
        _ => bail!("only PNG, JPEG, WebP and GIF photos can be added"),
    };
    let bytes = base64::engine::general_purpose::STANDARD.decode(data.trim()).map_err(|_| Error::msg("the photo is damaged"))?;
    if bytes.len() > MAX_IMAGE_BYTES {
        bail!("the photo is larger than {} MB", MAX_IMAGE_BYTES / (1024 * 1024));
    }
    if crate::binary::kind(&bytes) != Some(expected) {
        bail!("the file isn't the photo it says it is");
    }
    Ok(())
}

/// The visible attribute value marking a one-time code or photo field as set (lists and the detail
/// view show that it's there without decrypting it).
pub const TOTP_MARKER: &str = "on";

/// Every field's value: attributes plus the decrypted secret fields, and (with `derive`) a database
/// connection string built from the other fields when none is stored.
/// The reserved key that stands in for a typed secret saved with no secret field filled (a Web
/// profile with no private notes, an Identity with no photos): a SHA-256 of its plain fields, so the
/// encrypted value is never empty. It's never shown: [`read_fields`] drops it.
pub const FIELDS_HASH: &str = "_fields_hash";

/// The hash [`FIELDS_HASH`] holds: every plain field (and the username), in field order.
fn fields_hash(username: Option<&str>, visible: &BTreeMap<String, String>) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    if let Some(u) = username {
        h.update(b"username\0");
        h.update(u.as_bytes());
        h.update(b"\0");
    }
    for (k, v) in visible {
        h.update(k.as_bytes());
        h.update(b"\0");
        h.update(v.as_bytes());
        h.update(b"\0");
    }
    hex::encode(h.finalize())
}

pub fn read_fields(t: &SecretTypeDefinition, info: &SecretInfo, value: &[u8], derive: bool) -> BTreeMap<String, String> {
    let mut fields = BTreeMap::new();
    if let (Some(u), Some(name)) = (t.username_field(), &info.username) {
        fields.insert(u.id.clone(), name.clone());
    }
    for (k, v) in &info.fields {
        if t.field(k).is_some_and(|f| matches!(f.kind, FieldKind::Totp | FieldKind::Image)) {
            continue; // the marker, not a value
        }
        fields.insert(k.clone(), v.clone());
    }
    match serde_json::from_slice::<BTreeMap<String, String>>(value) {
        Ok(secret) => fields.extend(secret.into_iter().filter(|(k, _)| k != FIELDS_HASH && k != crate::history::KEY && k != crate::custom_fields::KEY)),
        Err(_) => {
            // A value that isn't JSON (a plain secret whose type was set by hand) is the main field.
            if let (Some(p), Ok(raw)) = (t.primary(), std::str::from_utf8(value)) {
                if !raw.is_empty() {
                    fields.insert(p.id.clone(), raw.to_string());
                }
            }
        }
    }
    // One-time code fields: the code now, not the setup key (an unreadable key gives no code).
    if derive {
        for f in t.fields.iter().filter(|f| f.kind == FieldKind::Totp) {
            if let Some(key) = fields.remove(&f.id) {
                if let Ok(totp) = crate::totp::Totp::parse(&key) {
                    fields.insert(f.id.clone(), totp.now().code);
                }
            }
        }
    }
    if derive && t.id == "database" && !fields.contains_key("connection_string") {
        if let Some(c) = connection_string(&fields) {
            fields.insert("connection_string".into(), c);
        }
    }
    fields
}

/// The main value of a secret as text: the primary field for typed secrets, the value otherwise.
pub fn main_value(t: Option<&SecretTypeDefinition>, secret: &Secret) -> Option<String> {
    match t {
        None => decode_text(&secret.value),
        Some(t) => Some(
            t.primary()
                .and_then(|p| read_fields(t, &secret.info, &secret.value, true).remove(&p.id))
                .unwrap_or_default(),
        ),
    }
}

pub fn decode_text(value: &[u8]) -> Option<String> {
    std::str::from_utf8(value).ok().map(str::to_string)
}

/// Percent-encodes everything but unreserved characters (RFC 3986).
fn escape_data(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// A connection string built from a database secret's fields, for engines with a standard form.
pub fn connection_string(f: &BTreeMap<String, String>) -> Option<String> {
    let host = f.get("host")?;
    let port = f.get("port");
    let db = f.get("database").map(String::as_str).unwrap_or("");
    let user = f.get("username");
    let pass = f.get("password");
    let url = |scheme: &str| {
        let auth = match user {
            None => String::new(),
            Some(u) => format!("{}{}@", escape_data(u), pass.map(|p| format!(":{}", escape_data(p))).unwrap_or_default()),
        };
        format!("{scheme}://{auth}{host}{}/{db}", port.map(|p| format!(":{p}")).unwrap_or_default())
    };
    match f.get("engine")?.to_lowercase().as_str() {
        "postgres" | "postgresql" => Some(url("postgresql")),
        "mysql" | "mariadb" => Some(url("mysql")),
        "mongodb" => Some(url("mongodb")),
        "redis" => Some(url("redis")),
        "sqlserver" | "mssql" => Some(format!(
            "Server={host}{};Database={db};User Id={};Password={};TrustServerCertificate=True;",
            port.map(|p| format!(",{p}")).unwrap_or_default(),
            user.map(String::as_str).unwrap_or(""),
            pass.map(String::as_str).unwrap_or("")
        )),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_login_keeps_several_websites_tidy() {
        let t = built_in().into_iter().find(|t| t.id == "login").unwrap();
        let fields = BTreeMap::from([
            ("password".to_string(), "pw".to_string()),
            ("url".to_string(), " https://login.example.com \n\nhttps://sso.example.org\r\nHTTPS://login.example.com\n".to_string()),
        ]);
        let d = typed_draft(&t, "work", &fields, None, None, None, None).unwrap();
        assert_eq!(d.fields["url"], "https://login.example.com\nhttps://sso.example.org");
        assert_eq!(addresses(&d.fields["url"]), vec!["https://login.example.com", "https://sso.example.org"]);
        let blank = BTreeMap::from([("password".to_string(), "pw".to_string()), ("url".to_string(), " \n ".to_string())]);
        assert!(!typed_draft(&t, "work", &blank, None, None, None, None).unwrap().fields.contains_key("url"));
    }

    #[test]
    fn a_profile_with_nothing_secret_stores_a_hidden_hash() {
        let t = built_in().into_iter().find(|t| t.id == "web_profile").unwrap();
        let fields = BTreeMap::from([("full_name".to_string(), "Alex Sample".to_string()), ("city".to_string(), "Springfield".to_string())]);
        let d = typed_draft(&t, "home", &fields, None, None, None, None).unwrap();
        let secret: BTreeMap<String, String> = serde_json::from_slice(&d.value).unwrap();
        assert_eq!(secret.keys().collect::<Vec<_>>(), vec![FIELDS_HASH]);
        assert_eq!(secret[FIELDS_HASH].len(), 64);
        // Never read back as a field.
        let info = SecretInfo {
            custom_fields: Vec::new(),
            tags: Vec::new(),
            visibility: None,
            name: "home".into(),
            category: None,
            username: None,
            notes: None,
            updated_at: chrono::Utc::now(),
            created_at: None,
            secret_changed_at: None,
            last_used_at: None,
            size: 0,
            storage: crate::secrets::StorageKind::CredentialManager,
            icon: None,
            color: None,
            type_id: Some("web_profile".into()),
            fields: d.fields.clone(),
            egress: Vec::new(),
            commands: Vec::new(),
            policy_tampered: false,
            binary: None,
        };
        let read = read_fields(&t, &info, &d.value, true);
        assert!(!read.contains_key(FIELDS_HASH) && read["full_name"] == "Alex Sample");
        // With notes, the notes are the value and there's no hash.
        let mut with_notes = fields.clone();
        with_notes.insert("notes".into(), "gate 4321".into());
        let d = typed_draft(&t, "home", &with_notes, None, None, None, None).unwrap();
        let secret: BTreeMap<String, String> = serde_json::from_slice(&d.value).unwrap();
        assert!(!secret.contains_key(FIELDS_HASH));
    }

    #[test]
    fn identity_keeps_names_visible_and_only_photos_encrypted() {
        use base64::Engine;
        let id = built_in().into_iter().find(|t| t.id == "identity").unwrap();
        let photo = format!("data:image/jpeg;base64,{}", base64::engine::general_purpose::STANDARD.encode([0xFF, 0xD8, 0xFF, 0xE0, 1, 2, 3]));
        let fields: BTreeMap<String, String> = [
            ("first_name", "Ada"),
            ("last_name", "Lovelace"),
            ("address", "12 St James's Square, London"),
            ("license_front", photo.as_str()),
        ]
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .into();
        let draft = typed_draft(&id, "ada", &fields, None, None, None, None).unwrap();
        assert_eq!(draft.fields.get("first_name").map(String::as_str), Some("Ada"));
        assert_eq!(draft.fields.get("address").map(String::as_str), Some("12 St James's Square, London"));
        assert_eq!(draft.fields.get("license_front").map(String::as_str), Some(TOTP_MARKER), "a marker, not the photo");
        let secret: BTreeMap<String, String> = serde_json::from_slice(&draft.value).unwrap();
        assert_eq!(secret.keys().collect::<Vec<_>>(), ["license_front"]);

        // Not a photo, or not the photo it claims to be: refused.
        let mut bad = fields.clone();
        bad.insert("passport".into(), "data:image/png;base64,MIIBVwIBADANBgkqhkiG9w0BAQEFAASCAT8=".into());
        assert!(typed_draft(&id, "ada", &bad, None, None, None, None).is_err());
        bad.insert("passport".into(), "-----BEGIN PRIVATE KEY-----".into());
        assert!(typed_draft(&id, "ada", &bad, None, None, None, None).is_err());
    }

    #[test]
    fn a_one_time_code_field_gives_codes_for_use_and_the_key_for_editing() {
        let login = built_in().into_iter().find(|t| t.id == "login").unwrap();
        let key = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        let fields: BTreeMap<String, String> = [("password".to_string(), "pw".to_string()), ("totp".to_string(), key.to_string())].into();
        let draft = typed_draft(&login, "github", &fields, None, None, None, None).unwrap();
        let info = SecretInfo {
            custom_fields: Vec::new(),
            tags: Vec::new(),
            visibility: None,
            name: "github".into(),
            category: None,
            username: None,
            notes: None,
            updated_at: chrono::Utc::now(),
            created_at: None,
            secret_changed_at: None,
            last_used_at: None,
            size: 0,
            storage: crate::secrets::StorageKind::CredentialManager,
            icon: None,
            color: None,
            type_id: Some("login".into()),
            fields: draft.fields.clone(),
            egress: Vec::new(),
            commands: Vec::new(),
            policy_tampered: false,
            binary: None,
        };
        let used = read_fields(&login, &info, &draft.value, true);
        assert_eq!(used["totp"], crate::totp::Totp::parse(key).unwrap().now().code);
        assert_eq!(used["password"], "pw");
        assert_eq!(read_fields(&login, &info, &draft.value, false)["totp"], key);
        assert_eq!(draft.fields["totp"], TOTP_MARKER, "lists can tell it's set");
        assert!(!String::from_utf8_lossy(&draft.value).is_empty() && !draft.fields.values().any(|v| v == key));

        let bad: BTreeMap<String, String> = [("password".to_string(), "pw".to_string()), ("totp".to_string(), "123456".to_string())].into();
        assert!(typed_draft(&login, "github", &bad, None, None, None, None).err().unwrap().to_string().starts_with("One-time code:"));
    }

    #[test]
    fn built_in_types_are_valid() {
        let all = built_in();
        for (i, t) in all.iter().enumerate() {
            assert!(t.problem().is_none(), "{}: {:?}", t.id, t.problem());
            assert!(t.primary().is_some_and(|p| p.is_secret()), "{} needs a secret main field", t.id);
            assert!(t.fields.iter().filter(|f| f.kind == FieldKind::Username).count() <= 1, "{}", t.id);
            assert!(!all[..i].iter().any(|u| u.id == t.id), "duplicate {}", t.id);
        }
        assert!(all.iter().any(|t| t.id == "credit_card") && all.iter().any(|t| t.id == "identity") && all.iter().any(|t| t.id == "web_profile") && all.iter().any(|t| t.id == "passkey") && all.iter().any(|t| t.id == crate::jwt::TYPE_ID) && all.len() == 18);
    }

    #[test]
    fn an_older_custom_type_keeps_a_new_built_in_id() {
        let dir = std::env::temp_dir().join(format!("keylo-types-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        // A custom "Credit card" made before the built-in existed (as early versions could).
        let mine = r#"{"custom":[{"id":"credit_card","name":"Credit card","fields":[{"id":"card","label":"Card","kind":"Password"}]}]}"#;
        fs::write(dir.join("types.json"), mine).unwrap();
        let catalog = SecretTypeCatalog::in_dir(&dir);
        let found = catalog.find(Some("credit_card")).unwrap().unwrap();
        assert!(!found.is_built_in && found.fields[0].id == "card");
        assert_eq!(catalog.all().unwrap().iter().filter(|t| t.id == "credit_card").count(), 1);
        // Saving it again is allowed; a new custom type can't take a built-in's id.
        catalog.save_custom(catalog.custom().unwrap()).unwrap();
        let mut more = catalog.custom().unwrap();
        more.push(SecretTypeDefinition { id: String::new(), name: "Server".into(), fields: vec![FieldDefinition::new("k", "Key", FieldKind::Password)], ..Default::default() });
        assert!(catalog.save_custom(more).is_err());
        let _ = fs::remove_dir_all(&dir);
    }
}
