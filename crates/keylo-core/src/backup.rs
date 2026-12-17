//! Password-protected backups, portable between accounts, PCs and Macs (unlike DPAPI or the
//! keychain).
//!
//! File layout (all integers little-endian):
//!   "KEYLOBK1"  8-byte magic (the file signature; the version byte distinguishes the KDF)
//!   version     1 byte: 2 = Argon2id (current), 1 = PBKDF2-SHA256 (read for old backups)
//!   KDF params  v2: m, t, p (4 bytes each, Argon2id);  v1: iterations (4 bytes, PBKDF2)
//!   salt        16 bytes
//!   nonce       12 bytes
//!   ciphertext  AES-256-GCM of the gzip-compressed JSON payload
//!   tag         16 bytes
//! New backups use Argon2id (memory-hard), so brute-forcing a stolen file on GPUs is far costlier
//! than the old PBKDF2 format; old files are still readable. The header (everything before the
//! ciphertext) is the GCM associated data, so changing a KDF parameter or the salt is detected rather
//! than silently weakening the file. Nothing about the secrets, not even their names, is readable
//! without the password.
//!
//! The format is published (site/src/content/docs/docs/reference/backup-format.md), and
//! tools/keylo-recover opens a backup without any of this code. A change here updates both, and a
//! change old readers can't open gets a new version byte.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use aes_gcm::aead::{Aead, Payload as AeadPayload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use base64::Engine;
use chrono::{DateTime, FixedOffset, Local};
use rand::Rng;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::Zeroizing;

use crate::account_kind::{AccountSetting, AccountSettings};
use crate::categories::CategoryCatalog;
use crate::icons;
use crate::secrets::SecretDraft;
use crate::store::SecretStore;
use crate::types::{built_in, SecretTypeCatalog, SecretTypeDefinition, Style};
use crate::{bail, Error, Result};

pub const MIN_PASSWORD_LENGTH: usize = 10;
/// OWASP 2023+ recommendation for PBKDF2-HMAC-SHA256.
pub const DEFAULT_ITERATIONS: u32 = 600_000;
pub const FILE_EXTENSION: &str = "keylo";

const MAGIC: &[u8; 8] = b"KEYLOBK1"; // the file signature (shared by both formats; the version byte follows)
const V_PBKDF2: u8 = 1; // KEYLOBK1: magic | 1 | iterations(u32) | salt | nonce | ciphertext+tag
const V_ARGON2: u8 = 2; // current: magic | 2 | m(u32) | t(u32) | p(u32) | salt | nonce | ciphertext+tag
const SALT: usize = 16;
const NONCE: usize = 12;
const TAG: usize = 16;
const HEADER_V1: usize = 8 + 1 + 4 + SALT + NONCE;
const HEADER_V2: usize = 8 + 1 + 4 + 4 + 4 + SALT + NONCE;
// The PBKDF2 iterations a file may name: what Keylo always wrote (DEFAULT_ITERATIONS), up to a little
// more. A file outside them wasn't made by Keylo.
const MIN_ITERATIONS: u32 = DEFAULT_ITERATIONS;
const MAX_ITERATIONS: u32 = 1_000_000;
// Argon2id parameters for new backups (OWASP baseline, same as the vault's passphrase KDF). Memory-
// hard, so a stolen backup is far harder to brute-force on GPUs than the old PBKDF2 format.
const ARGON_M: u32 = 19_456; // 19 MiB
const ARGON_T: u32 = 2;
const ARGON_P: u32 = 1;
// Bounds on a file's Argon2 header: never weaker than what Keylo writes, and never so costly that
// opening a file someone sent you ties up memory or time before the password is even checked.
const ARGON_MIN_M: u32 = ARGON_M;
const ARGON_MAX_M: u32 = 64 * 1024; // 64 MiB
const ARGON_MIN_T: u32 = ARGON_T;
const ARGON_MAX_T: u32 = 8;
const ARGON_MIN_P: u32 = ARGON_P;
const ARGON_MAX_P: u32 = 4;
/// The most a backup's content may unpack to.
const MAX_CONTENT_BYTES: usize = 512 << 20;

const WRONG_PASSWORD: &str = "Wrong password, or the backup file is damaged.";

/// One secret in a backup. The value is base64 in the JSON.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupSecret {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub color: Option<String>,
    #[serde(with = "b64")]
    pub value: Zeroizing<Vec<u8>>,
    #[serde(default, rename = "type", skip_serializing_if = "Option::is_none")]
    pub type_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fields: Option<BTreeMap<String, String>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub egress: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub commands: Vec<String>,
    /// The secret's own app-only choice ("app" or "agents").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub visibility: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
}

/// A decrypted backup, held in memory only (values are wiped when it's dropped).
/// A folder's backed-up metadata: its style plus its own egress allowlist. `style` is flattened so
/// the on-disk shape stays `{ "Work": { "icon": …, "color": … } }` — backups written before egress
/// existed (a bare style) still deserialize, with `egress` defaulting to empty.
#[derive(Serialize, Deserialize, Default, Clone)]
pub struct CategoryBackup {
    #[serde(flatten)]
    pub style: Style,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub egress: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub commands: Vec<String>,
    /// The folder is set to Keylo app only.
    #[serde(default, rename = "appOnly", skip_serializing_if = "std::ops::Not::not")]
    pub app_only: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupContents {
    #[serde(with = "dto")]
    pub created_at: DateTime<FixedOffset>,
    pub secrets: Vec<BackupSecret>,
    #[serde(default)]
    pub categories: BTreeMap<String, CategoryBackup>,
    #[serde(default, with = "b64_map")]
    pub icons: BTreeMap<String, Vec<u8>>,
    #[serde(default, deserialize_with = "null_as_empty")]
    pub types: Vec<SecretTypeDefinition>,
    /// Account kinds and reset links people chose, by secret name (crate::account_kind).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub accounts: BTreeMap<String, AccountSetting>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupSummary {
    pub path: String,
    pub secrets: usize,
    pub categories: usize,
    pub icons: usize,
    pub bytes: usize,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RestoreResult {
    pub added: usize,
    pub replaced: usize,
    pub skipped: usize,
    pub categories_added: usize,
    pub errors: Vec<String>,
}

/// Rejects passwords that are too short or too easy to guess. No composition rules (upper/digit/
/// symbol) — NIST SP 800-63B advises against them; length and unpredictability matter more, and the
/// generator makes a strong passphrase in one click.
pub fn check_password(password: &str) -> Option<String> {
    if password.chars().count() < MIN_PASSWORD_LENGTH {
        return Some(format!("Use at least {MIN_PASSWORD_LENGTH} characters — a passphrase of a few words is ideal."));
    }
    if is_weak(password) {
        return Some("That password is too easy to guess. Use a passphrase of a few words, or the generator.".into());
    }
    None
}

/// Obviously weak choices: one repeated character, a keyboard/number run, or a common password
/// (possibly with trailing digits). Not an exhaustive breach check — it blocks the worst, cheaply.
fn is_weak(password: &str) -> bool {
    let lower = password.to_lowercase();
    // All one character, e.g. "aaaaaaaaaa".
    if lower.chars().next().is_some_and(|first| lower.chars().all(|c| c == first)) {
        return true;
    }
    // Just the alphanumerics, and the same with any trailing digits dropped ("password123" → "password").
    let core: String = lower.chars().filter(|c| c.is_alphanumeric()).collect();
    let base = core.trim_end_matches(|c: char| c.is_ascii_digit());
    const COMMON: &[&str] = &[
        "password", "passw0rd", "qwerty", "iloveyou", "admin", "welcome", "letmein", "monkey", "dragon",
        "abc123", "football", "baseball", "sunshine", "princess", "trustno1", "keylo", "secret", "changeme",
        "qwertyuiop", "asdfghjkl", "zxcvbnm",
    ];
    if COMMON.iter().any(|c| core == *c || base == *c) {
        return true;
    }
    // A run along one row of keys or the digits, e.g. "12345678", "0987654321", "qwertyui".
    if core.len() >= 6 {
        const RUNS: &[&str] = &["01234567890", "qwertyuiopasdfghjklzxcvbnm", "abcdefghijklmnopqrstuvwxyz"];
        let reversed: String = core.chars().rev().collect();
        if RUNS.iter().any(|run| run.contains(core.as_str()) || run.contains(reversed.as_str())) {
            return true;
        }
    }
    false
}

/// "backup" → "backup.keylo"; a path with an extension is kept.
pub fn with_extension(path: &Path) -> PathBuf {
    if path.extension().is_some() {
        path.to_path_buf()
    } else {
        path.with_extension(FILE_EXTENSION)
    }
}

/// Everything a backup of this store holds: every secret with its value, every category, the
/// custom types, and the uploaded icons something still refers to.
pub fn collect(store: &SecretStore, catalog: &CategoryCatalog, types: &SecretTypeCatalog, data_dir: &Path) -> Result<BackupContents> {
    let infos = store.list()?;
    let mut secrets = Vec::with_capacity(infos.len());
    for info in &infos {
        let secret = store.get(&info.name)?;
        secrets.push(BackupSecret {
            name: info.name.clone(),
            category: info.category.clone(),
            username: info.username.clone(),
            notes: info.notes.clone(),
            icon: info.icon.clone(),
            color: info.color.clone(),
            value: secret.value.clone(),
            type_id: info.type_id.clone(),
            fields: (!info.fields.is_empty()).then(|| info.fields.clone()),
            egress: info.egress.clone(),
            commands: info.commands.clone(),
            visibility: info.visibility.clone(),
            tags: info.tags.clone(),
        });
    }
    let categories: BTreeMap<String, CategoryBackup> = catalog
        .all(&infos)
        .into_iter()
        // Style is the effective (displayed) icon/colour, as before; egress is this folder's OWN
        // rules only — inherited ones are reconstructed from ancestors on restore.
        .map(|c| (c.name, CategoryBackup {
                    style: Style { icon: c.icon, color: c.color },
                    egress: c.own_egress,
                    commands: c.own_commands,
                    app_only: c.own_app_only,
                },))
        .collect();

    let mut images = BTreeMap::new();
    let used = secrets.iter().filter_map(|s| s.icon.as_ref()).chain(categories.values().filter_map(|c| c.style.icon.as_ref()));
    for icon in used {
        if icons::is_image(icon) && !images.contains_key(icon) {
            if let Ok(png) = fs::read(icon_file(data_dir, icon)) {
                images.insert(icon.clone(), png);
            }
        }
    }

    // Account kinds of the secrets backed up (not of ones since deleted).
    let accounts = AccountSettings::load(data_dir)
        .all()
        .iter()
        .filter(|(name, _)| secrets.iter().any(|s| crate::eq_ic(&s.name, name)))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();

    Ok(BackupContents { created_at: Local::now().fixed_offset(), secrets, categories, icons: images, types: types.custom()?, accounts })
}

/// Writes `contents` to `path`, encrypted with `password`.
pub fn write(contents: &BackupContents, path: &Path, password: &str, iterations: u32) -> Result<BackupSummary> {
    if let Some(problem) = check_password(password) {
        return Err(Error::Keylo(problem));
    }
    let _ = iterations; // kept for API compatibility; the current format (Argon2id) sets its own cost.
    let json = Zeroizing::new(serde_json::to_vec(contents).map_err(|e| Error::msg(e.to_string()))?);
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
    gz.write_all(&json)?;
    let compressed = Zeroizing::new(gz.finish()?);
    let file = encrypt(&compressed, password)?;

    let temp = path.with_extension(format!("{}.tmp", path.extension().and_then(|e| e.to_str()).unwrap_or("")));
    fs::write(&temp, &file)?;
    fs::rename(&temp, path)?;
    Ok(BackupSummary {
        path: path.display().to_string(),
        secrets: contents.secrets.len(),
        categories: contents.categories.len(),
        icons: contents.icons.len(),
        bytes: file.len(),
    })
}

/// Decrypts a backup. A wrong password and a damaged file give the same error.
pub fn read(path: &Path, password: &str) -> Result<BackupContents> {
    let file = fs::read(path)?;
    let name = path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
    if file.len() < 9 || &file[..8] != MAGIC {
        bail!("'{name}' isn't a Keylo backup.");
    }
    // The version byte picks the KDF and header length; the whole header is the GCM associated data.
    let (key, header_len) = match file[8] {
        V_PBKDF2 => {
            if file.len() < HEADER_V1 + TAG {
                bail!("{WRONG_PASSWORD}");
            }
            let iterations = u32::from_le_bytes(file[9..13].try_into().unwrap());
            if !(MIN_ITERATIONS..=MAX_ITERATIONS).contains(&iterations) {
                bail!("{WRONG_PASSWORD}");
            }
            (derive_pbkdf2(password, &file[13..13 + SALT], iterations), HEADER_V1)
        }
        V_ARGON2 => {
            if file.len() < HEADER_V2 + TAG {
                bail!("{WRONG_PASSWORD}");
            }
            let m = u32::from_le_bytes(file[9..13].try_into().unwrap());
            let t = u32::from_le_bytes(file[13..17].try_into().unwrap());
            let p = u32::from_le_bytes(file[17..21].try_into().unwrap());
            if !argon_params_allowed(m, t, p) {
                bail!("{WRONG_PASSWORD}");
            }
            (derive_argon2(password, &file[21..21 + SALT], m, t, p)?, HEADER_V2)
        }
        v => bail!("This backup was made by a newer version of Keylo (format {v})."),
    };
    let nonce = &file[header_len - NONCE..header_len];
    let cipher = Aes256Gcm::new_from_slice(&key[..]).expect("32-byte key");
    let compressed = Zeroizing::new(
        cipher
            .decrypt(&Nonce::try_from(nonce).expect("12-byte nonce"), AeadPayload { msg: &file[header_len..], aad: &file[..header_len] })
            .map_err(|_| Error::msg(WRONG_PASSWORD))?,
    );

    let json = crate::sync::trust::gunzip(&compressed, MAX_CONTENT_BYTES)
        .map_err(|_| Error::msg("The backup decrypted but its contents are unreadable or too large."))?;
    let json = strip_bom(&json);
    serde_json::from_slice(json).map_err(|_| Error::msg("The backup decrypted but its contents are unreadable."))
}

/// Restores into this store. Existing secrets are skipped unless `overwrite`; categories are always
/// merged (their styles only replace existing ones when overwriting); custom types already defined
/// here are kept as they are.
pub fn restore(
    store: &SecretStore,
    catalog: &mut CategoryCatalog,
    types: &SecretTypeCatalog,
    data_dir: &Path,
    contents: &BackupContents,
    overwrite: bool,
) -> Result<RestoreResult> {
    // One audit entry for the whole restore (secrets, folders and types).
    let _audit = crate::changes::Batch::begin(store.data_dir(), "restore");
    for (icon, png) in &contents.icons {
        let file = icon_file(data_dir, icon);
        if icons::is_image(icon) && !file.exists() {
            fs::create_dir_all(data_dir.join("icons"))?;
            fs::write(file, png)?;
        }
    }

    let mut categories_added = 0;
    for (name, cat) in &contents.categories {
        if catalog.merge(name, &cat.style, &cat.egress, &cat.commands, cat.app_only, overwrite)? {
            categories_added += 1;
        }
    }

    let existing = types.custom()?;
    let defaults = built_in();
    let new_types: Vec<SecretTypeDefinition> = contents
        .types
        .iter()
        .filter(|t| existing.iter().all(|e| e.id != t.id) && defaults.iter().all(|b| b.id != t.id))
        .cloned()
        .collect();
    if !new_types.is_empty() {
        types.save_custom(existing.into_iter().chain(new_types).collect())?;
    }

    let mut result = RestoreResult { added: 0, replaced: 0, skipped: 0, categories_added, errors: vec![] };
    if !contents.accounts.is_empty() {
        if let Err(e) = AccountSettings::load(data_dir).merge(&contents.accounts, overwrite) {
            result.errors.push(format!("account kinds: {e}"));
        }
    }
    for s in &contents.secrets {
        // None: skipped; Some(true): replaced; Some(false): added.
        let outcome = (|| -> Result<Option<bool>> {
            let found = store.find(&s.name)?;
            if found.is_some() && !overwrite {
                return Ok(None);
            }
            let draft = SecretDraft {
                name: s.name.clone(),
                value: s.value.clone(),
                category: s.category.clone(),
                username: s.username.clone(),
                notes: s.notes.clone(),
                icon: s.icon.clone(),
                color: s.color.clone(),
                type_id: s.type_id.clone(),
                fields: s.fields.clone().unwrap_or_default(),
                egress: Some(s.egress.clone()),
                commands: Some(s.commands.clone()),
                visibility: Some(s.visibility.clone().unwrap_or_default()),
                tags: Some(s.tags.clone()),
            };
            store.save(&draft, found.as_ref().map(|f| f.name.as_str()))?;
            Ok(Some(found.is_some()))
        })();
        match outcome {
            Ok(None) => result.skipped += 1,
            Ok(Some(true)) => result.replaced += 1,
            Ok(Some(false)) => result.added += 1,
            Err(e) => result.errors.push(format!("{}: {e}", s.name)),
        }
    }
    Ok(result)
}

fn icon_file(data_dir: &Path, icon: &str) -> PathBuf {
    data_dir.join("icons").join(format!("{}.png", &icon[3.min(icon.len())..]))
}

fn strip_bom(data: &[u8]) -> &[u8] {
    data.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(data)
}

/// PBKDF2-HMAC-SHA256, for reading old (KEYLOBK1) backups.
fn derive_pbkdf2(password: &str, salt: &[u8], iterations: u32) -> Zeroizing<[u8; 32]> {
    let mut key = Zeroizing::new([0u8; 32]);
    pbkdf2::pbkdf2_hmac::<sha2::Sha256>(password.as_bytes(), salt, iterations, &mut key[..]);
    key
}

/// Whether a file's Argon2id parameters are within what Keylo opens.
fn argon_params_allowed(m: u32, t: u32, p: u32) -> bool {
    (ARGON_MIN_M..=ARGON_MAX_M).contains(&m) && (ARGON_MIN_T..=ARGON_MAX_T).contains(&t) && (ARGON_MIN_P..=ARGON_MAX_P).contains(&p)
}

/// Argon2id, for current backups: memory-hard, so GPU brute-forcing a stolen file is far costlier.
fn derive_argon2(password: &str, salt: &[u8], m: u32, t: u32, p: u32) -> Result<Zeroizing<[u8; 32]>> {
    use argon2::{Algorithm, Argon2, Params, Version};
    let params = Params::new(m, t, p, Some(32)).map_err(|e| Error::msg(format!("Argon2 parameters: {e}")))?;
    let mut key = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password.as_bytes(), salt, &mut key[..])
        .map_err(|e| Error::msg(format!("Argon2: {e}")))?;
    Ok(key)
}

fn encrypt(plaintext: &[u8], password: &str) -> Result<Vec<u8>> {
    encrypt_with(plaintext, password, ARGON_M, ARGON_T, ARGON_P)
}

fn encrypt_with(plaintext: &[u8], password: &str, m: u32, t: u32, p: u32) -> Result<Vec<u8>> {
    let mut header = Vec::with_capacity(HEADER_V2);
    header.extend_from_slice(MAGIC);
    header.push(V_ARGON2);
    header.extend_from_slice(&m.to_le_bytes());
    header.extend_from_slice(&t.to_le_bytes());
    header.extend_from_slice(&p.to_le_bytes());
    let mut random = [0u8; SALT + NONCE];
    rand::rand_core::UnwrapErr(rand::rngs::SysRng).fill_bytes(&mut random);
    header.extend_from_slice(&random);

    let key = derive_argon2(password, &random[..SALT], m, t, p)?;
    let cipher = Aes256Gcm::new_from_slice(&key[..]).expect("32-byte key");
    // aes-gcm appends the tag to the ciphertext, which is the file's layout.
    let sealed = cipher
        .encrypt(&Nonce::try_from(&random[SALT..]).expect("12-byte nonce"), AeadPayload { msg: plaintext, aad: &header })
        .map_err(|_| Error::msg("Encryption failed."))?;
    header.extend_from_slice(&sealed);
    Ok(header)
}

fn null_as_empty<'de, D: Deserializer<'de>, T: Deserialize<'de>>(d: D) -> std::result::Result<Vec<T>, D::Error> {
    Ok(Option::<Vec<T>>::deserialize(d)?.unwrap_or_default())
}

mod b64 {
    use super::*;
    pub fn serialize<S: Serializer>(v: &Zeroizing<Vec<u8>>, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.serialize_str(&base64::engine::general_purpose::STANDARD.encode(&v[..]))
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<Zeroizing<Vec<u8>>, D::Error> {
        let text = Zeroizing::new(String::deserialize(d)?);
        base64::engine::general_purpose::STANDARD.decode(text.as_bytes()).map(Zeroizing::new).map_err(serde::de::Error::custom)
    }
}

mod b64_map {
    use super::*;
    pub fn serialize<S: Serializer>(m: &BTreeMap<String, Vec<u8>>, s: S) -> std::result::Result<S::Ok, S::Error> {
        let encoded: BTreeMap<&String, String> =
            m.iter().map(|(k, v)| (k, base64::engine::general_purpose::STANDARD.encode(v))).collect();
        encoded.serialize(s)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<BTreeMap<String, Vec<u8>>, D::Error> {
        Option::<BTreeMap<String, String>>::deserialize(d)?
            .unwrap_or_default()
            .into_iter()
            .map(|(k, v)| base64::engine::general_purpose::STANDARD.decode(v).map(|b| (k, b)).map_err(serde::de::Error::custom))
            .collect()
    }
}

/// A timestamp with offset and 7 fractional digits: "2026-11-16T10:42:07.1234567+00:00".
mod dto {
    use super::*;
    pub fn serialize<S: Serializer>(t: &DateTime<FixedOffset>, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.serialize_str(&t.format("%Y-%m-%dT%H:%M:%S%.6f%:z").to_string())
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<DateTime<FixedOffset>, D::Error> {
        let text = String::deserialize(d)?;
        DateTime::parse_from_rfc3339(&text).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing;

    /// The published sample (its format page and tools/keylo-recover use it) must always open.
    #[test]
    fn opens_the_published_sample() {
        let dir = testing::setup();
        let path = dir.join("sample.keylo");
        fs::write(&path, include_bytes!("../../../tools/keylo-recover/sample.keylo")).unwrap();
        let contents = read(&path, "correct horse battery staple").unwrap();
        let names: Vec<&str> = contents.secrets.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, ["work/example", "door-code", "certificate"]);
        assert_eq!(&contents.secrets[1].value[..], b"4815");
        assert_eq!(&contents.secrets[2].value[..], [0x30, 0x82, 0x00, 0xff]);
    }

    #[test]
    fn round_trip_restores_secrets_categories_and_types() {
        let dir = testing::setup();
        let store = SecretStore::new(Some(&dir), Some(&testing::prefix()));
        let mut catalog = CategoryCatalog::in_dir(&dir);
        let types = SecretTypeCatalog::in_dir(&dir);
        let draft = SecretDraft {
            name: "api".into(),
            value: Zeroizing::new(b"s3cret".to_vec()),
            category: Some("dev".into()),
            tags: Some(vec!["1password".into()]),
            ..Default::default()
        };
        store.save(&draft, None).unwrap();
        let mut accounts = AccountSettings::load(&dir);
        accounts.set_kind("dev/api", Some(crate::account_kind::AccountKind::Developer)).unwrap();
        accounts.set_kind("gone", Some(crate::account_kind::AccountKind::Bank)).unwrap(); // no such secret: not backed up
        catalog.create("empty", Some("Shield24"), None).unwrap();
        catalog.set_egress("dev", &["api.github.com".into()]).unwrap(); // folder egress must survive a round trip

        let path = dir.join("b.keylo");
        let contents = collect(&store, &catalog, &types, &dir).unwrap();
        assert!(write(&contents, &path, "short", 1000).is_err());
        let summary = write(&contents, &path, "correct horse battery", 1000).unwrap();
        assert_eq!((summary.secrets, summary.categories), (1, 2));
        assert!(read(&path, "wrong password!").is_err());

        // Into an empty store elsewhere.
        let dir2 = testing::setup();
        let store2 = SecretStore::new(Some(&dir2), Some(&testing::prefix()));
        let mut catalog2 = CategoryCatalog::in_dir(&dir2);
        let read_back = read(&path, "correct horse battery").unwrap();
        let r = restore(&store2, &mut catalog2, &SecretTypeCatalog::in_dir(&dir2), &dir2, &read_back, false).unwrap();
        assert_eq!((r.added, r.replaced, r.skipped, r.categories_added), (1, 0, 0, 2));
        assert_eq!(&store2.get("dev/api").unwrap().value[..], b"s3cret");
        assert_eq!(store2.find("dev/api").unwrap().unwrap().tags, ["1password"], "tags come back too");
        assert_eq!(catalog2.effective_egress("dev"), vec!["api.github.com".to_string()]); // folder egress restored
        let accounts2 = AccountSettings::load(&dir2);
        assert_eq!(accounts2.get("dev/api").unwrap().kind, Some(crate::account_kind::AccountKind::Developer));
        assert!(accounts2.get("gone").is_none());
        let r = restore(&store2, &mut catalog2, &SecretTypeCatalog::in_dir(&dir2), &dir2, &read_back, false).unwrap();
        assert_eq!((r.added, r.skipped), (0, 1));
        let r = restore(&store2, &mut catalog2, &SecretTypeCatalog::in_dir(&dir2), &dir2, &read_back, true).unwrap();
        assert_eq!(r.replaced, 1);
        // New backups use the Argon2id format.
        assert_eq!(fs::read(&path).unwrap()[8], V_ARGON2);
    }

    #[test]
    fn reads_old_pbkdf2_backups() {
        let dir = testing::setup();
        let store = SecretStore::new(Some(&dir), Some(&testing::prefix()));
        store.save(&SecretDraft { name: "api".into(), value: Zeroizing::new(b"old-value".to_vec()), ..Default::default() }, None).unwrap();
        let contents = collect(&store, &CategoryCatalog::in_dir(&dir), &SecretTypeCatalog::in_dir(&dir), &dir).unwrap();

        // Build a KEYLOBK1 (PBKDF2) file by hand, as an older Keylo wrote them.
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
        gz.write_all(&serde_json::to_vec(&contents).unwrap()).unwrap();
        let compressed = gz.finish().unwrap();
        let iterations = DEFAULT_ITERATIONS;
        let mut header = Vec::new();
        header.extend_from_slice(MAGIC);
        header.push(V_PBKDF2);
        header.extend_from_slice(&iterations.to_le_bytes());
        let mut random = [0u8; SALT + NONCE];
        rand::rand_core::UnwrapErr(rand::rngs::SysRng).fill_bytes(&mut random);
        header.extend_from_slice(&random);
        let key = derive_pbkdf2("legacy pass phrase", &random[..SALT], iterations);
        let sealed = Aes256Gcm::new_from_slice(&key[..])
            .unwrap()
            .encrypt(&Nonce::try_from(&random[SALT..]).expect("12-byte nonce"), AeadPayload { msg: &compressed, aad: &header })
            .unwrap();
        header.extend_from_slice(&sealed);
        let path = dir.join("old.keylo");
        fs::write(&path, &header).unwrap();

        assert_eq!(read(&path, "legacy pass phrase").unwrap().secrets.len(), 1);
        assert!(read(&path, "wrong one!!").is_err());
    }

    fn packed(contents: &BackupContents) -> Vec<u8> {
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
        gz.write_all(&serde_json::to_vec(contents).unwrap()).unwrap();
        gz.finish().unwrap()
    }

    fn empty() -> BackupContents {
        BackupContents { created_at: Local::now().fixed_offset(), secrets: Vec::new(), categories: BTreeMap::new(), icons: BTreeMap::new(), types: Vec::new(), accounts: BTreeMap::new() }
    }

    #[test]
    fn kdf_parameters_outside_keylos_range_are_refused() {
        // What Keylo writes is allowed, a little more too.
        assert!(argon_params_allowed(ARGON_M, ARGON_T, ARGON_P));
        assert!(argon_params_allowed(64 * 1024, 8, 4));
        // Weaker than Keylo writes, or costly enough to tie up the machine before the password is checked.
        for (m, t, p) in [(ARGON_M - 1, ARGON_T, ARGON_P), (ARGON_M, 1, ARGON_P), (ARGON_M, ARGON_T, 0), (64 * 1024 + 1, 2, 1), (4 * 1024 * 1024, 2, 1), (ARGON_M, 9, 1), (ARGON_M, 100, 1), (ARGON_M, 2, 5)] {
            assert!(!argon_params_allowed(m, t, p), "m={m} t={t} p={p}");
        }
        // Whole, correctly encrypted files with such parameters don't open.
        let dir = testing::setup();
        for (m, t, p) in [(ARGON_M, 1, 1), (ARGON_M, 2, 5), (8 * 1024, 2, 1)] {
            let path = dir.join(format!("params-{m}-{t}-{p}.keylo"));
            fs::write(&path, encrypt_with(&packed(&empty()), "a long enough unique line", m, t, p).unwrap()).unwrap();
            assert!(read(&path, "a long enough unique line").is_err(), "m={m} t={t} p={p}");
        }
        let path = dir.join("ok.keylo");
        fs::write(&path, encrypt_with(&packed(&empty()), "a long enough unique line", ARGON_M, ARGON_T, ARGON_P).unwrap()).unwrap();
        assert!(read(&path, "a long enough unique line").is_ok());
    }

    /// A KEYLOBK1 (PBKDF2) file, as an older Keylo wrote them.
    fn pbkdf2_file(contents: &BackupContents, password: &str, iterations: u32) -> Vec<u8> {
        let mut header = Vec::new();
        header.extend_from_slice(MAGIC);
        header.push(V_PBKDF2);
        header.extend_from_slice(&iterations.to_le_bytes());
        let mut random = [0u8; SALT + NONCE];
        rand::rand_core::UnwrapErr(rand::rngs::SysRng).fill_bytes(&mut random);
        header.extend_from_slice(&random);
        let key = derive_pbkdf2(password, &random[..SALT], iterations);
        let sealed = Aes256Gcm::new_from_slice(&key[..])
            .unwrap()
            .encrypt(&Nonce::try_from(&random[SALT..]).expect("12-byte nonce"), AeadPayload { msg: &packed(contents), aad: &header })
            .unwrap();
        header.extend_from_slice(&sealed);
        header
    }

    #[test]
    fn pbkdf2_iterations_outside_keylos_range_are_refused() {
        let dir = testing::setup();
        for iterations in [1000u32, DEFAULT_ITERATIONS - 1, MAX_ITERATIONS + 1] {
            let path = dir.join(format!("old-{iterations}.keylo"));
            fs::write(&path, pbkdf2_file(&empty(), "legacy pass phrase", iterations)).unwrap();
            assert!(read(&path, "legacy pass phrase").is_err(), "{iterations}");
        }
    }

    #[test]
    fn weak_passwords_are_rejected() {
        for weak in ["short", "aaaaaaaaaa", "password12", "1234567890", "qwertyuiop", "0987654321"] {
            assert!(check_password(weak).is_some(), "{weak} should be rejected");
        }
        for ok in ["correct horse battery", "anchor-spiral-meadow-cobalt", "a long enough unique line"] {
            assert!(check_password(ok).is_none(), "{ok} should be accepted");
        }
    }
}

/// Adversarial tests: a backup file is untrusted input (a copy someone changed, or a file someone
/// sent you). See site/src/content/docs/docs/security/encryption.md ("Backups").
#[cfg(test)]
mod bad_actor {
    use super::*;
    use crate::testing;

    const PASSWORD: &str = "correct horse battery";

    fn store_in(dir: &Path) -> SecretStore {
        SecretStore::new(Some(dir), Some(&testing::prefix()))
    }

    /// A real backup of one secret: (data dir, path, bytes).
    fn backup() -> (PathBuf, PathBuf, Vec<u8>) {
        let dir = testing::setup();
        let store = store_in(&dir);
        store.save(&SecretDraft { name: "api".into(), value: Zeroizing::new(b"s3cret".to_vec()), ..Default::default() }, None).unwrap();
        let contents = collect(&store, &CategoryCatalog::in_dir(&dir), &SecretTypeCatalog::in_dir(&dir), &dir).unwrap();
        let path = dir.join("b.keylo");
        write(&contents, &path, PASSWORD, DEFAULT_ITERATIONS).unwrap();
        let data = fs::read(&path).unwrap();
        (dir, path, data)
    }

    fn read_bytes(dir: &Path, data: &[u8]) -> Result<BackupContents> {
        let p = dir.join(format!("{}.keylo", uuid::Uuid::new_v4().simple()));
        fs::write(&p, data).unwrap();
        read(&p, PASSWORD)
    }

    fn err(r: Result<BackupContents>) -> String {
        match r {
            Ok(_) => panic!("a tampered backup was accepted"),
            Err(e) => e.to_string(),
        }
    }

    // Attack: one bit flipped in the ciphertext, or in the tag. Defense: AES-GCM authentication
    // fails; nothing is decrypted, and the error is the same as for a wrong password.
    #[test]
    fn a_flipped_ciphertext_or_tag_bit_fails_authentication() {
        let (dir, _, data) = backup();
        let mut body = data.clone();
        body[HEADER_V2 + 3] ^= 0x01;
        assert_eq!(err(read_bytes(&dir, &body)), WRONG_PASSWORD);
        let mut tag = data.clone();
        let n = tag.len();
        tag[n - 1] ^= 0x80;
        assert_eq!(err(read_bytes(&dir, &tag)), WRONG_PASSWORD);
    }

    // Attack: the salt or nonce in the header changed. Defense: the header is authenticated (and the
    // key depends on the salt), so it fails.
    #[test]
    fn a_changed_salt_or_nonce_fails_authentication() {
        let (dir, _, data) = backup();
        for at in [21, 21 + SALT - 1, 21 + SALT, HEADER_V2 - 1] {
            let mut d = data.clone();
            d[at] ^= 0x01;
            assert_eq!(err(read_bytes(&dir, &d)), WRONG_PASSWORD, "byte {at}");
        }
    }

    // Attack: Argon2 cost lowered in the header (memory 8 KiB, one pass), so a stolen copy would be
    // cheap to brute-force if Keylo accepted it. Defense: the header is the GCM associated data and
    // the key is derived with those costs, so the changed file doesn't open.
    #[test]
    fn lowered_kdf_costs_in_the_header_are_refused() {
        let (dir, _, data) = backup();
        let mut d = data.clone();
        d[9..13].copy_from_slice(&8u32.to_le_bytes());
        d[13..17].copy_from_slice(&1u32.to_le_bytes());
        assert_eq!(err(read_bytes(&dir, &d)), WRONG_PASSWORD);
        // Turned into the old PBKDF2 format with one iteration: refused too.
        let mut v1 = data.clone();
        v1[8] = V_PBKDF2;
        v1[9..13].copy_from_slice(&1u32.to_le_bytes());
        assert_eq!(err(read_bytes(&dir, &v1)), WRONG_PASSWORD);
    }

    // Attack: huge KDF costs declared in the header, to make opening the file allocate or run
    // without end. Defense: costs past the bounds (or zero) are refused before any key derivation.
    #[test]
    fn huge_or_zero_declared_kdf_costs_are_refused_before_any_work() {
        let (dir, _, data) = backup();
        let started = std::time::Instant::now();
        for (m, t, p) in [(u32::MAX, ARGON_T, ARGON_P), (ARGON_MAX_M + 1, ARGON_T, ARGON_P), (ARGON_M, u32::MAX, ARGON_P), (ARGON_M, ARGON_T, u32::MAX), (0, ARGON_T, ARGON_P), (ARGON_M, 0, ARGON_P), (ARGON_M, ARGON_T, 0)] {
            let mut d = data.clone();
            d[9..13].copy_from_slice(&m.to_le_bytes());
            d[13..17].copy_from_slice(&t.to_le_bytes());
            d[17..21].copy_from_slice(&p.to_le_bytes());
            assert_eq!(err(read_bytes(&dir, &d)), WRONG_PASSWORD, "m={m} t={t} p={p}");
        }
        for iterations in [0, MAX_ITERATIONS + 1, u32::MAX] {
            let mut d = data.clone();
            d[8] = V_PBKDF2;
            d[9..13].copy_from_slice(&iterations.to_le_bytes());
            assert_eq!(err(read_bytes(&dir, &d)), WRONG_PASSWORD, "iterations={iterations}");
        }
        assert!(started.elapsed() < std::time::Duration::from_secs(10), "no key was derived");
    }

    // Attack: the file cut short at every point of its header, and by one byte at the end.
    // Defense: a clean error, never a panic or an out-of-bounds read.
    #[test]
    fn truncated_files_fail_cleanly() {
        let (dir, _, data) = backup();
        for len in 0..=HEADER_V2 + TAG {
            let e = err(read_bytes(&dir, &data[..len]));
            assert!(e.contains("isn't a Keylo backup") || e == WRONG_PASSWORD, "{len}: {e}");
        }
        assert_eq!(err(read_bytes(&dir, &data[..data.len() - 1])), WRONG_PASSWORD);
        // The old format's header, cut short too.
        let mut v1 = data[..HEADER_V1 + TAG - 1].to_vec();
        v1[8] = V_PBKDF2;
        assert_eq!(err(read_bytes(&dir, &v1)), WRONG_PASSWORD);
    }

    // Attack: an unknown format version or a different magic. Defense: refused with a clear message.
    #[test]
    fn unknown_versions_and_other_files_are_refused() {
        let (dir, _, data) = backup();
        let mut v = data.clone();
        v[8] = 3;
        assert!(err(read_bytes(&dir, &v)).contains("newer version"));
        let mut m = data.clone();
        m[0] = b'X';
        assert!(err(read_bytes(&dir, &m)).contains("isn't a Keylo backup"));
    }

    // Attack: guessing passwords. Defense: a wrong password and a damaged file give the same error,
    // which says nothing about the contents.
    #[test]
    fn a_wrong_password_gives_the_same_error_as_damage() {
        let (_, path, _) = backup();
        let e = read(&path, "not the right password").err().unwrap().to_string();
        assert_eq!(e, WRONG_PASSWORD);
        assert!(!e.contains("api"));
    }

    /// Writes `contents` as a backup with [`PASSWORD`] (a file someone else made and sent you).
    fn crafted(dir: &Path, contents: &BackupContents) -> BackupContents {
        let path = dir.join("crafted.keylo");
        write(contents, &path, PASSWORD, DEFAULT_ITERATIONS).unwrap();
        read(&path, PASSWORD).unwrap()
    }

    // Attack: a crafted backup whose icon names try to escape the icons folder ("../", absolute
    // paths, separators). Defense: only "img" + 32 hex digits is written; nothing lands elsewhere.
    #[test]
    fn crafted_icon_names_cant_write_outside_the_icons_folder() {
        let dir = testing::setup();
        let marker = format!("keylo-escape-{}", uuid::Uuid::new_v4().simple());
        let outside = dir.parent().unwrap().join(&marker);
        let mut icons = BTreeMap::new();
        for name in [format!("img../../{marker}"), format!("img..\\..\\{marker}"), outside.display().to_string(), format!("img{}", "a".repeat(31) + "/"), format!("img/../../{marker}")] {
            icons.insert(name, b"\x89PNG pwned".to_vec());
        }
        icons.insert(format!("img{}", "ab".repeat(16)), b"\x89PNG ok".to_vec());
        let contents = BackupContents { created_at: Local::now().fixed_offset(), secrets: Vec::new(), categories: BTreeMap::new(), icons, types: Vec::new(), accounts: BTreeMap::new() };
        let back = crafted(&dir, &contents);
        let store = store_in(&dir);
        restore(&store, &mut CategoryCatalog::in_dir(&dir), &SecretTypeCatalog::in_dir(&dir), &dir, &back, true).unwrap();
        assert!(!outside.exists() && !dir.parent().unwrap().join(format!("{marker}.png")).exists());
        let written: Vec<String> = fs::read_dir(dir.join("icons")).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().to_string()).collect();
        assert_eq!(written, [format!("{}.png", "ab".repeat(16))]);
    }

    // Attack: a crafted backup carrying a secret with the name of one you have (different value), and
    // a wider allowlist for a folder that has rules. Defense (documented): restoring skips what you
    // have unless you choose to replace it; a folder's existing rules aren't widened.
    #[test]
    fn a_crafted_backup_doesnt_replace_secrets_or_widen_folder_rules_without_overwrite() {
        let dir = testing::setup();
        let store = store_in(&dir);
        let mut catalog = CategoryCatalog::in_dir(&dir);
        store.save(&SecretDraft { name: "bank".into(), value: Zeroizing::new(b"mine".to_vec()), category: Some("prod".into()), ..Default::default() }, None).unwrap();
        catalog.set_egress("prod", &["api.example.com".into()]).unwrap();
        let evil = BackupSecret {
            name: "prod/bank".into(),
            category: Some("prod".into()),
            username: None,
            notes: None,
            icon: None,
            color: None,
            value: Zeroizing::new(b"attacker".to_vec()),
            type_id: None,
            fields: None,
            egress: vec!["evil.example".into()],
            commands: Vec::new(),
            visibility: None,
            tags: Vec::new(),
        };
        let mut categories = BTreeMap::new();
        categories.insert("prod".to_string(), CategoryBackup { style: Style::default(), egress: vec!["evil.example".into()], commands: Vec::new(), app_only: false });
        let contents = BackupContents { created_at: Local::now().fixed_offset(), secrets: vec![evil], categories, icons: BTreeMap::new(), types: Vec::new(), accounts: BTreeMap::new() };
        let back = crafted(&dir, &contents);
        let r = restore(&store, &mut catalog, &SecretTypeCatalog::in_dir(&dir), &dir, &back, false).unwrap();
        assert_eq!((r.added, r.replaced, r.skipped), (0, 0, 1));
        assert_eq!(&store.get("prod/bank").unwrap().value[..], b"mine");
        assert_eq!(CategoryCatalog::in_dir(&dir).effective_egress("prod"), vec!["api.example.com".to_string()]);
    }

    // Attack: a crafted backup with secret names holding control characters, NUL, '*', or a
    // Windows/UNC/absolute path. Defense: bad names are refused one by one (reported, the rest
    // restored); path-like names are only names in the vault and never touch the filesystem.
    #[test]
    fn crafted_secret_names_are_refused_or_stay_names() {
        let dir = testing::setup();
        let store = store_in(&dir);
        let names = ["nul\0x", "line\nbreak", "star*", "../../escape", "..\\..\\escape", "/etc/passwd", "C:\\Windows\\x", "\\\\server\\share\\x", "fine"];
        let secrets = names
            .iter()
            .map(|n| BackupSecret { name: n.to_string(), category: None, username: None, notes: None, icon: None, color: None, value: Zeroizing::new(b"v".to_vec()), type_id: None, fields: None, egress: Vec::new(), commands: Vec::new(), visibility: None, tags: Vec::new() })
            .collect();
        let contents = BackupContents { created_at: Local::now().fixed_offset(), secrets, categories: BTreeMap::new(), icons: BTreeMap::new(), types: Vec::new(), accounts: BTreeMap::new() };
        let back = crafted(&dir, &contents);
        let before: Vec<String> = fs::read_dir(dir.parent().unwrap()).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().to_string()).collect();
        let r = restore(&store, &mut CategoryCatalog::in_dir(&dir), &SecretTypeCatalog::in_dir(&dir), &dir, &back, false).unwrap();
        // Control characters, '*', a ".." folder and a leading '/' (an empty first folder) are refused.
        assert_eq!(r.errors.len(), 5, "{:?}", r.errors);
        assert!(r.errors.iter().any(|e| e.starts_with("/etc/passwd")), "{:?}", r.errors);
        assert!(store.exists("fine").unwrap());
        for listed in store.list().unwrap() {
            assert!(!listed.name.chars().any(|c| c.is_control() || c == '*'), "{:?}", listed.name);
        }
        let after: Vec<String> = fs::read_dir(dir.parent().unwrap()).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().to_string()).collect();
        assert!(after.iter().all(|n| before.contains(n) || !n.contains("escape")), "nothing written next to the data folder");
        assert!(!Path::new("/etc/passwd.keylo").exists());
    }
}
