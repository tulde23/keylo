//! Keylo's phone API, over UniFFI: what the phone app (and later its autofill extensions) calls.
//!
//! One [`Vault`] per process, in the app's own data folder. Its key is held by the phone's hardware
//! through [`PlatformKeys`], which the app implements (Android Keystore, iOS Secure Enclave or
//! Keychain); unlocking unwraps it, right after the app has authenticated the person.
//!
//! Listing, searching and a secret's details never carry a secret value. A value leaves Rust only
//! through [`Vault::field_value`] (an explicit reveal or copy) or as a one-time code ([`Vault::totp`]).

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};

use keylo_core::secrets::{SecretDraft, SecretInfo};
use keylo_core::store::SecretStore;
use keylo_core::types::{self, FieldKind as CoreKind, SecretTypeCatalog, SecretTypeDefinition};
use keylo_core::categories::{CategoryCatalog, CategorySummary};
use keylo_core::{category, refs, search, Error as CoreError};
use keylo_platform::mobile::{self, HardwareKeys, MobileVault};
use zeroize::Zeroizing;

uniffi::setup_scaffolding!();

mod sync;
pub use sync::*;
mod tools;
mod activity;
pub use tools::*;
mod autofill;
pub use autofill::*;
mod passkey;
pub use passkey::*;
mod held;
pub use held::*;
mod edit_meta;
pub use edit_meta::*;
mod tags;
pub use tags::*;
mod folders;
pub use folders::*;
mod icons;
pub use icons::*;
mod doctor;
pub use doctor::*;
mod panic;
pub use panic::*;

// ---------------------------------------------------------------------------------------------
// Errors

/// What went wrong, for the app to show (each carries words fit for a person).
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum KeyloError {
    /// The vault is locked: unlock it first.
    #[error("Keylo is locked.")]
    Locked,
    /// The device's key refused: the person canceled, or hasn't authenticated just now.
    #[error("{message}")]
    KeyUnavailable { message: String },
    #[error("{message}")]
    NotFound { message: String },
    #[error("{message}")]
    Exists { message: String },
    /// Anything else (a bad name or setup key, a damaged vault…).
    #[error("{message}")]
    Failed { message: String },
}

impl From<CoreError> for KeyloError {
    fn from(e: CoreError) -> Self {
        let message = e.to_string();
        match e {
            CoreError::NotFound(_) => KeyloError::NotFound { message },
            CoreError::Exists(_) => KeyloError::Exists { message },
            _ => KeyloError::Failed { message },
        }
    }
}

type Result<T> = std::result::Result<T, KeyloError>;

/// What the app's [`PlatformKeys`] reports when the hardware key won't do it.
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum KeyError {
    /// The person canceled the prompt.
    #[error("Canceled.")]
    Canceled,
    /// The key can't be used now: no screen lock, not authenticated recently, invalidated…
    #[error("{message}")]
    Unavailable { message: String },
    #[error("{message}")]
    Failed { message: String },
}

impl From<uniffi::UnexpectedUniFFICallbackError> for KeyError {
    fn from(e: uniffi::UnexpectedUniFFICallbackError) -> Self {
        KeyError::Failed { message: e.reason }
    }
}

// ---------------------------------------------------------------------------------------------
// The hardware key, implemented by the app

/// The phone's hardware-held key, implemented by the app: an Android Keystore AES-GCM key usable only
/// just after the person authenticated, or an iOS Secure Enclave key (a Keychain key behind Face ID or
/// the passcode where there's none). Keylo wraps its vault key with it and never stores that key
/// unwrapped.
#[uniffi::export(with_foreign)]
pub trait PlatformKeys: Send + Sync {
    /// "android-keystore", "ios-secure-enclave", "ios-keychain". Recorded in the vault.
    fn kind(&self) -> String;
    /// Encrypts with the hardware key (made the first time).
    fn wrap(&self, plain: Vec<u8>) -> std::result::Result<Vec<u8>, KeyError>;
    /// Decrypts what `wrap` returned.
    fn unwrap(&self, wrapped: Vec<u8>) -> std::result::Result<Vec<u8>, KeyError>;
}

/// The app's keys as the platform layer sees them. Swappable: a reloaded JavaScript runtime (in
/// development) hands in a new implementation, and the old one must not be called again.
struct AppKeys(RwLock<Arc<dyn PlatformKeys>>);

/// The last refusal from the app's keys, so `unlock` can say so plainly (the vault wraps errors from
/// its key in its own words).
static KEY_REFUSAL: Mutex<Option<String>> = Mutex::new(None);

fn key_error(e: KeyError) -> CoreError {
    match e {
        KeyError::Canceled => CoreError::AccessDenied("Canceled.".into()),
        KeyError::Unavailable { message } => CoreError::AccessDenied(message),
        KeyError::Failed { message } => CoreError::msg(format!("The phone's key failed: {message}")),
    }
}

impl HardwareKeys for AppKeys {
    fn kind(&self) -> String {
        self.0.read().unwrap().kind()
    }
    fn wrap(&self, plain: &[u8]) -> keylo_core::Result<Vec<u8>> {
        let keys = self.0.read().unwrap().clone();
        keys.wrap(plain.to_vec()).map_err(key_error)
    }
    fn unwrap(&self, wrapped: &[u8]) -> keylo_core::Result<Zeroizing<Vec<u8>>> {
        let keys = self.0.read().unwrap().clone();
        keys.unwrap(wrapped.to_vec()).map(Zeroizing::new).map_err(|e| {
            if !matches!(e, KeyError::Failed { .. }) {
                *KEY_REFUSAL.lock().unwrap() = Some(e.to_string());
            }
            key_error(e)
        })
    }
}

// ---------------------------------------------------------------------------------------------
// Records

/// How a field is entered and shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FieldKind {
    Text,
    /// The account name; stored as the secret's username.
    Username,
    Url,
    Number,
    /// Secret, one line.
    Password,
    /// Secret, several lines (keys, notes).
    SecretText,
    /// A two-factor setup key (otpauth:// link or base32); shown as its current code.
    Totp,
    /// A photo (an ID card's front or back): secret, a `data:image/…;base64,` URL once revealed.
    Image,
}

impl From<CoreKind> for FieldKind {
    fn from(k: CoreKind) -> Self {
        match k {
            CoreKind::Text => FieldKind::Text,
            CoreKind::Username => FieldKind::Username,
            CoreKind::Url => FieldKind::Url,
            CoreKind::Number => FieldKind::Number,
            CoreKind::Password => FieldKind::Password,
            CoreKind::SecretText => FieldKind::SecretText,
            CoreKind::Totp => FieldKind::Totp,
            CoreKind::Image => FieldKind::Image,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FieldDef {
    pub id: String,
    pub label: String,
    pub kind: FieldKind,
    /// A secret field: kept encrypted, masked until revealed.
    pub secret: bool,
    /// Choices, for a field that has them (a database engine, a card brand).
    pub options: Vec<String>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct SecretType {
    pub id: String,
    pub name: String,
    pub fields: Vec<FieldDef>,
    /// One the user made (on any of their devices), not one of Keylo's built-ins.
    pub custom: bool,
    /// Its icon (a Fluent name like "Key24", or an uploaded picture "img…") and colour ("#RRGGBB"),
    /// as the user styled it.
    pub icon: Option<String>,
    pub color: Option<String>,
}

/// A secret in a list: never its value.
#[derive(Debug, Clone, uniffi::Record)]
pub struct SecretSummary {
    /// Its full path ("work/aws/console"): its identity.
    pub name: String,
    /// The last part of the path, how it reads in a list.
    pub title: String,
    pub folder: Option<String>,
    pub type_id: Option<String>,
    /// "Login", "API key"…; "Secret" for one without a type.
    pub type_name: String,
    pub username: Option<String>,
    /// A website or host to show under the title, where the type has one.
    pub subtitle: Option<String>,
    pub has_totp: bool,
    /// The icon to show, as the desktop shows it: the secret's own, else its folder's (or the nearest
    /// styled folder above it), else its type's. A Fluent name ("Key24") or an uploaded picture
    /// ("img…", see [`Vault::icon_image`]). A linked secret shows "Link24".
    pub icon: Option<String>,
    /// Its tile colour ("#RRGGBB"), by the same order. None: the theme's accent tile.
    pub color: Option<String>,
    /// When anything about it last changed. Milliseconds since 1970, like the dates below.
    pub updated_ms: i64,
    /// When it was added; None if it was added before Keylo kept this.
    pub created_ms: Option<i64>,
    /// When its value (a password, a key) last changed; None if not since Keylo kept this.
    pub secret_changed_ms: Option<i64>,
    /// When it was last used: shown, copied, filled or used by an agent, here or on a synced device.
    pub last_used_ms: Option<i64>,
    /// Why only the Keylo app shows it (agents, the command line and servers can't), if it's app only.
    /// The phone is the Keylo app, so it shows these; this is for a badge.
    pub app_only: Option<String>,
    /// Its tags ("1password" on what came from 1Password). Search finds them too ("tag:1password").
    pub tags: Vec<String>,
}

/// One field of a secret. Non-secret fields carry their value; secret fields only whether they're set.
#[derive(Debug, Clone, uniffi::Record)]
pub struct FieldInfo {
    pub def: FieldDef,
    pub value: Option<String>,
    pub is_set: bool,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct SecretDetail {
    pub summary: SecretSummary,
    pub notes: Option<String>,
    pub fields: Vec<FieldInfo>,
    /// Its custom fields, in order (keylo_core::custom_fields). A hidden one comes without its value:
    /// read it with [`Vault::field_value`] (its name as the field id), like a password.
    pub custom_fields: Vec<CustomFieldRecord>,
}

/// A custom field: an extra field a secret has beyond its type's own.
#[derive(Debug, Clone, uniffi::Record)]
pub struct CustomFieldRecord {
    pub name: String,
    /// Its value. In a [`SecretDetail`], None for a hidden one. In a [`SecretInput`], None keeps the
    /// stored value of the field with this name (a hidden one you didn't reveal).
    pub value: Option<String>,
    /// Shown masked and read behind the identity check, like a password.
    pub hidden: bool,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct TotpCode {
    pub code: String,
    pub seconds_left: u32,
    pub period: u32,
}

/// A secret to add, or the new state of one being edited.
#[derive(Debug, Clone, uniffi::Record)]
pub struct SecretInput {
    /// The name, or a path ("aws/console"); joined to `folder`.
    pub name: String,
    pub folder: Option<String>,
    /// A type id ("login"); none for a plain secret, whose one field is "value".
    pub type_id: Option<String>,
    /// Field values by id. When editing, a field left out keeps its value and an empty one clears it.
    pub fields: HashMap<String, String>,
    pub notes: Option<String>,
    /// Its custom fields, in order: None keeps the stored ones (or none, for a new secret), Some
    /// replaces them (an empty list clears them). Only a secret with a type can have them.
    #[uniffi(default = None)]
    pub custom_fields: Option<Vec<CustomFieldRecord>>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct VaultStatus {
    /// A vault has been made on this phone.
    pub exists: bool,
    pub unlocked: bool,
    /// How its key is held ("android-keystore", "ios-secure-enclave", "ios-keychain").
    pub protection: String,
    /// What's wrong with the vault, when something is: the lock screen shows the ways back instead
    /// of "Unlock" or "Create my vault". Found before unlocking (missing, damaged) or by the last
    /// unlock (changed outside Keylo, the phone's key gone).
    pub problem: Option<VaultProblem>,
    /// Keylo's words for the problem.
    pub problem_message: Option<String>,
    /// This phone was set up to sync: "Restore from sync" can bring its secrets back on the next sync.
    pub syncs: bool,
}

/// What's wrong with the vault (see keylo_core::vault_marker).
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum VaultProblem {
    /// A vault was made here (its marker says so), but its file is gone or empty.
    Missing,
    /// The file isn't a vault Keylo can open, or lost its key.
    Damaged,
    /// It was changed outside Keylo, so it isn't trusted.
    Untrusted,
    /// The phone's key that opens it is gone or was invalidated (the screen lock was removed, say).
    KeyMissing,
}

impl From<keylo_core::vault_marker::Problem> for VaultProblem {
    fn from(p: keylo_core::vault_marker::Problem) -> Self {
        use keylo_core::vault_marker::Problem as P;
        match p {
            P::Missing => VaultProblem::Missing,
            P::Damaged => VaultProblem::Damaged,
            P::Untrusted => VaultProblem::Untrusted,
            P::KeyMissing => VaultProblem::KeyMissing,
        }
    }
}

/// The problem the last unlock ran into, until an unlock works or a new vault is started.
static LAST_PROBLEM: Mutex<Option<(VaultProblem, String)>> = Mutex::new(None);

/// A security profile chosen on another device that this phone hasn't applied or set aside yet.
#[derive(Debug, Clone, uniffi::Record)]
pub struct ProfileOffer {
    /// relaxed, balanced, careful or paranoid.
    pub level: String,
    /// The device that chose it.
    pub device: String,
    /// It asks less than the phone's current level (the phone asks for biometrics before applying it).
    pub looser: bool,
}

/// The phone app's own settings (not secret; readable while locked).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, uniffi::Record)]
#[serde(rename_all = "camelCase", default)]
pub struct MobileSettings {
    /// Lock this long after the app leaves the screen (0: at once).
    pub lock_after_seconds: u32,
    /// Clear a copied value from the clipboard after this long, if it's still there.
    pub clipboard_clear_seconds: u32,
    /// The colour theme, as on the desktop: "quietviolet", "graphite", "ocean", "evergreen", "ember".
    pub theme: String,
    /// "system", "light" or "dark".
    pub mode: String,
    /// Unlock with biometrics only (no passcode or screen lock fallback). The app's hardware key is
    /// what enforces it: the app re-protects the key ([`Vault::reprotect_key`]) before saving this.
    pub require_biometrics: bool,
    /// "Keep 2FA codes separate": a one-time code can't be saved in a login that has a password
    /// (see keylo_core::two_factor). The Paranoid profile turns it on.
    pub keep_codes_separate: bool,
}

impl Default for MobileSettings {
    fn default() -> Self {
        MobileSettings {
            lock_after_seconds: 60,
            clipboard_clear_seconds: 30,
            theme: "quietviolet".into(),
            mode: "system".into(),
            require_biometrics: false,
            keep_codes_separate: false,
        }
    }
}

// ---------------------------------------------------------------------------------------------
// The vault

/// The id a plain (untyped) secret's single field goes by.
pub const PLAIN_FIELD: &str = "value";

struct Installed {
    vault: MobileVault,
    keys: Arc<AppKeys>,
    dir: PathBuf,
}

static INSTALLED: OnceLock<Installed> = OnceLock::new();
static UNLOCKED: AtomicBool = AtomicBool::new(false);
/// Serializes opening and locking (the app calls on one thread, but extensions may not).
static GATE: Mutex<()> = Mutex::new(());

/// Keylo's vault on this phone.
#[derive(uniffi::Object)]
pub struct Vault {
    store: SecretStore,
    dir: PathBuf,
}

#[uniffi::export]
impl Vault {
    /// Opens Keylo in `data_dir` (the app's private data folder), with the phone's hardware key. Starts
    /// locked. Once per process; a second call (a reloaded app) gets the same vault with the new keys.
    #[uniffi::constructor]
    pub fn new(data_dir: String, keys: Arc<dyn PlatformKeys>) -> Result<Arc<Self>> {
        let _g = GATE.lock().unwrap();
        let dir = PathBuf::from(&data_dir);
        let installed = match INSTALLED.get() {
            Some(i) => {
                if i.dir != dir {
                    return Err(KeyloError::Failed { message: format!("Keylo is already open in {}.", i.dir.display()) });
                }
                *i.keys.0.write().unwrap() = keys;
                i
            }
            None => {
                std::fs::create_dir_all(&dir).map_err(|e| KeyloError::Failed { message: format!("Couldn't make Keylo's folder: {e}") })?;
                // Everything in keylo-core finds its files through KEYLO_HOME. Set once, before any
                // other thread is started by Keylo.
                std::env::set_var("KEYLO_HOME", &dir);
                // Changes made here are the phone's in the audit log.
                keylo_core::changes::set_actor("phone");
                let app_keys = Arc::new(AppKeys(RwLock::new(keys)));
                let vault = mobile::install(dir.clone(), app_keys.clone());
                let _ = INSTALLED.set(Installed { vault, keys: app_keys, dir: dir.clone() });
                INSTALLED.get().unwrap()
            }
        };
        // A new app session starts locked.
        installed.vault.lock();
        UNLOCKED.store(false, Ordering::SeqCst);
        Ok(Arc::new(Vault { store: SecretStore::new(Some(&dir), None), dir }))
    }

    pub fn status(&self) -> VaultStatus {
        let i = installed();
        let problem = i.vault.health().map(|(p, m)| (VaultProblem::from(p), m)).or_else(|| LAST_PROBLEM.lock().unwrap().clone());
        VaultStatus {
            exists: i.vault.exists(),
            unlocked: UNLOCKED.load(Ordering::SeqCst),
            protection: i.vault.protection().to_string(),
            problem: problem.as_ref().map(|(p, _)| *p),
            problem_message: problem.map(|(_, m)| m),
            syncs: keylo_core::sync::config(&keylo_core::sync::Device { data_dir: i.dir.clone(), store: SecretStore::new(Some(&i.dir), None) })
                .ok()
                .flatten()
                .is_some(),
        }
    }

    /// Starts a new vault in place of a missing or damaged one: the old file is kept aside as
    /// keylo.db.damaged-<time> (with the files key), never deleted, and a phone that syncs is marked
    /// so its next sync brings its secrets back instead of deleting them anywhere. The next
    /// [`Vault::unlock`] makes the new vault. Returns where the old file went.
    pub fn start_new_vault(&self) -> Result<Option<String>> {
        let _g = GATE.lock().unwrap();
        let i = installed();
        UNLOCKED.store(false, Ordering::SeqCst);
        // The phone's key gone: the files key it wrapped can't open either, so it starts fresh too.
        let key_gone = LAST_PROBLEM.lock().unwrap().as_ref().is_some_and(|(p, _)| *p == VaultProblem::KeyMissing);
        let kept = i.vault.start_over(key_gone)?;
        *LAST_PROBLEM.lock().unwrap() = None;
        Ok(kept.map(|p| p.display().to_string()))
    }

    /// Unlocks with the hardware key, making the vault the first time. Call right after the app has
    /// authenticated the person (the key works only then).
    pub fn unlock(&self) -> Result<()> {
        let _g = GATE.lock().unwrap();
        let i = installed();
        *KEY_REFUSAL.lock().unwrap() = None;
        i.vault
            .unlock()
            .map_err(|e| match (KEY_REFUSAL.lock().unwrap().take(), e) {
                (Some(message), _) | (None, CoreError::AccessDenied(message)) => KeyloError::KeyUnavailable { message },
                (None, other) => other.into(),
            })
            .inspect_err(|e| {
                // A vault that can't open (rather than a canceled check) shows the ways back.
                let message = e.to_string();
                if let Some(p) = keylo_core::vault_marker::classify(&message) {
                    *LAST_PROBLEM.lock().unwrap() = Some((p.into(), message));
                }
            })?;
        *LAST_PROBLEM.lock().unwrap() = None;
        UNLOCKED.store(true, Ordering::SeqCst);
        Ok(())
    }

    /// Forgets the keys; nothing can be read until the next unlock.
    pub fn lock(&self) {
        let _g = GATE.lock().unwrap();
        installed().vault.lock();
        UNLOCKED.store(false, Ordering::SeqCst);
    }

    /// Wraps the vault's keys again under a new hardware key, after the app made one with a different
    /// guard (biometrics only, or not): [`PlatformKeys::wrap`] must use the new key and
    /// [`PlatformKeys::unwrap`] still open what the old one wrapped. Checks the new wraps open before
    /// writing them; on an error nothing changed and the app drops the new key. Needs Keylo unlocked
    /// and the person just authenticated (biometrics, so both keys accept it).
    pub fn reprotect_key(&self) -> Result<()> {
        let _g = GATE.lock().unwrap();
        ensure_unlocked()?;
        *KEY_REFUSAL.lock().unwrap() = None;
        installed().vault.reprotect().map_err(|e| match KEY_REFUSAL.lock().unwrap().take() {
            Some(message) => KeyloError::KeyUnavailable { message },
            None => e.into(),
        })
    }

    /// Every secret, sorted by path. No values.
    pub fn list(&self) -> Result<Vec<SecretSummary>> {
        self.search(None, None)
    }

    /// Secrets matching every word of `query`, best first (Keylo's forgiving search,
    /// keylo_core::search: name, folder, website, username, notes, type, non-secret fields; never
    /// values; nicknames like "amex" and small typos count; "type:login", "cat:work" and "tag:1password" narrow), in
    /// `folder` or any folder under it. Without a query, every secret by path.
    pub fn search(&self, query: Option<String>, folder: Option<String>) -> Result<Vec<SecretSummary>> {
        ensure_unlocked()?;
        let catalog = self.catalog();
        let types = catalog.all()?;
        let secrets: Vec<SecretInfo> = self
            .store
            .list()?
            .into_iter()
            .filter(|s| folder.as_deref().is_none_or(|f| s.category.as_deref().is_some_and(|c| category::is_under(c, f))))
            .collect();
        let folders = self.folder_styles(&secrets);
        let visibility = self.visibility();
        Ok(search::rank(&secrets, query.as_deref()).into_iter().map(|s| summary(s, &types, &folders, &visibility)).collect())
    }

    /// When `query` finds nothing: a close query that finds something ("githbuu" → "github"), for
    /// "Did you mean …?". None when there's nothing close, or `query` already finds something.
    pub fn search_suggestion(&self, query: String, folder: Option<String>) -> Result<Option<String>> {
        ensure_unlocked()?;
        let secrets: Vec<SecretInfo> = self
            .store
            .list()?
            .into_iter()
            .filter(|s| folder.as_deref().is_none_or(|f| s.category.as_deref().is_some_and(|c| category::is_under(c, f))))
            .collect();
        Ok(search::did_you_mean(&secrets, &query))
    }

    /// Every folder path in use, with the folders above them ("work", "work/aws"), sorted.
    pub fn folders(&self) -> Result<Vec<String>> {
        ensure_unlocked()?;
        let mut out: Vec<String> = Vec::new();
        // Folders with secrets, and empty ones made here or on another device (the folder catalog).
        let secrets = self.store.list()?;
        let made = CategoryCatalog::in_dir(&self.dir).all(&secrets).into_iter().map(|c| c.name);
        for c in self.store.categories()?.into_iter().chain(made) {
            let segs = category::segments(&c);
            for n in 1..=segs.len() {
                let path = segs[..n].join("/");
                if !out.iter().any(|x| keylo_core::eq_ic(x, &path)) {
                    out.push(path);
                }
            }
        }
        out.sort_by_key(|p| p.to_lowercase());
        Ok(out)
    }

    /// The secret types to choose from when adding one (built in, then the user's own).
    pub fn types(&self) -> Result<Vec<SecretType>> {
        Ok(self.catalog().all()?.iter().map(secret_type).collect())
    }

    /// A secret's details and fields. Secret fields say only whether they're set.
    pub fn secret(&self, name: String) -> Result<SecretDetail> {
        ensure_unlocked()?;
        let secret = self.store.get(&name)?;
        let types = self.catalog().all()?;
        let t = find_type(&types, secret.info.type_id.as_deref());
        let fields = match &t {
            Some(t) => {
                let values = types::read_fields(t, &secret.info, &secret.value, false);
                t.fields
                    .iter()
                    .map(|f| {
                        let v = values.get(&f.id).filter(|v| !v.is_empty());
                        FieldInfo { def: field_def(f), is_set: v.is_some(), value: if f.is_secret() { None } else { v.cloned() } }
                    })
                    .collect()
            }
            None => vec![FieldInfo { def: plain_def(&secret.value), is_set: !secret.value.is_empty(), value: None }],
        };
        let custom_fields = keylo_core::custom_fields::read(&secret.value)
            .iter()
            .map(|f| CustomFieldRecord { name: f.name.clone(), value: (!f.hidden).then(|| f.value.clone()), hidden: f.hidden })
            .collect();
        Ok(SecretDetail { summary: self.summary(&secret.info, &types), notes: secret.info.notes.clone(), fields, custom_fields })
    }

    /// One field's value: the explicit reveal (or copy). A one-time code field gives its setup key;
    /// use [`Vault::totp`] for the code.
    pub fn field_value(&self, name: String, field_id: String) -> Result<String> {
        let value = self.read_field(&name, &field_id)?;
        self.note_read("get", &name);
        Ok(value)
    }

    /// The current one-time code from a TOTP field, and how long it lasts.
    pub fn totp(&self, name: String, field_id: String) -> Result<TotpCode> {
        let key = Zeroizing::new(self.read_field(&name, &field_id)?);
        let code = keylo_core::totp::Totp::parse(&key)?.now();
        Ok(TotpCode { code: code.code, seconds_left: code.seconds_left as u32, period: code.period as u32 })
    }

    /// Adds a secret. Fails if its path is taken.
    pub fn add(&self, input: SecretInput) -> Result<SecretSummary> {
        ensure_unlocked()?;
        let types = self.catalog().all()?;
        let mut draft = draft(&input, &types, None, (None, None))?;
        if let Some(custom) = &input.custom_fields {
            let list: Vec<CoreCustomField> = custom.iter().map(|c| CoreCustomField::new(&c.name, c.value.as_deref().unwrap_or(""), c.hidden)).collect();
            draft.value = set_custom(&draft, &list)?;
        }
        let info = keylo_core::two_factor::save_checked(&self.store, &draft, None).map_err(in_app)?;
        Ok(self.summary(&info, &types))
    }

    /// Replaces a secret's details and fields (renaming or moving it when the path changes). Fields
    /// left out of `input.fields` keep their values; an empty value clears one.
    pub fn update(&self, original_name: String, input: SecretInput) -> Result<SecretSummary> {
        ensure_unlocked()?;
        let types = self.catalog().all()?;
        let existing = self.store.get(&original_name)?;
        let mut current: HashMap<String, String> = match find_type(&types, existing.info.type_id.as_deref()) {
            Some(t) => types::read_fields(&t, &existing.info, &existing.value, false).into_iter().collect(),
            None => types::decode_text(&existing.value).map(|v| HashMap::from([(PLAIN_FIELD.to_string(), v)])).unwrap_or_default(),
        };
        for (k, v) in &input.fields {
            current.insert(k.clone(), v.clone());
        }
        let merged = SecretInput { fields: current, ..input };
        let mut draft = draft(&merged, &types, Some(&existing.info), (existing.info.icon.clone(), existing.info.color.clone()))?;
        if let Some(custom) = &merged.custom_fields {
            // A hidden field sent back without its value keeps the stored one.
            let stored = keylo_core::custom_fields::read(&existing.value);
            let list: Vec<CoreCustomField> = custom
                .iter()
                .map(|c| {
                    let value = c.value.clone().or_else(|| stored.iter().find(|s| s.name.eq_ignore_ascii_case(c.name.trim())).map(|s| s.value.clone())).unwrap_or_default();
                    CoreCustomField::new(&c.name, &value, c.hidden)
                })
                .collect();
            draft.value = set_custom(&draft, &list)?;
        }
        let info = keylo_core::two_factor::save_checked(&self.store, &draft, Some(&original_name)).map_err(in_app)?;
        Ok(self.summary(&info, &types))
    }

    /// Deletes a secret. False when there was none.
    pub fn delete(&self, name: String) -> Result<bool> {
        ensure_unlocked()?;
        Ok(self.store.delete(&name)?)
    }

    /// An uploaded icon picture (a 128×128 PNG, synced from the desktop) as a data: URL, for an icon
    /// name "img…". None for any other name, or when the picture hasn't arrived.
    pub fn icon_image(&self, name: String) -> Option<String> {
        use base64::Engine;
        keylo_core::icons::load(&name).map(|png| format!("data:image/png;base64,{}", base64::engine::general_purpose::STANDARD.encode(png)))
    }

    /// Whether an icon picture is a dark mark on a clear background (it gets a light backing in
    /// dark mode, so it doesn't vanish). False when it isn't a stored picture.
    pub fn icon_is_dark_mark(&self, name: String) -> bool {
        keylo_core::icons::load(&name).is_some_and(|png| keylo_core::icons::is_dark_mark(&png))
    }

    /// This phone's settings. The color theme is the one shared by all devices (synced), when one
    /// was chosen; light or dark is this phone's own.
    pub fn settings(&self) -> MobileSettings {
        let mut s: MobileSettings = std::fs::read(self.settings_path()).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
        if let Some(t) = keylo_core::appearance::theme(&self.dir) {
            s.theme = t.to_string();
        }
        s
    }

    /// A profile chosen on another device, when it differs from `current` (this phone's level, None
    /// for Custom) and hasn't been applied or set aside here.
    pub fn profile_offer(&self, current: Option<String>) -> Option<ProfileOffer> {
        let p = keylo_core::profile::pending(&self.dir)?;
        if current.as_deref() == Some(p.level.as_str()) {
            return None;
        }
        let looser = keylo_core::profile::is_looser(current.as_deref().unwrap_or("balanced"), &p.level);
        Some(ProfileOffer { level: p.level, device: p.device, looser })
    }

    /// Sets aside (or, once applied, marks as handled) the offered profile.
    pub fn dismiss_profile_offer(&self) -> Result<()> {
        if let Some(p) = keylo_core::profile::pending(&self.dir) {
            keylo_core::profile::mark_handled(&self.dir, &p).map_err(|e| KeyloError::Failed { message: e.to_string() })?;
        }
        Ok(())
    }

    /// Offers the profile chosen on this phone to your other devices (they apply it when you say so).
    pub fn publish_profile(&self, level: String) -> Result<()> {
        let name = keylo_core::sync::device_name_in(&self.dir).unwrap_or_else(|| "Your phone".to_string());
        keylo_core::profile::publish(&self.dir, &level, None, &name).map_err(|e| KeyloError::Failed { message: e.to_string() })
    }

    pub fn set_settings(&self, settings: MobileSettings) -> Result<()> {
        let before = serde_json::to_value(self.settings()).unwrap_or_default();
        let after = serde_json::to_value(&settings).unwrap_or_default();
        let bytes = serde_json::to_vec_pretty(&settings).map_err(|e| KeyloError::Failed { message: e.to_string() })?;
        std::fs::write(self.settings_path(), bytes).map_err(|e| KeyloError::Failed { message: format!("Couldn't save settings: {e}") })?;
        keylo_core::appearance::set_theme(&self.dir, &settings.theme).map_err(|e| KeyloError::Failed { message: format!("Couldn't save the theme: {e}") })?;
        // The audit log names the settings that changed (never their values).
        let changed: Vec<String> = after
            .as_object()
            .map(|o| o.keys().filter(|k| before.get(k.as_str()) != after.get(k.as_str())).cloned().collect())
            .unwrap_or_default();
        if !changed.is_empty() {
            keylo_core::changes::record(&self.dir, keylo_core::changes::Change::new("settings").fields(&changed));
        }
        Ok(())
    }
}

impl Vault {
    fn catalog(&self) -> SecretTypeCatalog {
        SecretTypeCatalog::in_dir(&self.dir)
    }

    fn settings_path(&self) -> PathBuf {
        self.dir.join("mobile-settings.json")
    }

    /// Each folder's effective icon and colour (its own, else the nearest styled folder above it).
    fn folder_styles(&self, secrets: &[SecretInfo]) -> Vec<CategorySummary> {
        CategoryCatalog::in_dir(&self.dir).all(secrets)
    }

    /// One field's value, unlogged (a one-time code refreshes every 30 seconds; the reveal that showed
    /// it was the use).
    fn read_field(&self, name: &str, field_id: &str) -> Result<String> {
        ensure_unlocked()?;
        let name = name.to_string();
        let field_id = field_id.to_string();
        let secret = self.store.get(&name)?;
        let types = self.catalog().all()?;
        let value = match find_type(&types, secret.info.type_id.as_deref()) {
            // A type field by id, else a custom field by name.
            Some(t) if t.field(&field_id).is_none() => keylo_core::custom_fields::find(&secret.value, &field_id).map(|f| f.value.clone()),
            Some(t) => types::read_fields(&t, &secret.info, &secret.value, false).remove(&field_id),
            None if field_id == PLAIN_FIELD => types::decode_text(&secret.value),
            None => None,
        };
        value.ok_or_else(|| KeyloError::NotFound { message: format!("'{name}' has no value for '{field_id}'.") })
    }

    /// Logs a read of `name`'s value on the phone (the audit log, so other devices see it with sync,
    /// and its last-used date). Best effort.
    pub(crate) fn note_read(&self, operation: &str, name: &str) {
        let _ = keylo_core::access::audit_in(&self.dir, operation, &[name.to_string()], None, "you (phone)");
    }

    fn summary(&self, s: &SecretInfo, types: &[SecretTypeDefinition]) -> SecretSummary {
        summary(s, types, &self.folder_styles(std::slice::from_ref(s)), &self.visibility())
    }
}

fn installed() -> &'static Installed {
    INSTALLED.get().expect("Vault::new runs first")
}

/// A refusal from "Keep 2FA codes separate", worded for inside the app: the phone's switch is in
/// Settings → 2FA codes.
pub(crate) fn in_app(e: CoreError) -> KeyloError {
    keylo_core::two_factor::in_app(e, "Settings → 2FA codes").into()
}

fn ensure_unlocked() -> Result<()> {
    if UNLOCKED.load(Ordering::SeqCst) {
        Ok(())
    } else {
        Err(KeyloError::Locked)
    }
}

fn find_type(types: &[SecretTypeDefinition], id: Option<&str>) -> Option<SecretTypeDefinition> {
    let id = id?;
    types.iter().find(|t| keylo_core::eq_ic(&t.id, id)).cloned()
}

fn field_def(f: &types::FieldDefinition) -> FieldDef {
    FieldDef { id: f.id.clone(), label: f.label.clone(), kind: f.kind.into(), secret: f.is_secret(), options: f.options.clone().unwrap_or_default() }
}

fn secret_type(t: &SecretTypeDefinition) -> SecretType {
    SecretType {
        id: t.id.clone(),
        name: t.name.clone(),
        fields: t.fields.iter().map(field_def).collect(),
        custom: !t.is_built_in,
        icon: t.icon.clone(),
        color: t.color.clone(),
    }
}

/// A plain secret's one field: several lines when its value has them.
fn plain_def(value: &[u8]) -> FieldDef {
    let multi = value.contains(&b'\n');
    FieldDef {
        id: PLAIN_FIELD.into(),
        label: "Value".into(),
        kind: if multi { FieldKind::SecretText } else { FieldKind::Password },
        secret: true,
        options: vec![],
    }
}

fn summary(s: &SecretInfo, types: &[SecretTypeDefinition], folders: &[CategorySummary], visibility: &keylo_core::visibility::Visibility) -> SecretSummary {
    let t = find_type(types, s.type_id.as_deref());
    let folder = s.category.as_deref().and_then(|c| folders.iter().find(|f| keylo_core::eq_ic(&f.name, c)));
    // The desktop's order (SecretIcon in app/src/components/ui.tsx): own, linked, folder, type.
    let icon = s
        .icon
        .clone()
        .or_else(|| refs::is_linked(s).then(|| "Link24".to_string()))
        .or_else(|| folder.and_then(|f| f.icon.clone()))
        .or_else(|| t.as_ref().and_then(|t| t.icon.clone()));
    let color = s.color.clone().or_else(|| folder.and_then(|f| f.color.clone())).or_else(|| t.as_ref().and_then(|t| t.color.clone()));
    let has_totp = t.as_ref().is_some_and(|t| t.fields.iter().any(|f| f.kind == CoreKind::Totp && s.fields.contains_key(&f.id)));
    let subtitle = ["url", "host", "endpoint", "imap_server", "address"].iter().find_map(|k| s.fields.get(*k).cloned());
    SecretSummary {
        name: s.name.clone(),
        title: category::leaf(&s.name).to_string(),
        folder: s.category.clone(),
        type_id: s.type_id.clone(),
        type_name: t.map(|t| t.name).unwrap_or_else(|| "Secret".into()),
        username: s.username.clone(),
        subtitle,
        has_totp,
        icon,
        color,
        updated_ms: s.updated_at.timestamp_millis(),
        created_ms: s.created_at.map(|d| d.timestamp_millis()),
        secret_changed_ms: s.secret_changed_at.map(|d| d.timestamp_millis()),
        last_used_ms: s.last_used_at.map(|d| d.timestamp_millis()),
        app_only: visibility.app_only(s).map(|r| keylo_core::visibility::explain(&r)),
        tags: s.tags.clone(),
    }
}

/// The draft to save for `input`. `existing` is the secret being edited: a plain secret keeps its
/// username (typed ones carry it as a field); egress and command rules are always kept.
/// A draft's value with its custom fields set: only a typed secret can have them (a plain one with
/// none is left as it is).
fn set_custom(draft: &SecretDraft, list: &[CoreCustomField]) -> Result<Zeroizing<Vec<u8>>> {
    if draft.type_id.is_none() {
        if list.is_empty() {
            return Ok(draft.value.clone());
        }
        return Err(KeyloError::Failed { message: "Only a secret with a type can have custom fields. Choose a type for it first.".into() });
    }
    Ok(keylo_core::custom_fields::set(&draft.value, list)?)
}

fn draft(
    input: &SecretInput,
    types: &[SecretTypeDefinition],
    existing: Option<&SecretInfo>,
    style: (Option<String>, Option<String>),
) -> Result<SecretDraft> {
    let folder = input.folder.as_deref().map(str::trim).filter(|f| !f.is_empty()).map(str::to_string);
    let notes = input.notes.as_deref().map(str::trim).filter(|n| !n.is_empty()).map(str::to_string);
    match input.type_id.as_deref().filter(|t| !t.is_empty()) {
        Some(id) => {
            let t = find_type(types, Some(id)).ok_or_else(|| KeyloError::Failed { message: format!("There's no secret type '{id}'.") })?;
            // Only this type's fields (a type change drops the old type's other fields).
            let fields = input
                .fields
                .iter()
                .filter(|(k, v)| t.field(k).is_some() && !v.is_empty())
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            // A type with a password (a login, an API key) needs one. Others (a Web profile, an
            // Identity without photos) can be saved with plain fields alone: their encrypted value is
            // then a hidden hash of those fields (keylo_core::types::FIELDS_HASH).
            let filled = |f: &keylo_core::types::FieldDefinition| input.fields.get(&f.id).is_some_and(|v| !v.is_empty());
            let needs_secret = t.fields.iter().any(|f| f.kind == CoreKind::Password) || !t.fields.iter().any(|f| !f.is_secret() && filled(f));
            if needs_secret && !t.fields.iter().any(|f| f.is_secret() && filled(f)) {
                return Err(KeyloError::Failed { message: format!("Enter at least one secret field for this {}.", t.name.to_lowercase()) });
            }
            Ok(types::typed_draft(&t, &input.name, &fields, folder, notes, style.0, style.1)?)
        }
        None => {
            let value = input.fields.get(PLAIN_FIELD).cloned().unwrap_or_default();
            if value.is_empty() {
                return Err(KeyloError::Failed { message: "Enter the secret's value.".into() });
            }
            Ok(SecretDraft {
                name: input.name.clone(),
                value: Zeroizing::new(value.into_bytes()),
                category: folder,
                username: existing.and_then(|e| e.username.clone()),
                notes,
                icon: style.0,
                color: style.1,
                ..Default::default()
            })
        }
    }
}

use keylo_core::custom_fields::CustomField as CoreCustomField;

#[cfg(test)]
mod tests;
