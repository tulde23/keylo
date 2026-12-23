//! Passkeys on the phone: the system's passkey screen (Android's Credential Manager, iOS's
//! credential provider) asks Keylo to make one when the person signs up somewhere, and to sign in
//! with one later. The person confirms it's them in Keylo's own screen first. The private key never
//! leaves the vault: Keylo signs here and hands back only the reply the website expects.
//! The authenticator itself is keylo_core::passkey.

use std::collections::{BTreeMap, HashMap};

use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use base64::Engine;
use keylo_core::passkey::{self as core_passkey, ClientData, CreateOptions, GetOptions, Passkey};
use keylo_core::types;

use crate::{ensure_unlocked, find_type, KeyloError, Result, SecretInput, SecretSummary, Vault};

/// Where the request came from, as the phone reports it.
#[derive(Debug, Clone, uniffi::Record)]
pub struct PasskeyCaller {
    /// "https://example.com" from a browser the phone trusts, or "android:apk-key-hash:…" for an app.
    pub origin: String,
    /// A browser makes its own clientDataJSON and passes only its SHA-256 (32 bytes, base64url).
    /// None for an app: Keylo then makes clientDataJSON from the request and `origin`.
    pub client_data_hash: Option<String>,
    /// An app: its package name, as the phone reports it.
    #[uniffi(default = None)]
    pub package_name: Option<String>,
    /// An app: the site's Digital Asset Links, the JSON at https://<site>/.well-known/assetlinks.json,
    /// when the phone could fetch it. An app may use the site's passkeys when they list it.
    #[uniffi(default = None)]
    pub asset_links: Option<String>,
    /// An app the site's asset links don't list: the person confirmed in Keylo that it belongs to the
    /// site. Keylo remembers that for this site and the app's certificate.
    #[uniffi(default = false)]
    pub confirmed: bool,
}

/// A passkey Keylo just made: the new secret, and the reply to hand back to the website or app.
#[derive(Debug, Clone, uniffi::Record)]
pub struct PasskeyCreated {
    pub summary: SecretSummary,
    pub response_json: String,
}

/// A passkey the system can offer under "Sign in with", while Keylo is locked: names only, never
/// the key. `credential_id` is base64url, the way the website knows it.
#[derive(Debug, Clone, uniffi::Record)]
pub struct PasskeyEntry {
    pub name: String,
    pub rp_id: String,
    pub user_name: String,
    pub display_name: String,
    pub credential_id: String,
    /// The site's id for the account, base64url (iOS lists a passkey with it).
    pub user_handle: String,
}

/// A passkey Keylo just made for iOS, which asks with the request's parts and wants the raw reply.
#[derive(Debug, Clone, uniffi::Record)]
pub struct PasskeyRegistration {
    pub summary: SecretSummary,
    pub credential_id: Vec<u8>,
    pub attestation_object: Vec<u8>,
}

/// A sign-in for iOS: the raw parts of the assertion.
#[derive(Debug, Clone, uniffi::Record)]
pub struct PasskeyAssertion {
    pub credential_id: Vec<u8>,
    pub user_handle: Vec<u8>,
    pub authenticator_data: Vec<u8>,
    pub signature: Vec<u8>,
}

/// The site a request is for (its "rp id"), so the phone can say "Create a passkey for example.com?"
/// before anything is unlocked.
#[derive(Debug, Clone, uniffi::Record)]
pub struct PasskeyRequestInfo {
    pub rp_id: String,
    pub user_name: Option<String>,
    pub display_name: Option<String>,
}

fn failed(e: impl std::fmt::Display) -> KeyloError {
    KeyloError::Failed { message: e.to_string() }
}

/// The words for an app Keylo can't vouch for, which the phone shows to ask the person.
pub const UNVERIFIED_APP: &str = "Keylo can't confirm this app belongs to";

/// What a passkey reply's client data is for this caller, once it may use `rp_id`'s passkeys: a
/// website on the site, or an app the site's asset links list or the person confirmed (remembered).
fn client_data(vault: &Vault, caller: &PasskeyCaller, rp_id: &str) -> Result<ClientData> {
    let origin = caller.origin.trim();
    if origin.starts_with(core_passkey::APP_ORIGIN_PREFIX) {
        if !vault.app_may_use(rp_id, caller) {
            return Err(failed(format!("{UNVERIFIED_APP} {rp_id}.")));
        }
        if caller.confirmed {
            vault.remember_passkey_app(rp_id, caller)?;
        }
    } else if !core_passkey::origin_fits(rp_id, origin) {
        return Err(failed(format!("{origin} can't use a passkey for {rp_id}.")));
    }
    match caller.client_data_hash.as_deref().map(str::trim).filter(|h| !h.is_empty()) {
        Some(h) => {
            let bytes = B64.decode(h.trim_end_matches('=')).map_err(|_| failed("The browser's request is damaged."))?;
            let hash: [u8; 32] = bytes.try_into().map_err(|_| failed("The browser's request is damaged."))?;
            Ok(ClientData::Hash(hash))
        }
        None => Ok(ClientData::Origin(origin.to_string())),
    }
}

fn is_passkey(type_id: Option<&str>) -> bool {
    type_id.is_some_and(|t| t.eq_ignore_ascii_case(core_passkey::TYPE_ID))
}

pub(crate) fn entry(s: &keylo_core::secrets::SecretInfo) -> Option<PasskeyEntry> {
    if !is_passkey(s.type_id.as_deref()) {
        return None;
    }
    let field = |k: &str| s.fields.get(k).map(|v| v.trim().to_string()).unwrap_or_default();
    let rp_id = field("rp_id");
    let credential_id = field("credential_id");
    if rp_id.is_empty() || credential_id.is_empty() {
        return None;
    }
    Some(PasskeyEntry {
        name: s.name.clone(),
        rp_id,
        user_name: s.username.clone().unwrap_or_else(|| field("username")),
        display_name: field("display_name"),
        credential_id,
        user_handle: field("user_handle"),
    })
}

fn hash32(bytes: &[u8]) -> Result<[u8; 32]> {
    bytes.try_into().map_err(|_| failed("The sign-in request is damaged."))
}

#[uniffi::export]
impl Vault {
    /// Reads a sign-up (`create` true) or sign-in request enough to show the person what it's for.
    /// Needs no unlocking: the request carries nothing secret.
    pub fn passkey_request_info(&self, request_json: String, create: bool) -> Result<PasskeyRequestInfo> {
        if create {
            let o = CreateOptions::parse(&request_json)?;
            Ok(PasskeyRequestInfo { rp_id: o.rp_id, user_name: Some(o.user_name), display_name: Some(o.display_name) })
        } else {
            let o = GetOptions::parse(&request_json)?;
            Ok(PasskeyRequestInfo { rp_id: o.rp_id, user_name: None, display_name: None })
        }
    }

    /// Whether `caller` may use `rp_id`'s passkeys without asking the person: a website on the site,
    /// or an app the site's asset links (`caller.asset_links`) list, or that the person confirmed
    /// for this site before. False means the phone should ask first ("Is this app really the
    /// site's?") and pass `confirmed` if they say yes.
    pub fn passkey_caller_trusted(&self, rp_id: String, caller: PasskeyCaller) -> bool {
        let rp_id = rp_id.trim().to_lowercase();
        let origin = caller.origin.trim();
        if origin.starts_with(core_passkey::APP_ORIGIN_PREFIX) {
            self.app_may_use(&rp_id, &PasskeyCaller { confirmed: false, ..caller })
        } else {
            core_passkey::origin_fits(&rp_id, origin)
        }
    }

    /// Every passkey in the vault, by name and site, for the system's list while Keylo is locked
    /// (the phone keeps it with the autofill index).
    pub fn passkey_entries(&self) -> Result<Vec<PasskeyEntry>> {
        ensure_unlocked()?;
        Ok(self.store.list()?.iter().filter_map(entry).collect())
    }

    /// The passkeys that fit a sign-in request: this site's, and only the ones it asked for when it
    /// named any.
    pub fn passkey_matches(&self, request_json: String) -> Result<Vec<PasskeyEntry>> {
        ensure_unlocked()?;
        let o = GetOptions::parse(&request_json)?;
        let allow: Vec<String> = o.allow.iter().map(|id| B64.encode(id)).collect();
        Ok(self
            .passkey_entries()?
            .into_iter()
            .filter(|e| e.rp_id.eq_ignore_ascii_case(&o.rp_id) && (allow.is_empty() || allow.contains(&e.credential_id)))
            .collect())
    }

    /// Makes a passkey for a sign-up and saves it (in `folder`, if given) as a Passkey secret named
    /// after the site, with " 2", " 3"… when that's taken. Refused when the site already has one of
    /// the passkeys it listed as "don't make another".
    pub fn passkey_create(&self, request_json: String, caller: PasskeyCaller, folder: Option<String>) -> Result<PasskeyCreated> {
        ensure_unlocked()?;
        let options = CreateOptions::parse(&request_json)?;
        let data = client_data(self, &caller, &options.rp_id)?;
        let secrets = self.store.list()?;
        if !options.exclude.is_empty() {
            let excluded: Vec<String> = options.exclude.iter().map(|id| B64.encode(id)).collect();
            if let Some(e) = secrets.iter().filter_map(entry).find(|e| e.rp_id.eq_ignore_ascii_case(&options.rp_id) && excluded.contains(&e.credential_id)) {
                return Err(KeyloError::Exists { message: format!("Keylo already has a passkey for {} ({}).", options.rp_id, e.name) });
            }
        }
        let p = Passkey::generate(&options.rp_id, &options.user_handle, &options.user_name, &options.display_name)?;
        let response_json = core_passkey::registration_response(&p, &options, &data)?;
        let summary = self.save_passkey(&p, &secrets, folder)?;
        Ok(PasskeyCreated { summary, response_json })
    }

    /// iOS's sign-up: as [`Vault::passkey_create`], from the request's parts. iOS has already checked
    /// the website or app may use `rp_id`, and gives the client data's SHA-256 (32 bytes).
    pub fn passkey_register(
        &self,
        rp_id: String,
        user_name: String,
        user_handle: Vec<u8>,
        client_data_hash: Vec<u8>,
        exclude: Vec<Vec<u8>>,
        folder: Option<String>,
    ) -> Result<PasskeyRegistration> {
        ensure_unlocked()?;
        hash32(&client_data_hash)?;
        let secrets = self.store.list()?;
        let excluded: Vec<String> = exclude.iter().map(|id| B64.encode(id)).collect();
        if let Some(e) = secrets.iter().filter_map(entry).find(|e| e.rp_id.eq_ignore_ascii_case(&rp_id) && excluded.contains(&e.credential_id)) {
            return Err(KeyloError::Exists { message: format!("Keylo already has a passkey for {rp_id} ({}).", e.name) });
        }
        let p = Passkey::generate(&rp_id, &user_handle, &user_name, &user_name)?;
        let attestation_object = p.attestation_object()?;
        let summary = self.save_passkey(&p, &secrets, folder)?;
        Ok(PasskeyRegistration { summary, credential_id: p.credential_id.clone(), attestation_object })
    }

    /// iOS's sign-in with the passkey `name`, for `rp_id`; `allow` is the site's list of passkeys it
    /// will take (empty: any of its own).
    pub fn passkey_assert(&self, name: String, rp_id: String, client_data_hash: Vec<u8>, allow: Vec<Vec<u8>>) -> Result<PasskeyAssertion> {
        ensure_unlocked()?;
        let hash = hash32(&client_data_hash)?;
        let p = self.read_passkey(&name)?;
        if !p.is_allowed(&rp_id, &allow) {
            return Err(failed("That passkey isn't one this site asked for."));
        }
        let (authenticator_data, signature) = p.sign(&hash)?;
        self.note_read("passkey used", &name);
        Ok(PasskeyAssertion { credential_id: p.credential_id.clone(), user_handle: p.user_handle.clone(), authenticator_data, signature })
    }

    /// The passkeys for `rp_id`, only those in `allow` (base64url) when it names any.
    pub fn passkeys_for_site(&self, rp_id: String, allow: Vec<String>) -> Result<Vec<PasskeyEntry>> {
        let allow: Vec<String> = allow.iter().map(|a| a.trim_end_matches('=').to_string()).collect();
        Ok(self
            .passkey_entries()?
            .into_iter()
            .filter(|e| e.rp_id.eq_ignore_ascii_case(&rp_id) && (allow.is_empty() || allow.contains(&e.credential_id)))
            .collect())
    }

    /// Signs in with the passkey `name`: the reply the website or app expects. The phone asks the
    /// person to confirm it's them first.
    pub fn passkey_get(&self, name: String, request_json: String, caller: PasskeyCaller) -> Result<String> {
        ensure_unlocked()?;
        let options = GetOptions::parse(&request_json)?;
        let data = client_data(self, &caller, &options.rp_id)?;
        let p = self.read_passkey(&name)?;
        let reply = core_passkey::assertion_response(&p, &options, &data)?;
        self.note_read("passkey used", &name);
        Ok(reply)
    }
}

impl Vault {
    /// How an app is remembered for a site: its package and certificate hash.
    fn app_key(caller: &PasskeyCaller) -> Option<String> {
        let cert = core_passkey::app_cert(&caller.origin)?;
        let package = caller.package_name.as_deref().map(str::trim).filter(|p| !p.is_empty())?;
        Some(format!("{package}#{}", B64.encode(cert)))
    }

    /// Whether the app `caller` may use `rp_id`'s passkeys: its asset links, the person's
    /// confirmation now, or one remembered for this site and certificate.
    fn app_may_use(&self, rp_id: &str, caller: &PasskeyCaller) -> bool {
        let package = caller.package_name.as_deref().map(str::trim).unwrap_or_default();
        let remembered = Self::app_key(caller).is_some_and(|k| self.lists().passkey_apps.get(rp_id).is_some_and(|apps| apps.contains(&k)));
        core_passkey::app_fits(rp_id, &caller.origin, package, caller.asset_links.as_deref(), caller.confirmed || remembered)
    }

    fn remember_passkey_app(&self, rp_id: &str, caller: &PasskeyCaller) -> Result<()> {
        let Some(k) = Self::app_key(caller) else { return Ok(()) };
        let mut lists = self.lists();
        let apps = lists.passkey_apps.entry(rp_id.to_string()).or_default();
        if !apps.contains(&k) {
            apps.push(k);
            self.save_lists(&lists)?;
        }
        Ok(())
    }

    /// The passkey secret `name`, with its key.
    fn read_passkey(&self, name: &str) -> Result<Passkey> {
        let secret = self.store.get(name)?;
        if !is_passkey(secret.info.type_id.as_deref()) {
            return Err(failed(format!("'{name}' isn't a passkey.")));
        }
        let all = self.catalog().all()?;
        let t = find_type(&all, secret.info.type_id.as_deref()).ok_or_else(|| KeyloError::NotFound { message: "Keylo is missing its Passkey type.".into() })?;
        let fields: BTreeMap<String, String> = types::read_fields(&t, &secret.info, &secret.value, false);
        Ok(Passkey::from_fields(&fields)?)
    }

    /// Saves a new passkey (in `folder`, if given) as a Passkey secret named after the site, with
    /// " 2", " 3"… when that's taken.
    fn save_passkey(&self, p: &Passkey, secrets: &[keylo_core::secrets::SecretInfo], folder: Option<String>) -> Result<SecretSummary> {
        let folder = folder.map(|f| f.trim().to_string()).filter(|f| !f.is_empty());
        let base = p.rp_id.replace('/', "-");
        let taken: Vec<String> = secrets.iter().map(|s| s.name.to_lowercase()).collect();
        let full = |n: &str| match &folder {
            Some(f) => format!("{f}/{n}").to_lowercase(),
            None => n.to_lowercase(),
        };
        let mut name = base.clone();
        let mut i = 2;
        while taken.contains(&full(&name)) {
            name = format!("{base} {i}");
            i += 1;
        }
        let fields: HashMap<String, String> = p.to_fields().into_iter().collect();
        self.add(SecretInput { name, folder, type_id: Some(core_passkey::TYPE_ID.into()), fields, notes: None, custom_fields: None })
    }
}
