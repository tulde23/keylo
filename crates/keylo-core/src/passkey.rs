//! **Passkeys**: Keylo as a WebAuthn authenticator. A passkey is a secret of the built-in `passkey`
//! type: a P-256 private key for one account on one site (the relying party), with what's needed to
//! find it again. Keylo makes it when a site asks to create one, and signs with it when the site
//! asks you to sign in. The private key never leaves the vault: sites get only the public key and
//! signatures, and a passkey is always app-only, so agents, the CLI and `keylo run` never see it
//! (see [`crate::visibility`]).
//!
//! The phone and desktop hand Keylo the site's request as WebAuthn JSON (the
//! `PublicKeyCredentialCreationOptions` / `RequestOptions` a page passes to `navigator.credentials`)
//! and take back WebAuthn JSON. This module turns one into the other:
//!
//! - [`CreateOptions::parse`] and [`GetOptions::parse`] read a request.
//! - [`Passkey::generate`] makes a passkey; [`registration_response`] is the reply to "create".
//! - [`assertion_response`] signs in with one.
//!
//! What it produces, per the WebAuthn and CTAP2 specs:
//!
//! - Algorithm ES256 (ECDSA on P-256 with SHA-256, COSE -7): every site accepts it.
//! - Attestation "none", with Keylo's AAGUID: no device certificate, so nothing identifies the phone.
//! - Flags: user present and verified (Keylo always asks for your fingerprint, face or screen lock
//!   first), backup eligible and backed up (a passkey syncs like any secret).
//! - A signature counter of 0, as synced passkeys use: there's no one copy to count on.

use std::collections::BTreeMap;

use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use base64::Engine as _;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use p256::pkcs8::{DecodePrivateKey, EncodePrivateKey, EncodePublicKey};
use rand::Rng;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{Error, Result};

/// The secret type that holds passkeys.
pub const TYPE_ID: &str = "passkey";

/// Keylo's authenticator id (AAGUID), the same on every device, so a site can show "Keylo" beside
/// the passkey without learning which device made it.
pub const AAGUID: [u8; 16] = [0xaf, 0x67, 0x84, 0xc1, 0x1b, 0x77, 0x40, 0x31, 0xae, 0xe4, 0xce, 0x6a, 0x1c, 0xbb, 0x25, 0x03];

/// COSE algorithm id for ES256.
pub const ES256: i64 = -7;

const FLAG_UP: u8 = 0x01; // user present
const FLAG_UV: u8 = 0x04; // user verified
const FLAG_BE: u8 = 0x08; // backup eligible
const FLAG_BS: u8 = 0x10; // backed up
const FLAG_AT: u8 = 0x40; // attested credential data included

/// The longest user handle WebAuthn allows.
const MAX_USER_HANDLE: usize = 64;

/// A passkey: one key for one account on one site.
#[derive(Clone)]
pub struct Passkey {
    /// The relying party id: the site's domain, such as "example.com".
    pub rp_id: String,
    /// The account's name at the site (often an email).
    pub user_name: String,
    /// The name the site shows for the account.
    pub display_name: String,
    /// The site's id for the account (opaque bytes, at most 64).
    pub user_handle: Vec<u8>,
    /// This passkey's id, which the site keeps to ask for it again.
    pub credential_id: Vec<u8>,
    /// The private key, PKCS#8 DER.
    key: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for Passkey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Passkey")
            .field("rp_id", &self.rp_id)
            .field("user_name", &self.user_name)
            .field("credential_id", &B64.encode(&self.credential_id))
            .finish_non_exhaustive()
    }
}

impl Passkey {
    /// A new passkey for this account on this site.
    pub fn generate(rp_id: &str, user_handle: &[u8], user_name: &str, display_name: &str) -> Result<Passkey> {
        check_rp_id(rp_id)?;
        if user_handle.is_empty() || user_handle.len() > MAX_USER_HANDLE {
            return Err(Error::msg("The site's account id must be 1 to 64 bytes."));
        }
        // A uniformly random private key: 32 bytes from the OS, drawn again in the vanishingly rare
        // case they're zero or not below the curve order.
        let signing = loop {
            let mut bytes = Zeroizing::new([0u8; 32]);
            rand::rand_core::UnwrapErr(rand::rngs::SysRng).fill_bytes(&mut bytes[..]);
            if let Ok(key) = SigningKey::from_slice(&bytes[..]) {
                break key;
            }
        };
        let key = signing.to_pkcs8_der().map_err(|e| Error::msg(format!("Couldn't save the passkey's key: {e}")))?;
        let mut credential_id = vec![0u8; 16];
        rand::rand_core::UnwrapErr(rand::rngs::SysRng).fill_bytes(&mut credential_id);
        Ok(Passkey {
            rp_id: rp_id.to_string(),
            user_name: user_name.to_string(),
            display_name: display_name.to_string(),
            user_handle: user_handle.to_vec(),
            credential_id,
            key: Zeroizing::new(key.as_bytes().to_vec()),
        })
    }

    /// A passkey another app made, from an export: its P-256 private key as PKCS#8 DER.
    pub fn from_parts(rp_id: &str, user_name: &str, display_name: &str, user_handle: &[u8], credential_id: &[u8], pkcs8: &[u8]) -> Result<Passkey> {
        let rp_id = rp_id.trim().to_lowercase();
        check_rp_id(&rp_id)?;
        if user_handle.is_empty() || user_handle.len() > MAX_USER_HANDLE {
            return Err(Error::msg("The site's account id must be 1 to 64 bytes."));
        }
        if credential_id.is_empty() || credential_id.len() > 1023 {
            return Err(Error::msg("The passkey's id is missing or too long."));
        }
        let p = Passkey {
            rp_id,
            user_name: user_name.to_string(),
            display_name: display_name.to_string(),
            user_handle: user_handle.to_vec(),
            credential_id: credential_id.to_vec(),
            key: Zeroizing::new(pkcs8.to_vec()),
        };
        p.signing_key().map_err(|_| Error::msg("The passkey's key isn't a P-256 key Keylo can use."))?;
        Ok(p)
    }

    fn signing_key(&self) -> Result<SigningKey> {
        SigningKey::from_pkcs8_der(&self.key).map_err(|_| Error::msg("This passkey's key is damaged."))
    }

    fn verifying_key(&self) -> Result<VerifyingKey> {
        Ok(*self.signing_key()?.verifying_key())
    }

    /// The public key as COSE_Key (kty EC2, alg ES256, crv P-256, x, y), in CTAP2's canonical order.
    pub fn public_key_cose(&self) -> Result<Vec<u8>> {
        let point = self.verifying_key()?.to_sec1_point(false);
        let (x, y) = (point.x().ok_or_else(bad_point)?, point.y().ok_or_else(bad_point)?);
        let mut c = Cbor::default();
        c.map(5);
        c.int(1);
        c.int(2); // kty: EC2
        c.int(3);
        c.int(ES256); // alg
        c.int(-1);
        c.int(1); // crv: P-256
        c.int(-2);
        c.bytes(x);
        c.int(-3);
        c.bytes(y);
        Ok(c.0)
    }

    /// The public key as X.509 SubjectPublicKeyInfo DER (what `getPublicKey()` returns).
    pub fn public_key_spki(&self) -> Result<Vec<u8>> {
        Ok(self.verifying_key()?.to_public_key_der().map_err(|e| Error::msg(e.to_string()))?.as_bytes().to_vec())
    }

    /// Authenticator data: SHA-256 of the RP id, flags, a zero counter, and (when creating) the
    /// attested credential data.
    pub fn authenticator_data(&self, attested: bool) -> Result<Vec<u8>> {
        let mut out = Sha256::digest(self.rp_id.as_bytes()).to_vec();
        let mut flags = FLAG_UP | FLAG_UV | FLAG_BE | FLAG_BS;
        if attested {
            flags |= FLAG_AT;
        }
        out.push(flags);
        out.extend_from_slice(&0u32.to_be_bytes());
        if attested {
            out.extend_from_slice(&AAGUID);
            out.extend_from_slice(&(self.credential_id.len() as u16).to_be_bytes());
            out.extend_from_slice(&self.credential_id);
            out.extend_from_slice(&self.public_key_cose()?);
        }
        Ok(out)
    }

    /// The attestation object for a new passkey: format "none", no statement.
    pub fn attestation_object(&self) -> Result<Vec<u8>> {
        let auth = self.authenticator_data(true)?;
        let mut c = Cbor::default();
        c.map(3);
        c.text("fmt");
        c.text("none");
        c.text("attStmt");
        c.map(0);
        c.text("authData");
        c.bytes(&auth);
        Ok(c.0)
    }

    /// Signs in: authenticator data, and the DER ECDSA signature over it and the client data hash.
    pub fn sign(&self, client_data_hash: &[u8; 32]) -> Result<(Vec<u8>, Vec<u8>)> {
        let auth = self.authenticator_data(false)?;
        let mut message = auth.clone();
        message.extend_from_slice(client_data_hash);
        let signature: Signature = self.signing_key()?.sign(&message);
        Ok((auth, signature.to_der().as_bytes().to_vec()))
    }

    /// The secret's fields, by the `passkey` type's field ids. `private_key` is the secret value.
    pub fn to_fields(&self) -> BTreeMap<String, String> {
        let mut m = BTreeMap::new();
        m.insert("rp_id".into(), self.rp_id.clone());
        m.insert("username".into(), self.user_name.clone());
        m.insert("display_name".into(), self.display_name.clone());
        m.insert("user_handle".into(), B64.encode(&self.user_handle));
        m.insert("credential_id".into(), B64.encode(&self.credential_id));
        m.insert("private_key".into(), B64.encode(&*self.key));
        m
    }

    /// Back from a secret's fields.
    pub fn from_fields(fields: &BTreeMap<String, String>) -> Result<Passkey> {
        let get = |k: &str| fields.get(k).map(|v| v.trim().to_string()).unwrap_or_default();
        let b64 = |k: &str| B64.decode(get(k)).map_err(|_| Error::msg(format!("This passkey's {} is damaged.", k.replace('_', " "))));
        let key = Zeroizing::new(b64("private_key")?);
        let p = Passkey {
            rp_id: get("rp_id"),
            user_name: get("username"),
            display_name: get("display_name"),
            user_handle: b64("user_handle")?,
            credential_id: b64("credential_id")?,
            key,
        };
        check_rp_id(&p.rp_id)?;
        p.signing_key()?;
        Ok(p)
    }

    /// Whether the site asked for this passkey (an empty list means "any passkey for this site").
    pub fn is_allowed(&self, rp_id: &str, allow: &[Vec<u8>]) -> bool {
        self.rp_id.eq_ignore_ascii_case(rp_id) && (allow.is_empty() || allow.contains(&self.credential_id))
    }
}

fn bad_point() -> Error {
    Error::msg("This passkey's public key is damaged.")
}

/// How an Android app's origin starts: "android:apk-key-hash:" and the base64url SHA-256 of the
/// app's signing certificate.
pub const APP_ORIGIN_PREFIX: &str = "android:apk-key-hash:";

/// Whether a passkey for `rp_id` may be used from the website `origin`: the site itself or one of
/// its subdomains, over https ("https://login.example.com" for "example.com").
///
/// An Android app's origin ("android:apk-key-hash:…") never fits on its own word: any app can ask
/// for any site's passkey, and a site that doesn't check the hash would accept the signature. Use
/// [`app_fits`] for apps.
pub fn origin_fits(rp_id: &str, origin: &str) -> bool {
    if origin.starts_with(APP_ORIGIN_PREFIX) {
        return false;
    }
    let Some(rest) = origin.strip_prefix("https://") else { return false };
    let host = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let host = host.rsplit_once(':').filter(|(_, port)| port.chars().all(|c| c.is_ascii_digit())).map_or(host, |(h, _)| h);
    let (host, rp) = (host.to_ascii_lowercase(), rp_id.to_ascii_lowercase());
    !rp.is_empty() && (host == rp || host.ends_with(&format!(".{rp}")))
}

/// The signing certificate's SHA-256 in an app origin ("android:apk-key-hash:<base64url>").
pub fn app_cert(origin: &str) -> Option<Vec<u8>> {
    let hash = origin.trim().strip_prefix(APP_ORIGIN_PREFIX)?;
    B64.decode(hash.trim_end_matches('=')).ok().filter(|c| c.len() == 32)
}

/// Whether the site's Digital Asset Links (the JSON at `https://<rp_id>/.well-known/assetlinks.json`)
/// let the Android app `package`, signed with the certificate whose SHA-256 is `cert_sha256`, sign in
/// for it: a statement for that package and certificate with the relation
/// `delegate_permission/common.get_login_creds` or `delegate_permission/common.handle_all_urls`.
/// That's how a site says "this app is ours", and what Google's own passkey provider checks.
pub fn asset_links_allow(json: &str, package: &str, cert_sha256: &[u8]) -> bool {
    const RELATIONS: [&str; 2] = ["delegate_permission/common.get_login_creds", "delegate_permission/common.handle_all_urls"];
    let Ok(Value::Array(statements)) = serde_json::from_str::<Value>(json) else { return false };
    if package.is_empty() || cert_sha256.len() != 32 {
        return false;
    }
    statements.iter().any(|s| {
        let relation = s["relation"].as_array().is_some_and(|r| r.iter().any(|x| x.as_str().is_some_and(|x| RELATIONS.contains(&x))));
        let target = &s["target"];
        relation
            && target["namespace"].as_str() == Some("android_app")
            && target["package_name"].as_str() == Some(package)
            && target["sha256_cert_fingerprints"].as_array().is_some_and(|f| f.iter().filter_map(Value::as_str).any(|f| fingerprint(f).as_deref() == Some(cert_sha256)))
    })
}

/// "14:6D:E9:…" (a certificate's SHA-256, as asset links write it) as bytes.
fn fingerprint(text: &str) -> Option<Vec<u8>> {
    let hex: String = text.chars().filter(|c| *c != ':').collect();
    if hex.len() != 64 {
        return None;
    }
    (0..64).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).ok()).collect()
}

/// Whether a passkey for `rp_id` may be used by the Android app at `origin` ("android:apk-key-hash:…",
/// as the phone reports it) with package name `package`: when the site's asset links (`asset_links`,
/// the JSON it serves) list that app, or when the person confirmed in Keylo that this app belongs to
/// the site (`confirmed`, remembered per site and certificate by the caller).
pub fn app_fits(rp_id: &str, origin: &str, package: &str, asset_links: Option<&str>, confirmed: bool) -> bool {
    let Some(cert) = app_cert(origin) else { return false };
    if rp_id.trim().is_empty() {
        return false;
    }
    confirmed || asset_links.is_some_and(|j| asset_links_allow(j, package, &cert))
}

/// A relying party id is a domain name: letters, digits, '-' and '.', no scheme or path.
fn check_rp_id(rp_id: &str) -> Result<()> {
    let ok = !rp_id.is_empty()
        && rp_id.len() <= 253
        && !rp_id.starts_with('.')
        && !rp_id.ends_with('.')
        && rp_id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.');
    if ok {
        Ok(())
    } else {
        Err(Error::msg(format!("'{rp_id}' isn't a site Keylo can make a passkey for.")))
    }
}

// ------------------------------------------------------------------------------------- requests

/// A site's request to create a passkey (WebAuthn `PublicKeyCredentialCreationOptions`, as JSON with
/// binary values in base64url).
#[derive(Debug, Clone)]
pub struct CreateOptions {
    pub rp_id: String,
    pub rp_name: String,
    pub user_handle: Vec<u8>,
    pub user_name: String,
    pub display_name: String,
    pub challenge: Vec<u8>,
    /// Passkeys the site already has for this account: don't make another.
    pub exclude: Vec<Vec<u8>>,
}

impl CreateOptions {
    pub fn parse(json: &str) -> Result<CreateOptions> {
        let v: Value = serde_json::from_str(json).map_err(|e| Error::msg(format!("The site's request isn't valid: {e}")))?;
        let rp_id = text(&v["rp"]["id"]);
        let user = &v["user"];
        let algorithms: Vec<i64> = v["pubKeyCredParams"].as_array().map(|a| a.iter().filter_map(|p| p["alg"].as_i64()).collect()).unwrap_or_default();
        if !algorithms.is_empty() && !algorithms.contains(&ES256) {
            return Err(Error::msg("The site doesn't accept the kind of passkey Keylo makes (ES256)."));
        }
        let o = CreateOptions {
            rp_id: rp_id.to_lowercase(),
            rp_name: text(&v["rp"]["name"]),
            user_handle: b64_field(&user["id"], "account id")?,
            user_name: text(&user["name"]),
            display_name: text(&user["displayName"]),
            challenge: b64_field(&v["challenge"], "challenge")?,
            exclude: ids(&v["excludeCredentials"]),
        };
        check_rp_id(&o.rp_id)?;
        Ok(o)
    }
}

/// A site's request to sign in with a passkey (WebAuthn `PublicKeyCredentialRequestOptions`).
#[derive(Debug, Clone)]
pub struct GetOptions {
    pub rp_id: String,
    pub challenge: Vec<u8>,
    /// The passkeys the site will take; empty means any for this site.
    pub allow: Vec<Vec<u8>>,
}

impl GetOptions {
    pub fn parse(json: &str) -> Result<GetOptions> {
        let v: Value = serde_json::from_str(json).map_err(|e| Error::msg(format!("The site's request isn't valid: {e}")))?;
        let o = GetOptions { rp_id: text(&v["rpId"]).to_lowercase(), challenge: b64_field(&v["challenge"], "challenge")?, allow: ids(&v["allowCredentials"]) };
        check_rp_id(&o.rp_id)?;
        Ok(o)
    }
}

fn text(v: &Value) -> String {
    v.as_str().unwrap_or("").trim().to_string()
}

fn b64_field(v: &Value, what: &str) -> Result<Vec<u8>> {
    let s = v.as_str().ok_or_else(|| Error::msg(format!("The site's request has no {what}.")))?;
    // Sites send base64url; some pad it.
    B64.decode(s.trim().trim_end_matches('=')).map_err(|_| Error::msg(format!("The site's {what} isn't valid.")))
}

fn ids(v: &Value) -> Vec<Vec<u8>> {
    v.as_array()
        .map(|a| a.iter().filter_map(|c| c["id"].as_str()).filter_map(|s| B64.decode(s.trim().trim_end_matches('=')).ok()).collect())
        .unwrap_or_default()
}

// ------------------------------------------------------------------------------------ responses

/// What the client data is. A browser makes its own clientDataJSON and hands over only its hash;
/// for an app, Keylo makes it from the request and the app's origin.
pub enum ClientData {
    /// The SHA-256 the browser made.
    Hash([u8; 32]),
    /// Keylo makes clientDataJSON for this origin ("https://example.com", or an Android app's
    /// "android:apk-key-hash:…").
    Origin(String),
}

/// clientDataJSON, in the order WebAuthn's limited verification expects: type, challenge, origin,
/// crossOrigin.
pub fn client_data_json(kind: &str, challenge: &[u8], origin: &str) -> String {
    format!(
        "{{\"type\":{},\"challenge\":{},\"origin\":{},\"crossOrigin\":false}}",
        json!(kind),
        json!(B64.encode(challenge)),
        json!(origin)
    )
}

/// The hash to sign, and the clientDataJSON to return when Keylo made it.
fn client_data(kind: &str, challenge: &[u8], data: &ClientData) -> ([u8; 32], Option<String>) {
    match data {
        ClientData::Hash(h) => (*h, None),
        ClientData::Origin(origin) => {
            let json = client_data_json(kind, challenge, origin);
            (Sha256::digest(json.as_bytes()).into(), Some(json))
        }
    }
}

/// The reply to "create": a `PublicKeyCredential` with an attestation response, as WebAuthn JSON.
pub fn registration_response(p: &Passkey, options: &CreateOptions, data: &ClientData) -> Result<String> {
    let (_, json_data) = client_data("webauthn.create", &options.challenge, data);
    let mut response = json!({
        "attestationObject": B64.encode(p.attestation_object()?),
        "authenticatorData": B64.encode(p.authenticator_data(true)?),
        "publicKey": B64.encode(p.public_key_spki()?),
        "publicKeyAlgorithm": ES256,
        "transports": ["internal", "hybrid"],
    });
    if let Some(j) = json_data {
        response["clientDataJSON"] = json!(B64.encode(j.as_bytes()));
    }
    Ok(json!({
        "id": B64.encode(&p.credential_id),
        "rawId": B64.encode(&p.credential_id),
        "type": "public-key",
        "authenticatorAttachment": "platform",
        "response": response,
        "clientExtensionResults": { "credProps": { "rk": true } },
    })
    .to_string())
}

/// The reply to "sign in": a `PublicKeyCredential` with an assertion response, as WebAuthn JSON.
pub fn assertion_response(p: &Passkey, options: &GetOptions, data: &ClientData) -> Result<String> {
    if !p.is_allowed(&options.rp_id, &options.allow) {
        return Err(Error::msg("That passkey isn't one this site asked for."));
    }
    let (hash, json_data) = client_data("webauthn.get", &options.challenge, data);
    let (auth, signature) = p.sign(&hash)?;
    let mut response = json!({
        "authenticatorData": B64.encode(auth),
        "signature": B64.encode(signature),
        "userHandle": B64.encode(&p.user_handle),
    });
    if let Some(j) = json_data {
        response["clientDataJSON"] = json!(B64.encode(j.as_bytes()));
    }
    Ok(json!({
        "id": B64.encode(&p.credential_id),
        "rawId": B64.encode(&p.credential_id),
        "type": "public-key",
        "authenticatorAttachment": "platform",
        "response": response,
        "clientExtensionResults": {},
    })
    .to_string())
}

// ----------------------------------------------------------------------------------------- CBOR

/// The little CBOR passkeys need (RFC 8949): unsigned and negative integers, byte and text strings,
/// and maps, in definite lengths. Callers write map entries in canonical order.
#[derive(Default)]
struct Cbor(Vec<u8>);

impl Cbor {
    fn head(&mut self, major: u8, n: u64) {
        let m = major << 5;
        match n {
            0..=23 => self.0.push(m | n as u8),
            24..=0xff => self.0.extend_from_slice(&[m | 24, n as u8]),
            0x100..=0xffff => {
                self.0.push(m | 25);
                self.0.extend_from_slice(&(n as u16).to_be_bytes());
            }
            0x1_0000..=0xffff_ffff => {
                self.0.push(m | 26);
                self.0.extend_from_slice(&(n as u32).to_be_bytes());
            }
            _ => {
                self.0.push(m | 27);
                self.0.extend_from_slice(&n.to_be_bytes());
            }
        }
    }
    fn int(&mut self, v: i64) {
        if v >= 0 {
            self.head(0, v as u64);
        } else {
            self.head(1, (-1 - v) as u64);
        }
    }
    fn bytes(&mut self, b: &[u8]) {
        self.head(2, b.len() as u64);
        self.0.extend_from_slice(b);
    }
    fn text(&mut self, s: &str) {
        self.head(3, s.len() as u64);
        self.0.extend_from_slice(s.as_bytes());
    }
    fn map(&mut self, entries: u64) {
        self.head(5, entries);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::signature::Verifier;
    use p256::pkcs8::DecodePublicKey;

    #[test]
    fn origins_must_belong_to_the_site() {
        assert!(origin_fits("example.com", "https://example.com"));
        assert!(origin_fits("example.com", "https://login.Example.com:8443/path"));
        assert!(!origin_fits("example.com", "http://example.com"));
        assert!(!origin_fits("example.com", "https://badexample.com"));
        assert!(!origin_fits("example.com", "https://example.com.evil.net"));
        assert!(!origin_fits("login.example.com", "https://example.com"));
    }

    /// The attack: any Android app asked Credential Manager for a bank's passkey, and Keylo signed,
    /// because an app origin was waved through. Now an app needs the site's asset links or the
    /// person's say-so.
    #[test]
    fn an_app_origin_never_fits_on_its_own() {
        let cert = [0xabu8; 32];
        let origin = format!("{APP_ORIGIN_PREFIX}{}", B64.encode(cert));
        assert!(!origin_fits("bank.com", &origin));
        assert!(!origin_fits("bank.com", "android:apk-key-hash:abc"));
        assert!(!app_fits("bank.com", &origin, "com.evil.app", None, false));
        // A malformed hash never fits, even confirmed.
        assert!(!app_fits("bank.com", "android:apk-key-hash:abc", "com.evil.app", None, true));
        // The person confirmed the app for this site in Keylo.
        assert!(app_fits("bank.com", &origin, "com.bank.app", None, true));
    }

    #[test]
    fn asset_links_must_name_the_package_and_certificate() {
        let cert = [0xabu8; 32];
        let fp = cert.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":");
        let origin = format!("{APP_ORIGIN_PREFIX}{}", B64.encode(cert));
        let links = |relation: &str, package: &str, fp: &str| {
            json!([
                {"relation": ["delegate_permission/common.use_as_origin"], "target": {"namespace": "web", "site": "https://bank.com"}},
                {"relation": [relation], "target": {"namespace": "android_app", "package_name": package, "sha256_cert_fingerprints": ["00:11", fp]}}
            ])
            .to_string()
        };
        let good = links("delegate_permission/common.get_login_creds", "com.bank.app", &fp);
        assert!(app_fits("bank.com", &origin, "com.bank.app", Some(&good), false));
        assert!(asset_links_allow(&links("delegate_permission/common.handle_all_urls", "com.bank.app", &fp.to_lowercase()), "com.bank.app", &cert));
        // Another package with the same certificate, another certificate, or another relation: no.
        assert!(!app_fits("bank.com", &origin, "com.evil.app", Some(&good), false));
        let other_fp = [0xcdu8; 32].iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":");
        assert!(!app_fits("bank.com", &origin, "com.bank.app", Some(&links("delegate_permission/common.get_login_creds", "com.bank.app", &other_fp)), false));
        assert!(!app_fits("bank.com", &origin, "com.bank.app", Some(&links("delegate_permission/common.use_as_origin", "com.bank.app", &fp)), false));
        // Not JSON, or not a list of statements.
        assert!(!app_fits("bank.com", &origin, "com.bank.app", Some("<html>"), false));
        assert!(!app_fits("bank.com", &origin, "com.bank.app", Some("{}"), false));
        assert_eq!(app_cert(&origin).as_deref(), Some(&cert[..]));
    }

    fn sample() -> Passkey {
        Passkey::generate("example.com", b"user-1234", "ada@example.com", "Ada").unwrap()
    }

    #[test]
    fn cbor_matches_rfc_8949_examples() {
        let enc = |f: &dyn Fn(&mut Cbor)| {
            let mut c = Cbor::default();
            f(&mut c);
            hex::encode(c.0)
        };
        assert_eq!(enc(&|c| c.int(0)), "00");
        assert_eq!(enc(&|c| c.int(23)), "17");
        assert_eq!(enc(&|c| c.int(24)), "1818");
        assert_eq!(enc(&|c| c.int(1000)), "1903e8");
        assert_eq!(enc(&|c| c.int(1_000_000)), "1a000f4240");
        assert_eq!(enc(&|c| c.int(-1)), "20");
        assert_eq!(enc(&|c| c.int(-7)), "26");
        assert_eq!(enc(&|c| c.int(-1000)), "3903e7");
        assert_eq!(enc(&|c| c.bytes(&[1, 2, 3, 4])), "4401020304");
        assert_eq!(enc(&|c| c.text("IETF")), "6449455446");
        assert_eq!(enc(&|c| c.map(0)), "a0");
    }

    #[test]
    fn the_public_key_is_a_cose_es256_key() {
        let p = sample();
        let cose = p.public_key_cose().unwrap();
        // map(5) {1: 2, 3: -7, -1: 1, -2: bstr(32), -3: bstr(32)}
        assert_eq!(&cose[..7], &[0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01]);
        assert_eq!(&cose[7..9], &[0x21, 0x58]);
        assert_eq!(cose[9], 32);
        assert_eq!(cose[42..44], [0x22, 0x58]);
        assert_eq!(cose[44], 32);
        assert_eq!(cose.len(), 77);
        // The same point as the SPKI key.
        let spki = VerifyingKey::from_public_key_der(&p.public_key_spki().unwrap()).unwrap();
        let point = spki.to_sec1_point(false);
        assert_eq!(&cose[10..42], point.x().unwrap().as_slice());
        assert_eq!(&cose[45..77], point.y().unwrap().as_slice());
    }

    #[test]
    fn authenticator_data_has_the_rp_hash_flags_and_credential() {
        let p = sample();
        let a = p.authenticator_data(true).unwrap();
        assert_eq!(&a[..32], Sha256::digest(b"example.com").as_slice());
        assert_eq!(a[32], FLAG_UP | FLAG_UV | FLAG_BE | FLAG_BS | FLAG_AT);
        assert_eq!(&a[33..37], &[0, 0, 0, 0]);
        assert_eq!(&a[37..53], &AAGUID);
        assert_eq!(u16::from_be_bytes([a[53], a[54]]) as usize, p.credential_id.len());
        assert_eq!(&a[55..55 + p.credential_id.len()], p.credential_id.as_slice());
        assert_eq!(&a[55 + p.credential_id.len()..], p.public_key_cose().unwrap().as_slice());
        let short = p.authenticator_data(false).unwrap();
        assert_eq!(short.len(), 37);
        assert_eq!(short[32] & FLAG_AT, 0);
    }

    #[test]
    fn the_attestation_object_is_fmt_none() {
        let p = sample();
        let o = p.attestation_object().unwrap();
        // {"fmt": "none", "attStmt": {}, "authData": bstr}
        let head = hex::encode(&o[..29]);
        assert!(head.starts_with("a363666d74646e6f6e656761747453746d74a068617574684461746158"), "{head}");
        assert_eq!(&o[o.len() - p.authenticator_data(true).unwrap().len()..], p.authenticator_data(true).unwrap().as_slice());
    }

    #[test]
    fn a_signature_verifies_with_the_public_key() {
        let p = sample();
        let hash: [u8; 32] = Sha256::digest(b"client data").into();
        let (auth, sig) = p.sign(&hash).unwrap();
        let key = VerifyingKey::from_public_key_der(&p.public_key_spki().unwrap()).unwrap();
        let mut msg = auth.clone();
        msg.extend_from_slice(&hash);
        key.verify(&msg, &Signature::from_der(&sig).unwrap()).unwrap();
        // A different message doesn't.
        msg[0] ^= 1;
        assert!(key.verify(&msg, &Signature::from_der(&sig).unwrap()).is_err());
    }

    #[test]
    fn a_passkey_round_trips_through_its_fields() {
        let p = sample();
        let back = Passkey::from_fields(&p.to_fields()).unwrap();
        assert_eq!(back.rp_id, p.rp_id);
        assert_eq!(back.user_handle, p.user_handle);
        assert_eq!(back.credential_id, p.credential_id);
        assert_eq!(back.public_key_cose().unwrap(), p.public_key_cose().unwrap());
        let mut broken = p.to_fields();
        broken.insert("private_key".into(), B64.encode(b"not a key"));
        assert!(Passkey::from_fields(&broken).is_err());
        // Its Debug never shows the key.
        assert!(!format!("{p:?}").contains(&p.to_fields()["private_key"]));
    }

    #[test]
    fn bad_sites_and_handles_are_refused() {
        for rp in ["", "https://example.com", "example.com/path", ".example.com", "exa mple.com"] {
            assert!(Passkey::generate(rp, b"u", "n", "d").is_err(), "{rp}");
        }
        assert!(Passkey::generate("example.com", b"", "n", "d").is_err());
        assert!(Passkey::generate("example.com", &[0u8; 65], "n", "d").is_err());
    }

    const CREATE: &str = r#"{
        "rp": {"id": "Example.com", "name": "Example"},
        "user": {"id": "dXNlci0xMjM0", "name": "ada@example.com", "displayName": "Ada"},
        "challenge": "Y2hhbGxlbmdlLWJ5dGVz",
        "pubKeyCredParams": [{"type": "public-key", "alg": -7}, {"type": "public-key", "alg": -257}],
        "excludeCredentials": [{"type": "public-key", "id": "AAECAw"}],
        "authenticatorSelection": {"residentKey": "required", "userVerification": "preferred"}
    }"#;

    #[test]
    fn a_create_request_is_read() {
        let o = CreateOptions::parse(CREATE).unwrap();
        assert_eq!(o.rp_id, "example.com");
        assert_eq!(o.user_handle, b"user-1234");
        assert_eq!(o.user_name, "ada@example.com");
        assert_eq!(o.display_name, "Ada");
        assert_eq!(o.challenge, b"challenge-bytes");
        assert_eq!(o.exclude, vec![vec![0u8, 1, 2, 3]]);
        // Only RSA: Keylo can't.
        let rsa = CREATE.replace(r#"{"type": "public-key", "alg": -7}, "#, "");
        assert!(CreateOptions::parse(&rsa).is_err());
    }

    #[test]
    fn registration_and_sign_in_responses_check_out() {
        let o = CreateOptions::parse(CREATE).unwrap();
        let p = Passkey::generate(&o.rp_id, &o.user_handle, &o.user_name, &o.display_name).unwrap();

        // From an app: Keylo makes the client data.
        let origin = "android:apk-key-hash:abc";
        let r: Value = serde_json::from_str(&registration_response(&p, &o, &ClientData::Origin(origin.into())).unwrap()).unwrap();
        assert_eq!(r["id"], B64.encode(&p.credential_id));
        assert_eq!(r["type"], "public-key");
        let cdj = String::from_utf8(B64.decode(r["response"]["clientDataJSON"].as_str().unwrap()).unwrap()).unwrap();
        let c: Value = serde_json::from_str(&cdj).unwrap();
        assert_eq!(c["type"], "webauthn.create");
        assert_eq!(c["challenge"], "Y2hhbGxlbmdlLWJ5dGVz");
        assert_eq!(c["origin"], origin);
        assert_eq!(r["response"]["publicKeyAlgorithm"], ES256);

        // Signing in, from a browser that hashed its own client data.
        let get = GetOptions::parse(r#"{"rpId": "example.com", "challenge": "c2lnbi1pbg", "allowCredentials": []}"#).unwrap();
        let hash: [u8; 32] = Sha256::digest(b"{\"type\":\"webauthn.get\"}").into();
        let a: Value = serde_json::from_str(&assertion_response(&p, &get, &ClientData::Hash(hash)).unwrap()).unwrap();
        assert!(a["response"].get("clientDataJSON").is_none());
        assert_eq!(a["response"]["userHandle"], B64.encode(b"user-1234"));
        let auth = B64.decode(a["response"]["authenticatorData"].as_str().unwrap()).unwrap();
        let sig = Signature::from_der(&B64.decode(a["response"]["signature"].as_str().unwrap()).unwrap()).unwrap();
        let mut msg = auth;
        msg.extend_from_slice(&hash);
        VerifyingKey::from_public_key_der(&p.public_key_spki().unwrap()).unwrap().verify(&msg, &sig).unwrap();

        // Another site, or a passkey the site didn't ask for, is refused.
        let other = GetOptions::parse(r#"{"rpId": "other.com", "challenge": "c2lnbi1pbg"}"#).unwrap();
        assert!(assertion_response(&p, &other, &ClientData::Hash(hash)).is_err());
        let not_this = GetOptions::parse(r#"{"rpId": "example.com", "challenge": "c2lnbi1pbg", "allowCredentials": [{"type": "public-key", "id": "AAECAw"}]}"#).unwrap();
        assert!(assertion_response(&p, &not_this, &ClientData::Hash(hash)).is_err());
    }

    /// A passkey key saved by Keylo's first passkey release (p256 0.13, PKCS#8) still loads, keeps
    /// its public key, and its old signatures still verify. OpenSSL derives the same public key from
    /// it. Never change these values to make the test pass: saved passkeys would stop working.
    #[test]
    fn passkeys_saved_by_p256_0_13_still_work() {
        let unhex = |s: &str| (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect::<Vec<u8>>();
        let key = unhex("308187020100301306072a8648ce3d020106082a8648ce3d030107046d306b0201010420e6364ba27c621cd6786abad0d63447a82a9fc494237a7cc730500f679a87257fa1440342000404e7459adc16896b1095095bb0d6a33ecaa9f95b4893440dcfd5b1f756d19ddcdf901bed84567bb9d3870cdcc5b7a021fba452fcd67d2a85c17d2abba66a46ca");
        let spki = unhex("3059301306072a8648ce3d020106082a8648ce3d0301070342000404e7459adc16896b1095095bb0d6a33ecaa9f95b4893440dcfd5b1f756d19ddcdf901bed84567bb9d3870cdcc5b7a021fba452fcd67d2a85c17d2abba66a46ca");
        let old_sig = unhex("3045022100d8d3d886e0b60bf0023c5aedfaf31d6a21f8d638210602da26054a98aec57fcf02204534ab0cf56ba2386d7dac5c2fba4857bff5ca693e3b8a59a1b24578a2d9df60");
        let signing = SigningKey::from_pkcs8_der(&key).expect("an old passkey key loads");
        let verifying = signing.verifying_key();
        assert_eq!(verifying.to_public_key_der().unwrap().as_bytes(), &spki[..]);
        let site_key = VerifyingKey::from_public_key_der(&spki).unwrap();
        site_key.verify(b"keylo passkey compat", &Signature::from_der(&old_sig).unwrap()).unwrap();
        let new_sig: Signature = signing.sign(b"signed after the upgrade");
        site_key.verify(b"signed after the upgrade", &new_sig).unwrap();
    }
}
