//! Which devices a sync vault trusts, and the keys that go with that (see the module docs of
//! [`super`], "Trust").
//!
//! - **Device keys.** Each device has an Ed25519 signing key and a key-agreement key pair (X25519
//!   plus ML-KEM-768, so a key sent to it stays safe from a later quantum computer). They're kept in
//!   `sync-trust.bin` under the platform's data protection (DPAPI, the keychain; on phones the
//!   hardware-wrapped files key), like the vault key.
//! - **The roster.** The devices the vault trusts: their ids, names and public keys, the vault
//!   key's epoch and a check value for it, and the ids removed for good. Each version has a higher
//!   epoch and is signed by a device the previous version trusted, so a device follows the chain
//!   from the roster it holds. Devices carry the last few versions in their files' headers.
//! - **Device files.** A header in the clear (who wrote it, its sequence number, the roster chain,
//!   open invites, keys sent to other devices) and a body encrypted under the vault key with the
//!   header as associated data, all signed with the writer's device key.
//! - **Envelopes.** The vault key, encrypted to one device's key-agreement keys: how a new device
//!   gets the key once approved, and every device gets a new key after one was removed.

use std::collections::BTreeMap;
use std::io::{Read, Write};

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use aws_lc_rs::agreement::{self, PrivateKey, X25519};
use aws_lc_rs::kem::{Ciphertext, DecapsulationKey, EncapsulationKey, ML_KEM_768};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{bail, Error, Result};

/// The device file format with a signed header.
pub(crate) const FILE_FORMAT: u8 = 2;
const MAGIC: &[u8; 4] = b"KLSY";
const FILE_TAG: &[u8] = b"keylo-sync:file:v2\0";
const ROSTER_TAG: &[u8] = b"keylo-sync:roster:v1\0";
const ENVELOPE_TAG: &[u8] = b"keylo-sync:envelope:v1\0";
const COPIES_TAG: &[u8] = b"keylo-sync:deleted-copies-password:v1\0";
/// How many roster versions a device file carries, for devices that missed some.
pub(crate) const CHAIN: usize = 16;
/// How long a join code (an invite) can be used.
pub(crate) const INVITE_HOURS: i64 = 24;

pub(crate) fn mac(key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    let mut m = <Hmac<Sha256> as hmac::KeyInit>::new_from_slice(key).expect("any key length");
    for p in parts {
        m.update(&(p.len() as u64).to_be_bytes());
        m.update(p);
    }
    m.finalize().into_bytes().to_vec()
}

/// The secret the password for copies of deleted secrets is made from: one-way from the vault key
/// of `epoch`, so the password changes with the key (a removed device never learns the new one),
/// and showing it reveals no key.
pub(crate) fn copies_secret(key: &[u8], epoch: u64) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(mac(key, &[COPIES_TAG, &epoch.to_be_bytes()]))
}

fn mac_hex(key: &[u8], parts: &[&[u8]]) -> String {
    hex::encode(mac(key, parts))
}

pub(crate) fn constant_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn b64(bytes: &[u8]) -> String {
    B64.encode(bytes)
}

fn unb64(s: &str) -> Result<Zeroizing<Vec<u8>>> {
    B64.decode(s).map(Zeroizing::new).map_err(|_| Error::msg("damaged sync trust data"))
}

fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update((p.len() as u64).to_be_bytes());
        h.update(p);
    }
    h.finalize().into()
}

// ---------------------------------------------------------------------------- device keys

/// A device's public keys, as its file header and the roster name them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct PublicKeys {
    /// Ed25519, base64.
    pub sign: String,
    /// X25519, base64.
    pub x25519: String,
    /// ML-KEM-768 encapsulation key, base64.
    pub mlkem: String,
}

impl PublicKeys {
    /// What the roster records of the key-agreement keys: their digest (they're large).
    pub fn kx_digest(&self) -> String {
        hex::encode(sha256(&[b"keylo-sync:kx", self.x25519.as_bytes(), self.mlkem.as_bytes()]))
    }
}

/// A device's private keys as stored (inside the protected trust file).
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct StoredKeys {
    sign_pkcs8: String,
    x25519: String,
    mlkem_dk: String,
    mlkem_ek: String,
}

impl Drop for StoredKeys {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.sign_pkcs8.zeroize();
        self.x25519.zeroize();
        self.mlkem_dk.zeroize();
    }
}

pub(crate) struct DeviceKeys {
    sign: Ed25519KeyPair,
    x25519: Zeroizing<Vec<u8>>,
    mlkem_dk: Zeroizing<Vec<u8>>,
    pub public: PublicKeys,
}

impl StoredKeys {
    pub fn generate() -> Result<StoredKeys> {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).map_err(|_| Error::msg("Couldn't make a device key."))?;
        let mut x = Zeroizing::new(vec![0u8; 32]);
        rand::thread_rng().fill_bytes(&mut x);
        let dk = DecapsulationKey::generate(&ML_KEM_768).map_err(|_| Error::msg("Couldn't make a device key."))?;
        let dk_bytes = dk.key_bytes().map_err(|_| Error::msg("Couldn't make a device key."))?;
        let ek = dk.encapsulation_key().and_then(|e| e.key_bytes()).map_err(|_| Error::msg("Couldn't make a device key."))?;
        Ok(StoredKeys { sign_pkcs8: b64(pkcs8.as_ref()), x25519: b64(&x), mlkem_dk: b64(dk_bytes.as_ref()), mlkem_ek: b64(ek.as_ref()) })
    }

    pub fn open(&self) -> Result<DeviceKeys> {
        let damaged = || Error::msg("This device's sync keys are damaged. Stop syncing and join again.");
        let sign = Ed25519KeyPair::from_pkcs8(&unb64(&self.sign_pkcs8)?).map_err(|_| damaged())?;
        let x25519 = unb64(&self.x25519)?;
        let x_pub = PrivateKey::from_private_key(&X25519, &x25519).and_then(|k| k.compute_public_key().map_err(Into::into)).map_err(|_| damaged())?;
        Ok(DeviceKeys {
            public: PublicKeys { sign: b64(sign.public_key().as_ref()), x25519: b64(x_pub.as_ref()), mlkem: self.mlkem_ek.clone() },
            sign,
            x25519,
            mlkem_dk: unb64(&self.mlkem_dk)?,
        })
    }
}

impl DeviceKeys {
    pub fn sign(&self, msg: &[u8]) -> Vec<u8> {
        self.sign.sign(msg).as_ref().to_vec()
    }
}

pub(crate) fn verify_sig(public_b64: &str, msg: &[u8], sig: &[u8]) -> bool {
    let Ok(public) = B64.decode(public_b64) else { return false };
    UnparsedPublicKey::new(&ED25519, public).verify(msg, sig).is_ok()
}

// ---------------------------------------------------------------------------- the roster

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RosterDevice {
    pub id: String,
    pub name: String,
    /// Its Ed25519 public key, base64.
    pub sign: String,
    /// The digest of its key-agreement keys ([`PublicKeys::kx_digest`]).
    pub kx: String,
    pub added: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Roster {
    pub vault: String,
    pub epoch: u64,
    /// The vault key in use: its epoch, and a check value only that key makes ([`key_check`]).
    pub key_epoch: u64,
    pub key_check: String,
    pub devices: Vec<RosterDevice>,
    /// Devices removed for good: never trusted again (a device that joins again gets a new id).
    #[serde(default)]
    pub removed: Vec<String>,
}

impl Roster {
    pub fn device(&self, id: &str) -> Option<&RosterDevice> {
        self.devices.iter().find(|d| d.id == id)
    }
}

/// A roster version, signed. `body` is the roster's JSON exactly as signed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct SignedRoster {
    pub body: String,
    pub by: String,
    pub sig: String,
}

impl SignedRoster {
    pub fn sign(keys: &DeviceKeys, by: &str, roster: &Roster) -> SignedRoster {
        let body = serde_json::to_string(roster).unwrap();
        let sig = keys.sign(&[ROSTER_TAG, body.as_bytes()].concat());
        SignedRoster { body, by: by.to_string(), sig: b64(&sig) }
    }

    pub fn roster(&self) -> Option<Roster> {
        serde_json::from_str(&self.body).ok()
    }

    pub fn hash(&self) -> [u8; 32] {
        sha256(&[self.body.as_bytes()])
    }

    fn signed_by(&self, sign_b64: &str) -> bool {
        let Ok(sig) = B64.decode(&self.sig) else { return false };
        verify_sig(sign_b64, &[ROSTER_TAG, self.body.as_bytes()].concat(), &sig)
    }

    /// Whether the roster `holder` trusts made this one: its signer is in `holder` with that key.
    pub fn vouched_by(&self, holder: &Roster) -> bool {
        holder.device(&self.by).is_some_and(|d| self.signed_by(&d.sign))
    }

    /// Whether it's signed by a device it lists itself (what a new device checks before it adopts
    /// a roster an approval vouched for).
    pub fn self_consistent(&self) -> bool {
        self.roster().is_some_and(|r| self.vouched_by(&r))
    }
}

/// Whether `candidate` replaces `current`: a later epoch, or the same epoch with a lower hash (two
/// devices that changed the roster at once end up on the same version).
pub(crate) fn better(candidate: &SignedRoster, c: &Roster, current: &SignedRoster, cur: &Roster) -> bool {
    c.epoch > cur.epoch || (c.epoch == cur.epoch && candidate.hash() < current.hash())
}

/// Follows the roster chain from `current` through `candidates` (versions read from device files),
/// accepting only versions signed by a device the version before trusts. Returns the versions
/// accepted, in order.
pub(crate) fn advance(current: &SignedRoster, vault: &str, candidates: &[SignedRoster]) -> Vec<SignedRoster> {
    let mut accepted = Vec::new();
    let mut cur = current.clone();
    for _ in 0..(candidates.len() + 1) {
        let Some(cur_r) = cur.roster() else { break };
        let next = candidates
            .iter()
            .filter_map(|c| c.roster().map(|r| (c, r)))
            .filter(|(c, r)| r.vault == vault && better(c, r, &cur, &cur_r) && c.vouched_by(&cur_r))
            .max_by(|(a, ra), (b, rb)| ra.epoch.cmp(&rb.epoch).then(b.hash().cmp(&a.hash())));
        match next {
            Some((c, _)) => {
                cur = c.clone();
                accepted.push(c.clone());
            }
            None => break,
        }
    }
    accepted
}

/// A value only `key` makes, naming it as the vault key at `epoch`.
pub(crate) fn key_check(key: &[u8], vault: &str, epoch: u64) -> String {
    mac_hex(key, &[b"keylo-sync:key-check:v1", vault.as_bytes(), &epoch.to_be_bytes()])
}

// ---------------------------------------------------------------------------- joining

/// How a waiting device proves it may ask to join: a MAC under the join code it was given (an
/// invite), or under the vault key it already holds (a device set up before devices were approved).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct JoinProof {
    /// The invite's id, when it joined with a code.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invite: Option<String>,
    /// The epoch of the vault key it holds, when it had one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_epoch: Option<u64>,
    pub mac: String,
}

pub(crate) fn join_mac(secret: &[u8], vault: &str, id: &str, keys: &PublicKeys) -> String {
    mac_hex(secret, &[b"keylo-sync:join:v1", vault.as_bytes(), id.as_bytes(), keys.sign.as_bytes(), keys.kx_digest().as_bytes()])
}

/// An open invite as a device file lists it: its id and a value only its code makes, so a joining
/// device can tell its code is meant for this folder (and who issued it).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct InviteTag {
    pub id: String,
    pub check: String,
}

pub(crate) fn invite_id(secret: &[u8]) -> String {
    hex::encode(sha256(&[b"keylo-sync:invite-id", secret]))[..16].to_string()
}

pub(crate) fn invite_check(secret: &[u8], vault: &str, issuer: &str, issuer_sign: &str) -> String {
    mac_hex(secret, &[b"keylo-sync:invite:v1", vault.as_bytes(), issuer.as_bytes(), issuer_sign.as_bytes()])
}

/// An invite this device issued (kept in its trust file).
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Invite {
    pub id: String,
    pub secret: String,
    pub expires: DateTime<Utc>,
}

impl Drop for Invite {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.secret.zeroize();
    }
}

// ---------------------------------------------------------------------------- envelopes

/// The vault keys, encrypted to one device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Envelope {
    pub to: String,
    pub data: String,
    /// For a device that isn't in the roster yet: a MAC under the secret it joined with, over this
    /// envelope and the roster it's to adopt, so it can tell the approval came from your device.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub welcome: Option<String>,
}

/// What an envelope holds.
#[derive(Serialize, Deserialize)]
pub(crate) struct KeySet {
    /// Vault keys by epoch, base64.
    pub keys: BTreeMap<u64, String>,
    /// The key record digests are made with, base64.
    pub content: String,
}

impl Drop for KeySet {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.content.zeroize();
        for v in self.keys.values_mut() {
            v.zeroize();
        }
    }
}

fn envelope_key(x_ss: &[u8], m_ss: &[u8], to: &str, eph: &[u8], ct: &[u8]) -> Zeroizing<Vec<u8>> {
    let ikm = Zeroizing::new([x_ss, m_ss].concat());
    Zeroizing::new(mac(&ikm, &[ENVELOPE_TAG, to.as_bytes(), eph, ct]))
}

pub(crate) fn seal_envelope(to: &str, keys: &PublicKeys, set: &KeySet) -> Result<String> {
    let fail = || Error::msg("Couldn't encrypt the vault key for another device.");
    let x_peer = B64.decode(&keys.x25519).map_err(|_| fail())?;
    let ek = B64.decode(&keys.mlkem).map_err(|_| fail())?;
    let eph = PrivateKey::generate(&X25519).map_err(|_| fail())?;
    let eph_pub = eph.compute_public_key().map_err(|_| fail())?;
    let x_ss = agreement::agree(&eph, agreement::UnparsedPublicKey::new(&X25519, x_peer), (), |s| Ok(Zeroizing::new(s.to_vec()))).map_err(|_| fail())?;
    let (ct, m_ss) = EncapsulationKey::new(&ML_KEM_768, &ek).map_err(|_| fail())?.encapsulate().map_err(|_| fail())?;
    let k = envelope_key(&x_ss, m_ss.as_ref(), to, eph_pub.as_ref(), ct.as_ref());
    let mut nonce = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce);
    let plain = Zeroizing::new(serde_json::to_vec(set).unwrap());
    let aad = [ENVELOPE_TAG, to.as_bytes()].concat();
    let sealed = Aes256Gcm::new_from_slice(&k)
        .expect("32-byte key")
        .encrypt(&Nonce::from(nonce), Payload { msg: &plain, aad: &aad })
        .map_err(|_| fail())?;
    Ok(b64(&[eph_pub.as_ref(), ct.as_ref(), &nonce, &sealed].concat()))
}

pub(crate) fn open_envelope(me: &str, keys: &DeviceKeys, data: &str) -> Result<KeySet> {
    let fail = || Error::msg("A vault key sent to this device doesn't open.");
    let raw = B64.decode(data).map_err(|_| fail())?;
    const CT: usize = 1088;
    if raw.len() < 32 + CT + 12 + 16 {
        return Err(fail());
    }
    let (eph, rest) = raw.split_at(32);
    let (ct, rest) = rest.split_at(CT);
    let (nonce, sealed) = rest.split_at(12);
    let me_x = PrivateKey::from_private_key(&X25519, &keys.x25519).map_err(|_| fail())?;
    let x_ss = agreement::agree(&me_x, agreement::UnparsedPublicKey::new(&X25519, eph), (), |s| Ok(Zeroizing::new(s.to_vec()))).map_err(|_| fail())?;
    let dk = DecapsulationKey::new(&ML_KEM_768, &keys.mlkem_dk).map_err(|_| fail())?;
    let m_ss = dk.decapsulate(Ciphertext::from(ct)).map_err(|_| fail())?;
    let k = envelope_key(&x_ss, m_ss.as_ref(), me, eph, ct);
    let aad = [ENVELOPE_TAG, me.as_bytes()].concat();
    let plain = Zeroizing::new(
        Aes256Gcm::new_from_slice(&k)
            .expect("32-byte key")
            .decrypt(&Nonce::try_from(nonce).expect("12-byte nonce"), Payload { msg: sealed, aad: &aad })
            .map_err(|_| fail())?,
    );
    serde_json::from_slice(&plain).map_err(|_| fail())
}

pub(crate) fn welcome_mac(secret: &[u8], vault: &str, to: &str, roster: &SignedRoster, data: &str) -> String {
    mac_hex(secret, &[b"keylo-sync:welcome:v1", vault.as_bytes(), to.as_bytes(), &roster.hash(), &sha256(&[data.as_bytes()])])
}

// ---------------------------------------------------------------------------- device files

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct DeviceInfo {
    pub id: String,
    pub name: String,
    pub platform: String,
    pub synced_at: DateTime<Utc>,
    pub keylo: String,
}

/// A device file's header: readable without the vault key (so a waiting device can be listed and
/// keys can reach a device that doesn't have one), signed with the rest of the file.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Header {
    pub format: u32,
    pub vault: String,
    pub device: DeviceInfo,
    /// Goes up with every write: a lower one than already read is an older copy (a rollback).
    pub seq: u64,
    /// The epoch of the vault key the body is encrypted under (`None`: no body, a waiting device).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_epoch: Option<u64>,
    pub keys: PublicKeys,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub join: Option<JoinProof>,
    /// The roster chain the writer holds, oldest first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rosters: Vec<SignedRoster>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub envelopes: Vec<Envelope>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub invites: Vec<InviteTag>,
}

/// A parsed device file whose signature matches the key its header names.
pub(crate) struct Container {
    pub header: Header,
    header_bytes: Vec<u8>,
    body: Vec<u8>,
}

fn aad(id: &str, header_bytes: &[u8]) -> Vec<u8> {
    [format!("keylo-sync:device:{id}\0").as_bytes(), header_bytes].concat()
}

/// Writes a device file: `body` (gzipped, then encrypted under `key` with the header as associated
/// data), the header, and a signature over both with the device key.
pub(crate) fn pack(keys: &DeviceKeys, header: &Header, body: Option<(&[u8], &[u8])>) -> Result<Vec<u8>> {
    let header_bytes = serde_json::to_vec(header).unwrap();
    let mut sealed = Vec::new();
    if let Some((key, plain)) = body {
        let mut packed = Vec::new();
        {
            let mut gz = flate2::write::GzEncoder::new(&mut packed, flate2::Compression::default());
            gz.write_all(plain)?;
            gz.finish()?;
        }
        let mut nonce = [0u8; 12];
        rand::thread_rng().fill_bytes(&mut nonce);
        let aad = aad(&header.device.id, &header_bytes);
        let ct = Aes256Gcm::new_from_slice(key)
            .map_err(|_| Error::msg("The vault key is damaged."))?
            .encrypt(&Nonce::from(nonce), Payload { msg: &packed, aad: &aad })
            .map_err(|_| Error::msg("Couldn't encrypt the sync file."))?;
        sealed.extend_from_slice(&nonce);
        sealed.extend_from_slice(&ct);
    }
    let mut out = Vec::with_capacity(4 + 1 + 8 + header_bytes.len() + sealed.len() + 64);
    out.extend_from_slice(MAGIC);
    out.push(FILE_FORMAT);
    out.extend_from_slice(&(header_bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(&header_bytes);
    out.extend_from_slice(&(sealed.len() as u32).to_be_bytes());
    out.extend_from_slice(&sealed);
    let sig = keys.sign(&[FILE_TAG, &out].concat());
    out.extend_from_slice(&sig);
    Ok(out)
}

/// The file format byte (1: an older Keylo's file, sealed with the vault key alone).
pub(crate) fn format_of(data: &[u8]) -> Option<u8> {
    (data.len() > 5 && &data[..4] == MAGIC).then(|| data[4])
}

/// Reads a device file's header and checks its signature against the key the header names (which
/// proves only that the file is whole; whether that key is trusted is the roster's to say).
pub(crate) fn unpack(data: &[u8]) -> Result<Container> {
    let bad = || Error::msg("not a Keylo sync file");
    match format_of(data) {
        Some(FILE_FORMAT) => {}
        Some(f) if f > FILE_FORMAT => bail!("written by a newer Keylo; update Keylo on this device"),
        _ => return Err(bad()),
    }
    if data.len() < 5 + 4 + 4 + 64 {
        return Err(bad());
    }
    let (signed, sig) = data.split_at(data.len() - 64);
    let hlen = u32::from_be_bytes(signed[5..9].try_into().unwrap()) as usize;
    let header_bytes = signed.get(9..9 + hlen).ok_or_else(bad)?.to_vec();
    let blen_at = 9 + hlen;
    let blen = u32::from_be_bytes(signed.get(blen_at..blen_at + 4).ok_or_else(bad)?.try_into().unwrap()) as usize;
    let body = signed.get(blen_at + 4..).filter(|b| b.len() == blen).ok_or_else(bad)?.to_vec();
    let header: Header = serde_json::from_slice(&header_bytes).map_err(|_| bad())?;
    if !verify_sig(&header.keys.sign, &[FILE_TAG, signed].concat(), sig) {
        bail!("its signature doesn't match");
    }
    Ok(Container { header, header_bytes, body })
}

impl Container {
    /// The body, decrypted with `key` (the vault key at the header's epoch).
    pub fn open(&self, key: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        if self.body.len() < 12 + 16 {
            bail!("it has no content");
        }
        let (nonce, ct) = self.body.split_at(12);
        let aad = aad(&self.header.device.id, &self.header_bytes);
        let packed = Zeroizing::new(
            Aes256Gcm::new_from_slice(key)
                .map_err(|_| Error::msg("The vault key is damaged."))?
                .decrypt(&Nonce::try_from(nonce).expect("12-byte nonce"), Payload { msg: ct, aad: &aad })
                .map_err(|_| Error::msg("it doesn't decrypt with this vault's key (damaged, or from another vault)"))?,
        );
        let mut plain = Zeroizing::new(Vec::new());
        flate2::read::GzDecoder::new(&packed[..]).read_to_end(&mut plain)?;
        Ok(plain)
    }
}

// ---------------------------------------------------------------------------- this device's trust

/// Why a device is waiting to be approved, and the secret its approval is checked with.
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Waiting {
    /// The join code's secret (an invite), or the vault key it held (base64).
    pub secret: String,
    pub proof: JoinProof,
}

impl Drop for Waiting {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.secret.zeroize();
    }
}

/// Changes to the roster made here, kept until the roster has them: two devices changing it at
/// once both end up applied.
#[derive(Clone, Default, Serialize, Deserialize)]
pub(crate) struct Intents {
    #[serde(default)]
    pub approve: Vec<RosterDevice>,
    #[serde(default)]
    pub remove: Vec<String>,
}

/// `sync-trust.bin`: this device's keys, the vault keys, the roster it trusts and what it has read.
#[derive(Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Trust {
    #[serde(default)]
    pub device: Option<StoredKeys>,
    /// Vault keys by epoch, base64.
    #[serde(default)]
    pub keys: BTreeMap<u64, String>,
    /// The key record digests are made with (the vault's first key), base64.
    #[serde(default)]
    pub content: Option<String>,
    #[serde(default)]
    pub chain: Vec<SignedRoster>,
    /// The highest sequence number read from each device.
    #[serde(default)]
    pub seen: BTreeMap<String, u64>,
    /// This device's last sequence number.
    #[serde(default)]
    pub seq: u64,
    #[serde(default)]
    pub invites: Vec<Invite>,
    #[serde(default)]
    pub waiting: Option<Waiting>,
    /// Devices approved here, by id: the secret their welcome is made with, until they have the key.
    #[serde(default)]
    pub welcomes: BTreeMap<String, String>,
    #[serde(default)]
    pub intents: Intents,
}

impl Drop for Trust {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        for v in self.keys.values_mut() {
            v.zeroize();
        }
        if let Some(c) = &mut self.content {
            c.zeroize();
        }
        for v in self.welcomes.values_mut() {
            v.zeroize();
        }
    }
}

impl Trust {
    pub fn roster_signed(&self) -> Option<&SignedRoster> {
        self.chain.last()
    }

    pub fn roster(&self) -> Option<Roster> {
        self.chain.last().and_then(SignedRoster::roster)
    }

    /// Adopts `r` as the current roster (it was checked by the caller).
    pub fn adopt(&mut self, r: SignedRoster) {
        if self.chain.last() == Some(&r) {
            return;
        }
        self.chain.retain(|c| c != &r);
        self.chain.push(r);
        let skip = self.chain.len().saturating_sub(CHAIN);
        self.chain.drain(..skip);
    }

    pub fn key(&self, epoch: u64) -> Option<Zeroizing<Vec<u8>>> {
        self.keys.get(&epoch).and_then(|k| unb64(k).ok()).filter(|k| k.len() == 32)
    }

    pub fn content_key(&self) -> Option<Zeroizing<Vec<u8>>> {
        self.content.as_deref().and_then(|k| unb64(k).ok()).filter(|k| k.len() == 32)
    }

    pub fn set_key(&mut self, epoch: u64, key: &[u8]) {
        self.keys.insert(epoch, b64(key));
    }

    pub fn set_content(&mut self, key: &[u8]) {
        self.content = Some(b64(key));
    }

    pub fn key_set(&self) -> KeySet {
        KeySet { keys: self.keys.clone(), content: self.content.clone().unwrap_or_default() }
    }

    /// Takes the keys an envelope brought, if they include the one `roster` names.
    pub fn take_keys(&mut self, set: &KeySet, roster: &Roster) -> bool {
        let Some(k) = set.keys.get(&roster.key_epoch).and_then(|k| unb64(k).ok()) else { return false };
        if !constant_eq(key_check(&k, &roster.vault, roster.key_epoch).as_bytes(), roster.key_check.as_bytes()) {
            return false;
        }
        for (e, k) in &set.keys {
            self.keys.entry(*e).or_insert_with(|| k.clone());
        }
        if self.content.is_none() && !set.content.is_empty() {
            self.content = Some(set.content.clone());
        }
        true
    }

    pub fn live_invites(&mut self) -> Vec<&Invite> {
        let now = Utc::now();
        self.invites.retain(|i| i.expires > now);
        self.invites.iter().collect()
    }

    pub fn invite_secret(&self, id: &str) -> Option<Zeroizing<Vec<u8>>> {
        let now = Utc::now();
        self.invites.iter().find(|i| i.id == id && i.expires > now).and_then(|i| unb64(&i.secret).ok())
    }

    pub fn new_invite(&mut self) -> Zeroizing<Vec<u8>> {
        let mut s = Zeroizing::new(vec![0u8; 32]);
        rand::thread_rng().fill_bytes(&mut s);
        self.live_invites();
        self.invites.push(Invite { id: invite_id(&s), secret: b64(&s), expires: Utc::now() + chrono::Duration::hours(INVITE_HOURS) });
        s
    }
}

pub(crate) fn random_key() -> Zeroizing<Vec<u8>> {
    let mut k = Zeroizing::new(vec![0u8; 32]);
    rand::thread_rng().fill_bytes(&mut k);
    k
}

pub(crate) fn encode(bytes: &[u8]) -> String {
    b64(bytes)
}

pub(crate) fn decode(s: &str) -> Option<Zeroizing<Vec<u8>>> {
    unb64(s).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_envelope_opens_only_for_its_device() {
        let a = StoredKeys::generate().unwrap().open().unwrap();
        let b = StoredKeys::generate().unwrap().open().unwrap();
        let mut keys = BTreeMap::new();
        keys.insert(3u64, b64(&[7u8; 32]));
        let set = KeySet { keys, content: b64(&[1u8; 32]) };
        let data = seal_envelope("a", &a.public, &set).unwrap();
        let opened = open_envelope("a", &a, &data).unwrap();
        assert_eq!(opened.keys.get(&3).unwrap(), &b64(&[7u8; 32]));
        assert!(open_envelope("b", &b, &data).is_err());
        assert!(open_envelope("x", &a, &data).is_err(), "bound to the device id");
    }

    #[test]
    fn a_file_is_signed_with_its_header_and_bound_to_it() {
        let k = StoredKeys::generate().unwrap().open().unwrap();
        let header = Header {
            format: 2,
            vault: "v".into(),
            device: DeviceInfo { id: "ab".into(), name: "A".into(), platform: "x".into(), synced_at: Utc::now(), keylo: "1".into() },
            seq: 1,
            key_epoch: Some(0),
            keys: k.public.clone(),
            join: None,
            rosters: vec![],
            envelopes: vec![],
            invites: vec![],
        };
        let key = [5u8; 32];
        let mut data = pack(&k, &header, Some((&key, b"hello"))).unwrap();
        let c = unpack(&data).unwrap();
        assert_eq!(&c.open(&key).unwrap()[..], b"hello");
        // Any change breaks the signature.
        let n = data.len();
        data[n - 70] ^= 1;
        assert!(unpack(&data).is_err());
    }

    #[test]
    fn the_chain_only_follows_signers_the_previous_version_trusts() {
        let a = StoredKeys::generate().unwrap().open().unwrap();
        let b = StoredKeys::generate().unwrap().open().unwrap();
        let m = StoredKeys::generate().unwrap().open().unwrap();
        let dev = |id: &str, k: &DeviceKeys| RosterDevice { id: id.into(), name: id.into(), sign: k.public.sign.clone(), kx: k.public.kx_digest(), added: Utc::now() };
        let r1 = Roster { vault: "v".into(), epoch: 1, key_epoch: 0, key_check: "c".into(), devices: vec![dev("a", &a)], removed: vec![] };
        let s1 = SignedRoster::sign(&a, "a", &r1);
        let r2 = Roster { epoch: 2, devices: vec![dev("a", &a), dev("b", &b)], ..r1.clone() };
        let s2 = SignedRoster::sign(&a, "a", &r2);
        let r3 = Roster { epoch: 3, ..r2.clone() };
        let s3 = SignedRoster::sign(&b, "b", &r3);
        // A stranger's version, signed by its own key, never counts.
        let rm = Roster { epoch: 9, devices: vec![dev("m", &m)], ..r1.clone() };
        let sm = SignedRoster::sign(&m, "m", &rm);
        let got = advance(&s1, "v", &[sm.clone(), s3.clone(), s2.clone()]);
        assert_eq!(got, vec![s2, s3]);
        assert!(advance(&s1, "v", &[sm]).is_empty());
    }
}
