//! What Keylo needs from the operating system. Each host (CLI, app, tests) installs one platform at
//! startup with [`install`]; the core itself is OS-neutral.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use chrono::{DateTime, Utc};
use zeroize::Zeroizing;

use crate::Result;

/// A secure item in the OS store, the unit [`crate::store::SecretStore`] builds secrets from.
#[derive(Clone)]
pub struct RawCredential {
    pub target: String,
    pub user_name: Option<String>,
    pub comment: Option<String>,
    pub last_written: DateTime<Utc>,
    /// Keylo's value, or a reference to an encrypted file. Wiped when dropped.
    pub blob: Zeroizing<Vec<u8>>,
    /// Small named strings stored with the item (category, type, fields…).
    pub attributes: BTreeMap<String, String>,
}

impl RawCredential {
    /// An attribute by name, ignoring case (Windows treats attribute names case-insensitively).
    pub fn attribute(&self, name: &str) -> Option<&str> {
        self.attributes
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// An item without its value: what listing, searching and recategorizing need. `summary` describes
/// the value without containing it (see [`crate::store::summarize`]): its kind and size, or the
/// reference to an encrypted file.
#[derive(Clone)]
pub struct CredentialDetails {
    pub target: String,
    pub user_name: Option<String>,
    pub comment: Option<String>,
    pub last_written: DateTime<Utc>,
    pub attributes: BTreeMap<String, String>,
    pub summary: Vec<u8>,
}

impl CredentialDetails {
    pub fn of(c: &RawCredential) -> Self {
        CredentialDetails {
            target: c.target.clone(),
            user_name: c.user_name.clone(),
            comment: c.comment.clone(),
            last_written: c.last_written,
            attributes: c.attributes.clone(),
            summary: crate::store::summarize(&c.blob),
        }
    }

    /// An attribute by name, ignoring case.
    pub fn attribute(&self, name: &str) -> Option<&str> {
        self.attributes
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// The OS's secure item store: Credential Manager, the Keychain, the Secret Service…
pub trait CredentialStore: Send + Sync {
    /// Largest blob the store accepts; larger values go to protected files.
    fn max_blob_bytes(&self) -> usize;
    /// Largest UTF-8 size of one attribute value.
    fn max_attribute_bytes(&self) -> usize;
    /// Most attributes per item.
    fn max_attributes(&self) -> usize;

    fn read(&self, target: &str) -> Result<Option<RawCredential>>;
    /// Items whose target starts with `prefix`.
    fn enumerate(&self, prefix: &str) -> Result<Vec<RawCredential>>;
    /// Creates or replaces an item.
    fn write(
        &self,
        target: &str,
        blob: &[u8],
        user_name: Option<&str>,
        comment: Option<&str>,
        attributes: &BTreeMap<String, String>,
    ) -> Result<()>;
    fn delete(&self, target: &str) -> Result<bool>;

    /// Like [`CredentialStore::enumerate`], without values. A store that keeps values apart (Keylo's
    /// vault) never decrypts them for this; the default reads the items and drops the values.
    fn enumerate_details(&self, prefix: &str) -> Result<Vec<CredentialDetails>> {
        Ok(self.enumerate(prefix)?.iter().map(CredentialDetails::of).collect())
    }

    /// Like [`CredentialStore::read`], without the value.
    fn read_details(&self, target: &str) -> Result<Option<CredentialDetails>> {
        Ok(self.read(target)?.as_ref().map(CredentialDetails::of))
    }

    /// Replaces an item's user name, comment and attributes, keeping its value. False when there's
    /// no such item. The default rewrites the item with the value it read.
    fn update_details(
        &self,
        target: &str,
        user_name: Option<&str>,
        comment: Option<&str>,
        attributes: &BTreeMap<String, String>,
    ) -> Result<bool> {
        let Some(c) = self.read(target)? else { return Ok(false) };
        self.write(&c.target, &c.blob, user_name, comment, attributes)?;
        Ok(true)
    }
}

/// Encrypts local files so only this user can read them: DPAPI, a Keychain-held key…
pub trait DataProtector: Send + Sync {
    fn protect(&self, data: &[u8], entropy: &[u8]) -> Result<Vec<u8>>;
    /// Fails when the data can't be decrypted.
    fn unprotect(&self, data: &[u8], entropy: &[u8]) -> Result<Zeroizing<Vec<u8>>>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerificationResult {
    Verified,
    Canceled,
    Unavailable,
    Failed,
}

/// Windows Hello, Touch ID, polkit: someone at the keyboard approves.
pub trait UserVerifier: Send + Sync {
    /// `owner` is a native window handle to parent the prompt to (0: none).
    fn verify(&self, owner: isize, message: &str) -> (VerificationResult, Option<String>);
}

/// How a [`PresenceKey`] signs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PresenceAlg {
    /// RSA PKCS#1 v1.5 with SHA-256 (Windows Hello). The public key is a DER `RSAPublicKey`.
    RsaPkcs1Sha256,
    /// ECDSA P-256 with SHA-256, ASN.1 signature (a Secure Enclave key). The public key is an
    /// uncompressed point.
    EcdsaP256Sha256,
}

/// A key that signs only after the person at the keyboard approves: Windows Hello's TPM-backed key,
/// a Touch ID-guarded Secure Enclave key. Keylo signs its policy with it, so a change made outside
/// Keylo can't carry a valid signature (see [`crate::policy`]).
pub trait PresenceKey: Send + Sync {
    /// Whether this machine can make and use such a key (Windows Hello / Touch ID is set up).
    fn available(&self) -> bool;
    fn algorithm(&self) -> PresenceAlg;
    /// The public key, read without a prompt. `None` until the key has been created.
    fn public_key(&self) -> Option<Vec<u8>>;
    /// Whether the key has been created, erring toward `true` when that can't be checked right now
    /// (a locked keychain, a failing API): an unreadable key must never weaken protection to basic.
    fn exists(&self) -> bool {
        self.public_key().is_some()
    }
    /// Shows the presence prompt (creating the key the first time) and signs `data` with it.
    /// `message` describes what's being approved, where the platform's prompt can show it.
    fn sign(&self, owner: isize, message: &str, data: &[u8]) -> std::result::Result<Vec<u8>, (VerificationResult, Option<String>)>;
    /// Deletes the key (policy protection then drops to basic).
    fn remove(&self) -> Result<()>;
}

/// A clipboard that keeps copied secrets out of history and sync, and can clear them later.
pub trait SecureClipboard: Send + Sync {
    /// Copies `text`; returns a token for [`SecureClipboard::clear_if_unchanged`].
    fn set_text(&self, text: &str) -> Result<u32>;
    /// Empties the clipboard if it still holds what `set_text` put there.
    fn clear_if_unchanged(&self, token: u32) -> bool;
}

#[derive(Debug, Clone, Default)]
pub struct AncestorProcess {
    pub process_id: u32,
    pub executable_name: String,
    /// The executable's full path, where the OS would say (None for a process that ended or that
    /// this one may not inspect).
    pub path: Option<String>,
    /// For an interpreter (node, python…), the script it runs: never its other arguments (see
    /// [`crate::caller::script_of`]).
    pub script: Option<String>,
}

impl AncestorProcess {
    /// A process known only by its id and name.
    pub fn named(process_id: u32, executable_name: String) -> Self {
        AncestorProcess { process_id, executable_name, path: None, script: None }
    }
}

/// The chain of processes that started this one (parent first), for the audit log.
pub trait ProcessAncestry: Send + Sync {
    fn current(&self, max_depth: usize) -> Vec<AncestorProcess>;
    /// Process `pid` itself, then the chain that started it (parent first): the program on the
    /// other end of a local channel, as the OS has it. Empty where it can't be read.
    fn of(&self, _pid: u32, _max_depth: usize) -> Vec<AncestorProcess> {
        Vec::new()
    }
    /// Whether process `pid` is running (None: can't tell here).
    fn is_running(&self, _pid: u32) -> Option<bool> {
        None
    }
    /// Whether this process belongs to the named job object `name` (Windows; `keylo shell` puts its
    /// sandbox in one). False where there are no job objects.
    fn in_job(&self, _name: &str) -> bool {
        false
    }
}

/// Everything Keylo needs from the operating system.
pub trait Platform: Send + Sync {
    /// "Windows", "macOS", "Linux".
    fn name(&self) -> &str;
    fn credentials(&self) -> &dyn CredentialStore;
    fn data_protector(&self) -> &dyn DataProtector;
    fn verifier(&self) -> &dyn UserVerifier;
    /// The verifier as people know it: "Windows Hello", "Touch ID".
    fn verifier_name(&self) -> String {
        "device sign-in".into()
    }
    /// Where secrets live: "Windows Credential Manager", "the macOS Keychain".
    fn store_name(&self) -> String {
        "the system credential store".into()
    }
    /// What protects large values kept as files: "DPAPI".
    fn file_protection_name(&self) -> String {
        "encrypted".into()
    }
    fn clipboard(&self) -> &dyn SecureClipboard;
    fn processes(&self) -> &dyn ProcessAncestry;
    /// The presence-bound key that signs Keylo's policy, where the platform has one.
    fn presence_key(&self) -> Option<&dyn PresenceKey> {
        None
    }
}

static CURRENT: OnceLock<Box<dyn Platform>> = OnceLock::new();

/// Installs the platform (once; later calls are ignored).
pub fn install(platform: Box<dyn Platform>) {
    let _ = CURRENT.set(platform);
}

pub fn is_installed() -> bool {
    CURRENT.get().is_some()
}

/// The installed platform. Panics if none is installed: a host bug, not a user error.
pub fn current() -> &'static dyn Platform {
    CURRENT
        .get()
        .expect("No Keylo platform is installed; call keylo_platform::install() at startup")
        .as_ref()
}
