//! Setting up a login's one-time code (TOTP) through a provider that can provision it for you — AWS
//! IAM today, others later — mirroring the vault-provider pattern in [`crate::links`]. The default
//! is still to paste the setup key yourself; choosing a provider automates creating and registering
//! the device and hands back the `otpauth://` key Keylo stores on the login.
//!
//! A provider runs in three steps so the surfaces (CLI, desktop) can drive it the same way:
//! [`MfaProvider::preflight`] (check prerequisites / auth, prompting the user to sign in when
//! needed), [`MfaProvider::begin`] (create the device, return its setup key), then — after the
//! surface stores that key on the login — [`MfaProvider::activate`] (finish, e.g. enable the device
//! with the two codes Keylo derives from the key). Because Keylo holds the key, the two codes are
//! computed at once, with no waiting.

use std::collections::BTreeMap;
use std::sync::Arc;

use serde::Serialize;
use zeroize::Zeroizing;

use crate::links::aws;
use crate::links::process::{Runner, SystemRunner};
use crate::totp::Totp;
use crate::{eq_ic, Result};

/// A field a provider needs before it can set MFA up, shown under the provider dropdown.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MfaField {
    pub id: String,
    pub label: String,
    pub kind: MfaFieldKind,
    pub required: bool,
    pub default: Option<String>,
    /// Suggested values (e.g. AWS profiles); for `Text`, free text is still accepted.
    pub options: Option<Vec<String>>,
    pub help: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum MfaFieldKind {
    Text,
    /// A choice from `options` (e.g. an AWS profile).
    Choice,
}

/// The values collected for a provider's [`MfaField`]s (field id → value).
pub type MfaInput = BTreeMap<String, String>;

/// The result of a provider's preflight check.
pub enum MfaReady {
    /// Good to go, with a short description of who we are (e.g. the AWS account and ARN).
    Ready { summary: String },
    /// The provider's backend needs the user to sign in first; `command` is the fix to run.
    NeedsSignIn { reason: String, command: Option<String> },
}

/// What a provider produced: the `otpauth://` key to store on the login, attributes worth keeping
/// (e.g. the device ARN), and a one-line summary. Also carries what [`MfaProvider::activate`] needs.
pub struct MfaDraft {
    /// The setup key as an `otpauth://` URI — what the login's one-time code field stores.
    pub setup_key: Zeroizing<String>,
    /// Attributes to record (provider id, device serial, the IAM user…), as `(key, value)`.
    pub attributes: Vec<(String, String)>,
    pub summary: String,
}

impl MfaDraft {
    pub fn attribute(&self, key: &str) -> Option<&str> {
        self.attributes.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
    }
}

/// Two consecutive TOTP codes, for a provider's `activate` step.
pub struct TwoCodes {
    pub code1: String,
    pub code2: String,
}

impl TwoCodes {
    /// Derives the two codes from a just-produced setup key, for the current moment.
    pub fn from_key(setup_key: &str) -> Result<TwoCodes> {
        let totp = Totp::parse(setup_key)?;
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        let (code1, code2) = totp.consecutive_codes(now);
        Ok(TwoCodes { code1, code2 })
    }
}

/// A way to provision a login's one-time code. Implemented per backend (AWS today); mirrors
/// [`crate::links::VaultProvider`].
pub trait MfaProvider: Send + Sync {
    /// Stable id stored in attributes and used on the command line, e.g. "aws".
    fn id(&self) -> &'static str;
    fn display_name(&self) -> &'static str;
    /// The fields the UI collects before setup (the dropdown's dependent inputs).
    fn inputs(&self) -> Vec<MfaField>;
    /// A cheap prerequisite/auth check; may ask the user to sign in before `begin`.
    fn preflight(&self, input: &MfaInput) -> Result<MfaReady>;
    /// Create or obtain the device and return its `otpauth://` key and notes. Does not activate yet.
    fn begin(&self, input: &MfaInput) -> Result<MfaDraft>;
    /// Finish setup after the key is stored (AWS: enable the device with the two codes). Providers
    /// that need nothing more leave this as the default no-op.
    fn activate(&self, _input: &MfaInput, _draft: &MfaDraft, _codes: &TwoCodes) -> Result<()> {
        Ok(())
    }
}

/// The built-in MFA providers, by name. "Enter it myself" is the UI default, not a provider here.
pub fn providers() -> Vec<Box<dyn MfaProvider>> {
    let runner: Arc<dyn Runner> = Arc::new(SystemRunner::default());
    vec![Box::new(aws::Aws::new(runner))]
}

pub fn find(id: &str) -> Option<Box<dyn MfaProvider>> {
    providers().into_iter().find(|p| eq_ic(p.id(), id))
}

/// Provider id → display name, for showing a stored secret's MFA source.
pub fn display_name(id: &str) -> String {
    find(id).map(|p| p.display_name().to_string()).unwrap_or_else(|| id.to_string())
}
