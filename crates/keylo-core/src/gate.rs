//! Decides when the identity check (Windows Hello, Touch ID, polkit) must run before a secret is used.
//!
//! This is a presence check, not encryption: values are protected by the OS store and readable by
//! any process running as this user. session.bin holds the session's expiry (UTC ticks of
//! 100 ns since 0001-01-01, little-endian), protected by the platform's data protector.

use std::fs;
use std::path::PathBuf;

use chrono::{DateTime, Duration, TimeZone, Utc};

use crate::config::{HelloMode, KeyloConfig};
use crate::platform::{self, VerificationResult};
use crate::{paths, Error, Result};

const SESSION_ENTROPY: &[u8] = b"keylo:session:v1";
/// Ticks (100 ns since 0001-01-01) at the Unix epoch.
const UNIX_EPOCH_TICKS: i64 = 621_355_968_000_000_000;

/// Set (to any non-empty value) in a **sandboxed** Keylo process — the child launched by
/// `keylo shell`. A sealed gate ignores any standing session unlock and refuses to perform a presence
/// check: the process can only act as its access key (use secrets through the broker), never ride the
/// human's unlock to reveal a value or change the vault. `keylo shell` sets it alongside
/// `KEYLO_ACCESS_KEY`, so an agent running inside the shell is a distinct, lesser principal — not you.
pub const SEALED_ENV: &str = "KEYLO_NO_AMBIENT";

fn env_sealed() -> bool {
    std::env::var(SEALED_ENV).is_ok_and(|v| !v.is_empty() && v != "0")
}

/// Whether this process is a sealed (sandboxed) `keylo shell` context, read from the environment.
/// Surfaces that authorize without an [`AccessGate`] (the MCP server's approval path) check this to
/// refuse interactive escalation: a sandboxed agent can only use what its key already covers.
pub fn is_sealed_context() -> bool {
    env_sealed() || crate::sandbox_lock::current().is_some()
}

pub struct AccessGate {
    mode: HelloMode,
    session_minutes: i64,
    session_path: PathBuf,
    // In Always mode, browsing is allowed after one verification in this process.
    browse_unlocked: bool,
    // A sandboxed (keylo shell) process: never unlock, never prompt — key-only.
    sealed: bool,
}

impl AccessGate {
    pub fn new(config: &KeyloConfig) -> Self {
        AccessGate {
            mode: config.hello,
            session_minutes: config.session_minutes,
            session_path: paths::data_dir().join("session.bin"),
            browse_unlocked: false,
            // Sealed by the environment marker OR by a sandbox key — the latter can't be cleared by a
            // sandboxed process, so it can't lift its own seal by unsetting KEYLO_NO_AMBIENT.
            // Or by running inside a registered sandbox at all, which clearing both variables can't undo.
            sealed: env_sealed() || crate::access::env_key_is_sandboxed(config) || crate::sandbox_lock::current().is_some(),
        }
    }

    /// Whether this process is a sealed (sandboxed) context.
    pub fn is_sealed(&self) -> bool {
        self.sealed
    }

    fn sealed_denial() -> Error {
        Error::AccessDenied(
            "this is a sandboxed Keylo context (keylo shell): a secret can only be used through the access key here, never revealed or changed. Run it outside the sandbox.".into(),
        )
    }

    pub fn mode(&self) -> HelloMode {
        self.mode
    }

    pub fn session_expires_at(&self) -> Option<DateTime<Utc>> {
        if self.mode == HelloMode::Session { self.read_session() } else { None }
    }

    /// Whether the secret list can be shown without prompting.
    pub fn is_unlocked(&self) -> bool {
        if self.sealed {
            return false; // a sandboxed process never rides the human's unlock
        }
        match self.mode {
            HelloMode::Never => true,
            HelloMode::Session => self.read_session().is_some(),
            HelloMode::Always => self.browse_unlocked,
        }
    }

    pub fn unlock(&mut self, owner: isize, message: &str) -> Result<()> {
        self.ensure(owner, message, false)
    }

    /// Whether [`AccessGate::ensure`] would prompt now.
    pub fn needs_verification(&self, value_access: bool) -> bool {
        if self.sealed {
            return true; // and it will be refused, not prompted
        }
        match self.mode {
            HelloMode::Never => false,
            HelloMode::Session => self.read_session().is_none(),
            HelloMode::Always => value_access || !self.browse_unlocked,
        }
    }

    /// Fails with AccessDenied unless access is (or just became) allowed.
    pub fn ensure(&mut self, owner: isize, message: &str, value_access: bool) -> Result<()> {
        if self.sealed {
            return Err(Self::sealed_denial());
        }
        if !self.needs_verification(value_access) {
            return Ok(());
        }
        Self::verify(owner, message)?;
        self.mark_verified()
    }

    /// Shows the identity prompt and waits for the answer; doesn't change the gate. A caller that
    /// shares the gate (the app) runs this without holding it, then calls [`AccessGate::mark_verified`],
    /// so the rest of the app isn't stuck behind a prompt left open.
    pub fn verify(owner: isize, message: &str) -> Result<()> {
        let (result, detail) = platform::current().verifier().verify(owner, message);
        match result {
            VerificationResult::Verified => Ok(()),
            r => Err(denial(r, detail)),
        }
    }

    /// Records a verification that just happened elsewhere (e.g. [`AccessGate::confirm`]): unlocks
    /// browsing and, in Session mode, starts a session.
    pub fn mark_verified(&mut self) -> Result<()> {
        self.browse_unlocked = true;
        if self.mode == HelloMode::Session {
            self.write_session(Utc::now() + Duration::minutes(self.session_minutes))?;
        }
        Ok(())
    }

    /// Always verifies (ignoring any session) unless the check is off. For changes to the settings
    /// that decide what skips verification. The approval also starts the short signing session the
    /// change is written under ([`crate::policy`]).
    pub fn confirm(&self, owner: isize, message: &str) -> Result<()> {
        if self.sealed {
            return Err(Self::sealed_denial());
        }
        crate::policy::authorize(owner, message, self.mode == HelloMode::Never)
    }

    /// Slides an active session's expiry to a full session length from now (app activity only).
    pub fn extend_session(&self) -> Result<()> {
        if self.mode != HelloMode::Session {
            return Ok(());
        }
        let Some(expires) = self.read_session() else { return Ok(()) };
        let extended = Utc::now() + Duration::minutes(self.session_minutes);
        if extended - expires > Duration::seconds(30) {
            self.write_session(extended)?;
        }
        Ok(())
    }

    pub fn lock(&mut self) {
        self.browse_unlocked = false;
        let _ = fs::remove_file(&self.session_path);
    }

    fn read_session(&self) -> Option<DateTime<Utc>> {
        let data = fs::read(&self.session_path).ok()?;
        let raw = platform::current().data_protector().unprotect(&data, SESSION_ENTROPY).ok()?;
        let ticks = i64::from_le_bytes(raw.as_slice().try_into().ok()?);
        let expires = Utc.timestamp_nanos((ticks - UNIX_EPOCH_TICKS).checked_mul(100)?);
        let now = Utc::now();
        // Reject a session that outlives the configured length (e.g. after it was shortened).
        (expires > now && expires <= now + Duration::minutes(self.session_minutes)).then_some(expires)
    }

    fn write_session(&self, expires: DateTime<Utc>) -> Result<()> {
        let ticks = expires.timestamp_nanos_opt().unwrap_or(0) / 100 + UNIX_EPOCH_TICKS;
        if let Some(dir) = self.session_path.parent() {
            fs::create_dir_all(dir)?;
        }
        let data = platform::current().data_protector().protect(&ticks.to_le_bytes(), SESSION_ENTROPY)?;
        fs::write(&self.session_path, data)?;
        Ok(())
    }
}

/// "Windows Hello", "Touch ID"… capitalized, to start a message with.
/// The denial for a presence check that didn't pass.
pub fn denial(result: VerificationResult, detail: Option<String>) -> Error {
    let name = verifier_name();
    match result {
        VerificationResult::Verified => Error::msg(format!("{name} verified, but the change couldn't be approved.")),
        VerificationResult::Unavailable => {
            let how = if cfg!(windows) { "Set it up in Settings → Accounts → Sign-in options, or run " } else { "Set it up, or run " };
            Error::AccessDenied(format!("{name} isn't available ({}). {how}'keylo config hello never'.", detail.unwrap_or_default()))
        }
        VerificationResult::Canceled => Error::AccessDenied(format!("{name} was canceled.")),
        VerificationResult::Failed => {
            Error::AccessDenied(format!("{name} verification failed{}.", detail.map(|d| format!(" ({d})")).unwrap_or_default()))
        }
    }
}

pub fn verifier_name() -> String {
    let name = if platform::is_installed() { platform::current().verifier_name() } else { "device sign-in".into() };
    let mut c = name.chars();
    match c.next() {
        Some(f) => f.to_uppercase().chain(c).collect(),
        None => name,
    }
}
