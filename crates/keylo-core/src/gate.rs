//! Decides when the identity check (Windows Hello, Touch ID, polkit) must run before a secret is used.
//!
//! This is a presence check, not encryption: values are protected by the OS store and readable by
//! any process running as this user. session.bin holds the session's expiry (UTC ticks of
//! 100 ns since 0001-01-01, little-endian), protected by the platform's data protector.
//!
//! Changes to the vault ask for a fresh check, not the session. An ordinary change (a secret's data)
//! then opens a short **change window**: later ordinary changes go through without asking until it
//! ends, Keylo locks, or the session ends. change-window.bin holds its token (see
//! [`crate::policy::window_token`]), protected the same way. A change to a guard never uses it.

use std::fs;
use std::path::PathBuf;

use chrono::{DateTime, Duration, TimeZone, Utc};

use crate::config::{HelloMode, KeyloConfig};
use crate::platform::{self, VerificationResult};
use crate::{paths, Error, Result};

const SESSION_ENTROPY: &[u8] = b"keylo:session:v1";
const WINDOW_ENTROPY: &[u8] = b"keylo:change-window:v1";
/// The longest change window the setting allows.
pub const MAX_CHANGE_WINDOW_MINUTES: i64 = 60;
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

/// Variables AI coding agents set in the shells they run commands in. Exact names only: a person's
/// own settings (`CLAUDE_CODE_USE_BEDROCK` in their profile, say) must not make their terminal look
/// like an agent's.
pub const AGENT_ENV_MARKERS: &[&str] = &[
    "CLAUDECODE",
    "CLAUDE_CODE_ENTRYPOINT",
    "GEMINI_CLI",
    "CODEX_SANDBOX",
    "CODEX_SANDBOX_NETWORK_DISABLED",
    "CURSOR_AGENT",
    "OPENCODE",
];

/// Agent programs whose descendants are treated as the agent (matched by file name, without `.exe`).
pub const AGENT_PROGRAMS: &[&str] = &["claude", "codex", "cursor-agent", "gemini", "opencode", "goose", "aider", "crush", "amp"];

/// Why a `keylo` command looks like it was started by an AI agent rather than typed by a person, if it
/// does: an agent marker in the environment, an access key in `KEYLO_ACCESS_KEY` (that's how a tool
/// identifies itself; a valid one that covers the request never gets here), an agent program among
/// the ancestors, or no terminal at all on stdin, stdout and stderr (an agent's shell tool captures
/// all three). `env` says whether a variable is set (non-empty); `ancestors` are executable names.
///
/// An agent's command never rides your unlock session to use a value: it gets a fresh presence check
/// instead (see [`AccessGate::set_agent_context`]). This is a signal, not a boundary: same-user code
/// that clears its environment, forges a terminal and detaches from the agent looks like you.
pub fn agent_reason(env: &dyn Fn(&str) -> bool, ancestors: &[String], interactive: bool) -> Option<String> {
    if let Some(m) = AGENT_ENV_MARKERS.iter().find(|m| env(m)) {
        return Some(format!("an agent's shell ({m} is set)"));
    }
    if env(crate::access::ENVIRONMENT_VARIABLE) {
        return Some(format!("a tool with {}", crate::access::ENVIRONMENT_VARIABLE));
    }
    let stem = |name: &str| {
        let base = name.rsplit(['/', '\\']).next().unwrap_or(name).to_ascii_lowercase();
        base.strip_suffix(".exe").map(str::to_string).unwrap_or(base)
    };
    if let Some(a) = ancestors.iter().find(|a| AGENT_PROGRAMS.contains(&stem(a).as_str())) {
        return Some(format!("a command started by {}", stem(a)));
    }
    if !interactive {
        return Some("a command with no terminal".into());
    }
    None
}

/// Whether a command is a program's own (an app, a script or a service: no terminal), with no sign of
/// an AI agent behind it ([`agent_reason`]'s other reasons) and no access key.
pub fn is_plain_program(env: &dyn Fn(&str) -> bool, ancestors: &[String], interactive: bool) -> bool {
    !interactive && agent_reason(env, ancestors, true).is_none()
}

/// What a change to the vault touches, which decides whether it may skip the prompt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChangeKind {
    /// A secret's data: add, edit, move, rename or delete it, set its one-time code. Rides the change
    /// window.
    Data,
    /// Anything that decides what may skip a check or where a secret may go: allowlists, access keys,
    /// apps, app-only visibility, settings, providers, sync, headless, policy. Always asks.
    Guard,
}

/// Shows the presence prompt for a change (or not, with the check off) and starts the signing
/// session. [`crate::policy::authorize`]; tests count calls instead.
type Approver = fn(isize, &str, bool) -> Result<()>;

pub struct AccessGate {
    mode: HelloMode,
    session_minutes: i64,
    session_path: PathBuf,
    window_minutes: i64,
    window_path: PathBuf,
    approve: Approver,
    // In Always mode, browsing is allowed after one verification in this process.
    browse_unlocked: bool,
    // A sandboxed (keylo shell) process: never unlock, never prompt — key-only.
    sealed: bool,
    // Started by an agent (see `agent_reason`): using a value needs a fresh check, not the session.
    agent: Option<String>,
}

impl AccessGate {
    pub fn new(config: &KeyloConfig) -> Self {
        let dir = paths::data_dir();
        AccessGate {
            mode: config.hello,
            session_minutes: config.session_minutes,
            session_path: dir.join("session.bin"),
            window_minutes: config.change_window_minutes,
            window_path: dir.join("change-window.bin"),
            approve: crate::policy::authorize,
            browse_unlocked: false,
            // Sealed by the environment marker OR by a sandbox key — the latter can't be cleared by a
            // sandboxed process, so it can't lift its own seal by unsetting KEYLO_NO_AMBIENT.
            // Or by running inside a registered sandbox at all, which clearing both variables can't undo.
            sealed: env_sealed() || crate::access::env_key_is_sandboxed(config) || crate::sandbox_lock::current().is_some(),
            agent: None,
        }
    }

    /// A gate keeping its session files in `dir`, for tests (`sealed`: a sandboxed process's gate).
    #[cfg(test)]
    pub(crate) fn in_dir(config: &KeyloConfig, dir: &std::path::Path, sealed: bool) -> Self {
        AccessGate {
            mode: config.hello,
            session_minutes: config.session_minutes,
            session_path: dir.join("session.bin"),
            window_minutes: config.change_window_minutes,
            window_path: dir.join("change-window.bin"),
            approve: crate::policy::authorize,
            browse_unlocked: false,
            sealed,
            agent: None,
        }
    }

    /// Whether this process is a sealed (sandboxed) context.
    pub fn is_sealed(&self) -> bool {
        self.sealed
    }

    /// Marks this process as started by an agent ([`agent_reason`]). Then a value can't be used on the
    /// strength of the unlock session or the change window: each use asks for a fresh presence check
    /// (unless the check is off), naming why. A person's own terminal is unaffected.
    pub fn set_agent_context(&mut self, reason: Option<String>) {
        self.agent = reason;
    }

    /// Why this process counts as an agent's, if it does.
    pub fn agent_context(&self) -> Option<&str> {
        self.agent.as_deref()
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
            // An agent's command never rides the session to use a value.
            HelloMode::Session => (value_access && self.agent.is_some()) || self.read_session().is_none(),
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
        if value_access && self.mode == HelloMode::Session {
            if let Some(why) = &self.agent {
                // A fresh check for this one use, which says where it came from. It starts no session:
                // the next use from the agent asks again.
                return Self::verify(owner, &format!("{message} — asked by {why}"));
            }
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
        (self.approve)(owner, message, self.mode == HelloMode::Never)
    }

    /// Approves a change to the vault. A [`ChangeKind::Guard`] change always gets a fresh check
    /// ([`AccessGate::confirm`]). A [`ChangeKind::Data`] change goes through without one inside the
    /// change window; otherwise it gets the fresh check, which then opens the window (and starts the
    /// unlock session if none is open, since a fresh check is the stronger proof).
    ///
    /// Riding the window gives this process no way to sign policy: [`crate::policy`] then asks for an
    /// approval of its own before any signed write, so a guard can't change on the strength of it.
    ///
    /// Returns whether a fresh approval was made (`false`: the change rode the window).
    pub fn confirm_change(&mut self, owner: isize, message: &str, kind: ChangeKind) -> Result<bool> {
        if kind == ChangeKind::Data && self.change_window_open() {
            crate::policy::note_riding_window();
            return Ok(false);
        }
        self.confirm(owner, message)?;
        if kind == ChangeKind::Data && self.window_applies() {
            // Best-effort: the change is approved either way; without the window the next one asks.
            let _ = self.open_change_window();
        }
        Ok(true)
    }

    /// Whether the change window can apply here at all: Session mode, a window length set, not sealed,
    /// not an agent's command.
    fn window_applies(&self) -> bool {
        !self.sealed && self.agent.is_none() && self.mode == HelloMode::Session && self.window_minutes > 0
    }

    /// When the change window ends, if one is open now.
    pub fn change_window_expires_at(&self) -> Option<DateTime<Utc>> {
        if !self.window_applies() {
            return None;
        }
        let session = self.read_session()?;
        let data = fs::read(&self.window_path).ok()?;
        let raw = platform::current().data_protector().unprotect(&data, WINDOW_ENTROPY).ok()?;
        let expires = crate::policy::window_token_expires(&raw)?;
        let now = Utc::now();
        // Never past the session, nor longer than the window is set to (e.g. after it was shortened).
        (expires > now && expires <= session && expires <= now + Duration::minutes(self.window_minutes)).then_some(expires)
    }

    fn change_window_open(&self) -> bool {
        self.change_window_expires_at().is_some()
    }

    fn open_change_window(&mut self) -> Result<()> {
        let session = match self.read_session() {
            Some(s) => s,
            None => {
                self.mark_verified()?;
                self.read_session().ok_or_else(|| Error::msg("The unlock session didn't start."))?
            }
        };
        let expires = (Utc::now() + Duration::minutes(self.window_minutes)).min(session);
        let Some(token) = crate::policy::window_token(expires) else { return Ok(()) };
        let data = platform::current().data_protector().protect(&token, WINDOW_ENTROPY)?;
        if let Some(dir) = self.window_path.parent() {
            fs::create_dir_all(dir)?;
        }
        fs::write(&self.window_path, data)?;
        Ok(())
    }

    /// Closes the change window (the next change asks again).
    pub fn close_change_window(&self) {
        let _ = fs::remove_file(&self.window_path);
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
        self.close_change_window();
        // Reads remembered for launched apps and other programs end with the session too.
        if let Some(dir) = self.session_path.parent() {
            crate::app_reads::forget_in(dir);
            crate::program_reads::forget_in(dir);
        }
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    thread_local!(static PROMPTS: Cell<u32> = const { Cell::new(0) });

    /// Stands in for the presence prompt: counts it and approves.
    fn counting(_: isize, _: &str, _: bool) -> Result<()> {
        PROMPTS.with(|p| p.set(p.get() + 1));
        Ok(())
    }

    fn prompts() -> u32 {
        PROMPTS.with(|p| p.get())
    }

    fn gate_in(dir: &std::path::Path, window_minutes: i64) -> AccessGate {
        AccessGate {
            mode: HelloMode::Session,
            session_minutes: 15,
            session_path: dir.join("session.bin"),
            window_minutes,
            window_path: dir.join("change-window.bin"),
            approve: counting,
            browse_unlocked: false,
            sealed: false,
            agent: None,
        }
    }

    fn write_window(g: &AccessGate, expires: DateTime<Utc>) {
        let token = crate::policy::window_token(expires).unwrap();
        let data = platform::current().data_protector().protect(&token, WINDOW_ENTROPY).unwrap();
        fs::write(&g.window_path, data).unwrap();
    }

    #[test]
    fn locking_forgets_what_was_approved_for_programs() {
        let dir = crate::testing::setup();
        for f in [crate::program_reads::FILE, crate::app_reads::FILE] {
            fs::write(dir.join(f), b"x").unwrap();
        }
        gate_in(&dir, 5).lock();
        assert!(!dir.join(crate::program_reads::FILE).exists() && !dir.join(crate::app_reads::FILE).exists());
    }

    #[test]
    fn a_data_approval_opens_the_window_and_later_data_changes_skip_the_prompt() {
        let dir = crate::testing::setup();
        let mut g = gate_in(&dir, 5);
        g.confirm_change(0, "add a", ChangeKind::Data).unwrap();
        assert_eq!(prompts(), 1);
        let ends = g.change_window_expires_at().expect("window open");
        assert!(ends <= Utc::now() + Duration::minutes(5));
        // The fresh check started the unlock session too.
        assert!(g.read_session().is_some());
        // Another process (a new gate on the same folder) rides it.
        let mut other = gate_in(&dir, 5);
        other.confirm_change(0, "add b", ChangeKind::Data).unwrap();
        other.confirm_change(0, "add c", ChangeKind::Data).unwrap();
        assert_eq!(prompts(), 1);
    }

    #[test]
    fn a_guard_change_always_prompts_and_opens_no_window() {
        let dir = crate::testing::setup();
        let mut g = gate_in(&dir, 5);
        g.confirm_change(0, "change an allowlist", ChangeKind::Guard).unwrap();
        assert_eq!(prompts(), 1);
        assert!(g.change_window_expires_at().is_none());
        g.confirm_change(0, "add a", ChangeKind::Data).unwrap();
        assert_eq!(prompts(), 2);
        assert!(g.change_window_expires_at().is_some());
        g.confirm_change(0, "change an allowlist", ChangeKind::Guard).unwrap();
        assert_eq!(prompts(), 3);
    }

    #[test]
    fn the_window_expires() {
        let dir = crate::testing::setup();
        let mut g = gate_in(&dir, 5);
        g.mark_verified().unwrap();
        write_window(&g, Utc::now() - Duration::seconds(1));
        assert!(g.change_window_expires_at().is_none());
        g.confirm_change(0, "add a", ChangeKind::Data).unwrap();
        assert_eq!(prompts(), 1);
    }

    #[test]
    fn a_window_longer_than_the_setting_or_the_session_doesnt_count() {
        let dir = crate::testing::setup();
        let mut g = gate_in(&dir, 5);
        g.mark_verified().unwrap();
        // Longer than the window is set to (it was shortened since).
        write_window(&g, Utc::now() + Duration::minutes(10));
        assert!(g.change_window_expires_at().is_none());
        // Never past the unlock session.
        g.session_minutes = 2;
        g.write_session(Utc::now() + Duration::minutes(2)).unwrap();
        g.close_change_window();
        g.confirm_change(0, "add a", ChangeKind::Data).unwrap();
        let ends = g.change_window_expires_at().unwrap();
        assert!(ends <= g.read_session().unwrap());
        // And it ends with the session.
        fs::remove_file(&g.session_path).unwrap();
        assert!(g.change_window_expires_at().is_none());
    }

    #[test]
    fn locking_closes_the_window() {
        let dir = crate::testing::setup();
        let mut g = gate_in(&dir, 5);
        g.confirm_change(0, "add a", ChangeKind::Data).unwrap();
        g.lock();
        assert!(!g.window_path.exists());
        g.confirm_change(0, "add b", ChangeKind::Data).unwrap();
        assert_eq!(prompts(), 2);
    }

    #[test]
    fn a_window_of_zero_asks_every_time() {
        let dir = crate::testing::setup();
        let mut g = gate_in(&dir, 0);
        g.confirm_change(0, "add a", ChangeKind::Data).unwrap();
        g.confirm_change(0, "add b", ChangeKind::Data).unwrap();
        assert_eq!(prompts(), 2);
        assert!(!g.window_path.exists());
        // Like before: a change doesn't start the unlock session either.
        assert!(g.read_session().is_none());
    }

    #[test]
    fn other_modes_never_use_the_window() {
        let dir = crate::testing::setup();
        let mut g = gate_in(&dir, 5);
        g.confirm_change(0, "add a", ChangeKind::Data).unwrap();
        g.mode = HelloMode::Always;
        g.confirm_change(0, "add b", ChangeKind::Data).unwrap();
        assert_eq!(prompts(), 2);
    }

    #[test]
    fn a_sealed_context_never_rides_the_window() {
        let dir = crate::testing::setup();
        let mut g = gate_in(&dir, 5);
        g.confirm_change(0, "add a", ChangeKind::Data).unwrap();
        assert!(g.change_window_expires_at().is_some());
        let mut sealed = gate_in(&dir, 5);
        sealed.sealed = true;
        assert!(sealed.change_window_expires_at().is_none());
        assert!(matches!(sealed.confirm_change(0, "add b", ChangeKind::Data), Err(Error::AccessDenied(_))));
        assert_eq!(prompts(), 1);
    }

    #[test]
    fn a_made_up_window_file_doesnt_count() {
        let dir = crate::testing::setup();
        let mut g = gate_in(&dir, 5);
        g.mark_verified().unwrap();
        // The expiry alone, the way session.bin holds it: not a token.
        let ticks = (Utc::now() + Duration::minutes(2)).timestamp_nanos_opt().unwrap() / 100 + UNIX_EPOCH_TICKS;
        let data = platform::current().data_protector().protect(&ticks.to_le_bytes(), WINDOW_ENTROPY).unwrap();
        fs::write(&g.window_path, data).unwrap();
        assert!(g.change_window_expires_at().is_none());
        // A real token under the session's protection (wrong entropy) doesn't either.
        let token = crate::policy::window_token(Utc::now() + Duration::minutes(2)).unwrap();
        fs::write(&g.window_path, platform::current().data_protector().protect(&token, SESSION_ENTROPY).unwrap()).unwrap();
        assert!(g.change_window_expires_at().is_none());
        g.confirm_change(0, "add a", ChangeKind::Data).unwrap();
        assert_eq!(prompts(), 1);
    }

    // The attack: an agent's own shell runs `keylo run --env X=secret -- …` while you're unlocked.
    // Before, the command rode your unlock session with no prompt; now it needs a fresh check.
    #[test]
    fn an_agents_command_never_rides_the_unlock_session_to_use_a_value() {
        let dir = crate::testing::setup();
        let mut g = gate_in(&dir, 5);
        g.mark_verified().unwrap(); // you unlocked a minute ago
        assert!(!g.needs_verification(true));
        g.set_agent_context(Some("an agent's shell (CLAUDECODE is set)".into()));
        assert!(g.needs_verification(true), "a value use from the agent asks");
        assert!(!g.needs_verification(false), "browsing names still rides the session");
        // The fresh check (the test verifier says yes) doesn't start or extend anything for the agent.
        fs::remove_file(&g.session_path).unwrap();
        g.ensure(0, "Keylo: run with x", true).unwrap();
        assert!(g.read_session().is_none(), "an agent's check starts no session");
        // Nor does it ride the change window.
        let mut you = gate_in(&dir, 5);
        you.confirm_change(0, "add a", ChangeKind::Data).unwrap();
        assert!(you.change_window_expires_at().is_some());
        let before = prompts();
        g.confirm_change(0, "add b", ChangeKind::Data).unwrap();
        assert_eq!(prompts(), before + 1);
    }

    #[test]
    fn agent_signals() {
        let none = |_: &str| false;
        assert_eq!(agent_reason(&none, &["bash.exe".into(), "WindowsTerminal.exe".into()], true), None);
        let claude = |n: &str| n == "CLAUDECODE";
        assert!(agent_reason(&claude, &[], true).unwrap().contains("CLAUDECODE"));
        let keyed = |n: &str| n == crate::access::ENVIRONMENT_VARIABLE;
        assert!(agent_reason(&keyed, &[], true).is_some());
        // Cleared its environment, but still a descendant of the agent.
        assert!(agent_reason(&none, &["bash.exe".into(), r"C:\Users\me\.local\bin\claude.exe".into()], true).unwrap().contains("claude"));
        assert!(agent_reason(&none, &["bash".into(), "codex".into()], true).is_some());
        // No terminal anywhere: an agent's tool, a scheduled job, another program.
        assert!(agent_reason(&none, &[], false).is_some());
        // A program's own command: no terminal, and none of the signs above.
        assert!(is_plain_program(&none, &["Fluxon.exe".into(), "explorer.exe".into()], false));
        assert!(!is_plain_program(&none, &["Fluxon.exe".into()], true), "a terminal is a person");
        assert!(!is_plain_program(&claude, &["Fluxon.exe".into()], false));
        assert!(!is_plain_program(&keyed, &["Fluxon.exe".into()], false));
        assert!(!is_plain_program(&none, &["node.exe".into(), "bash.exe".into(), "claude.exe".into()], false));
        // A person's own settings don't count.
        let settings = |n: &str| n == "CLAUDE_CODE_USE_BEDROCK";
        assert_eq!(agent_reason(&settings, &[], true), None);
        assert_eq!(agent_reason(&none, &["claudette.exe".into()], true), None);
    }
}
