//! **How you use Keylo** and your **security profile**: two choices made in the setup wizard and in
//! Settings, both kept in `config.json` (signed, like every setting there).
//!
//! **Usage** says which kinds of access exist at all:
//! - `passwords`: passwords and logins only. The `keylo` command, agents (MCP, access keys), apps and
//!   sandboxes are refused outright, and each refusal is logged.
//! - `developer`: adds the `keylo` command for you. Agents, apps and sandboxes are still refused.
//! - `all` (the default, so nothing changes for anyone who never chose): everything.
//!
//! The browser extension and the phone's autofill are you filling your own passwords, not
//! integrations: they work at every usage.
//!
//! **The profile** is a level, from Relaxed to Paranoid: a fixed set of settings that already exist
//! (when to ask for the identity check, how long an unlock lasts, the clipboard…) plus four that
//! exist for it (defaults for new access keys, hiding "Always allow" in approvals, and keeping 2FA
//! codes out of logins with passwords). Choosing a
//! level sets them all. Changing one by hand makes the profile Custom: [`level_of`] finds no level
//! that matches, and [`nearest`] names the closest. Balanced is exactly Keylo's defaults.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::access::ChangePolicy;
use crate::config::{HelloMode, KeyloConfig};

// ---------------------------------------------------------------------------- usage

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub enum Usage {
    Passwords,
    Developer,
    #[default]
    All,
}

const USAGE_SETTING: &str = "usage";

impl Usage {
    pub fn as_str(self) -> &'static str {
        match self {
            Usage::Passwords => "passwords",
            Usage::Developer => "developer",
            Usage::All => "all",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        match text.trim().to_ascii_lowercase().as_str() {
            "passwords" => Some(Usage::Passwords),
            "developer" | "dev" => Some(Usage::Developer),
            "all" => Some(Usage::All),
            _ => None,
        }
    }

    /// The choice as the app names it.
    pub fn label(self) -> &'static str {
        match self {
            Usage::Passwords => "Passwords and logins",
            Usage::Developer => "Passwords plus developer keys",
            Usage::All => "All of it, including AI agents",
        }
    }

    /// Whether the `keylo` command works for you.
    pub fn allows_command_line(self) -> bool {
        self != Usage::Passwords
    }

    /// Whether agents, access keys, apps and sandboxes work.
    pub fn allows_agents(self) -> bool {
        self == Usage::All
    }

    fn rank(self) -> u8 {
        match self {
            Usage::Passwords => 0,
            Usage::Developer => 1,
            Usage::All => 2,
        }
    }

    /// Whether going from `self` to `to` lets more in (so it needs the identity check).
    pub fn opens_up(self, to: Usage) -> bool {
        to.rank() > self.rank()
    }
}

pub fn usage(config: &KeyloConfig) -> Usage {
    config.other.get(USAGE_SETTING).and_then(Value::as_str).and_then(Usage::parse).unwrap_or_default()
}

pub fn set_usage(config: &mut KeyloConfig, usage: Usage) {
    if usage == Usage::All {
        config.other.remove(USAGE_SETTING);
    } else {
        config.other.insert(USAGE_SETTING.into(), Value::String(usage.as_str().into()));
    }
}

/// What was refused, for the message and the activity log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Integration {
    /// You, in a terminal: `keylo get`, `keylo run`…
    CommandLine,
    /// An agent: the MCP server, an access key, or a command an agent started.
    Agent,
    /// An app started with `keylo launch`.
    App,
    /// A `keylo shell` sandbox.
    Sandbox,
    /// Keylo's SSH agent: `ssh` and `git` signing with your SSH keys.
    SshAgent,
}

impl Integration {
    fn what(self) -> &'static str {
        match self {
            Integration::CommandLine => "the keylo command",
            Integration::Agent => "agents",
            Integration::App => "apps",
            Integration::Sandbox => "sandboxes",
            Integration::SshAgent => "the SSH agent",
        }
    }

    fn allowed(self, usage: Usage) -> bool {
        match self {
            // The SSH agent is a developer tool, like the keylo command.
            Integration::CommandLine | Integration::SshAgent => usage.allows_command_line(),
            _ => usage.allows_agents(),
        }
    }
}

/// Refuses `integration` when the usage choice in `dir` doesn't include it: logs the refusal to the
/// activity log ("refused", with what asked and the secrets it named) and returns the message to show.
/// `who`: what asked, as the log names it ("Claude Code", "you (cli)", an app's name).
pub fn check(dir: &std::path::Path, integration: Integration, secrets: &[String], who: &str) -> crate::Result<()> {
    let config = KeyloConfig::load_from(dir).unwrap_or_default();
    let u = usage(&config);
    if integration.allowed(u) {
        return Ok(());
    }
    let _ = crate::access::audit_in(dir, &format!("refused: {} off ({})", integration.what(), u.as_str()), secrets, None, who);
    Err(crate::Error::msg(format!(
        "Keylo is set to \"{}\", so {} can't use your secrets. To change that, open Keylo → Settings → Security profile → How will you use Keylo?",
        u.label(),
        integration.what()
    )))
}

// ---------------------------------------------------------------------------- profile levels

pub const LEVELS: &[&str] = &["relaxed", "balanced", "careful", "paranoid"];

const PROFILE_SETTING: &str = "profile";
const NEW_KEY_CHANGES: &str = "newKeyChanges";
const NEW_KEY_EXPIRY_DAYS: &str = "newKeyExpiryDays";
const HIDE_ALWAYS_ALLOW: &str = "hideAlwaysAllow";

/// Every setting a level sets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Settings {
    pub hello: HelloMode,
    pub session_minutes: i64,
    pub change_window_minutes: i64,
    pub clipboard_seconds: i64,
    pub audit_retention_days: i64,
    pub shortcuts_start_without_asking: bool,
    /// Minutes an approval is remembered for a program ([`crate::program_reads`]); 0: every use asks.
    /// No level turns it on.
    #[serde(default)]
    pub program_read_minutes: i64,
    /// What a new access key does with changes (POST, PUT…).
    pub new_key_changes: ChangePolicy,
    /// Days a new access key lasts; None: it doesn't expire.
    pub new_key_expiry_days: Option<i64>,
    /// Approvals don't offer "Always allow".
    pub hide_always_allow: bool,
    /// One-time codes (2FA) can't be saved in a login that has a password ([`crate::two_factor`]).
    pub keep_codes_separate: bool,
}

/// The settings of a level (None for an unknown one).
pub fn settings_of(level: &str) -> Option<Settings> {
    let s = |hello, session, window, clip, audit, shortcuts, changes, expiry, hide, codes| Settings {
        hello,
        session_minutes: session,
        change_window_minutes: window,
        clipboard_seconds: clip,
        audit_retention_days: audit,
        shortcuts_start_without_asking: shortcuts,
        program_read_minutes: 0,
        new_key_changes: changes,
        new_key_expiry_days: expiry,
        hide_always_allow: hide,
        keep_codes_separate: codes,
    };
    use ChangePolicy::*;
    use HelloMode::*;
    Some(match level {
        "relaxed" => s(Session, 60, 10, 60, 90, true, Allow, None, false, false),
        "balanced" => s(Session, 15, 1, 30, 90, false, Allow, None, false, false),
        "careful" => s(Session, 5, 0, 15, 365, false, Ask, Some(90), false, false),
        "paranoid" => s(Always, 1, 0, 10, 0, false, Ask, Some(30), true, true),
        _ => return None,
    })
}

/// The settings in effect.
pub fn current(config: &KeyloConfig) -> Settings {
    Settings {
        hello: config.hello,
        session_minutes: config.session_minutes,
        change_window_minutes: config.change_window_minutes,
        clipboard_seconds: config.clipboard_seconds,
        audit_retention_days: config.audit_retention_days,
        shortcuts_start_without_asking: crate::desktop_run::shortcuts_start_without_asking(config),
        program_read_minutes: crate::program_reads::minutes(config),
        new_key_changes: new_key_changes(config),
        new_key_expiry_days: new_key_expiry_days(config),
        hide_always_allow: hide_always_allow(config),
        keep_codes_separate: crate::two_factor::keep_separate(config),
    }
}

/// Matching a level: with Hello asked every time, how long an unlock lasts doesn't matter.
fn same(a: &Settings, b: &Settings) -> bool {
    let session = a.hello == HelloMode::Always && b.hello == HelloMode::Always || a.session_minutes == b.session_minutes;
    session && Settings { session_minutes: 0, ..a.clone() } == Settings { session_minutes: 0, ..b.clone() }
}

/// The level the settings match exactly; None: Custom.
pub fn level_of(config: &KeyloConfig) -> Option<&'static str> {
    let now = current(config);
    // The level last chosen first, so a tie names the one you picked.
    let chosen = chosen(config);
    chosen.iter().copied().chain(LEVELS.iter().copied()).find(|l| settings_of(l).is_some_and(|s| same(&s, &now)))
}

/// The level last chosen, if any.
pub fn chosen(config: &KeyloConfig) -> Option<&'static str> {
    let v = config.other.get(PROFILE_SETTING).and_then(Value::as_str)?;
    LEVELS.iter().copied().find(|l| *l == v)
}

/// The level closest to the settings: the one last chosen if it's among the closest, else the one
/// with the most settings in common (the stricter on a tie).
pub fn nearest(config: &KeyloConfig) -> &'static str {
    let now = current(config);
    let score = |l: &str| -> usize {
        let s = settings_of(l).unwrap();
        [
            s.hello == now.hello,
            s.session_minutes == now.session_minutes,
            s.change_window_minutes == now.change_window_minutes,
            s.clipboard_seconds == now.clipboard_seconds,
            s.audit_retention_days == now.audit_retention_days,
            s.shortcuts_start_without_asking == now.shortcuts_start_without_asking,
            s.program_read_minutes == now.program_read_minutes,
            s.new_key_changes == now.new_key_changes,
            s.new_key_expiry_days == now.new_key_expiry_days,
            s.hide_always_allow == now.hide_always_allow,
            s.keep_codes_separate == now.keep_codes_separate,
        ]
        .iter()
        .filter(|b| **b)
        .count()
    };
    let best = LEVELS.iter().map(|l| score(l)).max().unwrap_or(0);
    if let Some(c) = chosen(config).filter(|c| score(c) == best) {
        return c;
    }
    LEVELS.iter().rev().copied().find(|l| score(l) == best).unwrap_or("balanced")
}

/// Sets every setting of `level`, and remembers it as chosen. False for an unknown level.
pub fn apply(config: &mut KeyloConfig, level: &str) -> bool {
    let Some(s) = settings_of(level) else { return false };
    config.hello = s.hello;
    config.session_minutes = s.session_minutes;
    config.change_window_minutes = s.change_window_minutes;
    config.clipboard_seconds = s.clipboard_seconds;
    config.audit_retention_days = s.audit_retention_days;
    crate::desktop_run::set_shortcuts_start_without_asking(config, s.shortcuts_start_without_asking);
    crate::program_reads::set_minutes(config, s.program_read_minutes);
    set_new_key_changes(config, s.new_key_changes);
    set_new_key_expiry_days(config, s.new_key_expiry_days);
    set_hide_always_allow(config, s.hide_always_allow);
    crate::two_factor::set_keep_separate(config, s.keep_codes_separate);
    config.other.insert(PROFILE_SETTING.into(), Value::String(level.into()));
    true
}

/// Whether moving from level `from` to `to` asks less (so it needs the identity check).
pub fn is_looser(from: &str, to: &str) -> bool {
    let rank = |l: &str| LEVELS.iter().position(|x| *x == l).unwrap_or(1);
    rank(to) < rank(from)
}

pub fn new_key_changes(config: &KeyloConfig) -> ChangePolicy {
    config.other.get(NEW_KEY_CHANGES).and_then(Value::as_str).and_then(ChangePolicy::parse).unwrap_or_default()
}

pub fn set_new_key_changes(config: &mut KeyloConfig, policy: ChangePolicy) {
    if policy == ChangePolicy::default() {
        config.other.remove(NEW_KEY_CHANGES);
    } else {
        config.other.insert(NEW_KEY_CHANGES.into(), Value::String(policy.as_str().into()));
    }
}

pub fn new_key_expiry_days(config: &KeyloConfig) -> Option<i64> {
    config.other.get(NEW_KEY_EXPIRY_DAYS).and_then(Value::as_i64).filter(|d| *d > 0)
}

pub fn set_new_key_expiry_days(config: &mut KeyloConfig, days: Option<i64>) {
    match days.filter(|d| *d > 0) {
        Some(d) => drop(config.other.insert(NEW_KEY_EXPIRY_DAYS.into(), Value::from(d.min(3650)))),
        None => drop(config.other.remove(NEW_KEY_EXPIRY_DAYS)),
    }
}

pub fn hide_always_allow(config: &KeyloConfig) -> bool {
    config.other.get(HIDE_ALWAYS_ALLOW).and_then(Value::as_bool).unwrap_or(false)
}

pub fn set_hide_always_allow(config: &mut KeyloConfig, on: bool) {
    if on {
        config.other.insert(HIDE_ALWAYS_ALLOW.into(), Value::Bool(true));
    } else {
        config.other.remove(HIDE_ALWAYS_ALLOW);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn balanced_is_the_defaults_and_a_change_by_hand_is_custom() {
        let mut c = KeyloConfig::default();
        assert_eq!(level_of(&c), Some("balanced"), "nothing chosen: today's defaults are Balanced");
        assert!(apply(&mut c, "careful"));
        assert_eq!(level_of(&c), Some("careful"));
        c.session_minutes = 30;
        assert_eq!(level_of(&c), None, "a setting changed by hand is Custom");
        assert_eq!(nearest(&c), "careful");
        assert!(apply(&mut c, "paranoid"));
        c.session_minutes = 7;
        assert_eq!(level_of(&c), Some("paranoid"), "asked every time, the unlock length doesn't matter");
        crate::program_reads::set_minutes(&mut c, 10);
        assert_eq!(level_of(&c), None, "no level remembers approvals for programs");
        assert!(apply(&mut c, "relaxed"));
        assert_eq!(crate::program_reads::minutes(&c), 0, "choosing a level turns it off");
        assert!(is_looser("paranoid", "balanced") && !is_looser("relaxed", "careful"));
    }

    #[test]
    fn usage_defaults_to_everything_and_refuses_what_it_leaves_out() {
        let dir = crate::testing::setup();
        let mut c = KeyloConfig::default();
        assert_eq!(usage(&c), Usage::All);
        assert!(check(&dir, Integration::Agent, &[], "test").is_ok());

        set_usage(&mut c, Usage::Developer);
        crate::policy::write(&KeyloConfig::path_in(&dir), serde_json::to_string(&c).unwrap().as_bytes()).unwrap();
        assert!(check(&dir, Integration::CommandLine, &[], "you (cli)").is_ok());
        let e = check(&dir, Integration::Agent, &["work/db".into()], "Claude Code").unwrap_err().to_string();
        assert!(e.contains("Passwords plus developer keys") && e.contains("agents"), "{e}");
        let log = std::fs::read_to_string(crate::access::audit_path_in(&dir)).unwrap();
        assert!(log.contains("refused: agents off") && log.contains("work/db"), "the refusal is in the activity log");
        assert!(crate::last_used::of(&dir, "work/db").is_none(), "a refusal isn't a use");
        assert!(Usage::Developer.opens_up(Usage::All) && !Usage::All.opens_up(Usage::Passwords));
    }
}

// ---------------------------------------------------------------------------- across devices

/// The last security profile someone chose, on any device. It syncs whole like the color theme
/// (sync.rs SYNCED_FILES) and is only a proposal: each device's own settings are signed (config.json)
/// or its own (the phone), so a device applies it only when you say so there. A computer asks for
/// the identity check either way, as any settings change does; a looser one says so.
pub const SYNC_FILE: &str = "security-profile.json";
/// This device's bookkeeping: the last proposal it applied or set aside (by its time). Not synced.
const HANDLED_FILE: &str = "security-profile-handled.json";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Proposal {
    /// relaxed, balanced, careful or paranoid.
    pub level: String,
    /// How you use Keylo, when a computer chose it; a phone leaves it out (it has no such choice).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage: Option<String>,
    /// The device that chose it, for the message ("Your laptop changed…").
    pub device: String,
    /// When (RFC 3339): a newer choice replaces an older one, and handling one is remembered by it.
    pub at: String,
}

fn read_json<T: serde::de::DeserializeOwned>(path: &std::path::Path) -> Option<T> {
    serde_json::from_slice(&std::fs::read(path).ok()?).ok()
}

/// The last choice on any device, if one was published.
pub fn proposal(dir: &std::path::Path) -> Option<Proposal> {
    read_json::<Proposal>(&dir.join(SYNC_FILE)).filter(|p| LEVELS.contains(&p.level.as_str()))
}

/// Publishes a choice made on this device, for the others, and marks it handled here.
pub fn publish(dir: &std::path::Path, level: &str, usage: Option<Usage>, device: &str) -> crate::Result<()> {
    if !LEVELS.contains(&level) {
        crate::bail!("Unknown security profile '{level}'.");
    }
    let p = Proposal {
        level: level.to_string(),
        usage: usage.map(|u| u.as_str().to_string()),
        device: device.to_string(),
        at: chrono::Utc::now().to_rfc3339(),
    };
    crate::account_kind::write_atomic(&dir.join(SYNC_FILE), serde_json::to_vec_pretty(&p).unwrap_or_default().as_slice())?;
    mark_handled(dir, &p)
}

/// Remembers that this device applied or set aside `p`, so it isn't offered again.
pub fn mark_handled(dir: &std::path::Path, p: &Proposal) -> crate::Result<()> {
    let body = serde_json::json!({ "at": p.at });
    crate::account_kind::write_atomic(&dir.join(HANDLED_FILE), body.to_string().as_bytes())
}

fn handled_at(dir: &std::path::Path) -> Option<String> {
    read_json::<serde_json::Value>(&dir.join(HANDLED_FILE))?.get("at")?.as_str().map(str::to_string)
}

/// What a computer should offer: the newest proposal it hasn't handled, when it differs from its
/// own settings. `looser` says it would ask less, or let more programs use secrets.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Offer {
    #[serde(flatten)]
    pub proposal: Proposal,
    pub looser: bool,
}

/// The newest proposal this device hasn't applied or set aside yet.
pub fn pending(dir: &std::path::Path) -> Option<Proposal> {
    proposal(dir).filter(|p| handled_at(dir).as_deref() != Some(p.at.as_str()))
}

pub fn offer(dir: &std::path::Path, config: &KeyloConfig) -> Option<Offer> {
    let p = pending(dir)?;
    let usage = p.usage.as_deref().and_then(Usage::parse);
    let here_usage = self::usage(config);
    let same_level = level_of(config) == Some(p.level.as_str());
    if same_level && usage.is_none_or(|u| u == here_usage) {
        return None;
    }
    let from = level_of(config).unwrap_or_else(|| nearest(config));
    let looser = is_looser(from, &p.level) || usage.is_some_and(|u| here_usage.opens_up(u));
    Some(Offer { proposal: p, looser })
}

#[cfg(test)]
mod sync_tests {
    use super::*;

    #[test]
    fn a_choice_elsewhere_is_offered_once_and_looser_says_so() {
        let dir = std::env::temp_dir().join(format!("keylo-profile-sync-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut config = KeyloConfig::default();
        apply(&mut config, "balanced");
        assert!(offer(&dir, &config).is_none(), "nothing published yet");

        // Another device picked Careful (the file arrives by sync).
        let p = Proposal { level: "careful".into(), usage: None, device: "Laptop".into(), at: "2026-12-10T10:00:00Z".into() };
        std::fs::write(dir.join(SYNC_FILE), serde_json::to_vec(&p).unwrap()).unwrap();
        let o = offer(&dir, &config).expect("offered");
        assert!(!o.looser);
        assert_eq!(o.proposal.device, "Laptop");
        mark_handled(&dir, &p).unwrap();
        assert!(offer(&dir, &config).is_none(), "set aside: not offered again");

        // A newer, looser choice with more usage.
        let p = Proposal { level: "relaxed".into(), usage: Some("all".into()), device: "Laptop".into(), at: "2026-12-10T11:00:00Z".into() };
        std::fs::write(dir.join(SYNC_FILE), serde_json::to_vec(&p).unwrap()).unwrap();
        set_usage(&mut config, Usage::Passwords);
        assert!(offer(&dir, &config).unwrap().looser);

        // Already matching here: nothing to offer.
        apply(&mut config, "relaxed");
        set_usage(&mut config, Usage::All);
        assert!(offer(&dir, &config).is_none());

        // What this device publishes isn't offered back to it.
        publish(&dir, "paranoid", Some(Usage::All), "Desk").unwrap();
        assert!(offer(&dir, &config).is_none());
        assert_eq!(proposal(&dir).unwrap().level, "paranoid");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
