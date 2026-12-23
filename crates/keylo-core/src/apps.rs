//! Apps Keylo launches (`keylo apps`, `keylo launch`): an ordinary program, such as a trading tool
//! that signs in to a broker, that needs your credentials while it runs.
//!
//! You add an app once (one approval): its program, pinned by full path and a SHA-256 fingerprint of
//! the file, and the secrets it may use. `keylo launch NAME` checks the fingerprint, makes a key for
//! that one run, starts the program with the key in `KEYLO_ACCESS_KEY`, and revokes the key when the
//! program exits. While it runs the app asks Keylo for what it needs, when it needs it: `keylo get`
//! and `keylo otp` for a value or a one-time code, `keylo run` to hand a secret to another program,
//! `keylo call` for an API call where it never sees the secret at all.
//!
//! Nothing here overrides a secret's other rules. A secret with a command allowlist goes only to a
//! program on that list, the app included: to let the app read it directly, the app's program has to
//! be on the list (adding an app can add it for you). Egress allowlists apply to its API calls.

use std::fs::File;
use std::io::Read;
use std::path::Path;

use chrono::{DateTime, FixedOffset, Local};
use rand::Rng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::access::{self, AccessKey, AppLaunch, ChangePolicy, KeyScope};
use crate::categories::CategoryCatalog;
use crate::config::KeyloConfig;
use crate::secrets::SecretInfo;
use crate::{eq_ic, Error, Result};

/// How long a launch key lasts at most. It's revoked when the app exits; this only backstops a
/// launcher that was killed before it could, for an app that runs for days.
pub const LAUNCH_KEY_DAYS: i64 = 30;

/// An app you've added: what it is, and what it may use.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectedApp {
    pub id: String,
    pub name: String,
    /// The program's full path.
    pub program: String,
    /// Lowercase hex SHA-256 of the program file when you approved it.
    pub fingerprint: String,
    #[serde(default)]
    pub scope: KeyScope,
    #[serde(default)]
    pub categories: Vec<String>,
    #[serde(default)]
    pub secrets: Vec<String>,
    #[serde(default, skip_serializing_if = "ChangePolicy::is_allow")]
    pub changes: ChangePolicy,
    pub created: DateTime<FixedOffset>,
    /// Shortcuts Keylo rewrote to start the app through it, with what they were, to put back.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub shortcuts: Vec<ShortcutRecord>,
    /// Windows: the taskbar ID (AppUserModelID) its shortcuts carry and it's started with, so its
    /// window groups under a pinned shortcut that starts it through Keylo. The app's own when one of
    /// its shortcuts has one, else [`ConnectedApp::default_app_id`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_id: Option<String>,
}

/// A shortcut Keylo changed. `original` is the platform's own record of what it was (on Windows the
/// shortcut's target, arguments and icon; on Linux the desktop entry's text), opaque here.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ShortcutRecord {
    pub path: String,
    pub original: String,
    /// Keylo made this file (a per-user copy that overrides a system-wide entry): putting it back
    /// means deleting it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub created: bool,
}

/// An installed app, from the system's own list of them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InstalledApp {
    pub name: String,
    pub program: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
}

impl InstalledApp {
    /// Whether it matches a filter: every word of it, in the name, publisher or program path.
    pub fn matches(&self, filter: &str) -> bool {
        let hay = format!("{} {} {}", self.name, self.publisher.as_deref().unwrap_or(""), self.program).to_lowercase();
        filter.split_whitespace().all(|w| hay.contains(&w.to_lowercase()))
    }
}

impl ConnectedApp {
    pub fn new(name: &str, program: &str, fingerprint: String) -> Self {
        let mut id = [0u8; 4];
        rand::rng().fill_bytes(&mut id);
        ConnectedApp {
            id: hex::encode(id),
            name: name.trim().to_string(),
            program: program.to_string(),
            fingerprint,
            scope: KeyScope::Selected,
            categories: Vec::new(),
            secrets: Vec::new(),
            changes: ChangePolicy::Allow,
            created: Local::now().fixed_offset(),
            shortcuts: Vec::new(),
            app_id: None,
        }
    }

    /// A taskbar ID for an app whose shortcuts have none: stable, unique to this app, and within
    /// Windows' rules (dotted, no spaces, at most 128 characters).
    pub fn default_app_id(&self) -> String {
        let id: String = self.id.chars().filter(|c| c.is_ascii_alphanumeric()).take(32).collect();
        format!("Keylo.App.{id}")
    }

    /// What it may use, as a key (scope only), to ask "does it cover this secret?".
    pub fn scope_key(&self) -> AccessKey {
        let (mut k, _) = access::create(&self.name, None);
        k.scope = self.scope;
        k.categories = self.categories.clone();
        k.secrets = self.secrets.clone();
        k.changes = self.changes;
        k
    }

    /// A key for one run, held by the `keylo launch` process `pid`. The token is shown to no one: it
    /// goes into the app's environment only.
    pub fn launch_key(&self, pid: u32) -> (AccessKey, String) {
        let (mut k, token) = access::create(&self.name, Some(LAUNCH_KEY_DAYS));
        k.scope = self.scope;
        k.categories = self.categories.clone();
        k.secrets = self.secrets.clone();
        k.changes = self.changes;
        k.app = Some(AppLaunch { id: self.id.clone(), pid });
        (k, token)
    }

    /// The command-allowlist rule that names this app's program (its file name, as rules match).
    pub fn command_rule(&self) -> String {
        program_stem(&self.program)
    }

    /// Of `secrets`, the ones whose command allowlist (their own or a folder's) doesn't let this app's
    /// program have them, so it can't read them directly.
    pub fn blocked_by_command_rules(&self, secrets: &[SecretInfo], catalog: &CategoryCatalog) -> Vec<String> {
        let argv = [self.program.clone()];
        secrets.iter().filter(|s| catalog.deny_command(std::slice::from_ref(*s), &argv).is_some()).map(|s| s.name.clone()).collect()
    }
}

/// A program's file name without its folder or a Windows executable suffix: "doughjo" for
/// `C:\Apps\Doughjo\doughjo.exe`.
pub fn program_stem(program: &str) -> String {
    let base = program.rsplit(['/', '\\']).next().unwrap_or(program);
    let lower = base.to_ascii_lowercase();
    for ext in [".exe", ".cmd", ".bat", ".com"] {
        if lower.ends_with(ext) {
            return base[..base.len() - ext.len()].to_string();
        }
    }
    base.to_string()
}

/// SHA-256 of a file, as lowercase hex.
pub fn fingerprint(path: &Path) -> Result<String> {
    let mut file = File::open(path).map_err(|e| Error::msg(format!("Can't read {}: {e}", path.display())))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Whether two program paths are the same file name-wise (case-insensitive on Windows and macOS,
/// separators normalized).
pub fn same_program(a: &str, b: &str) -> bool {
    let norm = |p: &str| {
        let p = p.trim().trim_matches('"').replace('\\', "/");
        if cfg!(target_os = "linux") { p } else { p.to_lowercase() }
    };
    norm(a) == norm(b)
}

/// The app named `name` (or with that id).
pub fn find<'a>(config: &'a KeyloConfig, name: &str) -> Option<&'a ConnectedApp> {
    let name = name.trim();
    config.apps.iter().find(|a| eq_ic(&a.name, name)).or_else(|| config.apps.iter().find(|a| a.id == name))
}

/// Checks an app's name: not empty, no line breaks, and not another app's.
pub fn check_name(config: &KeyloConfig, name: &str, except_id: Option<&str>) -> Result<()> {
    let name = name.trim();
    if name.is_empty() {
        return Err(Error::msg("Give the app a name."));
    }
    if name.chars().any(|c| c.is_control() || c == '"') {
        return Err(Error::msg("An app's name can't contain quotes or line breaks."));
    }
    if config.apps.iter().any(|a| eq_ic(&a.name, name) && Some(a.id.as_str()) != except_id) {
        return Err(Error::msg(format!("There's already an app called '{name}'.")));
    }
    Ok(())
}

/// Launch keys whose `keylo launch` process is gone (it was killed before it could revoke them).
pub fn stale_launch_keys(config: &KeyloConfig, alive: &dyn Fn(u32) -> bool) -> Vec<String> {
    config.access_keys.iter().filter(|k| k.app.as_ref().is_some_and(|a| !alive(a.pid))).map(|k| k.id.clone()).collect()
}

/// The live launch keys of an app: one per run in progress.
pub fn running(config: &KeyloConfig, app_id: &str) -> usize {
    config.access_keys.iter().filter(|k| k.app.as_ref().is_some_and(|a| a.id == app_id)).count()
}

/// The arguments a shortcut passes to `keylo` to start this app through it, followed by the
/// arguments the shortcut gave the app before (kept as written).
///
/// `--shortcut` marks the start as a shortcut's: it skips the approval only when "Shortcuts start
/// apps without asking" is on (see [`crate::desktop_run`]). A start typed in a terminal never does.
pub fn launch_arguments(app_name: &str, original_args: &str) -> String {
    let original = original_args.trim();
    if original.is_empty() {
        format!("launch \"{app_name}\" --shortcut")
    } else {
        format!("launch \"{app_name}\" --shortcut -- {original}")
    }
}

/// How a shortcut that starts `app_name` through Keylo begins (with or without `--shortcut`, which
/// older versions didn't write).
pub fn launch_prefix(app_name: &str) -> String {
    format!("launch \"{app_name}\"")
}

/// Whether a shortcut's arguments are ones Keylo wrote (so it's already rewritten).
pub fn is_launch_arguments(args: &str) -> bool {
    args.trim_start().starts_with("launch ")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn info(name: &str, category: Option<&str>, commands: &[&str]) -> SecretInfo {
        SecretInfo {
            custom_fields: Vec::new(),
            tags: Vec::new(),
            visibility: None,
            name: name.into(),
            category: category.map(str::to_string),
            username: None,
            notes: None,
            updated_at: chrono::Utc::now(),
            created_at: None,
            secret_changed_at: None,
            last_used_at: None,
            size: 0,
            storage: crate::secrets::StorageKind::CredentialManager,
            icon: None,
            color: None,
            type_id: None,
            fields: Default::default(),
            egress: Vec::new(),
            commands: commands.iter().map(|c| c.to_string()).collect(),
            policy_tampered: false,
            binary: None,
        }
    }

    #[test]
    fn a_default_taskbar_id_is_stable_and_within_windows_rules() {
        let a = ConnectedApp::new("Doughjo", r"C:\Apps\doughjo.exe", String::new());
        let id = a.default_app_id();
        assert_eq!(id, a.default_app_id());
        assert!(id.starts_with("Keylo.App.") && id.len() <= 128 && !id.contains(' '));
        assert_ne!(id, ConnectedApp::new("Doughjo", r"C:\Apps\doughjo.exe", String::new()).default_app_id());
        // Saved only once set.
        assert!(!serde_json::to_string(&a).unwrap().contains("appId"));
    }

    #[test]
    fn program_stem_drops_folder_and_suffix() {
        assert_eq!(program_stem(r"C:\Apps\Doughjo\Doughjo.EXE"), "Doughjo");
        assert_eq!(program_stem("/usr/bin/doughjo"), "doughjo");
        assert_eq!(program_stem("tool.cmd"), "tool");
    }

    #[test]
    fn launch_key_carries_the_apps_scope_and_reads_only_what_it_covers() {
        let mut app = ConnectedApp::new("Doughjo", r"C:\Apps\doughjo.exe", "ab".into());
        app.secrets = vec!["brokers/etrade".into()];
        app.changes = ChangePolicy::Ask;
        let (k, token) = app.launch_key(42);
        assert!(token.starts_with("kyl_"));
        assert_eq!(k.app, Some(AppLaunch { id: app.id.clone(), pid: 42 }));
        assert_eq!(k.changes, ChangePolicy::Ask);
        assert_eq!(k.expires.map(|e| (e - k.created).num_days()), Some(LAUNCH_KEY_DAYS));
        let etrade = info("brokers/etrade", Some("brokers"), &[]);
        let other = info("github", None, &[]);
        assert!(k.allows(access::SecretOperation::Get, std::slice::from_ref(&etrade)));
        assert!(!k.allows(access::SecretOperation::Get, &[etrade.clone(), other.clone()]));
        // An ordinary key never reads values.
        let mut plain = k.clone();
        plain.app = None;
        assert!(!plain.allows(access::SecretOperation::Get, std::slice::from_ref(&etrade)));
    }

    #[test]
    fn command_rules_still_bind_an_app() {
        let dir = crate::testing::setup();
        let catalog = CategoryCatalog::in_dir(&dir);
        let app = ConnectedApp::new("Doughjo", r"C:\Apps\Doughjo\doughjo.exe", "ab".into());
        let open = info("a", None, &[]);
        let locked = info("b", None, &["python"]);
        let listed = info("c", None, &["python", "doughjo"]);
        assert_eq!(app.blocked_by_command_rules(&[open, locked, listed], &catalog), vec!["b".to_string()]);
        assert_eq!(app.command_rule(), "doughjo");
    }

    #[test]
    fn stale_keys_are_the_ones_whose_launcher_is_gone() {
        let mut config = KeyloConfig::default();
        let app = ConnectedApp::new("Doughjo", "/opt/doughjo", "ab".into());
        let (live, _) = app.launch_key(10);
        let (dead, _) = app.launch_key(11);
        let (plain, _) = access::create("Claude Code", None);
        config.access_keys = vec![live, dead.clone(), plain];
        assert_eq!(stale_launch_keys(&config, &|pid| pid == 10), vec![dead.id]);
        assert_eq!(running(&config, &app.id), 2);
    }

    #[test]
    fn names_are_unique_and_plain() {
        let mut config = KeyloConfig::default();
        config.apps.push(ConnectedApp::new("Doughjo", "/opt/doughjo", "ab".into()));
        assert!(check_name(&config, "doughjo", None).is_err());
        let id = config.apps[0].id.clone();
        assert!(check_name(&config, "Doughjo", Some(&id)).is_ok());
        assert!(check_name(&config, "  ", None).is_err());
        assert!(check_name(&config, "a\"b", None).is_err());
        assert!(find(&config, "DOUGHJO").is_some());
    }

    #[test]
    fn shortcut_arguments_keep_the_originals() {
        assert_eq!(launch_arguments("Doughjo", ""), "launch \"Doughjo\" --shortcut");
        assert_eq!(launch_arguments("Doughjo", " --profile \"My one\" "), "launch \"Doughjo\" --shortcut -- --profile \"My one\"");
        assert!(launch_arguments("Doughjo", "").starts_with(&launch_prefix("Doughjo")));
        assert!(is_launch_arguments("launch \"Doughjo\""));
        assert!(!is_launch_arguments("--launch"));
    }

    #[test]
    fn installed_apps_filter_by_every_word() {
        let a = InstalledApp { name: "Doughjo Trader".into(), program: r"C:\Apps\doughjo.exe".into(), publisher: Some("Acme".into()) };
        assert!(a.matches("dough acme"));
        assert!(a.matches(""));
        assert!(!a.matches("dough zed"));
    }

    #[test]
    fn same_program_ignores_separators() {
        assert!(same_program(r"C:\Apps\x.exe", "C:/Apps/x.exe"));
        assert!(same_program("\"/opt/x\"", "/opt/x"));
    }
}
