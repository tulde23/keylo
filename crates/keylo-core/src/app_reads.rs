//! Remembered approvals for an app Keylo started, once the Keylo app no longer vouches for its run.
//!
//! An app started from the Keylo app holds a run token ([`crate::desktop_run`]). While the Keylo app
//! vouches for it, the app's reads ride your unlock. When it can't (the Keylo app isn't running, or
//! you said no to keeping the run after a restart), every read asks you with a fresh check, as any
//! value does. After you approve one such read, this remembers it for a few minutes (the
//! `appReadMinutes` setting, 5 by default, 0 to always ask), so the app's next reads in that time go
//! through:
//!
//! - **Only that app.** The approval is bound to the run's token (its hash: the token itself lives
//!   only in the app's environment), the app's id and its program's fingerprint. Another program,
//!   another app, or the same app after its program changed doesn't match. An agent's key, the MCP
//!   server and your own terminal never use this: they ask as before.
//! - **Only what the app may use.** The secrets its entry in Keylo → Apps covers, and the secrets'
//!   command rules with the app's program as the command. Anything else asks as before, and an
//!   "always ask" environment asks every time.
//! - **Can't be made up.** The file holds a token signed like the change window's
//!   ([`crate::policy::app_read_token`]): at presence strength the approval itself signs it, so a
//!   program running as you can't write one. It ends with the unlock session, and locking Keylo
//!   removes it.

use std::fs;
use std::path::Path;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};

use crate::access::{self, KeyScope};
use crate::apps::ConnectedApp;
use crate::config::KeyloConfig;
use crate::secrets::SecretInfo;
use crate::{eq_ic, platform, Result};

/// The file in the data folder.
pub const FILE: &str = "app-reads.bin";
const ENTROPY: &[u8] = b"keylo:app-reads:v1";
/// The setting, in the config's `other`: minutes an approved read is remembered for the app.
pub const SETTING: &str = "appReadMinutes";
pub const DEFAULT_MINUTES: i64 = 5;
/// The longest the setting allows (as the change window).
pub const MAX_MINUTES: i64 = crate::gate::MAX_CHANGE_WINDOW_MINUTES;
/// The most approvals the file keeps (one per run).
const MAX_ENTRIES: usize = 32;

/// How long an approved read is remembered for the app (0: always ask).
pub fn minutes(config: &KeyloConfig) -> i64 {
    config.other.get(SETTING).and_then(serde_json::Value::as_i64).unwrap_or(DEFAULT_MINUTES).clamp(0, MAX_MINUTES)
}

pub fn set_minutes(config: &mut KeyloConfig, minutes: i64) {
    let m = minutes.clamp(0, MAX_MINUTES);
    if m == DEFAULT_MINUTES {
        config.other.remove(SETTING);
    } else {
        config.other.insert(SETTING.into(), serde_json::Value::from(m));
    }
}

/// The run token's hash and the app, when this process holds a run token (`KEYLO_ACCESS_KEY`) for an
/// app in Keylo (`KEYLO_APP`, which `keylo launch` sets to the app's name). The name only picks the
/// app: what's remembered is bound to the token.
pub fn caller<'a>(config: &'a KeyloConfig, token: Option<&str>, app_name: Option<&str>) -> Option<(String, &'a ConnectedApp)> {
    let token = token?.trim();
    if !token.starts_with(crate::desktop_run::TOKEN_PREFIX) || token.len() < 20 {
        return None;
    }
    let name = app_name?.trim();
    let app = config.apps.iter().find(|a| eq_ic(&a.name, name))?;
    Some((access::hash_of(token), app))
}

/// Whether the app's entry covers every one of `secrets` (none: no).
pub fn covers(app: &ConnectedApp, secrets: &[SecretInfo]) -> bool {
    let key = app.scope_key();
    !secrets.is_empty() && (app.scope == KeyScope::All || secrets.iter().all(|s| key.covers(s)))
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Entry {
    /// The run token's hash.
    run: String,
    app: String,
    fingerprint: String,
    /// The signed token ([`crate::policy::app_read_token`]), base64.
    token: String,
}

/// What a token is signed for: the run, the app and its program's fingerprint.
fn subject(run: &str, app: &ConnectedApp) -> Vec<u8> {
    format!("{run}\0{}\0{}", app.id, app.fingerprint).into_bytes()
}

fn read_entries(dir: &Path) -> Vec<Entry> {
    let Ok(data) = fs::read(dir.join(FILE)) else { return Vec::new() };
    let Ok(raw) = platform::current().data_protector().unprotect(&data, ENTROPY) else { return Vec::new() };
    serde_json::from_slice(&raw).unwrap_or_default()
}

/// When the approval remembered for this run of `app` ends, if one holds now: signed for it, not
/// past `minutes` from now nor past the unlock session (`session_ends`; none, none holds).
pub fn remembered_in(dir: &Path, run: &str, app: &ConnectedApp, minutes: i64, session_ends: Option<DateTime<Utc>>) -> Option<DateTime<Utc>> {
    let session_ends = session_ends?;
    if minutes <= 0 {
        return None;
    }
    let subject = subject(run, app);
    let now = Utc::now();
    read_entries(dir)
        .into_iter()
        .filter(|e| access::constant_time_eq(e.run.as_bytes(), run.as_bytes()) && e.app == app.id && e.fingerprint == app.fingerprint)
        .filter_map(|e| B64.decode(&e.token).ok())
        .filter_map(|t| crate::policy::app_read_token_expires(&subject, &t))
        .find(|&ends| ends > now && ends <= now + Duration::minutes(minutes) && ends <= session_ends)
}

/// Remembers the approval just given in this process (it signs the token) for this run of `app`:
/// `minutes` from now, never past the unlock session. Returns when it ends; None when nothing was
/// remembered (the setting is 0, there's no session, or no approval here to sign it).
pub fn remember_in(dir: &Path, run: &str, app: &ConnectedApp, minutes: i64, session_ends: Option<DateTime<Utc>>) -> Result<Option<DateTime<Utc>>> {
    let Some(session_ends) = session_ends else { return Ok(None) };
    if minutes <= 0 {
        return Ok(None);
    }
    let ends = (Utc::now() + Duration::minutes(minutes)).min(session_ends);
    let Some(token) = crate::policy::app_read_token(&subject(run, app), ends) else { return Ok(None) };
    let mut entries: Vec<Entry> = read_entries(dir).into_iter().filter(|e| e.run != run).collect();
    entries.push(Entry { run: run.to_string(), app: app.id.clone(), fingerprint: app.fingerprint.clone(), token: B64.encode(token) });
    let extra = entries.len().saturating_sub(MAX_ENTRIES);
    entries.drain(..extra);
    let json = serde_json::to_vec(&entries).map_err(|e| crate::Error::msg(e.to_string()))?;
    let data = platform::current().data_protector().protect(&json, ENTROPY)?;
    fs::create_dir_all(dir)?;
    fs::write(dir.join(FILE), data)?;
    Ok(Some(ends))
}

/// Forgets every remembered approval (Keylo locked).
pub fn forget_in(dir: &Path) {
    let _ = fs::remove_file(dir.join(FILE));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn app(name: &str) -> ConnectedApp {
        let mut a = ConnectedApp::new(name, &format!("C:/apps/{name}.exe"), format!("fp-{name}"));
        a.categories = vec!["Work".into()];
        a
    }

    fn secret(name: &str, category: Option<&str>) -> SecretInfo {
        crate::bad_actor::info(name, category)
    }

    #[test]
    fn the_setting_defaults_to_five_minutes_and_stays_in_range() {
        let mut c = KeyloConfig::default();
        assert_eq!(minutes(&c), 5);
        set_minutes(&mut c, 0);
        assert_eq!(minutes(&c), 0);
        set_minutes(&mut c, 600);
        assert_eq!(minutes(&c), MAX_MINUTES);
        set_minutes(&mut c, 5);
        assert!(!c.other.contains_key(SETTING));
    }

    #[test]
    fn only_a_run_token_and_a_known_app_make_a_caller() {
        let mut c = KeyloConfig::default();
        c.apps.push(app("doughjo"));
        let (token, _) = crate::desktop_run::new_token();
        let (hash, a) = caller(&c, Some(&token), Some("Doughjo")).unwrap();
        assert_eq!(hash, access::hash_of(&token));
        assert_eq!(a.name, "doughjo");
        // An access key (an agent's), no token, or an app that isn't in Keylo: not an app's run.
        let (_, agent_key) = access::create("agent", None);
        assert!(caller(&c, Some(&agent_key), Some("doughjo")).is_none());
        assert!(caller(&c, None, Some("doughjo")).is_none());
        assert!(caller(&c, Some(&token), Some("other")).is_none());
        assert!(caller(&c, Some(&token), None).is_none());
    }

    #[test]
    fn it_covers_only_what_the_apps_entry_gives_it() {
        let a = app("doughjo");
        assert!(covers(&a, &[secret("Work/db", Some("Work"))]));
        assert!(!covers(&a, &[secret("Work/db", Some("Work")), secret("Home/bank", Some("Home"))]));
        assert!(!covers(&a, &[]));
    }

    #[test]
    fn an_approval_is_remembered_for_that_run_and_app_only_and_ends_on_time() {
        let dir = crate::testing::setup();
        let a = app("doughjo");
        let b = app("other");
        let session = Some(Utc::now() + Duration::minutes(15));
        assert!(remembered_in(&dir, "run-1", &a, 5, session).is_none());
        let ends = remember_in(&dir, "run-1", &a, 5, session).unwrap().expect("remembered");
        assert!(ends <= Utc::now() + Duration::minutes(5));
        assert!(remembered_in(&dir, "run-1", &a, 5, session).is_some());
        // Another run (another token), another app, or the same app with a changed program: no.
        assert!(remembered_in(&dir, "run-2", &a, 5, session).is_none());
        assert!(remembered_in(&dir, "run-1", &b, 5, session).is_none());
        let mut changed = a.clone();
        changed.fingerprint = "fp-new".into();
        assert!(remembered_in(&dir, "run-1", &changed, 5, session).is_none());
        // The setting shortened since, turned off, or the session over: no.
        assert!(remembered_in(&dir, "run-1", &a, 1, session).is_none());
        assert!(remembered_in(&dir, "run-1", &a, 0, session).is_none());
        assert!(remembered_in(&dir, "run-1", &a, 5, None).is_none());
        assert!(remembered_in(&dir, "run-1", &a, 5, Some(Utc::now() + Duration::minutes(2))).is_none());
        // Locking forgets it.
        forget_in(&dir);
        assert!(remembered_in(&dir, "run-1", &a, 5, session).is_none());
    }

    #[test]
    fn it_never_outlasts_the_session_and_zero_remembers_nothing() {
        let dir = crate::testing::setup();
        let a = app("doughjo");
        let session = Utc::now() + Duration::minutes(2);
        let ends = remember_in(&dir, "run-1", &a, 5, Some(session)).unwrap().unwrap();
        assert!(ends <= session);
        forget_in(&dir);
        assert!(remember_in(&dir, "run-1", &a, 0, Some(session)).unwrap().is_none());
        assert!(remember_in(&dir, "run-1", &a, 5, None).unwrap().is_none());
        assert!(!dir.join(FILE).exists());
    }

    #[test]
    fn a_made_up_file_doesnt_count() {
        let dir = crate::testing::setup();
        let a = app("doughjo");
        let session = Some(Utc::now() + Duration::minutes(15));
        remember_in(&dir, "run-1", &a, 5, session).unwrap();
        // Plain JSON, not sealed by this user's data protection. (At presence strength a token signed
        // for another run doesn't verify either: see policy's app-read token test.)
        let entries = read_entries(&dir);
        fs::write(dir.join(FILE), serde_json::to_vec(&entries).unwrap()).unwrap();
        assert!(remembered_in(&dir, "run-1", &a, 5, session).is_none());
    }
}
