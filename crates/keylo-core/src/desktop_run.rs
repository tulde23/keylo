//! Runs of apps the Keylo app started (see [`crate::apps`]).
//!
//! Starting an app from the Keylo app is your approval: the click is the consent, so it doesn't ask
//! again. The run still needs a key, but a key written to `config.json` has to be signed, and signing
//! needs a fresh presence check. So the app keeps the run's token in memory instead, and the `keylo`
//! command asks the app about it over a local channel (`keylo_platform::desktop_link`), which checks
//! that it's talking to the real Keylo app. Nothing on disk grants a run.
//!
//! The run's key is built here from the app's entry in the signed config: its scope, its change
//! policy. The Keylo app only says which app a token belongs to.
//!
//! Requests (one JSON line each):
//! - `verify`: is this token a live run? (Every `keylo` call the app makes.)
//! - `claim`: `keylo launch` takes the run the Keylo app made for it, once.
//! - `start`: a shortcut asks the Keylo app for a run. Only when "Shortcuts start apps without
//!   asking" is on and Keylo is unlocked; off by default, because any program can run what a
//!   shortcut runs.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use base64::Engine;
use chrono::{DateTime, FixedOffset, Local};
use rand::RngCore;
use serde::{Deserialize, Serialize};

use crate::access::{self, AccessKey, AppLaunch};
use crate::config::KeyloConfig;

/// A run token starts with this (an access key's with `kyl_`).
pub const TOKEN_PREFIX: &str = "kyr_";
/// `keylo launch` finds the run the Keylo app made for it here.
pub const RUN_ENV: &str = "KEYLO_DESKTOP_RUN";
/// The config setting, in `other`: shortcuts start apps without asking (while Keylo is unlocked).
pub const SHORTCUT_SETTING: &str = "shortcutsStartWithoutAsking";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "camelCase")]
pub enum Request {
    Verify { token: String },
    #[serde(rename_all = "camelCase")]
    Claim { token: String, app_id: String },
    #[serde(rename_all = "camelCase")]
    Start { app_id: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RunInfo {
    pub app_id: String,
    /// The run's key id, for the audit log and the app's Activity.
    pub key_id: String,
    pub created: DateTime<FixedOffset>,
    /// The `keylo launch` process that holds the run: it ends when that process does.
    pub launcher: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Answer {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run: Option<RunInfo>,
    /// `start` only: the new run's token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    /// Why not, in words for a person.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl Answer {
    pub fn no(reason: &str) -> Self {
        Answer { ok: false, reason: Some(reason.to_string()), ..Default::default() }
    }
}

/// Whether shortcuts may start apps without asking (off unless you turned it on).
pub fn shortcuts_start_without_asking(config: &KeyloConfig) -> bool {
    config.other.get(SHORTCUT_SETTING).and_then(serde_json::Value::as_bool).unwrap_or(false)
}

pub fn set_shortcuts_start_without_asking(config: &mut KeyloConfig, on: bool) {
    if on {
        config.other.insert(SHORTCUT_SETTING.into(), serde_json::Value::Bool(true));
    } else {
        config.other.remove(SHORTCUT_SETTING);
    }
}

/// A new run's token and key id. The token goes into the app's environment only.
pub fn new_token() -> (String, String) {
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    let token = format!("{TOKEN_PREFIX}{}", base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes));
    let mut id = [0u8; 4];
    rand::thread_rng().fill_bytes(&mut id);
    (token, hex::encode(id))
}

pub fn now() -> DateTime<FixedOffset> {
    Local::now().fixed_offset()
}

/// The key a run stands for: the app's scope and change policy, from the signed config. None if the
/// app was removed.
pub fn key_for(config: &KeyloConfig, token: &str, run: &RunInfo) -> Option<AccessKey> {
    let app = config.apps.iter().find(|a| a.id == run.app_id)?;
    let (mut key, _) = app.launch_key(run.launcher);
    key.id = run.key_id.clone();
    key.hash = access::hash_of(token);
    key.created = run.created;
    key.expires = None;
    key.app = Some(AppLaunch { id: app.id.clone(), pid: run.launcher });
    Some(key)
}

/// Sends a request to the Keylo app. Set by the program at startup (the channel lives in
/// keylo-platform); without it, there's no Keylo app to ask.
static TRANSPORT: OnceLock<fn(&str) -> Option<String>> = OnceLock::new();

pub fn set_transport(send: fn(&str) -> Option<String>) {
    let _ = TRANSPORT.set(send);
}

/// Asks the Keylo app. None when it isn't running (or isn't the real one).
pub fn ask(request: &Request) -> Option<Answer> {
    let send = TRANSPORT.get()?;
    let line = serde_json::to_string(request).ok()?;
    serde_json::from_str(&send(&line)?).ok()
}

/// How long one answer about a token counts in this process. Short: a run that ends stops working
/// at once for the next `keylo` call, and within this long for a process that keeps going.
const FRESH_FOR: Duration = Duration::from_secs(2);

static CACHE: Mutex<Option<HashMap<String, (Instant, &'static AccessKey)>>> = Mutex::new(None);

/// The key for a run token, if the Keylo app vouches for it now. Each answer is kept (leaked) for the
/// life of this process: a `keylo` call is short, and a long one asks again only every few seconds.
pub(crate) fn resolve(config: &KeyloConfig, token: &str) -> Option<&'static AccessKey> {
    let mut cache = CACHE.lock().unwrap();
    let cache = cache.get_or_insert_with(HashMap::new);
    if let Some((at, key)) = cache.get(token) {
        if at.elapsed() < FRESH_FOR {
            return Some(key);
        }
    }
    cache.remove(token);
    let answer = ask(&Request::Verify { token: token.to_string() })?;
    let run = answer.run.filter(|_| answer.ok)?;
    let key: &'static AccessKey = Box::leak(Box::new(key_for(config, token, &run)?));
    cache.insert(token.to_string(), (Instant::now(), key));
    Some(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_read_as_the_app_expects() {
        let r = serde_json::to_string(&Request::Claim { token: "kyr_x".into(), app_id: "a1".into() }).unwrap();
        assert_eq!(r, r#"{"op":"claim","token":"kyr_x","appId":"a1"}"#);
        let back: Request = serde_json::from_str(r#"{"op":"start","appId":"a1"}"#).unwrap();
        assert!(matches!(back, Request::Start { app_id } if app_id == "a1"));
    }

    #[test]
    fn tokens_are_run_tokens_not_access_keys() {
        let (token, id) = new_token();
        assert!(token.starts_with(TOKEN_PREFIX));
        assert_eq!(id.len(), 8);
        assert_ne!(new_token().0, token);
    }

    #[test]
    fn the_shortcut_setting_is_off_until_turned_on() {
        let mut c = KeyloConfig::default();
        assert!(!shortcuts_start_without_asking(&c));
        set_shortcuts_start_without_asking(&mut c, true);
        assert!(shortcuts_start_without_asking(&c));
        set_shortcuts_start_without_asking(&mut c, false);
        assert!(!c.other.contains_key(SHORTCUT_SETTING));
    }

    #[test]
    fn without_a_keylo_app_no_token_resolves() {
        // No transport is set in tests: nothing vouches for a run.
        let c = KeyloConfig::default();
        assert!(resolve(&c, "kyr_anything").is_none());
    }
}
