//! Email aliases, from the app's side (see keylo_core::email_alias): Settings → Browser connects one
//! alias service by naming the Keylo secret that holds its API key, and the browser extension asks
//! for a new alias when you sign up on a site (browser.rs, `alias`). The request to the service is
//! made here, so the extension never sees the key: it gets the new address only.

use keylo_core::activity::Activity;
use keylo_core::config::KeyloConfig;
use keylo_core::email_alias::{self, AliasSettings, HttpTransport, Service};
use keylo_core::store::SecretStore;
use serde::Serialize;
use tauri::{State, WebviewWindow};

use crate::commands::{confirm, ensure, err, Res};
use crate::AppState;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceDto {
    id: &'static str,
    name: &'static str,
    host: &'static str,
    needs_domain: bool,
    can_check: bool,
    key_help: &'static str,
    key_url: &'static str,
}

/// The alias services Keylo can use, with what each needs.
#[tauri::command]
pub fn email_alias_services() -> Vec<ServiceDto> {
    Service::ALL
        .into_iter()
        .map(|s| ServiceDto {
            id: s.id(),
            name: s.name(),
            host: s.host(),
            needs_domain: s.needs_domain(),
            can_check: s.can_check(),
            key_help: s.key_help(),
            key_url: s.key_url(),
        })
        .collect()
}

/// The connected service, if any.
#[tauri::command]
pub fn email_alias_settings() -> Res<Option<AliasSettings>> {
    Ok(email_alias::settings(&KeyloConfig::load().map_err(err)?))
}

/// Connects a service (or, with none, disconnects it). A change to the signed settings, so it
/// takes your approval.
#[tauri::command]
pub async fn email_alias_save(window: WebviewWindow, settings: Option<AliasSettings>) -> Res<Option<AliasSettings>> {
    let settings = settings.map(AliasSettings::cleaned).transpose().map_err(err)?;
    let mut c = KeyloConfig::load().map_err(err)?;
    if email_alias::settings(&c) == settings {
        return Ok(settings);
    }
    if let Some(s) = &settings {
        // The key secret must exist (it holds the key; the setting only names it).
        if SecretStore::default().find(&s.secret).map_err(err)?.is_none() {
            return Err(format!("Keylo has no secret named '{}'.", s.secret));
        }
    }
    let message = match &settings {
        Some(s) => format!("Keylo: make email aliases with {}", s.service.name()),
        None => "Keylo: stop making email aliases".to_string(),
    };
    confirm(&window, &message).await?;
    email_alias::set_settings(&mut c, settings.as_ref());
    c.save().map_err(err)?;
    Ok(settings)
}

/// Checks the connected service's key without making an alias. Reads the key, so it asks for the
/// identity check (or rides the session), like any use of a secret's value.
#[tauri::command]
pub async fn email_alias_check(window: WebviewWindow, state: State<'_, AppState>) -> Res<String> {
    let settings = email_alias::settings(&KeyloConfig::load().map_err(err)?).ok_or("No alias service is connected.")?;
    ensure(&window, &state, &format!("Keylo: check your {} API key", settings.service.name()), true).await?;
    tauri::async_runtime::spawn_blocking(move || {
        let (key, rules) = email_alias::read_key(&SecretStore::default(), &settings.secret)?;
        let summary = email_alias::check(&HttpTransport::new(&settings.secret, rules), &settings, &key)?;
        let op = format!("email alias check ({})", settings.service.name());
        let _ = keylo_core::access::audit(&op, std::slice::from_ref(&settings.secret), None, "you (app)");
        Ok(summary)
    })
    .await
    .map_err(|e| e.to_string())?
    .map_err(err)
}

/// The connected service's name, for the extension (it offers a new alias only when there is one).
pub fn connected_service() -> Option<&'static str> {
    KeyloConfig::load().ok().and_then(|c| email_alias::settings(&c)).map(|s| s.service.name())
}

/// Makes a new alias for `site` with the connected service, and records it: in the audit log
/// (as a use of the key secret, `via` whom) and in the key secret's Activity. The caller has
/// already had the identity check. Returns the address and the service's name.
pub fn make(site: &str, via: &str, place: &str) -> keylo_core::Result<(String, &'static str)> {
    let settings = email_alias::settings(&KeyloConfig::load()?).ok_or_else(|| keylo_core::Error::msg("No alias service is connected. Connect one in Keylo: Settings, then Browser."))?;
    let (key, rules) = email_alias::read_key(&SecretStore::default(), &settings.secret)?;
    let op = format!("email alias for {site} ({})", settings.service.name());
    let made = email_alias::create(&HttpTransport::new(&settings.secret, rules), &settings, &key, site);
    let outcome = if made.is_ok() { op.clone() } else { format!("{op} failed") };
    let _ = keylo_core::access::audit(&outcome, std::slice::from_ref(&settings.secret), None, via);
    let address = made?;
    let _ = Activity::default().record_use(&settings.secret, &format!("made an email alias for {site}{place}"));
    Ok((address, settings.service.name()))
}
