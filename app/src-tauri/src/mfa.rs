//! The app's side of MFA provisioning (see keylo_core::mfa): the "Set up" control next to a login's
//! one-time code field picks a provider (AWS IAM today) that creates and registers the device and
//! stores its otpauth:// key on the login. Providers are listed from the core registry, so adding one
//! needs no change here.

use keylo_core::links;
use keylo_core::mfa::{self, MfaField, MfaInput, MfaReady, TwoCodes};
use keylo_core::store::SecretStore;
use keylo_core::types::{self, FieldKind, SecretTypeCatalog};
use serde::Serialize;
use tauri::{State, WebviewWindow};

use crate::commands::{ensure, err, Res};
use crate::AppState;

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> keylo_core::Result<T> + Send + 'static) -> Res<T> {
    tauri::async_runtime::spawn_blocking(f).await.map_err(|e| e.to_string())?.map_err(err)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MfaProviderDto {
    id: String,
    display_name: String,
    inputs: Vec<MfaField>,
}

/// The MFA providers that can provision a one-time code, with the fields each needs. "Enter it
/// myself" is the UI default and isn't in this list.
#[tauri::command]
pub async fn mfa_providers() -> Res<Vec<MfaProviderDto>> {
    // inputs() reads ~/.aws for the profile list, so off the UI thread.
    blocking(|| {
        Ok(mfa::providers()
            .iter()
            .map(|p| MfaProviderDto { id: p.id().to_string(), display_name: p.display_name().to_string(), inputs: p.inputs() })
            .collect())
    })
    .await
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MfaReadyDto {
    ready: bool,
    summary: Option<String>,
    reason: Option<String>,
    /// The command to sign in with when not ready (e.g. `aws sso login --profile X`).
    command: Option<String>,
}

/// Checks whether the provider's backend is reachable/authenticated, so the UI can show "signed in
/// as …" or prompt the user to sign in before setup. No side effects.
#[tauri::command]
pub async fn mfa_preflight(provider_id: String, input: MfaInput) -> Res<MfaReadyDto> {
    blocking(move || {
        let provider = mfa::find(&provider_id).ok_or_else(|| keylo_core::Error::msg("Unknown MFA provider."))?;
        Ok(match provider.preflight(&input)? {
            MfaReady::Ready { summary } => MfaReadyDto { ready: true, summary: Some(summary), reason: None, command: None },
            MfaReady::NeedsSignIn { reason, command } => MfaReadyDto { ready: false, summary: None, reason: Some(reason), command },
        })
    })
    .await
}

/// Runs a provider end to end for a login: create the device, store its otpauth:// key in the login's
/// one-time code field, then activate it (AWS: enable with two codes Keylo derives from the key).
/// Returns a one-line summary. Asks for the identity check first, since it writes to a secret.
#[tauri::command]
pub async fn mfa_setup(window: WebviewWindow, state: State<'_, AppState>, provider_id: String, secret_name: String, input: MfaInput) -> Res<String> {
    ensure(&window, &state, &format!("Keylo: set up the one-time code for '{secret_name}'"), true).await?;
    blocking(move || {
        let provider = mfa::find(&provider_id).ok_or_else(|| keylo_core::Error::msg("Unknown MFA provider."))?;

        // The login and its one-time code field.
        let store = SecretStore::default();
        let found = store.find(&secret_name)?.ok_or_else(|| keylo_core::Error::NotFound(secret_name.clone()))?;
        if links::is_linked(&found) {
            keylo_core::bail!("'{secret_name}' is linked to another vault; Keylo doesn't keep one-time codes for linked secrets.");
        }
        let t = SecretTypeCatalog::default()
            .find(found.type_id.as_deref())?
            .ok_or_else(|| keylo_core::Error::msg("One-time codes belong to logins; this is a plain secret."))?;
        let field = t
            .fields
            .iter()
            .find(|f| f.kind == FieldKind::Totp)
            .cloned()
            .ok_or_else(|| keylo_core::Error::msg(format!("{} secrets have no one-time code field.", t.name)))?;

        // "Keep 2FA codes separate": say so before anything is created at the provider.
        keylo_core::two_factor::check_add_code(&store, &found.name)?;

        // Create the device, store its key on the login, then activate it.
        let draft = provider.begin(&input)?;
        let secret = store.get(&found.name)?;
        let mut fields = types::read_fields(&t, &found, &secret.value, false);
        fields.insert(field.id.clone(), draft.setup_key.to_string());
        let typed = types::typed_draft(&t, &found.name, &fields, found.category.clone(), found.notes.clone(), found.icon.clone(), found.color.clone())?;
        keylo_core::two_factor::save_checked(&store, &typed, Some(&found.name))?;

        let codes = TwoCodes::from_key(&draft.setup_key)?;
        provider.activate(&input, &draft, &codes)?;
        // Record the provisioning as a distinct, significant event in the audit log.
        let op = format!("mfa-setup ({})", provider.id());
        let _ = keylo_core::access::audit(&op, std::slice::from_ref(&found.name), None, "you (app)");
        Ok(draft.summary)
    })
    .await
}
