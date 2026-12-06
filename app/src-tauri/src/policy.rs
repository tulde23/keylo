//! Signed-policy commands: Keylo signs its policy documents (config.json, categories.json,
//! sandboxes.json, secret-policy.json), and one changed outside Keylo is ignored until the user
//! reviews it here. Accepting, discarding and turning protection on each need a live approval.
//! See keylo_core::policy and ARCHITECTURE.md, "Signed policy".

use keylo_core::policy::{self, DocumentState, Strength};
use keylo_core::store::SecretStore;
use serde::Serialize;
use tauri::{State, WebviewWindow};

use crate::commands::{confirm, err, require_unlocked, Res};
use crate::AppState;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyStatus {
    pub protection: String,
    pub strength: Strength,
    pub documents: Vec<DocumentState>,
    pub tampered: Vec<String>,
    /// Secrets whose rules (egress/commands) were changed outside Keylo; empty while locked.
    pub tampered_secrets: Vec<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyReview {
    pub name: String,
    /// What's on disk now (the outside change).
    pub on_disk: Option<String>,
    /// The last approved copy, as it applies.
    pub good: Option<String>,
}

/// A secret's stored rules, changed outside Keylo (none of them apply until accepted).
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SecretPolicyReview {
    pub name: String,
    pub egress: Vec<String>,
    pub commands: Vec<String>,
    /// The stored app-only choice: "app", "agents", or none.
    pub visibility: Option<String>,
}

fn unlocked(state: &State<'_, AppState>) -> bool {
    require_unlocked(state).is_ok()
}

fn current(unlocked: bool) -> PolicyStatus {
    let (protection, strength) = policy::protection();
    let documents = policy::status();
    let tampered = documents
        .iter()
        .filter(|d| matches!(d.status, policy::Status::Restored | policy::Status::Untrusted))
        .map(|d| d.name.clone())
        .collect();
    let tampered_secrets = if unlocked {
        SecretStore::default()
            .list()
            .map(|l| l.into_iter().filter(|s| s.policy_tampered).map(|s| s.name).collect())
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    PolicyStatus { protection, strength, documents, tampered, tampered_secrets }
}

/// Runs a signed change, then ends the signing session the approval opened (even on failure).
fn signed(change: impl FnOnce() -> keylo_core::Result<()>) -> Res<PolicyStatus> {
    let result = change();
    policy::end_session();
    result.map_err(err)?;
    Ok(current(true))
}

/// Each document's state and which were changed outside Keylo. No prompt, readable while locked.
#[tauri::command]
pub fn policy_status(state: State<'_, AppState>) -> Res<PolicyStatus> {
    Ok(current(unlocked(&state)))
}

/// A tampered document's outside change beside the copy in effect.
#[tauri::command]
pub fn policy_review(state: State<'_, AppState>, name: String) -> Res<PolicyReview> {
    require_unlocked(&state)?;
    let (on_disk, good) = policy::review(&name).map_err(err)?;
    Ok(PolicyReview { name, on_disk, good })
}

#[tauri::command]
pub async fn policy_accept(window: WebviewWindow, state: State<'_, AppState>, name: String) -> Res<PolicyStatus> {
    require_unlocked(&state)?;
    confirm(&window, &format!("Keylo: accept the outside change to {name}")).await?;
    signed(|| policy::accept(&name))
}

#[tauri::command]
pub async fn policy_discard(window: WebviewWindow, state: State<'_, AppState>, name: String) -> Res<PolicyStatus> {
    require_unlocked(&state)?;
    confirm(&window, &format!("Keylo: discard the outside change to {name}")).await?;
    signed(|| policy::discard(&name))
}

#[tauri::command]
pub async fn policy_protect(window: WebviewWindow, state: State<'_, AppState>) -> Res<PolicyStatus> {
    require_unlocked(&state)?;
    confirm(&window, "Keylo: protect Keylo's settings with your approval").await?;
    // The secrets' rules are signed under the same approval.
    signed(|| {
        policy::protect_all()?;
        SecretStore::default().sign_all_policies()
    })
}

/// A secret whose rules were changed outside Keylo: the rules as stored.
#[tauri::command]
pub fn policy_secret_review(state: State<'_, AppState>, name: String) -> Res<SecretPolicyReview> {
    require_unlocked(&state)?;
    let p = SecretStore::default().stored_policy(&name).map_err(err)?.ok_or_else(|| format!("'{name}' wasn't found."))?;
    Ok(SecretPolicyReview { name, egress: p.egress, commands: p.commands, visibility: p.visibility })
}

/// Accepts a secret's rules as stored (signs them).
#[tauri::command]
pub async fn policy_secret_accept(window: WebviewWindow, state: State<'_, AppState>, name: String) -> Res<PolicyStatus> {
    require_unlocked(&state)?;
    confirm(&window, &format!("Keylo: accept the outside change to the rules for '{name}'")).await?;
    signed(|| SecretStore::default().accept_policy(&name))
}
