//! The commands the React front end calls. Values only cross into the web view when the user
//! reveals them (after the identity check); copying happens here, on the secure clipboard.

use std::collections::BTreeMap;

use keylo_core::access::{self, KeyScope};
use keylo_core::activity::{Activity, RecentUse};
use keylo_core::approval;
use keylo_core::categories::{CategoryCatalog, CategorySummary};
use keylo_core::claude_code;
use keylo_core::config::{HelloMode, KeyloConfig};
use keylo_core::gate::AccessGate;
use keylo_core::links;
use keylo_core::relocate;
use keylo_core::secrets::{SecretDraft, SecretInfo, StorageKind};
use keylo_core::store::SecretStore;
use keylo_core::types::{self, FieldKind, SecretTypeCatalog, SecretTypeDefinition};
use keylo_core::visibility::{self, Reason, Visibility};
use keylo_core::{eq_ic, paths, platform, Error};
use serde::{Deserialize, Serialize};

use tauri::{AppHandle, State, WebviewWindow};
use zeroize::Zeroizing;

use crate::vaults::{self, LinkDto};
use crate::AppState;

pub type Res<T> = Result<T, String>;

const LOCKED: &str = "locked";

/// An error for the window, logged to the diagnostic log on the way (refusals, cancellations and
/// "locked" at INFO: they're normal).
pub fn err(e: Error) -> String {
    keylo_core::diag::log_error("command", &e);
    e.to_string()
}

/// The native window handle, to parent the identity prompt to.
fn owner(window: &WebviewWindow) -> isize {
    #[cfg(windows)]
    {
        window.hwnd().map(|h| h.0 as isize).unwrap_or(0)
    }
    #[cfg(not(windows))]
    {
        let _ = window;
        0
    }
}

/// One identity prompt at a time. Separate from the gate: quick commands (status, touch, lock, the
/// secret list) lock the gate on the UI thread, so it must never be held while a prompt is open, or
/// the window stops responding until the prompt is answered.
static PROMPT: tauri::async_runtime::Mutex<()> = tauri::async_runtime::Mutex::const_new(());

/// Shows the identity prompt on a blocking thread and waits for it without holding anything else.
async fn prompt(window: &WebviewWindow, message: &str) -> Res<()> {
    let hwnd = owner(window);
    let message = message.to_string();
    tauri::async_runtime::spawn_blocking(move || AccessGate::verify(hwnd, &message))
        .await
        .map_err(|e| e.to_string())?
        .map_err(err)
}

/// Runs the identity check (or uses the session).
pub async fn ensure(window: &WebviewWindow, state: &State<'_, AppState>, message: &str, value_access: bool) -> Res<()> {
    let _turn = PROMPT.lock().await;
    // Checked after waiting our turn: a prompt that just finished may have unlocked it.
    let needed = state.gate.lock().unwrap().needs_verification(value_access);
    if !needed {
        return Ok(());
    }
    prompt(window, message).await?;
    let result = state.gate.lock().unwrap().mark_verified().map_err(err);
    result
}

/// Always prompts (ignoring any session) unless the check is off.
/// The approval also starts the short signing session the change is written under (policy changes
/// are signed: see keylo_core::policy).
pub async fn confirm(window: &WebviewWindow, message: &str) -> Res<()> {
    let config = KeyloConfig::load().map_err(err)?;
    let off = config.hello == HelloMode::Never;
    let _turn = PROMPT.lock().await;
    let hwnd = owner(window);
    let message = message.to_string();
    tauri::async_runtime::spawn_blocking(move || keylo_core::policy::authorize(hwnd, &message, off))
        .await
        .map_err(|e| e.to_string())?
        .map_err(err)
}

/// Always prompts, even when the check is set to never ask: for changing that setting itself, so a
/// program running as you can't switch it without you.
pub async fn confirm_always(window: &WebviewWindow, message: &str) -> Res<()> {
    let _turn = PROMPT.lock().await;
    let hwnd = owner(window);
    let message = message.to_string();
    tauri::async_runtime::spawn_blocking(move || keylo_core::policy::authorize(hwnd, &message, false))
        .await
        .map_err(|e| e.to_string())?
        .map_err(err)
}

/// Brings Keylo's window to the front for a request from another app (an SSH client, the browser
/// extension, an app started from Keylo) that's about to ask you: Windows Hello's prompt opens over
/// this window, so it has to be where you can see it, and it says what's asking. Restores it when
/// minimized and takes the foreground even while another app has it (where set_focus alone only
/// flashes the taskbar). Call it only when you're about to be asked, never for a request that goes
/// through without asking.
pub fn bring_forward(app: &tauri::AppHandle) -> Option<WebviewWindow> {
    use tauri::Manager;
    let w = app.get_webview_window("main")?;
    let _ = w.unminimize();
    let _ = w.show();
    let _ = w.set_focus();
    #[cfg(windows)]
    if let Ok(h) = w.hwnd() {
        keylo_platform::bring_to_front(h.0 as isize);
    }
    Some(w)
}

pub fn require_unlocked(state: &State<'_, AppState>) -> Res<()> {
    if state.gate.lock().unwrap().is_unlocked() { Ok(()) } else { Err(LOCKED.into()) }
}

// ---------------------------------------------------------------------------- app and session

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppInfo {
    platform: String,
    verifier_name: String,
    store_name: String,
    file_protection: String,
    version: String,
    data_dir: String,
    keylo_path: String,
    // Build details for the About screen.
    rust_version: String,
    tauri_version: String,
    webview_version: String,
    target: String,
    profile: String,
}

// ---------------------------------------------------------------------------- appearance

/// The colour theme and light/dark mode, kept in ui.json: Theme = QuietViolet (the default) | Graphite | Ocean | Evergreen | Ember | Rose | Teal | Gold | Plum | Sand,
/// Mode = System | Light | Dark. A theme that's gone (Twilight, Aurora) reads as the default.
#[derive(Serialize)]
pub struct UiTheme {
    theme: String,
    mode: String,
}

const THEMES: &[&str] = &["QuietViolet", "Graphite", "Ocean", "Evergreen", "Ember", "Rose", "Teal", "Gold", "Plum", "Sand"];
const MODES: &[&str] = &["System", "Light", "Dark"];

fn ui_json() -> serde_json::Map<String, serde_json::Value> {
    std::fs::read_to_string(paths::data_dir().join("ui.json"))
        .ok()
        .and_then(|t| serde_json::from_str::<serde_json::Value>(t.trim_start_matches('\u{feff}')).ok())
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default()
}

fn pick(value: Option<&str>, choices: &[&str]) -> String {
    let v = value.unwrap_or("");
    choices.iter().find(|c| c.eq_ignore_ascii_case(v)).unwrap_or(&choices[0]).to_string()
}

#[tauri::command]
pub async fn ui_theme() -> UiTheme {
    let ui = ui_json();
    // The color theme is shared with your other devices (appearance.json, synced); light or dark is
    // this device's own (ui.json). Before the shared file exists, this device's old choice applies.
    let shared = keylo_core::appearance::theme(&paths::data_dir());
    UiTheme {
        theme: pick(shared.or(ui.get("Theme").and_then(|v| v.as_str())), THEMES),
        mode: pick(ui.get("Mode").and_then(|v| v.as_str()), MODES),
    }
}

/// Saves the appearance at once (it's cosmetic: no identity check, not part of Save settings).
#[tauri::command]
pub async fn set_ui_theme(theme: String, mode: String) -> Res<UiTheme> {
    let mut ui = ui_json();
    ui.insert("Theme".into(), pick(Some(&theme), THEMES).into());
    ui.insert("Mode".into(), pick(Some(&mode), MODES).into());
    let dir = paths::data_dir();
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    std::fs::write(dir.join("ui.json"), serde_json::to_string(&ui).unwrap()).map_err(|e| e.to_string())?;
    keylo_core::appearance::set_theme(&dir, &theme).map_err(|e| e.to_string())?;
    Ok(ui_theme().await)
}

/// The keylo command installed next to the app.
pub fn keylo_path() -> String {
    std::env::current_exe()
        .ok()
        .as_ref()
        .and_then(|e| e.parent())
        .map(|d| d.join(if cfg!(windows) { "keylo.exe" } else { "keylo" }))
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "keylo".into())
}

#[tauri::command]
pub async fn app_info() -> AppInfo {
    let p = platform::current();
    let keylo = keylo_path();
    AppInfo {
        platform: p.name().into(),
        verifier_name: p.verifier_name(),
        store_name: p.store_name(),
        file_protection: p.file_protection_name(),
        version: keylo_core::build_version!(),
        data_dir: paths::data_dir().display().to_string(),
        keylo_path: keylo,
        // "rustc 1.84.0 (… …)" → just the number for the screen.
        rust_version: env!("KEYLO_RUSTC").split_whitespace().nth(1).unwrap_or(env!("KEYLO_RUSTC")).to_string(),
        tauri_version: tauri::VERSION.to_string(),
        webview_version: tauri::webview_version().unwrap_or_default(),
        target: env!("KEYLO_TARGET").to_string(),
        profile: if cfg!(debug_assertions) { "Debug" } else { "Release" }.to_string(),
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Status {
    unlocked: bool,
    mode: HelloMode,
    session_expires: Option<String>,
    /// The vault has a master passphrase and isn't unlocked yet, so nothing can be read.
    vault_locked: bool,
    /// The vault is missing, damaged, changed outside Keylo, or its key is gone: the recovery screen.
    vault_problem: Option<crate::recovery::VaultProblem>,
}

#[tauri::command]
pub async fn status(state: State<'_, AppState>) -> Res<Status> {
    // Before the gate: finding out may open the vault (no secret is read), which mustn't hold it.
    let vault_problem = crate::recovery::problem();
    let g = state.gate.lock().unwrap();
    let vault_locked = vault_problem.is_none() && keylo_platform::vault_has_passphrase().unwrap_or(false) && !keylo_platform::unlock_vault(None).unwrap_or(true);
    Ok(Status { unlocked: g.is_unlocked(), mode: g.mode(), session_expires: g.session_expires_at().map(|t| t.to_rfc3339()), vault_locked, vault_problem })
}

#[tauri::command]
pub async fn unlock(window: WebviewWindow, state: State<'_, AppState>) -> Res<()> {
    ensure(&window, &state, "Unlock Keylo", false).await
}

#[tauri::command]
pub async fn lock(state: State<'_, AppState>) -> Res<()> {
    lock_now(&state);
    Ok(())
}

/// Locks Keylo: the session ends, for the keylo command too. (Lock, and the Agents page's "Lock and
/// disconnect agents".)
pub fn lock_now(state: &AppState) {
    state.gate.lock().unwrap().lock();
    // A master-passphrase vault locks too, so the session really ends.
    keylo_platform::lock_store();
    // Forget the headless passphrase: auto-sync pauses until the next manual publish.
    *state.headless_pass.lock().unwrap() = None;
    // Files chosen in the editor but not saved are dropped (their bytes wiped).
    crate::files::clear();
    // SSH approvals end: the next signature asks again.
    crate::ssh_agent::on_lock();
}

/// Whether the vault is protected by a master passphrase (for Settings → Security).
#[tauri::command]
pub async fn vault_has_passphrase() -> Res<bool> {
    keylo_platform::vault_has_passphrase().map_err(err)
}

/// Opens a master-passphrase vault. Wrong passphrase returns an error for the screen to show. The
/// passphrase proves presence, so this opens the app's identity gate too — no second Hello prompt.
#[tauri::command]
pub async fn vault_unlock(state: State<'_, AppState>, passphrase: String) -> Res<()> {
    let passphrase = Zeroizing::new(passphrase);
    keylo_platform::unlock_vault(Some(&passphrase)).map(|_| ()).map_err(err)?;
    state.gate.lock().unwrap().mark_verified().map_err(err)?;
    Ok(())
}

/// Sets, changes or removes the master passphrase. Changing how the vault is protected asks for the
/// identity check first.
#[tauri::command]
pub async fn set_vault_passphrase(window: WebviewWindow, state: State<'_, AppState>, current: Option<String>, new: Option<String>) -> Res<()> {
    confirm(&window, "Keylo: change the master passphrase").await?;
    let _ = &state;
    let current = current.map(Zeroizing::new);
    let new = new.map(Zeroizing::new);
    keylo_platform::set_vault_passphrase(current.as_ref().map(|z| z.as_str()), new.as_ref().map(|z| z.as_str())).map_err(err)
}

/// Whether Windows Hello can be a vault key source on this machine (a PIN/biometric is set up).
#[tauri::command]
pub async fn hello_available() -> Res<bool> {
    Ok(keylo_platform::hello_available())
}

/// Whether "unlock with Windows Hello" is set up for the vault (for Settings → Security).
#[tauri::command]
pub async fn vault_has_hello() -> Res<bool> {
    keylo_platform::vault_has_hello().map_err(err)
}

/// Turns "unlock with Windows Hello" on or off. Enabling asks for the Hello gesture (and the identity
/// check first, since it changes how the vault opens); it needs a live session or the passphrase.
#[tauri::command]
pub async fn set_vault_hello(window: WebviewWindow, state: State<'_, AppState>, enable: bool, passphrase: Option<String>) -> Res<()> {
    confirm(&window, "Keylo: change Windows Hello unlock").await?;
    let _ = &state;
    let passphrase = passphrase.map(Zeroizing::new);
    keylo_platform::set_vault_hello(enable, passphrase.as_ref().map(|z| z.as_str())).map_err(err)
}

/// Opens a master-passphrase vault with Windows Hello instead of typing the passphrase. The Hello
/// gesture proves presence, so this opens the app's identity gate too — a single gesture, not two.
#[tauri::command]
pub async fn vault_unlock_hello(state: State<'_, AppState>) -> Res<()> {
    keylo_platform::unlock_vault_hello().map(|_| ()).map_err(err)?;
    state.gate.lock().unwrap().mark_verified().map_err(err)?;
    Ok(())
}

/// Whether a security key can unlock the vault here (Windows 11 22H2+, or macOS), and whether Keylo
/// asks for its PIN (macOS) or Windows does.
#[tauri::command]
pub async fn security_key_support() -> Res<keylo_platform::SecurityKeySupport> {
    Ok(keylo_platform::security_key_support())
}

/// The security keys that unlock the vault (Settings, and the lock screen's "Use a security key").
#[tauri::command]
pub async fn vault_security_keys() -> Res<Vec<keylo_platform::SecurityKeyInfo>> {
    tauri::async_runtime::spawn_blocking(keylo_platform::vault_security_keys).await.map_err(|e| e.to_string())?.map_err(err)
}

/// Adds a security key that unlocks the vault. It changes how the vault opens, so it asks for the
/// identity check first; then the key itself (its PIN, and two touches). The vault must be unlocked.
#[tauri::command]
pub async fn add_vault_security_key(window: WebviewWindow, name: String, pin: Option<String>) -> Res<keylo_platform::SecurityKeyInfo> {
    confirm(&window, "Keylo: add a security key").await?;
    let _turn = PROMPT.lock().await;
    let hwnd = owner(&window);
    let pin = pin.map(Zeroizing::new);
    tauri::async_runtime::spawn_blocking(move || keylo_platform::add_vault_security_key(hwnd, &name, None, pin.as_ref().map(|p| p.as_str())))
        .await
        .map_err(|e| e.to_string())?
        .map_err(err)
}

/// Removes a security key from the vault (after the identity check).
#[tauri::command]
pub async fn remove_vault_security_key(window: WebviewWindow, id: String) -> Res<bool> {
    confirm(&window, "Keylo: remove a security key").await?;
    keylo_platform::remove_vault_security_key(&id).map_err(err)
}

/// Opens a master-passphrase vault with a security key instead of typing the passphrase. The key's
/// PIN and touch prove presence, so this opens the app's identity gate too, as the passphrase does.
#[tauri::command]
pub async fn vault_unlock_security_key(window: WebviewWindow, state: State<'_, AppState>, pin: Option<String>) -> Res<keylo_platform::SecurityKeyInfo> {
    let used = {
        let _turn = PROMPT.lock().await;
        let hwnd = owner(&window);
        let pin = pin.map(Zeroizing::new);
        tauri::async_runtime::spawn_blocking(move || keylo_platform::unlock_vault_security_key(hwnd, pin.as_ref().map(|p| p.as_str())))
            .await
            .map_err(|e| e.to_string())?
            .map_err(err)?
    };
    state.gate.lock().unwrap().mark_verified().map_err(err)?;
    Ok(used)
}

/// User activity: slides the session so it lasts while someone is at the keyboard.
#[tauri::command]
pub async fn touch(state: State<'_, AppState>) -> Res<()> {
    let _ = state.gate.lock().unwrap().extend_session();
    Ok(())
}

// ---------------------------------------------------------------------------- secrets

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SecretRow {
    #[serde(flatten)]
    info: SecretInfo,
    pinned: bool,
    linked: bool,
    /// For a linked secret: where it points and its fields (no values).
    link: Option<LinkDto>,
    file_backed: bool,
    /// Set when only the Keylo app may show it (agents, the CLI and headless vaults can't): why.
    app_only: Option<AppOnlyDto>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppOnlyDto {
    /// "folder", "secret", "type" or "untrusted".
    kind: &'static str,
    /// For "folder": the app-only folder.
    folder: Option<String>,
    /// A short explanation for the detail view.
    reason: String,
}

fn app_only_dto(reason: Reason) -> AppOnlyDto {
    let text = visibility::explain(&reason);
    let (kind, folder) = match reason {
        Reason::Folder(f) => ("folder", Some(f)),
        Reason::Secret => ("secret", None),
        Reason::Type(_) => ("type", None),
        Reason::Untrusted => ("untrusted", None),
    };
    AppOnlyDto { kind, folder, reason: text }
}

#[tauri::command]
pub async fn secrets(state: State<'_, AppState>) -> Res<Vec<SecretRow>> {
    require_unlocked(&state)?;
    let activity = Activity::default();
    let pins = activity.pins();
    let config = KeyloConfig::load().map_err(err)?;
    let visibility = Visibility::load(&config);
    Ok(SecretStore::default()
        .list()
        .map_err(err)?
        .into_iter()
        .map(|info| SecretRow {
            app_only: visibility.app_only(&info).map(app_only_dto),
            pinned: pins.iter().any(|p| eq_ic(p, &info.name)),
            linked: links::is_linked(&info),
            link: vaults::link_dto(&info, &config),
            file_backed: info.storage == StorageKind::EncryptedFile,
            info,
        })
        .collect())
}

/// What a search found: the matching secrets' names, best first, and a close query that finds
/// something when this one finds nothing ("Did you mean github?").
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SearchResult {
    names: Vec<String>,
    did_you_mean: Option<String>,
}

/// Keylo's one search (keylo_core::search): case, accents, spaces and punctuation ignored;
/// nicknames ("amex") and small typos count; best matches first. Never reads a value.
#[tauri::command]
pub async fn search_secrets(state: State<'_, AppState>, query: String) -> Res<SearchResult> {
    require_unlocked(&state)?;
    tauri::async_runtime::spawn_blocking(move || {
        let all = SecretStore::default().list()?;
        let names: Vec<String> = keylo_core::search::rank(&all, Some(&query)).into_iter().map(|s| s.name.clone()).collect();
        let did_you_mean = if names.is_empty() { keylo_core::search::did_you_mean(&all, &query) } else { None };
        Ok::<_, Error>(SearchResult { names, did_you_mean })
    })
    .await
    .map_err(|e| e.to_string())?
    .map_err(err)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FieldDto {
    id: String,
    label: String,
    kind: FieldKind,
    secret: bool,
    main: bool,
    options: Option<Vec<String>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TypeDto {
    id: String,
    name: String,
    icon: Option<String>,
    color: Option<String>,
    built_in: bool,
    fields: Vec<FieldDto>,
}

fn type_dto(t: &SecretTypeDefinition) -> TypeDto {
    let primary = t.primary().map(|p| p.id.clone());
    TypeDto {
        id: t.id.clone(),
        name: t.name.clone(),
        icon: t.icon.clone(),
        color: t.color.clone(),
        built_in: t.is_built_in,
        fields: t
            .fields
            .iter()
            .map(|f| FieldDto {
                id: f.id.clone(),
                label: f.label.clone(),
                kind: f.kind,
                secret: f.is_secret(),
                main: Some(&f.id) == primary.as_ref(),
                options: f.options.clone(),
            })
            .collect(),
    }
}

#[tauri::command]
pub async fn secret_types() -> Res<Vec<TypeDto>> {
    Ok(SecretTypeCatalog::default().all().map_err(err)?.iter().map(type_dto).collect())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FieldInput {
    /// Empty for a new field (derived from the label); fixed once saved, since secrets store data under it.
    id: String,
    label: String,
    kind: FieldKind,
    options: Option<Vec<String>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TypeInput {
    name: String,
    icon: Option<String>,
    color: Option<String>,
    fields: Vec<FieldInput>,
}

/// Adds a custom type (`id` None) or changes one. For a built-in type only the icon and colour change.
#[tauri::command]
pub async fn save_type(state: State<'_, AppState>, id: Option<String>, input: TypeInput) -> Res<Vec<TypeDto>> {
    require_unlocked(&state)?;
    let catalog = SecretTypeCatalog::default();
    let icon = keylo_core::store::normalize_icon(input.icon.as_deref()).map_err(err)?;
    let color = keylo_core::store::normalize_color(input.color.as_deref()).map_err(err)?;

    if let Some(built_in) = id.as_deref().and_then(|id| types::built_in().into_iter().find(|t| t.id == id)) {
        let mut styles: BTreeMap<String, types::Style> = catalog
            .built_in_styled()
            .map_err(err)?
            .into_iter()
            .map(|t| (t.id.clone(), types::Style { icon: t.icon, color: t.color }))
            .collect();
        styles.insert(built_in.id.clone(), types::Style { icon: icon.or(built_in.icon), color });
        catalog.save_built_in_styles(&styles).map_err(err)?;
        return secret_types().await;
    }

    let fields = input
        .fields
        .into_iter()
        .map(|f| types::FieldDefinition {
            id: f.id,
            label: f.label,
            kind: f.kind,
            options: f.options.map(|o| o.into_iter().map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect()),
        })
        .collect();
    let edited = SecretTypeDefinition { id: id.clone().unwrap_or_default(), name: input.name, icon, color, fields, is_built_in: false };
    let mut custom = catalog.custom().map_err(err)?;
    match id.as_deref().and_then(|id| custom.iter().position(|t| t.id == id)) {
        Some(i) => custom[i] = edited,
        None if id.is_some() => return Err("That type no longer exists.".into()),
        None => custom.push(edited),
    }
    catalog.save_custom(custom).map_err(err)?;
    secret_types().await
}

#[tauri::command]
pub async fn delete_type(state: State<'_, AppState>, id: String) -> Res<Vec<TypeDto>> {
    require_unlocked(&state)?;
    let catalog = SecretTypeCatalog::default();
    let mut custom = catalog.custom().map_err(err)?;
    let Some(i) = custom.iter().position(|t| t.id == id) else { return Err("Built-in types can't be deleted.".into()) };
    let used = SecretStore::default().list().map_err(err)?.iter().filter(|s| s.type_id.as_deref().is_some_and(|t| eq_ic(t, &id))).count();
    if used > 0 {
        let name = &custom[i].name;
        return Err(format!("{used} secret{} use{} '{name}'. Change their type first.", if used == 1 { "" } else { "s" }, if used == 1 { "s" } else { "" }));
    }
    custom.remove(i);
    catalog.save_custom(custom).map_err(err)?;
    secret_types().await
}

/// Every field's value (typed) or the value (plain). Needs the identity check.
#[tauri::command]
/// `for_edit`: only stored fields (no derived connection string), to save back. A linked secret's
/// values are read from its vault (`environment` picks one of a per-environment link).
pub async fn reveal(
    window: WebviewWindow,
    state: State<'_, AppState>,
    name: String,
    for_edit: bool,
    environment: Option<String>,
) -> Res<BTreeMap<String, String>> {
    ensure(&window, &state, &format!("Keylo: show '{name}'"), true).await?;
    let fields = tauri::async_runtime::spawn_blocking({
        let name = name.clone();
        move || read_fields(&name, !for_edit, environment.as_deref())
    })
    .await
    .map_err(|e| e.to_string())??;
    let _ = Activity::default().record_use(&name, "viewed");
    let _ = keylo_core::access::audit("get", std::slice::from_ref(&name), None, "you (app)");
    Ok(fields)
}

/// One custom field, as the window shows it: a hidden one's value only when it was asked for.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CustomFieldDto {
    name: String,
    hidden: bool,
    value: Option<String>,
}

/// A secret's custom fields, in order (see keylo_core::custom_fields). Plain ones come with their
/// values (like a website or host, they show while Keylo is unlocked); hidden ones only with
/// `reveal`, which needs the identity check like showing a password.
#[tauri::command]
pub async fn custom_fields(window: WebviewWindow, state: State<'_, AppState>, name: String, reveal: bool) -> Res<Vec<CustomFieldDto>> {
    if reveal {
        ensure(&window, &state, &format!("Keylo: show '{name}'"), true).await?;
    } else {
        require_unlocked(&state)?;
    }
    let fields = tauri::async_runtime::spawn_blocking({
        let name = name.clone();
        move || -> Res<Vec<CustomFieldDto>> {
            let secret = SecretStore::default().get(&name).map_err(err)?;
            Ok(keylo_core::custom_fields::read(&secret.value)
                .iter()
                .map(|f| CustomFieldDto { name: f.name.clone(), hidden: f.hidden, value: (reveal || !f.hidden).then(|| f.value.clone()) })
                .collect())
        }
    })
    .await
    .map_err(|e| e.to_string())??;
    if reveal && fields.iter().any(|f| f.hidden) {
        let _ = Activity::default().record_use(&name, "viewed");
        let _ = keylo_core::access::audit("get", std::slice::from_ref(&name), None, "you (app)");
    }
    Ok(fields)
}

pub(crate) fn read_fields(name: &str, derive: bool, environment: Option<&str>) -> Res<BTreeMap<String, String>> {
    let store = SecretStore::default();
    let info = store.find(name).map_err(err)?.ok_or_else(|| err(Error::NotFound(name.to_string())))?;
    if links::is_linked(&info) {
        return vaults::resolve(&info, environment);
    }
    let secret = store.get(name).map_err(err)?;
    let mut out = BTreeMap::new();
    // A binary value (a keystore, a .p12) is never turned into text: its field is simply absent, and
    // the window offers Save to file instead. A secret saved before binary values were marked gets
    // its mark now, so lists show it from here on.
    let binary = keylo_core::binary::describe(&secret.value);
    if binary.is_some() && secret.info.binary.is_none() {
        let _ = store.mark_binary(&secret.info.name, binary);
    }
    match SecretTypeCatalog::default().find(secret.info.type_id.as_deref()).map_err(err)? {
        Some(t) => out = types::read_fields(&t, &secret.info, &secret.value, derive),
        None => {
            if let Some(u) = &secret.info.username {
                out.insert("username".into(), u.clone());
            }
            if binary.is_none() {
                if let Some(v) = types::decode_text(&secret.value) {
                    out.insert("value".into(), v);
                }
            }
        }
    }
    Ok(out)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OtpCode {
    code: String,
    seconds_left: u64,
    period: u64,
}

/// A one-time code field's current code (not its setup key), and how long it lasts.
#[tauri::command]
pub async fn otp_code(window: WebviewWindow, state: State<'_, AppState>, name: String, field: String) -> Res<OtpCode> {
    ensure(&window, &state, &format!("Keylo: show the code for '{name}'"), true).await?;
    tauri::async_runtime::spawn_blocking(move || {
        let fields = read_fields(&name, false, None)?;
        let key = fields.get(&field).ok_or_else(|| format!("'{name}' has no one-time code."))?;
        let now = keylo_core::totp::Totp::parse(key).map_err(err)?.now();
        let _ = keylo_core::access::audit("get", std::slice::from_ref(&name), None, "you (app)");
        Ok(OtpCode { code: now.code, seconds_left: now.seconds_left, period: now.period })
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Copies one field (default: the main value) to the secure clipboard; it clears itself later.
#[tauri::command]
pub async fn copy_field(
    window: WebviewWindow,
    state: State<'_, AppState>,
    name: String,
    field: Option<String>,
    environment: Option<String>,
) -> Res<i64> {
    let info = SecretStore::default().find(&name).map_err(err)?.ok_or_else(|| err(Error::NotFound(name.clone())))?;
    let link = links::read(&info);
    let t = match &link {
        Some(_) => None,
        None => SecretTypeCatalog::default().find(info.type_id.as_deref()).map_err(err)?,
    };
    let field = field.unwrap_or_else(|| match &link {
        Some(l) => l.main_field().unwrap_or_else(|| "value".into()),
        None => t.as_ref().and_then(|t| t.primary()).map(|p| p.id.clone()).unwrap_or_else(|| "value".into()),
    });
    // A name that isn't one of its type's fields is one of its custom fields.
    let custom = matches!((&link, &t), (None, Some(t)) if t.field(&field).is_none())
        .then(|| info.custom_fields.iter().find(|f| f.name.eq_ignore_ascii_case(&field)).cloned())
        .flatten();
    // Non-secret fields (host, url, username) copy without the identity check.
    let is_secret = match (&link, &t) {
        (Some(l), _) => l.fields.iter().find(|f| f.id == field).is_none_or(|f| f.secret),
        (None, Some(_)) if custom.is_some() => custom.as_ref().is_none_or(|f| f.hidden),
        (None, Some(t)) => t.field(&field).is_some_and(|f| f.is_secret()),
        (None, None) => field != "username",
    };
    if is_secret {
        ensure(&window, &state, &format!("Keylo: copy '{name}'"), true).await?;
    } else {
        require_unlocked(&state)?;
    }
    let fields = tauri::async_runtime::spawn_blocking({
        let name = name.clone();
        let custom = custom.is_some();
        let field = field.clone();
        move || -> Res<BTreeMap<String, String>> {
            if custom {
                let secret = SecretStore::default().get(&name).map_err(err)?;
                return Ok(keylo_core::custom_fields::find(&secret.value, &field).map(|f| BTreeMap::from([(field.clone(), f.value.clone())])).unwrap_or_default());
            }
            read_fields(&name, true, environment.as_deref())
        }
    })
    .await
    .map_err(|e| e.to_string())??;
    let Some(text) = fields.get(&field).map(|v| Zeroizing::new(v.clone())) else {
        if link.is_none() && SecretStore::default().find(&name).ok().flatten().is_some_and(|i| i.binary.is_some()) {
            return Err(format!("'{name}' is a file (binary), so it can't be copied as text. Use Save to file instead."));
        }
        return Err(format!("'{name}' has no {field}."));
    };
    let token = platform::current().clipboard().set_text(&text).map_err(err)?;
    let seconds = KeyloConfig::load().map(|c| c.clipboard_seconds).unwrap_or(30);
    std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_secs(seconds as u64));
        platform::current().clipboard().clear_if_unchanged(token);
    });
    if is_secret {
        let _ = Activity::default().record_use(&name, "copied");
        let _ = keylo_core::access::audit("get", std::slice::from_ref(&name), None, "you (app)");
    }
    Ok(seconds)
}

/// Copies text the window already shows (a code, a password) to the secure clipboard, which clears
/// itself like a copied secret. Returns the seconds until it clears.
#[tauri::command]
pub async fn copy_sensitive(text: String) -> Res<u32> {
    let text = Zeroizing::new(text);
    let token = platform::current().clipboard().set_text(&text).map_err(err)?;
    let seconds = KeyloConfig::load().map(|c| c.clipboard_seconds).unwrap_or(30);
    std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_secs(seconds as u64));
        platform::current().clipboard().clear_if_unchanged(token);
    });
    Ok(seconds as u32)
}

/// What the editor should do with a field's text: "unchanged", "repaired" (use `value`: a PEM
/// block that had lost its line breaks, re-wrapped) or "unrepairable" (PEM on one line that can't be
/// re-wrapped safely: warn). Value-only and offline: no unlock needed.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PemCheck {
    state: &'static str,
    value: Option<String>,
}

#[tauri::command]
pub fn check_pem(text: String) -> PemCheck {
    use keylo_core::pem::{repair_flattened, PemRepair};
    let text = Zeroizing::new(text);
    match repair_flattened(&text) {
        PemRepair::Unchanged => PemCheck { state: "unchanged", value: None },
        PemRepair::Repaired(fixed) => PemCheck { state: "repaired", value: Some(fixed) },
        PemRepair::Unrepairable => PemCheck { state: "unrepairable", value: None },
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SaveInput {
    /// The secret being edited (None: a new one).
    original_name: Option<String>,
    name: String,
    type_id: Option<String>,
    /// Typed: every field by id. Plain: "value" (absent keeps the stored value) and "username".
    fields: BTreeMap<String, String>,
    category: Option<String>,
    notes: Option<String>,
    icon: Option<String>,
    color: Option<String>,
    /// Egress allowlist: None keeps the stored policy, Some replaces it (empty clears).
    #[serde(default)]
    egress: Option<Vec<String>>,
    /// Command allowlist: None keeps the stored policy, Some replaces it (empty clears).
    #[serde(default)]
    commands: Option<Vec<String>>,
    /// A file staged by `pick_secret_file` / `stage_secret_bytes` (its token): the new main value,
    /// stored as its exact bytes. None keeps or uses `fields` as before.
    #[serde(default)]
    value_file: Option<String>,
    /// Who may use it: "app" (Keylo app only), "agents", "" (follow its type), or None to keep.
    #[serde(default)]
    visibility: Option<String>,
    /// Its custom fields, in order: None keeps the stored ones, Some replaces them (empty clears).
    /// Only a typed secret can have them.
    #[serde(default)]
    custom_fields: Option<Vec<keylo_core::custom_fields::CustomField>>,
}

/// Asks for a fresh approval when a change would let agents and the CLI reach a secret that only the
/// Keylo app could show before: a change of choice, type or folder.
async fn approve_opening(window: &WebviewWindow, before: Option<&SecretInfo>, after: &SecretInfo) -> Res<()> {
    let Some(before) = before else { return Ok(()) };
    let v = Visibility::load(&KeyloConfig::load().map_err(err)?);
    if v.is_app_only(before) && !v.is_app_only(after) {
        confirm(window, &format!("Keylo: let agents and the command line use '{}'", after.name)).await?;
    }
    Ok(())
}

#[tauri::command]
pub async fn save_secret(window: WebviewWindow, state: State<'_, AppState>, mut input: SaveInput) -> Res<SecretInfo> {
    ensure(&window, &state, "Unlock Keylo", false).await?;
    // A PEM block (a key, a certificate, a .p8) typed or pasted into a one-line box loses its line
    // breaks and tools reject it. The editor re-wraps it as it's entered (check_pem); this catches
    // anything that got past it.
    for value in input.fields.values_mut() {
        if let keylo_core::pem::PemRepair::Repaired(fixed) = keylo_core::pem::repair_flattened(value) {
            *value = fixed;
        }
    }
    let store = SecretStore::default();
    let catalog = SecretTypeCatalog::default();
    let non_empty = |v: &Option<String>| v.clone().filter(|s| !s.trim().is_empty());

    // A linked secret: only its name and details change; the link stays as it is.
    let original_link = match &input.original_name {
        Some(o) => store.find(o).map_err(err)?.and_then(|i| links::read(&i)),
        None => None,
    };
    // A file chosen in the editor (From file… / dropped): its bytes are the new main value.
    let file = match input.value_file.as_deref() {
        Some(token) => Some(crate::files::get(token).ok_or("That file is no longer available. Choose it again.")?),
        None => None,
    };
    let mut draft = match input.type_id.as_deref().filter(|t| !t.is_empty()) {
        Some(links::TYPE_ID) => {
            let link = original_link.ok_or("Link secrets with Link, not Add.")?;
            links::draft(
                &input.name,
                &link,
                non_empty(&input.category).as_deref(),
                non_empty(&input.notes).as_deref(),
                non_empty(&input.icon).as_deref(),
                non_empty(&input.color).as_deref(),
            )
        }
        Some(type_id) => {
            let t = catalog.find(Some(type_id)).map_err(err)?.ok_or_else(|| format!("No type '{type_id}'."))?;
            // A main value that is a file (raw bytes) is kept unless replaced: see keylo_core::binary.
            let stored = match &input.original_name {
                Some(original) => Some(store.get(original).map_err(err)?.value),
                None => None,
            };
            keylo_core::binary::typed_draft(
                &t,
                &input.name,
                &input.fields,
                file,
                stored.as_deref().map(|v| v.as_slice()),
                non_empty(&input.category),
                non_empty(&input.notes),
                non_empty(&input.icon),
                non_empty(&input.color),
            )
            .map_err(err)?
        }
        None => {
            // A chosen file, else the typed text, else (editing; the value left alone) the stored
            // bytes exactly: a binary value is never sent to the window, so it comes back as nothing.
            let stored = match (&input.original_name, &file, input.fields.get("value").filter(|v| !v.is_empty())) {
                (Some(original), None, None) => Some(store.get(original).map_err(err)?.value),
                _ => None,
            };
            let value = keylo_core::binary::plain_value(file, input.fields.get("value").map(String::as_str), stored).map_err(err)?;
            SecretDraft {
                name: input.name.clone(),
                value,
                category: non_empty(&input.category),
                username: input.fields.get("username").cloned().filter(|u| !u.trim().is_empty()),
                notes: non_empty(&input.notes),
                icon: non_empty(&input.icon),
                color: non_empty(&input.color),
                ..Default::default()
            }
        }
    };
    draft.egress = input.egress.clone();
    draft.commands = input.commands.clone();
    draft.visibility = input.visibility.clone();
    if let Some(custom) = &input.custom_fields {
        if draft.type_id.is_some() && draft.type_id.as_deref() != Some(links::TYPE_ID) {
            draft.value = keylo_core::custom_fields::set(&draft.value, custom).map_err(err)?;
        } else if !custom.is_empty() {
            return Err("Only a secret with a type can have custom fields. Choose a type for it first.".into());
        }
    }
    // "Keep 2FA codes separate": say so before any approval is asked for.
    keylo_core::two_factor::check_draft(&store, &draft, input.original_name.as_deref()).map_err(|e| err(keylo_core::two_factor::in_app(e, "Settings → Security profile")))?;
    if let Some(original) = &input.original_name {
        let before = store.find(original).map_err(err)?;
        if let Some(b) = &before {
            let target = keylo_core::store::compose_path(draft.category.as_deref(), &draft.name).map_err(err)?;
            let mut after = b.clone();
            after.name = target.clone();
            after.category = keylo_core::category::parent(&target).map(str::to_string);
            after.type_id = draft.type_id.clone();
            if let Some(v) = &draft.visibility {
                after.visibility = visibility::normalize(Some(v)).map(str::to_string);
            }
            after.policy_tampered = false;
            approve_opening(&window, Some(b), &after).await?;
        }
    }
    // A rename moves the secret: what refers to it follows (grants, headless, pins, profiles).
    // Rewriting signed ones (grants, profiles) or leaving a folder's allowlists needs an approval.
    let dir = paths::data_dir();
    if let Some(original) = &input.original_name {
        let target = keylo_core::store::compose_path(draft.category.as_deref(), &draft.name).map_err(err)?;
        if target != *original && relocate::rename_needs_approval(&dir, original, &target) {
            confirm(&window, &format!("Keylo: move '{original}' to '{target}'")).await?;
        }
    }
    let saved = keylo_core::two_factor::save_checked(&store, &draft, input.original_name.as_deref()).map_err(|e| err(keylo_core::two_factor::in_app(e, "Settings → Security profile")))?;
    if let Some(token) = &input.value_file {
        crate::files::forget(token);
    }
    if let Some(original) = &input.original_name {
        if *original != saved.name {
            let (_, warnings) = relocate::after_rename(&dir, original, &saved.name);
            for w in warnings {
                keylo_core::diag::warn("move", w);
            }
        }
    }
    Ok(saved)
}

/// Replace just a secret's egress allowlist, keeping its value, type, fields and everything else
/// intact. Lets the detail view change "where agents can send this" without re-entering the editor.
#[tauri::command]
pub async fn set_egress(window: WebviewWindow, state: State<'_, AppState>, name: String, rules: Vec<String>) -> Res<SecretInfo> {
    ensure(&window, &state, "Unlock Keylo", false).await?;
    let store = SecretStore::default();
    let secret = store.get(&name).map_err(err)?;
    let mut draft = SecretDraft::from_secret(&secret);
    draft.egress = Some(rules.into_iter().map(|r| r.trim().to_string()).filter(|r| !r.is_empty()).collect());
    store.save(&draft, Some(&name)).map_err(err)
}

/// Sets just a secret's own icon and color (none: it shows its folder's, else its type's), keeping
/// its value, fields and rules exactly as stored. Lets the detail view restyle it without the editor.
#[tauri::command]
pub async fn set_secret_style(window: WebviewWindow, state: State<'_, AppState>, name: String, icon: Option<String>, color: Option<String>) -> Res<SecretInfo> {
    ensure(&window, &state, "Unlock Keylo", false).await?;
    let blank = |v: Option<String>| v.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    let icon = keylo_core::store::normalize_icon(blank(icon).as_deref()).map_err(err)?;
    let color = keylo_core::store::normalize_color(blank(color).as_deref()).map_err(err)?;
    let store = SecretStore::default();
    let secret = store.get(&name).map_err(err)?;
    let mut draft = SecretDraft::from_secret(&secret);
    draft.icon = icon;
    draft.color = color;
    // Leave the rules exactly as stored (held ones stay held).
    draft.egress = None;
    draft.commands = None;
    draft.visibility = None;
    store.save(&draft, Some(&name)).map_err(err)
}

/// Replaces a secret's tags (none: removes them). Checked strictly: a tag that's too long, or too
/// many together, is an error that says why. Changes no value, and asks like any edit.
#[tauri::command]
pub async fn set_tags(window: WebviewWindow, state: State<'_, AppState>, name: String, tags: Vec<String>) -> Res<SecretInfo> {
    ensure(&window, &state, "Unlock Keylo", false).await?;
    SecretStore::default().set_tags(&name, &tags).map_err(err)
}

/// Adds and removes tags on several secrets at once (the list's Select). A secret that can't take a
/// tag (it has too many) is skipped, with the reason.
#[tauri::command]
pub async fn edit_tags(window: WebviewWindow, state: State<'_, AppState>, names: Vec<String>, add: Vec<String>, remove: Vec<String>) -> Res<keylo_core::tags::Outcome> {
    ensure(&window, &state, "Unlock Keylo", false).await?;
    keylo_core::tags::add_and_remove(&SecretStore::default(), &names, &add, &remove).map_err(err)
}

/// Renames a tag on every secret that has it.
#[tauri::command]
pub async fn rename_tag(window: WebviewWindow, state: State<'_, AppState>, from: String, to: String) -> Res<keylo_core::tags::Outcome> {
    ensure(&window, &state, "Unlock Keylo", false).await?;
    let store = SecretStore::default();
    let all = store.list().map_err(err)?;
    keylo_core::tags::rename(&store, &all, &from, &to).map_err(err)
}

/// Removes a tag from every secret that has it (the secrets stay).
#[tauri::command]
pub async fn delete_tag(window: WebviewWindow, state: State<'_, AppState>, tag: String) -> Res<keylo_core::tags::Outcome> {
    ensure(&window, &state, "Unlock Keylo", false).await?;
    let store = SecretStore::default();
    let all = store.list().map_err(err)?;
    keylo_core::tags::delete(&store, &all, &tag).map_err(err)
}

/// Sets who may use a secret: "app" (only the Keylo app shows it), "agents", or "" (follow its type's
/// default). Opening up an app-only secret asks for a fresh approval.
#[tauri::command]
pub async fn set_visibility(window: WebviewWindow, state: State<'_, AppState>, name: String, visibility: String) -> Res<SecretInfo> {
    ensure(&window, &state, "Unlock Keylo", false).await?;
    let store = SecretStore::default();
    let secret = store.get(&name).map_err(err)?;
    let mut after = secret.info.clone();
    after.visibility = visibility::normalize(Some(&visibility)).map(str::to_string);
    after.policy_tampered = false;
    approve_opening(&window, Some(&secret.info), &after).await?;
    let mut draft = SecretDraft::from_secret(&secret);
    draft.visibility = Some(visibility::normalize(Some(&visibility)).unwrap_or_default().to_string());
    store.save(&draft, Some(&name)).map_err(err)
}

/// Replace just a secret's command allowlist (the `run_with_secrets` counterpart of [`set_egress`]).
#[tauri::command]
pub async fn set_commands(window: WebviewWindow, state: State<'_, AppState>, name: String, rules: Vec<String>) -> Res<SecretInfo> {
    ensure(&window, &state, "Unlock Keylo", false).await?;
    let store = SecretStore::default();
    let secret = store.get(&name).map_err(err)?;
    let mut draft = SecretDraft::from_secret(&secret);
    draft.commands = Some(rules.into_iter().map(|r| r.trim().to_string()).filter(|r| !r.is_empty()).collect());
    store.save(&draft, Some(&name)).map_err(err)
}

#[tauri::command]
pub async fn delete_secret(window: WebviewWindow, state: State<'_, AppState>, name: String) -> Res<()> {
    ensure(&window, &state, "Unlock Keylo", false).await?;
    SecretStore::default().delete(&name).map_err(err)?;
    let _ = Activity::default().removed(&[name]);
    Ok(())
}

#[tauri::command]
pub async fn set_pinned(state: State<'_, AppState>, name: String, pinned: bool) -> Res<()> {
    require_unlocked(&state)?;
    Activity::default().set_pinned(&name, pinned).map_err(err)
}

#[tauri::command]
pub async fn recent(state: State<'_, AppState>) -> Res<Vec<RecentUse>> {
    require_unlocked(&state)?;
    Ok(Activity::default().recent(12))
}

#[tauri::command]
pub async fn generate_password(length: usize, symbols: bool) -> String {
    keylo_core::password::generate(length, symbols)
}

/// A memorable word passphrase, for secrets you must type and remember (master passphrase, backup).
#[tauri::command]
pub async fn generate_passphrase(words: usize) -> String {
    keylo_core::password::generate_passphrase(words)
}

// ---------------------------------------------------------------------------- icon images

/// Downloads an image address for an icon; returns it as a data: URL for the app to resize. https
/// only, public addresses only, size-capped and checked to be an image: see `keylo_core::site_icon`.
#[tauri::command]
pub async fn fetch_image(url: String) -> Res<String> {
    tauri::async_runtime::spawn_blocking(move || keylo_core::site_icon::fetch_image(&url).map(|i| i.data_url()))
        .await
        .map_err(|e| e.to_string())?
}

/// The website's own icon for `site` (a website field: a URL or host), as a data: URL. Runs only
/// when the person clicks "Use the website's icon", for that one site.
#[tauri::command]
pub async fn site_icon(site: String) -> Res<String> {
    tauri::async_runtime::spawn_blocking(move || keylo_core::site_icon::site_icon(&site).map(|i| i.data_url()))
        .await
        .map_err(|e| e.to_string())?
}

/// Stores an icon image (a PNG the app made, base64); returns its icon name ("img" + hash).
#[tauri::command]
pub async fn save_icon_image(state: State<'_, AppState>, png: String) -> Res<String> {
    use base64::Engine;
    require_unlocked(&state)?;
    let bytes = base64::engine::general_purpose::STANDARD.decode(png.trim()).map_err(|_| "That image couldn't be read.".to_string())?;
    keylo_core::icons::save_png(&bytes).map_err(err)
}

/// A stored icon image as a data: URL, or None.
#[tauri::command]
pub async fn icon_image(name: String) -> Option<String> {
    use base64::Engine;
    keylo_core::icons::load(&name).map(|png| format!("data:image/png;base64,{}", base64::engine::general_purpose::STANDARD.encode(png)))
}

// ---------------------------------------------------------------------------- categories

#[tauri::command]
pub async fn categories(state: State<'_, AppState>) -> Res<Vec<CategorySummary>> {
    require_unlocked(&state)?;
    Ok(CategoryCatalog::default().all(&SecretStore::default().list().map_err(err)?))
}

#[tauri::command]
pub async fn create_category(state: State<'_, AppState>, name: String, icon: Option<String>, color: Option<String>) -> Res<Vec<CategorySummary>> {
    require_unlocked(&state)?;
    CategoryCatalog::default().create(&name, icon.as_deref(), color.as_deref()).map_err(err)?;
    categories(state).await
}

#[tauri::command]
pub async fn set_category_style(state: State<'_, AppState>, name: String, icon: Option<String>, color: Option<String>) -> Res<Vec<CategorySummary>> {
    require_unlocked(&state)?;
    CategoryCatalog::default().set_style(&name, icon.as_deref(), color.as_deref()).map_err(err)?;
    categories(state).await
}

#[tauri::command]
pub async fn set_category_pinned(state: State<'_, AppState>, name: String, pinned: bool) -> Res<Vec<CategorySummary>> {
    require_unlocked(&state)?;
    CategoryCatalog::default().set_pinned(&name, pinned).map_err(err)?;
    categories(state).await
}

/// The bundled catalog of well-known services and their egress hosts (for the "known service" picker).
#[tauri::command]
pub fn known_services() -> Vec<keylo_core::services::Service> {
    keylo_core::services::all()
}

/// Services suggested for the given hints (a secret's name/path/type, or a folder's name).
#[tauri::command]
pub fn suggest_services(hints: Vec<String>) -> Vec<keylo_core::services::Service> {
    let refs: Vec<&str> = hints.iter().map(|s| s.as_str()).collect();
    keylo_core::services::suggest(&refs)
}

/// Sets a folder's egress allowlist. It applies to every secret in the folder (and its subfolders,
/// by inheritance) as a floor a secret can add to but not escape.
#[tauri::command]
pub async fn set_category_egress(window: WebviewWindow, state: State<'_, AppState>, name: String, rules: Vec<String>) -> Res<Vec<CategorySummary>> {
    require_unlocked(&state)?;
    confirm(&window, &format!("Keylo: set where secrets in folder '{name}' may be sent")).await?;
    CategoryCatalog::default().set_egress(&name, &rules).map_err(err)?;
    categories(state).await
}

/// Sets a folder's command allowlist. It applies to every secret in the folder (and its subfolders,
/// by inheritance) as a floor a secret can add to but not escape.
#[tauri::command]
pub async fn set_category_commands(window: WebviewWindow, state: State<'_, AppState>, name: String, rules: Vec<String>) -> Res<Vec<CategorySummary>> {
    require_unlocked(&state)?;
    confirm(&window, &format!("Keylo: set which commands may use secrets in folder '{name}'")).await?;
    CategoryCatalog::default().set_commands(&name, &rules).map_err(err)?;
    categories(state).await
}

/// Sets a folder to Keylo app only, or back. It's a floor: every secret in the folder and its
/// subfolders is app-only while it's on, whatever the secret says. Signed, so it asks for approval.
#[tauri::command]
pub async fn set_category_app_only(window: WebviewWindow, state: State<'_, AppState>, name: String, app_only: bool) -> Res<Vec<CategorySummary>> {
    require_unlocked(&state)?;
    let what = if app_only {
        format!("Keylo: make folder '{name}' app only")
    } else {
        format!("Keylo: let agents and the command line use secrets in folder '{name}'")
    };
    confirm(&window, &what).await?;
    CategoryCatalog::default().set_app_only(&name, app_only).map_err(err)?;
    categories(state).await
}

/// Renames (or moves) a folder and everything under it; onto an existing name, merges the two.
/// Goes through the same move as secrets, so grants, pins, the headless set and sandbox profiles
/// follow, and the folder's settings move with it.
#[tauri::command]
pub async fn rename_category(window: WebviewWindow, state: State<'_, AppState>, from: String, to: String) -> Res<Vec<CategorySummary>> {
    require_unlocked(&state)?;
    let store = SecretStore::default();
    let dir = paths::data_dir();
    let relocator = relocate::Relocator::new(&store, &dir).audited("you (app)");
    let plan = relocator.plan(&relocate::Request::folder(&from, &to)).map_err(err)?;
    // Allowlists, grants or profiles are signed policy, so moving them needs an approval.
    if plan.needs_approval {
        confirm(&window, &format!("Keylo: move folder '{from}' to '{to}'")).await?;
    } else {
        ensure(&window, &state, "Unlock Keylo", false).await?;
    }
    let outcome = relocator.apply(&plan).map_err(err)?;
    for w in &outcome.warnings {
        keylo_core::diag::warn("move", w.clone());
    }
    outcome.into_result().map_err(err)?;
    categories(state).await
}

/// Sets or clears (empty) a folder's description. Plain metadata, outside the signed allowlists, so
/// it needs the vault unlocked but no approval.
#[tauri::command]
pub async fn set_category_description(state: State<'_, AppState>, name: String, description: Option<String>) -> Res<Vec<CategorySummary>> {
    require_unlocked(&state)?;
    CategoryCatalog::default().set_description(&name, description.as_deref()).map_err(err)?;
    categories(state).await
}

/// What to move: secrets by full path to new full paths, secrets into a folder (keeping their names;
/// "" is the top level), and/or folders to new folder paths.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MoveInput {
    #[serde(default)]
    secrets: Vec<(String, String)>,
    #[serde(default)]
    names: Vec<String>,
    #[serde(default)]
    into_folder: Option<String>,
    #[serde(default)]
    folders: Vec<(String, String)>,
    #[serde(default)]
    overwrite: bool,
}

fn move_request(input: &MoveInput) -> relocate::Request {
    let mut request = match &input.into_folder {
        Some(folder) => relocate::Request::into_folder(&input.names, folder),
        None => relocate::Request::default(),
    };
    request.secrets.extend(input.secrets.iter().cloned());
    request.folders = input.folders.clone();
    request.overwrite = input.overwrite;
    request
}

/// What a move would do, for the confirmation: the renames and the references it rewrites. Changes
/// nothing. Errors as the move would (a taken name, a folder into itself…).
#[tauri::command]
pub async fn plan_move(state: State<'_, AppState>, input: MoveInput) -> Res<relocate::Plan> {
    require_unlocked(&state)?;
    let store = SecretStore::default();
    relocate::Relocator::new(&store, &paths::data_dir()).plan(&move_request(&input)).map_err(err)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MoveResultDto {
    moved: Vec<(String, String)>,
    references: relocate::References,
    warnings: Vec<String>,
}

/// Moves secrets and/or folders (see [`plan_move`]). One approval for the whole move when it changes
/// signed policy; otherwise the unlock. If it stops part-way, the error says what moved.
#[tauri::command]
pub async fn move_secrets(window: WebviewWindow, state: State<'_, AppState>, input: MoveInput) -> Res<MoveResultDto> {
    require_unlocked(&state)?;
    let store = SecretStore::default();
    let dir = paths::data_dir();
    let relocator = relocate::Relocator::new(&store, &dir).audited("you (app)");
    let plan = relocator.plan(&move_request(&input)).map_err(err)?;
    let n = plan.renames.len();
    if plan.needs_approval {
        confirm(&window, &format!("Keylo: move {n} secret{}", if n == 1 { "" } else { "s" })).await?;
    } else {
        ensure(&window, &state, "Unlock Keylo", false).await?;
    }
    let outcome = relocator.apply(&plan).map_err(err)?;
    for w in &outcome.warnings {
        keylo_core::diag::warn("move", w.clone());
    }
    let outcome = outcome.into_result().map_err(err)?;
    Ok(MoveResultDto { moved: outcome.moved, references: outcome.references, warnings: outcome.warnings })
}

/// Deletes a category: its secrets move to `move_to` (None: uncategorized) or, with
/// `delete_secrets`, are deleted with every subfolder (which always asks for the identity check; the
/// core also clears their pins and recent uses). To keep what's inside by moving it up a level, see
/// [`dissolve_category`].
#[tauri::command]
pub async fn delete_category(
    window: WebviewWindow,
    state: State<'_, AppState>,
    name: String,
    move_to: Option<String>,
    delete_secrets: bool,
) -> Res<Vec<CategorySummary>> {
    if delete_secrets {
        confirm(&window, &format!("Keylo: delete every secret in '{name}'")).await?;
    } else if CategoryCatalog::default().has_policy_under(&name) {
        confirm(&window, &format!("Keylo: delete folder '{name}' (it has allowlists)")).await?;
    } else {
        ensure(&window, &state, "Unlock Keylo", false).await?;
    }
    let store = SecretStore::default();
    CategoryCatalog::default().delete(&store, &name, move_to.as_deref().filter(|m| !m.trim().is_empty()), delete_secrets).map_err(err)?;
    categories(state).await
}

/// What deleting a folder while keeping what's inside would move (its secrets and subfolders go up
/// to its parent). Changes nothing. Errors as the delete would (a name already taken up there).
#[tauri::command]
pub async fn plan_dissolve_category(state: State<'_, AppState>, name: String) -> Res<relocate::Plan> {
    require_unlocked(&state)?;
    let store = SecretStore::default();
    let dir = paths::data_dir();
    let request = CategoryCatalog::in_dir(&dir).dissolve_request(&store.list().map_err(err)?, &name).map_err(err)?;
    relocate::Relocator::new(&store, &dir).plan(&request).map_err(err)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DissolveResultDto {
    categories: Vec<CategorySummary>,
    /// The secrets that moved, `(old, new)`.
    moved: Vec<(String, String)>,
    /// The subfolders that moved up, `(old, new)`.
    folders: Vec<(String, String)>,
    references: relocate::References,
    warnings: Vec<String>,
}

/// Deletes a folder but keeps what's inside: its secrets and subfolders move up to its parent (the
/// top level for a top-level folder), keeping the structure below them. References follow, as for
/// any move. Asks for approval when signed rules change (the folder had rules, or moving changes
/// them), else the unlock.
#[tauri::command]
pub async fn dissolve_category(window: WebviewWindow, state: State<'_, AppState>, name: String) -> Res<DissolveResultDto> {
    require_unlocked(&state)?;
    let store = SecretStore::default();
    let dir = paths::data_dir();
    let catalog = CategoryCatalog::in_dir(&dir);
    let request = catalog.dissolve_request(&store.list().map_err(err)?, &name).map_err(err)?;
    let relocator = relocate::Relocator::new(&store, &dir).audited("you (app)");
    let plan = relocator.plan(&request).map_err(err)?;
    if plan.needs_approval || catalog.has_policy_under(&name) {
        confirm(&window, &format!("Keylo: delete folder '{name}' and move what's in it up a level")).await?;
    } else {
        ensure(&window, &state, "Unlock Keylo", false).await?;
    }
    let audit = keylo_core::changes::Batch::begin(&dir, "folder-delete");
    let outcome = relocator.apply(&plan).map_err(err)?;
    for w in &outcome.warnings {
        keylo_core::diag::warn("move", w.clone());
    }
    let outcome = outcome.into_result().map_err(err)?;
    let mut catalog = CategoryCatalog::in_dir(&dir);
    catalog.forget(&name).map_err(err)?;
    audit.note(keylo_core::changes::Change::new("folder-delete").folder(&name));
    audit.finish();
    let folders = plan.folders.clone();
    Ok(DissolveResultDto { categories: categories(state).await?, moved: outcome.moved, folders, references: outcome.references, warnings: outcome.warnings })
}

// ---------------------------------------------------------------------------- settings

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SettingsDto {
    hello: HelloMode,
    session_minutes: i64,
    /// Minutes that ordinary changes from the keylo command skip the prompt after one is approved
    /// (0: always ask). None keeps it.
    #[serde(default)]
    change_window_minutes: Option<i64>,
    clipboard_seconds: i64,
    audit_retention_days: i64,
    /// Types whose secrets are app-only unless a secret says otherwise.
    #[serde(default)]
    app_only_types: Option<Vec<String>>,
    /// Shortcuts start apps without asking while Keylo is unlocked. Off by default. None keeps it.
    #[serde(default)]
    shortcuts_start_without_asking: Option<bool>,
    /// Minutes an approval is remembered for a program not started from Keylo (0, the default: every
    /// use asks). None keeps it.
    #[serde(default)]
    program_read_minutes: Option<i64>,
    /// Keep this device's activity off the sync folder. None keeps it.
    #[serde(default)]
    activity_local_only: Option<bool>,
}

#[tauri::command]
pub async fn settings() -> Res<SettingsDto> {
    let c = KeyloConfig::load().map_err(err)?;
    Ok(SettingsDto {
        hello: c.hello,
        session_minutes: c.session_minutes,
        change_window_minutes: Some(c.change_window_minutes),
        clipboard_seconds: c.clipboard_seconds,
        audit_retention_days: c.audit_retention_days,
        app_only_types: Some(visibility::app_only_types(&c)),
        shortcuts_start_without_asking: Some(keylo_core::desktop_run::shortcuts_start_without_asking(&c)),
        program_read_minutes: Some(keylo_core::program_reads::minutes(&c)),
        activity_local_only: Some(keylo_core::sync::activity::local_only(&c)),
    })
}

/// These settings decide when verification happens, so changing them always verifies.
#[tauri::command]
pub async fn save_settings(window: WebviewWindow, state: State<'_, AppState>, settings: SettingsDto) -> Res<SettingsDto> {
    let mut c = KeyloConfig::load().map_err(err)?;
    if c.hello != settings.hello {
        // Changing when to ask always asks, even while it's set to never ask.
        confirm_always(&window, &format!("Keylo: change when to ask for {}", platform::current().verifier_name())).await?;
    } else {
        confirm(&window, "Keylo: change settings").await?;
    }
    c.hello = settings.hello;
    c.session_minutes = settings.session_minutes;
    if let Some(m) = settings.change_window_minutes {
        c.change_window_minutes = m;
    }
    c.clipboard_seconds = settings.clipboard_seconds;
    c.audit_retention_days = settings.audit_retention_days;
    if let Some(mut types) = settings.app_only_types {
        types.sort();
        types.dedup();
        let mut default: Vec<String> = visibility::DEFAULT_APP_ONLY_TYPES.iter().map(|s| s.to_string()).collect();
        default.sort();
        // The built-in default stays unset, so a future default reaches vaults that never changed it.
        c.app_only_types = (types != default).then_some(types);
    }
    if let Some(on) = settings.shortcuts_start_without_asking {
        keylo_core::desktop_run::set_shortcuts_start_without_asking(&mut c, on);
    }
    if let Some(m) = settings.program_read_minutes {
        keylo_core::program_reads::set_minutes(&mut c, m);
    }
    if let Some(on) = settings.activity_local_only {
        keylo_core::sync::activity::set_local_only(&mut c, on);
    }
    c.save().map_err(err)?;
    let mut gate = AccessGate::new(&c);
    // The identity check just passed: keep the app open under the new settings.
    gate.mark_verified().map_err(err)?;
    *state.gate.lock().unwrap() = gate;
    self::settings().await
}

// ---------------------------------------------------------------------------- security profile

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProfileLevelDto {
    id: &'static str,
    settings: keylo_core::profile::Settings,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProfileDto {
    /// "passwords", "developer" or "all".
    usage: &'static str,
    /// The level the settings match; None: Custom.
    level: Option<&'static str>,
    /// The closest level (the one to go back to from Custom).
    nearest: &'static str,
    current: keylo_core::profile::Settings,
    levels: Vec<ProfileLevelDto>,
    /// The setup wizard (or, for a vault set up before it existed, the "Pick your profile" card) is done.
    set_up: bool,
    /// A profile chosen on another device that differs from this one's, not yet applied or set aside.
    offer: Option<keylo_core::profile::Offer>,
}

const SETUP_SETTING: &str = "setupDone";

fn profile_dto(c: &KeyloConfig) -> ProfileDto {
    use keylo_core::profile;
    ProfileDto {
        usage: profile::usage(c).as_str(),
        level: profile::level_of(c),
        nearest: profile::nearest(c),
        current: profile::current(c),
        levels: profile::LEVELS.iter().map(|l| ProfileLevelDto { id: l, settings: profile::settings_of(l).unwrap() }).collect(),
        set_up: c.other.get(SETUP_SETTING).and_then(serde_json::Value::as_bool).unwrap_or(false),
        offer: profile::offer(&keylo_core::paths::data_dir(), c),
    }
}

/// This device's name for profile proposals: its sync name, else the computer's name.
fn this_device_name() -> String {
    keylo_core::sync::device_name_in(&keylo_core::paths::data_dir()).unwrap_or_else(keylo_core::sync::default_device_name)
}

/// Sets aside the profile another device chose: it isn't offered here again (a newer choice is).
#[tauri::command]
pub async fn dismiss_profile_offer() -> Res<ProfileDto> {
    let dir = keylo_core::paths::data_dir();
    if let Some(p) = keylo_core::profile::proposal(&dir) {
        keylo_core::profile::mark_handled(&dir, &p).map_err(err)?;
    }
    Ok(profile_dto(&KeyloConfig::load().map_err(err)?))
}

#[tauri::command]
pub async fn security_profile() -> Res<ProfileDto> {
    Ok(profile_dto(&KeyloConfig::load().map_err(err)?))
}

/// Sets the profile level and/or how you use Keylo (each optional), and marks setup done. Asking less
/// (a looser level, or more kinds of access) always asks for the identity check, even when it's set
/// to never ask; anything else asks as a settings change does.
#[tauri::command]
pub async fn set_security_profile(
    window: WebviewWindow,
    state: State<'_, AppState>,
    level: Option<String>,
    usage: Option<String>,
    from_offer: Option<bool>,
) -> Res<ProfileDto> {
    use keylo_core::profile;
    let mut c = KeyloConfig::load().map_err(err)?;
    let level = match level {
        Some(l) if profile::settings_of(&l).is_some() => Some(l),
        Some(l) => return Err(format!("There's no security profile called '{l}'.")),
        None => None,
    };
    let usage = match usage {
        Some(u) => Some(profile::Usage::parse(&u).ok_or_else(|| format!("'{u}' isn't a way to use Keylo."))?),
        None => None,
    };
    let from = profile::level_of(&c).unwrap_or_else(|| profile::nearest(&c));
    let looser = level.as_deref().is_some_and(|l| profile::is_looser(from, l))
        || usage.is_some_and(|u| profile::usage(&c).opens_up(u));
    if looser {
        confirm_always(&window, "Keylo: ask less often").await?;
    } else {
        confirm(&window, "Keylo: change your security profile").await?;
    }
    if let Some(l) = &level {
        profile::apply(&mut c, l);
    }
    if let Some(u) = usage {
        profile::set_usage(&mut c, u);
    }
    c.other.insert(SETUP_SETTING.into(), serde_json::Value::Bool(true));
    c.save().map_err(err)?;
    // Your other devices are offered the same profile. One taken from them is just marked as handled.
    let dir = keylo_core::paths::data_dir();
    if from_offer == Some(true) {
        if let Some(p) = profile::proposal(&dir) {
            let _ = profile::mark_handled(&dir, &p);
        }
    } else if let Some(l) = profile::level_of(&c) {
        let _ = profile::publish(&dir, l, Some(profile::usage(&c)), &this_device_name());
    }
    let mut gate = AccessGate::new(&c);
    gate.mark_verified().map_err(err)?;
    *state.gate.lock().unwrap() = gate;
    Ok(profile_dto(&c))
}

/// Settings → Security profile → "Keep 2FA codes separate". Turning it off lets more in, so it
/// always asks for the identity check; turning it on asks as a settings change does.
#[tauri::command]
pub async fn set_keep_codes_separate(window: WebviewWindow, state: State<'_, AppState>, on: bool) -> Res<ProfileDto> {
    let mut c = KeyloConfig::load().map_err(err)?;
    if keylo_core::two_factor::keep_separate(&c) == on {
        return Ok(profile_dto(&c));
    }
    if on {
        confirm(&window, "Keylo: keep 2FA codes separate").await?;
    } else {
        confirm_always(&window, "Keylo: allow 2FA codes next to passwords").await?;
    }
    keylo_core::two_factor::set_keep_separate(&mut c, on);
    c.save().map_err(err)?;
    let mut gate = AccessGate::new(&c);
    gate.mark_verified().map_err(err)?;
    *state.gate.lock().unwrap() = gate;
    Ok(profile_dto(&c))
}

// ---------------------------------------------------------------------------- access keys

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct KeyDto {
    id: String,
    name: String,
    scope: KeyScope,
    categories: Vec<String>,
    secrets: Vec<String>,
    created: String,
    expires: Option<String>,
    expired: bool,
    /// A sandbox's temporary key (`keylo shell`): use-only, and revoked when the sandbox ends.
    sandboxed: bool,
    /// API calls that change something: allow, ask or block.
    changes: access::ChangePolicy,
    /// One run of an app Keylo launched (its id): revoked when the app exits.
    app: Option<String>,
    /// Logins whose one-time code you allowed for this key by name (each use still asks).
    codes: Vec<String>,
}

#[tauri::command]
pub async fn access_keys(state: State<'_, AppState>) -> Res<Vec<KeyDto>> {
    require_unlocked(&state)?;
    let now = chrono::Local::now().fixed_offset();
    Ok(KeyloConfig::load()
        .map_err(err)?
        .access_keys
        .iter()
        .map(|k| KeyDto {
            id: k.id.clone(),
            name: k.name.clone(),
            scope: k.scope,
            categories: k.categories.clone(),
            secrets: k.secrets.clone(),
            created: k.created.to_rfc3339(),
            expires: k.expires.map(|e| e.to_rfc3339()),
            expired: k.is_expired(now),
            sandboxed: k.sandboxed,
            changes: k.changes,
            app: k.app.as_ref().map(|a| a.id.clone()),
            codes: k.codes.clone(),
        })
        .collect())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KeyInput {
    name: String,
    scope: KeyScope,
    categories: Vec<String>,
    secrets: Vec<String>,
    expires_days: Option<i64>,
    #[serde(default)]
    changes: access::ChangePolicy,
    /// One-time codes it may ask for; None keeps them.
    #[serde(default)]
    codes: Option<Vec<String>>,
}

/// Returns the key's token: shown once, never stored.
#[tauri::command]
pub async fn create_key(window: WebviewWindow, input: KeyInput) -> Res<String> {
    let name = input.name.trim().to_string();
    if name.is_empty() {
        return Err("Give the key a name, e.g. 'Claude Code'.".into());
    }
    let mut c = KeyloConfig::load().map_err(err)?;
    if c.access_keys.iter().any(|k| eq_ic(&k.name, &name)) {
        return Err(format!("There's already a key called '{name}'."));
    }
    confirm(&window, &format!("Keylo: create access key '{name}'")).await?;
    let (mut key, token) = access::create(&name, input.expires_days.filter(|d| *d > 0));
    key.scope = input.scope;
    key.categories = input.categories;
    key.secrets = input.secrets;
    key.changes = input.changes;
    c.access_keys.push(key);
    c.save().map_err(err)?;
    Ok(token)
}

#[tauri::command]
pub async fn update_key(window: WebviewWindow, id: String, input: KeyInput) -> Res<()> {
    let mut c = KeyloConfig::load().map_err(err)?;
    let Some(key) = c.access_keys.iter_mut().find(|k| k.id == id) else { return Err("That key no longer exists.".into()) };
    let name = key.name.clone();
    confirm(&window, &format!("Keylo: change what '{name}' can use")).await?;
    key.scope = input.scope;
    key.categories = input.categories;
    key.secrets = input.secrets;
    key.changes = input.changes;
    if let Some(codes) = input.codes {
        key.codes = codes;
    }
    c.save().map_err(err)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ClaudeStatus {
    #[serde(flatten)]
    registration: claude_code::Registration,
    summary: String,
    cli_installed: bool,
}

/// Whether Claude Code has Keylo's MCP server, and with which access key (never the key itself).
#[tauri::command]
pub async fn claude_status(state: State<'_, AppState>) -> Res<ClaudeStatus> {
    require_unlocked(&state)?;
    let registration = claude_code::inspect(&KeyloConfig::load().map_err(err)?, &keylo_path());
    Ok(ClaudeStatus { summary: registration.describe(), registration, cli_installed: claude_code::find_cli().is_some() })
}

/// Registers Keylo's MCP server with Claude Code (user scope) using a key just created.
#[tauri::command]
pub async fn add_to_claude(state: State<'_, AppState>, token: String) -> Res<()> {
    require_unlocked(&state)?;
    let token = Zeroizing::new(token);
    tauri::async_runtime::spawn_blocking(move || claude_code::register(&keylo_path(), &token).map_err(err))
        .await
        .map_err(|e| e.to_string())?
}

/// The AI apps Keylo can connect by itself (Claude Desktop, ChatGPT & Codex, VS Code, Cursor…): which
/// are installed, and which are connected with which key (never the key itself).
#[tauri::command]
pub async fn mcp_clients(state: State<'_, AppState>) -> Res<Vec<keylo_core::mcp_clients::ClientStatus>> {
    require_unlocked(&state)?;
    let config = KeyloConfig::load().map_err(err)?;
    tauri::async_runtime::spawn_blocking(move || keylo_core::mcp_clients::statuses(&config, &keylo_path()))
        .await
        .map_err(|e| e.to_string())
}

/// Connects app `id` to Keylo with a key just created, by writing Keylo's server into its settings.
#[tauri::command]
pub async fn connect_mcp_client(state: State<'_, AppState>, id: String, token: String) -> Res<()> {
    require_unlocked(&state)?;
    let token = Zeroizing::new(token);
    keylo_core::mcp_clients::register(&id, &keylo_path(), &token).map_err(err)
}

/// Removes Keylo from app `id`'s settings. (Revoking its key is separate, and asks first.)
#[tauri::command]
pub async fn disconnect_mcp_client(state: State<'_, AppState>, id: String) -> Res<()> {
    require_unlocked(&state)?;
    keylo_core::mcp_clients::unregister(&id).map_err(err)
}

#[tauri::command]
pub async fn revoke_key(window: WebviewWindow, id: String) -> Res<()> {
    let mut c = KeyloConfig::load().map_err(err)?;
    let Some(pos) = c.access_keys.iter().position(|k| k.id == id) else { return Ok(()) };
    let name = c.access_keys[pos].name.clone();
    confirm(&window, &format!("Keylo: revoke access key '{name}'")).await?;
    c.access_keys.remove(pos);
    c.save().map_err(err)
}

// ---------------------------------------------------------------------------- audit log

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditRow {
    time: String,
    operation: String,
    secrets: Vec<String>,
    key: Option<String>,
    key_id: Option<String>,
    via: String,
    chain: Vec<String>,
    /// The programs that asked, nearest first, with their paths where recorded (an older entry has
    /// only its chain's names).
    processes: Vec<keylo_core::caller::ProcessInfo>,
    /// The AI agent among them ("Claude Code"), if a known one.
    agent: Option<String>,
    /// "change" for a change to the vault; "use" for a use of a secret.
    kind: String,
    /// A change's details (empty or absent for uses): changed field names, folders, other things
    /// changed (an access key, a policy document), moves `[old, new]`, and for a bulk change its
    /// size, per-operation counts, top-level folders and how many paths were left out.
    fields: Vec<String>,
    folders: Vec<String>,
    target: Option<String>,
    moves: Vec<[String; 2]>,
    count: Option<u64>,
    counts: std::collections::BTreeMap<String, u64>,
    top_folders: Vec<String>,
    truncated: Option<u64>,
    /// The synced device an entry came from (absent: this device). See `shared_activity`.
    #[serde(skip_serializing_if = "Option::is_none")]
    device: Option<DeviceTag>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceTag {
    id: String,
    name: String,
    /// Removed from sync since: its entries stay, nothing new is read.
    removed: bool,
}

fn audit_row(v: &serde_json::Value, device: Option<DeviceTag>) -> AuditRow {
    let strs = |v: &serde_json::Value| -> Vec<String> {
        v.as_array().map(|a| a.iter().filter_map(|s| s.as_str().map(str::to_string)).collect()).unwrap_or_default()
    };
    AuditRow {
        time: v["time"].as_str().unwrap_or("").into(),
        operation: v["operation"].as_str().unwrap_or("").into(),
        secrets: strs(&v["secrets"]),
        key: v["key"].as_str().map(str::to_string),
        key_id: v["keyId"].as_str().map(str::to_string),
        via: v["via"].as_str().unwrap_or("").into(),
        chain: strs(&v["chain"]),
        processes: keylo_core::caller::processes_of(v),
        agent: keylo_core::caller::agent_of_entry(v),
        kind: if keylo_core::changes::is_change(v) { "change" } else { "use" }.into(),
        fields: strs(&v["fields"]),
        folders: strs(&v["folders"]),
        target: v["target"].as_str().map(str::to_string),
        moves: v["moves"]
            .as_array()
            .map(|a| a.iter().filter_map(|m| Some([m.get(0)?.as_str()?.to_string(), m.get(1)?.as_str()?.to_string()])).collect())
            .unwrap_or_default(),
        count: v["count"].as_u64(),
        counts: v["counts"].as_object().map(|o| o.iter().filter_map(|(k, n)| Some((k.clone(), n.as_u64()?))).collect()).unwrap_or_default(),
        top_folders: strs(&v["topFolders"]),
        truncated: v["truncated"].as_u64(),
        device,
    }
}

#[tauri::command]
pub async fn audit_log(state: State<'_, AppState>, limit: usize) -> Res<Vec<AuditRow>> {
    require_unlocked(&state)?;
    let text = std::fs::read_to_string(access::audit_path_in(&paths::data_dir())).unwrap_or_default();
    Ok(text
        .lines()
        .rev()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .take(limit.clamp(1, 2000))
        .map(|v| audit_row(&v, None))
        .collect())
}

/// The other synced devices' activity, as the last sync read it (newest first). Empty when this
/// device doesn't sync.
#[tauri::command]
pub async fn shared_activity(state: State<'_, AppState>, limit: usize) -> Res<Vec<AuditRow>> {
    require_unlocked(&state)?;
    Ok(keylo_core::sync::activity::shared_entries(&paths::data_dir(), limit.clamp(1, 5000))
        .into_iter()
        .map(|e| audit_row(&e.entry, Some(DeviceTag { id: e.device_id, name: e.device_name, removed: e.removed })))
        .collect())
}

/// Bursts of reads and reads at unusual hours on the other synced devices, this past week.
#[tauri::command]
pub async fn activity_alerts(state: State<'_, AppState>) -> Res<Vec<keylo_core::sync::activity::Alert>> {
    require_unlocked(&state)?;
    Ok(keylo_core::sync::activity::alerts(&paths::data_dir(), chrono::Utc::now()))
}

/// Which devices read `secret` (any secret, without one) in the last `days` days.
#[tauri::command]
pub async fn secret_readers(state: State<'_, AppState>, secret: Option<String>, days: i64) -> Res<Vec<keylo_core::sync::activity::DeviceReads>> {
    require_unlocked(&state)?;
    let dev = keylo_core::sync::Device::local();
    Ok(keylo_core::sync::activity::readers(&dev, secret.as_deref(), days.clamp(1, 366), chrono::Utc::now()))
}

// ---------------------------------------------------------------------------- approvals

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ApprovalDto {
    operation: String,
    secrets: Vec<String>,
    key_name: Option<String>,
    reason: Option<String>,
    command: Option<String>,
    can_always_allow: bool,
    grant_only: bool,
    /// One API call that changes something: allowing it allows that request only.
    change: bool,
    /// Why Keylo asks: the agent's session read untrusted input.
    untrusted: Option<String>,
    /// Asked by a `keylo` command an agent started: allowing covers that one command.
    cli: bool,
    /// For `cli`: why Keylo thinks an agent started it (a hint, not an identity).
    requester: Option<String>,
    /// `keylo set`: "add" or "overwrite".
    write: Option<String>,
    verifier_name: String,
}

/// The requesting key's name as Keylo's own config has it, looked up by the key id. The name on the
/// approval's command line is never shown: anything that can start the app could put another agent's
/// name there. An unknown id has no name (the window says "An agent") and can't be "always" allowed.
fn approval_key_name(r: &approval::ApprovalRequest) -> Option<String> {
    key_name_in(&KeyloConfig::load().ok()?, r)
}

fn key_name_in(config: &KeyloConfig, r: &approval::ApprovalRequest) -> Option<String> {
    let id = r.key_id.as_deref().filter(|id| !id.is_empty())?;
    config.access_keys.iter().find(|k| k.id == id).map(|k| k.name.clone())
}

#[tauri::command]
pub async fn approval_request(state: State<'_, AppState>) -> Res<Option<ApprovalDto>> {
    Ok(state.approval.as_ref().map(|r| {
        let key_name = approval_key_name(r);
        ApprovalDto {
            operation: r.op().as_str().into(),
            secrets: r.secrets.clone(),
            // The security profile can hide "Always allow" (Paranoid).
            can_always_allow: r.can_always_allow && key_name.is_some() && !r.grant_only && !r.change
                && !keylo_core::profile::hide_always_allow(&KeyloConfig::load().unwrap_or_default()),
            key_name,
            reason: r.reason.clone(),
            command: r.command.clone(),
            grant_only: r.grant_only,
            change: r.change,
            untrusted: r.untrusted.clone(),
            cli: r.cli,
            requester: r.requester.clone(),
            write: r.write.clone().filter(|w| w == "add" || w == "overwrite"),
            verifier_name: platform::current().verifier_name(),
        }
    }))
}

/// "deny", "once", "always" or "trust" (once, and trust the agent's session again): verifies the
/// user for an allow, grants for always, then exits with the answer for `keylo mcp`.
#[tauri::command]
pub async fn answer_approval(window: WebviewWindow, app: AppHandle, state: State<'_, AppState>, choice: String) -> Res<()> {
    let Some(request) = state.approval.clone() else { return Err("No approval is pending.".into()) };
    if choice == "deny" {
        app.exit(approval::DENIED);
        return Ok(());
    }
    // A change is allowed for its one request: never added to the key, whatever the window sent.
    let hidden = keylo_core::profile::hide_always_allow(&KeyloConfig::load().unwrap_or_default());
    let always = ((choice == "always" && request.can_always_allow && !hidden) || request.grant_only) && !request.change;
    let agent = approval_key_name(&request).unwrap_or_else(|| "an agent".into());
    // The window opened always-on-top so it can't be missed; now it has to step back, or it covers
    // the Windows Hello / Touch ID dialog (on Windows that dialog has no owner window: see
    // keylo_platform's HelloInFront). The window shows "Confirm with …" meanwhile.
    let _ = window.set_always_on_top(false);
    let what = match request.write.as_deref() {
        _ if request.change => "make this change with",
        Some("add") => "add",
        Some("overwrite") => "overwrite",
        _ if request.op() == keylo_core::access::SecretOperation::Get => "read",
        _ => "use",
    };
    if let Err(e) = confirm(&window, &format!("Keylo: allow '{agent}' to {what} {}", request.secrets.join(", "))).await {
        // Cancelled or failed: back to the window, which says so and offers Try again or Deny.
        let _ = window.set_focus();
        return Err(e);
    }
    let mut code = if choice == "trust" && request.untrusted.is_some() { approval::ALLOWED_AND_TRUSTED } else { approval::ALLOWED_ONCE };
    if always {
        let mut c = KeyloConfig::load().map_err(err)?;
        if access::grant(&mut c, request.key_id.as_deref().unwrap_or(""), &request.secrets) && c.save().is_ok() {
            code = approval::ALLOWED_ALWAYS;
        }
    }
    app.exit(code);
    Ok(())
}

#[cfg(test)]
mod approval_tests {
    use super::*;

    fn request(id: Option<&str>, name: &str) -> approval::ApprovalRequest {
        approval::ApprovalRequest {
            operation: 1,
            secrets: vec!["github-token".into()],
            key_id: id.map(str::to_string),
            key_name: Some(name.into()),
            reason: None,
            command: None,
            can_always_allow: true,
            grant_only: false,
            change: false,
            untrusted: None,
            ..Default::default()
        }
    }

    /// The window names the agent from Keylo's config, never from its own command line.
    #[test]
    fn the_approval_names_the_key_by_its_id() {
        let mut config = KeyloConfig::default();
        let (mut key, _) = access::create("Claude Code", None);
        key.id = "k1".into();
        config.access_keys.push(key);
        assert_eq!(key_name_in(&config, &request(Some("k1"), "Trusted Backup Tool")).as_deref(), Some("Claude Code"));
        assert_eq!(key_name_in(&config, &request(Some("nope"), "Claude Code")), None);
        assert_eq!(key_name_in(&config, &request(None, "Claude Code")), None);
    }
}
