//! The browser extension, from the Keylo app's side.
//!
//! The extension never holds the vault. A browser starts `keylo` (the native messaging host) for
//! Keylo's extension, and `keylo` forwards each request here over the app's local channel
//! (keylo_platform::desktop_link, `browser:` lines; see keylo_core::browser). This window decides:
//! - only the `keylo` installed beside this app may ask, for Keylo's own extension ids;
//! - a browser profile is linked once: its extension shows a code, this window shows the same code,
//!   and you approve with the identity check. The link's token hash goes into the signed config;
//!   every request carries the token, and an unknown or removed one is refused;
//! - a login is offered and filled only on a page of its own site (keylo_core::sites), only when
//!   asked (a click or the shortcut), and each fill is recorded in Activity. App-only secrets fill
//!   too: the click in your browser is your own action, like a click in this window.
//!
//! Settings → Browser registers the host with each browser, lists linked browsers and unlinks them.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{LazyLock, Mutex, OnceLock};
use std::time::{Duration, Instant};

use keylo_core::activity::Activity;
use keylo_core::browser::{self, Browser, BrowserStatus, HostRequest};
use keylo_core::config::KeyloConfig;
use keylo_core::secrets::SecretInfo;
use keylo_core::store::SecretStore;
use keylo_core::types::{FieldKind, SecretTypeCatalog, SecretTypeDefinition};
use keylo_core::{links, paths, platform, sites};
use serde::Serialize;
use serde_json::{json, Value};
use tauri::{AppHandle, Emitter, Manager, WebviewWindow};

use crate::commands::{confirm, err, Res};
use crate::AppState;

static APP: OnceLock<AppHandle> = OnceLock::new();

fn keylo() -> PathBuf {
    PathBuf::from(crate::commands::keylo_path())
}

/// At startup: remembers the app for requests, and registers the host with the browsers installed
/// here that don't have it yet, so the extension works as soon as it's added.
pub fn start(app: AppHandle) {
    let _ = APP.set(app);
    std::thread::spawn(|| {
        let added = browser::register_installed(&keylo());
        if !added.is_empty() {
            let names: Vec<&str> = added.iter().map(|b| b.name()).collect();
            keylo_core::diag::info("browser", format!("registered the browser extension's host with {}", names.join(", ")));
        }
    });
}

// ---------------------------------------------------------------------------- Settings → Browser

#[tauri::command]
pub async fn browser_status() -> Res<Vec<BrowserStatus>> {
    tauri::async_runtime::spawn_blocking(|| browser::status(&keylo())).await.map_err(|e| e.to_string())
}

fn which(id: &str) -> Res<Browser> {
    Browser::parse(id).ok_or_else(|| format!("No browser '{id}'."))
}

#[tauri::command]
pub async fn browser_connect(id: String) -> Res<Vec<BrowserStatus>> {
    let b = which(&id)?;
    tauri::async_runtime::spawn_blocking(move || {
        browser::connect(b, &keylo()).map_err(err)?;
        Ok(browser::status(&keylo()))
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn browser_disconnect(id: String) -> Res<Vec<BrowserStatus>> {
    let b = which(&id)?;
    tauri::async_runtime::spawn_blocking(move || {
        browser::disconnect(b).map_err(err)?;
        Ok(browser::status(&keylo()))
    })
    .await
    .map_err(|e| e.to_string())?
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LinkDto {
    id: String,
    browser: String,
    created: String,
    last_used: Option<String>,
}

fn link_list() -> Res<Vec<LinkDto>> {
    let config = KeyloConfig::load().map_err(err)?;
    let used = browser::last_used_in(&paths::data_dir());
    Ok(browser::links(&config)
        .into_iter()
        .map(|l| LinkDto { last_used: used.get(&l.id).cloned(), id: l.id, browser: l.browser, created: l.created })
        .collect())
}

#[tauri::command]
pub async fn browser_links() -> Res<Vec<LinkDto>> {
    link_list()
}

/// Unlinks a browser: its token stops working, and it has to be linked again. A change to the
/// signed config, so it takes your approval.
#[tauri::command]
pub async fn browser_unlink(window: WebviewWindow, id: String) -> Res<Vec<LinkDto>> {
    let mut c = KeyloConfig::load().map_err(err)?;
    let Some(link) = browser::links(&c).into_iter().find(|l| l.id == id) else { return link_list() };
    confirm(&window, &format!("Keylo: unlink {}", link.browser)).await?;
    browser::remove_link(&mut c, &id);
    c.save().map_err(err)?;
    link_list()
}

// ---------------------------------------------------------------------------- linking

enum PendingState {
    Waiting,
    Approved(String),
    Denied,
}

struct Pending {
    id: String,
    browser: String,
    code: String,
    made: Instant,
    state: PendingState,
}

static PENDING: LazyLock<Mutex<Vec<Pending>>> = LazyLock::new(|| Mutex::new(Vec::new()));
/// How long a link request waits for you (and an approved one for its extension to collect it).
const PENDING_FOR: Duration = Duration::from_secs(300);
/// Link requests waiting at once: more are refused, so nothing can bury the window in dialogs.
const MAX_WAITING: usize = 2;

fn sweep(pending: &mut Vec<Pending>) {
    pending.retain(|p| p.made.elapsed() < PENDING_FOR);
}

#[derive(Serialize)]
pub struct LinkRequestDto {
    id: String,
    browser: String,
    code: String,
}

/// Browsers waiting to be linked (the window shows each with its code).
#[tauri::command]
pub async fn browser_link_requests() -> Vec<LinkRequestDto> {
    let mut pending = PENDING.lock().unwrap();
    sweep(&mut pending);
    pending
        .iter()
        .filter(|p| matches!(p.state, PendingState::Waiting))
        .map(|p| LinkRequestDto { id: p.id.clone(), browser: p.browser.clone(), code: p.code.clone() })
        .collect()
}

/// Your answer to a link request. Linking takes the identity check; the token is handed to the
/// extension when it asks next, and only its hash is kept.
#[tauri::command]
pub async fn browser_link_answer(window: WebviewWindow, id: String, approve: bool) -> Res<()> {
    let browser_name = {
        let mut pending = PENDING.lock().unwrap();
        sweep(&mut pending);
        let Some(p) = pending.iter_mut().find(|p| p.id == id && matches!(p.state, PendingState::Waiting)) else {
            return Err("That request ended. Link the browser again from its Keylo button.".into());
        };
        if !approve {
            p.state = PendingState::Denied;
            return Ok(());
        }
        p.browser.clone()
    };
    confirm(&window, &format!("Keylo: link {browser_name}")).await?;
    let mut c = KeyloConfig::load().map_err(err)?;
    let (token, _) = browser::add_link(&mut c, &browser_name);
    c.save().map_err(err)?;
    if let Some(p) = PENDING.lock().unwrap().iter_mut().find(|p| p.id == id) {
        p.state = PendingState::Approved(token);
    }
    Ok(())
}

// ---------------------------------------------------------------------------- requests from `keylo`

/// Answers one `browser:` line from the local channel. `client` is the process that sent it.
pub fn answer(json: &str, client: u32) -> String {
    let reply = handle(json, keylo_platform::desktop_link::client_is_keylo(client));
    serde_json::to_string(&reply).unwrap_or_else(|_| "{\"ok\":false}".into())
}

fn no(message: &str) -> Value {
    json!({ "ok": false, "error": message })
}

/// `from_keylo`: the request came from the `keylo` installed beside this app.
fn handle(json: &str, from_keylo: bool) -> Value {
    if !from_keylo {
        return no("Keylo answers browser requests only from its own keylo command.");
    }
    let r = match HostRequest::parse(json) {
        Ok(r) => r,
        Err(e) => return no(&e),
    };
    let Some(app) = APP.get() else { return no("Keylo is starting. Try again in a moment.") };
    match r.kind() {
        "status" => status(app, &r),
        "link" => link(app, &r),
        "link-poll" => link_poll(&r),
        _ => {
            let Some(link) = linked(&r) else {
                return json!({ "ok": false, "unlinked": true, "error": "This browser isn't linked to Keylo. Link it again from the Keylo button." });
            };
            match r.kind() {
                "unlock" => unlock(app, &link),
                "logins" => logins(app, &r),
                "fill" => fill(app, &r, &link),
                other => no(&format!("Keylo doesn't know the request '{other}'.")),
            }
        }
    }
}

fn is_unlocked(app: &AppHandle) -> bool {
    app.state::<AppState>().gate.lock().unwrap().is_unlocked()
}

/// The link the request's token belongs to (and notes it was used, at most once a minute).
fn linked(r: &HostRequest) -> Option<browser::BrowserLink> {
    static TOUCHED: LazyLock<Mutex<HashMap<String, Instant>>> = LazyLock::new(|| Mutex::new(HashMap::new()));
    let token = r.str("token")?;
    let link = browser::find_link(&KeyloConfig::load().ok()?, token)?;
    let mut touched = TOUCHED.lock().unwrap();
    if touched.get(&link.id).is_none_or(|t| t.elapsed() > Duration::from_secs(60)) {
        touched.insert(link.id.clone(), Instant::now());
        browser::touch_link_in(&paths::data_dir(), &link.id);
    }
    Some(link)
}

fn status(app: &AppHandle, r: &HostRequest) -> Value {
    json!({
        "ok": true,
        "version": keylo_core::version::VERSION,
        "unlocked": is_unlocked(app),
        "linked": linked(r).is_some(),
        "verifier": platform::current().verifier_name(),
    })
}

/// Brings Keylo's window to the front (for a prompt, or a link request).
fn show_window(app: &AppHandle) -> Option<WebviewWindow> {
    let w = app.get_webview_window("main")?;
    let _ = w.unminimize();
    let _ = w.show();
    let _ = w.set_focus();
    Some(w)
}

fn link(app: &AppHandle, r: &HostRequest) -> Value {
    let Some(code) = r.str("code").filter(|c| browser::valid_link_code(c)) else { return no("That link code isn't valid.") };
    let name: String = r.browser.chars().filter(|c| !c.is_control()).take(60).collect();
    let name = if name.trim().is_empty() { "your browser".to_string() } else { name };
    // A random id only the asking extension learns: it collects the token with it.
    let (id, _) = keylo_core::desktop_run::new_token();
    {
        let mut pending = PENDING.lock().unwrap();
        sweep(&mut pending);
        if pending.iter().filter(|p| matches!(p.state, PendingState::Waiting)).count() >= MAX_WAITING {
            return no("Keylo already has link requests waiting. Answer them in Keylo first.");
        }
        pending.push(Pending { id: id.clone(), browser: name, code: code.to_string(), made: Instant::now(), state: PendingState::Waiting });
    }
    show_window(app);
    let _ = app.emit("keylo://browser-link", ());
    json!({ "ok": true, "pending": id })
}

fn link_poll(r: &HostRequest) -> Value {
    let Some(id) = r.str("pending") else { return no("Which link request?") };
    let mut pending = PENDING.lock().unwrap();
    sweep(&mut pending);
    let Some(pos) = pending.iter().position(|p| p.id == id) else { return no("That link request ended. Try linking again.") };
    match &pending[pos].state {
        PendingState::Waiting => json!({ "ok": true, "state": "waiting" }),
        PendingState::Denied => {
            pending.remove(pos);
            no("Linking was turned down in Keylo.")
        }
        PendingState::Approved(token) => {
            let token = token.clone();
            pending.remove(pos);
            json!({ "ok": true, "state": "linked", "token": token })
        }
    }
}

/// Whether the vault itself waits for its passphrase (macOS and Linux without Touch ID or a
/// keyring): only the window can take it.
fn vault_needs_passphrase() -> bool {
    keylo_platform::vault_has_passphrase().unwrap_or(false) && !keylo_platform::unlock_vault(None).unwrap_or(true)
}

/// The identity check (or the session), over Keylo's window; waits for your answer.
fn ensure(app: &AppHandle, message: &str, value_access: bool) -> Result<(), Value> {
    if vault_needs_passphrase() {
        show_window(app);
        return Err(json!({ "ok": false, "locked": true, "error": "Enter your passphrase in Keylo's window, then try again." }));
    }
    let state = app.state::<AppState>();
    let needed = state.gate.lock().unwrap().needs_verification(value_access);
    let window = if needed { show_window(app) } else { app.get_webview_window("main") };
    let Some(window) = window else { return Err(no("Keylo's window isn't open.")) };
    tauri::async_runtime::block_on(crate::commands::ensure(&window, &state, message, value_access)).map_err(|e| {
        if e == "locked" {
            json!({ "ok": false, "locked": true, "error": "Keylo is locked." })
        } else {
            no(&e)
        }
    })
}

fn unlock(app: &AppHandle, link: &browser::BrowserLink) -> Value {
    if !is_unlocked(app) {
        if let Err(e) = ensure(app, &format!("Unlock Keylo for {}", link.browser), false) {
            return e;
        }
    }
    json!({ "ok": true, "unlocked": true })
}

/// The fillable logins (Logins and Passwords; not links to other vaults, whose addresses live
/// there) with their web addresses.
fn candidates() -> keylo_core::Result<Vec<(SecretInfo, Vec<String>, bool)>> {
    let types = SecretTypeCatalog::default().all()?;
    let find = |id: Option<&str>| -> Option<&SecretTypeDefinition> { types.iter().find(|t| id.is_some_and(|id| t.id.eq_ignore_ascii_case(id))) };
    Ok(SecretStore::default()
        .list()?
        .into_iter()
        .filter(|s| browser::fillable_type(s.type_id.as_deref()) && !links::is_linked(s))
        .filter_map(|s| {
            let t = find(s.type_id.as_deref())?;
            let urls: Vec<String> = t.fields.iter().filter(|f| f.kind == FieldKind::Url).filter_map(|f| s.fields.get(&f.id).cloned()).collect();
            let code = t.fields.iter().any(|f| f.kind == FieldKind::Totp && s.fields.get(&f.id).is_some_and(|v| v == keylo_core::types::TOTP_MARKER));
            Some((s, urls, code))
        })
        .collect())
}

/// The first of a login's addresses that fits the page.
fn fitting(urls: &[String], page: &str) -> Option<String> {
    urls.iter().flat_map(|u| keylo_core::types::addresses(u)).find(|a| sites::login_fits_page(a, page)).map(str::to_string)
}

fn logins(app: &AppHandle, r: &HostRequest) -> Value {
    let Some(url) = r.str("url") else { return no("Which page?") };
    if !is_unlocked(app) {
        return json!({ "ok": false, "locked": true, "error": "Keylo is locked." });
    }
    if !sites::fillable_page(url) {
        return json!({ "ok": true, "fillable": false, "logins": [] });
    }
    let found = match candidates() {
        Ok(c) => c,
        Err(e) => return no(&e.to_string()),
    };
    let mut rows: Vec<Value> = found
        .into_iter()
        .filter_map(|(s, urls, code)| {
            let site = fitting(&urls, url)?;
            Some(json!({
                "name": s.name,
                "title": s.name.rsplit('/').next().unwrap_or(&s.name),
                "username": s.username,
                "site": sites::parse(&site).map(|a| a.host).unwrap_or(site),
                "hasCode": code,
            }))
        })
        .collect();
    rows.sort_by_key(|v| v["title"].as_str().unwrap_or("").to_lowercase());
    json!({ "ok": true, "fillable": true, "logins": rows })
}

fn fill(app: &AppHandle, r: &HostRequest, link: &browser::BrowserLink) -> Value {
    let (Some(name), Some(url)) = (r.str("name"), r.str("url")) else { return no("Which login, for which page?") };
    if !sites::fillable_page(url) {
        return no("Keylo fills only https pages (and http on this computer).");
    }
    let found = match candidates() {
        Ok(c) => c,
        Err(e) => return no(&e.to_string()),
    };
    let Some((info, urls, _)) = found.into_iter().find(|(s, _, _)| s.name == name) else {
        return no(&format!("No login named '{name}' can be filled here."));
    };
    if fitting(&urls, url).is_none() {
        return no(&format!("'{name}' is for another site, so Keylo won't fill it on this page."));
    }
    if let Err(e) = ensure(app, &format!("Keylo: fill '{name}' in {}", link.browser), true) {
        return e;
    }
    let fields = match crate::commands::read_fields(&info.name, true, None) {
        Ok(f) => f,
        Err(e) => return no(&e),
    };
    let types = SecretTypeCatalog::default().find(info.type_id.as_deref()).ok().flatten();
    let of_kind = |kind: FieldKind| -> Option<String> {
        let t = types.as_ref()?;
        t.fields.iter().filter(|f| f.kind == kind).find_map(|f| fields.get(&f.id).filter(|v| !v.is_empty()).cloned())
    };
    let username = info.username.clone().or_else(|| of_kind(FieldKind::Username));
    let password = of_kind(FieldKind::Password);
    let code = of_kind(FieldKind::Totp);
    let via = format!("you (browser: {})", link.browser);
    let _ = keylo_core::access::audit("fill", std::slice::from_ref(&info.name), None, &via);
    let _ = Activity::default().record_use(&info.name, &format!("filled in {}", link.browser));
    json!({ "ok": true, "username": username, "password": password, "code": code })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line(origin: &str) -> String {
        HostRequest { origin: origin.into(), browser: "Google Chrome".into(), request: json!({ "type": "status" }) }.line()
    }

    #[test]
    fn requests_from_another_program_or_extension_are_refused() {
        let ours = line(&format!("chrome-extension://{}/", browser::CHROME_EXTENSION_ID));
        let json = ours.strip_prefix(browser::HOST_PREFIX).unwrap();
        // Not the keylo beside the app: refused before anything is read.
        assert_eq!(handle(json, false)["ok"], false);
        // Another extension: refused.
        let theirs = line("chrome-extension://abcdefghijklmnopabcdefghijklmnop/");
        let reply = handle(theirs.strip_prefix(browser::HOST_PREFIX).unwrap(), true);
        assert_eq!(reply["ok"], false);
        assert!(reply["error"].as_str().unwrap().contains("isn't Keylo's"));
        assert_eq!(handle("not json", true)["ok"], false);
    }

    #[test]
    fn a_login_fits_only_its_own_site() {
        let urls = vec!["https://github.com/login\nhttps://old.example.org".to_string()];
        assert_eq!(fitting(&urls, "https://gist.github.com/").as_deref(), Some("https://github.com/login"));
        assert_eq!(fitting(&urls, "https://github.com.evil.io/"), None);
    }
}
