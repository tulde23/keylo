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
use keylo_core::browser::{self, Browser, BrowserStatus, HostRequest, LoginEntry};
use keylo_core::config::KeyloConfig;
use keylo_core::store::SecretStore;
use keylo_core::sites::SiteWarning;
use keylo_core::types::{FieldKind, SecretTypeCatalog};
use keylo_core::{paths, platform, sites};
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
    // Safari's Keylo extension, through the app extension inside Keylo.app.
    #[cfg(target_os = "macos")]
    serve_safari();
    std::thread::spawn(|| {
        let added = browser::register_installed(&keylo());
        if !added.is_empty() {
            let names: Vec<&str> = added.iter().map(|b| b.name()).collect();
            keylo_core::diag::info("browser", format!("registered the browser extension's host with {}", names.join(", ")));
        }
    });
}

// ---------------------------------------------------------------------------- Settings → Browser

/// A browser's own icon, read from its program (None: not found, and the page shows a globe).
#[tauri::command]
pub async fn browser_icon(id: String) -> Res<Option<crate::apps::IconDto>> {
    let Some(b) = Browser::parse(&id) else { return Ok(None) };
    tauri::async_runtime::spawn_blocking(move || b.program().and_then(|p| crate::apps::icon_of(&p.to_string_lossy(), Some(b.name()))))
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn browser_status() -> Res<Vec<BrowserStatus>> {
    tauri::async_runtime::spawn_blocking(|| browser::status(&keylo())).await.map_err(|e| e.to_string())
}

/// Why Safari's Keylo extension can't reach this app, when Keylo couldn't open its connection
/// (None: it's open, or this isn't a Mac). Shown in Settings → Browser.
static SAFARI_PROBLEM: Mutex<Option<String>> = Mutex::new(None);

/// Opens Safari's connection (a socket in Keylo's app group folder) and answers on it until Keylo
/// quits. When it can't, the reason is kept for Settings → Browser and the diagnostics log.
#[cfg(target_os = "macos")]
fn serve_safari() {
    *SAFARI_PROBLEM.lock().unwrap_or_else(|e| e.into_inner()) = None;
    std::thread::spawn(|| {
        if let Err(e) = keylo_platform::desktop_link::safari::serve(answer_safari) {
            keylo_core::diag::error("browser", format!("Safari can't reach Keylo: {e}"));
            let why = if e.kind() == std::io::ErrorKind::PermissionDenied {
                "macOS blocked Keylo from its own Safari folder, so Safari can't reach Keylo.".to_string()
            } else {
                format!("Safari can't reach Keylo ({e}).")
            };
            *SAFARI_PROBLEM.lock().unwrap_or_else(|e| e.into_inner()) = Some(why);
        }
    });
}

#[tauri::command]
pub fn safari_problem() -> Option<String> {
    SAFARI_PROBLEM.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

/// Asks macOS again whether Keylo may use its Safari folder: clears Keylo's answer to "access data
/// from other apps" (a past "Don't Allow" is kept and refuses Keylo from then on), then opens
/// Safari's connection again. Returns what's still wrong, if anything.
#[tauri::command]
pub async fn safari_retry(app: AppHandle) -> Res<Option<String>> {
    #[cfg(target_os = "macos")]
    if safari_problem().is_some() {
        let id = app.config().identifier.clone();
        tauri::async_runtime::spawn_blocking(move || {
            for service in ["SystemPolicyAppData", "SystemPolicyAppDataDetailed"] {
                let _ = std::process::Command::new("/usr/bin/tccutil").args(["reset", service, &id]).output();
            }
            serve_safari();
            // A failure is quick; a working connection just keeps waiting for Safari.
            std::thread::sleep(Duration::from_secs(2));
        })
        .await
        .map_err(|e| e.to_string())?;
    }
    #[cfg(not(target_os = "macos"))]
    let _ = app;
    Ok(safari_problem())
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

/// Sign-in frames from another site that Keylo fills without asking (see `fill`).
#[tauri::command]
pub async fn browser_frame_trust() -> Res<Vec<browser::FrameTrust>> {
    Ok(browser::frame_trust(&KeyloConfig::load().map_err(err)?))
}

/// Asks again before filling a sign-in frame from `frame` inside `top`. A change to the signed config,
/// so it takes your approval.
#[tauri::command]
pub async fn browser_frame_untrust(window: WebviewWindow, frame: String, top: String) -> Res<Vec<browser::FrameTrust>> {
    let mut c = KeyloConfig::load().map_err(err)?;
    if browser::frame_trust(&c).iter().any(|t| t.frame == frame && t.top == top) {
        confirm(&window, &format!("Keylo: ask again before filling {frame} inside {top}")).await?;
        browser::untrust_frame(&mut c, &frame, &top);
        c.save().map_err(err)?;
    }
    Ok(browser::frame_trust(&c))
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
#[serde(rename_all = "camelCase")]
pub struct LinkRequestDto {
    id: String,
    browser: String,
    code: String,
    /// This browser's links already in Keylo (an extension removed and added again leaves one).
    earlier: Vec<EarlierLinkDto>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EarlierLinkDto {
    created: String,
    last_used: Option<String>,
}

/// Browsers waiting to be linked (the window shows each with its code).
#[tauri::command]
pub async fn browser_link_requests() -> Vec<LinkRequestDto> {
    let existing = KeyloConfig::load().map(|c| browser::links(&c)).unwrap_or_default();
    let used = browser::last_used_in(&paths::data_dir());
    let mut pending = PENDING.lock().unwrap();
    sweep(&mut pending);
    pending
        .iter()
        .filter(|p| matches!(p.state, PendingState::Waiting))
        .map(|p| LinkRequestDto {
            id: p.id.clone(),
            browser: p.browser.clone(),
            code: p.code.clone(),
            earlier: existing.iter().filter(|l| l.browser == p.browser).map(|l| EarlierLinkDto { created: l.created.clone(), last_used: used.get(&l.id).cloned() }).collect(),
        })
        .collect()
}

/// Your answer to a link request. Linking takes the identity check; the token is handed to the
/// extension when it asks next, and only its hash is kept.
#[tauri::command]
pub async fn browser_link_answer(window: WebviewWindow, id: String, approve: bool, replace: Option<bool>) -> Res<()> {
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
    let (token, link) = browser::add_link(&mut c, &browser_name);
    if replace.unwrap_or(false) {
        browser::remove_earlier_links(&mut c, &browser_name, &link.id);
    }
    c.save().map_err(err)?;
    if let Some(p) = PENDING.lock().unwrap().iter_mut().find(|p| p.id == id) {
        p.state = PendingState::Approved(token);
    }
    Ok(())
}

// ---------------------------------------------------------------------------- consent on flagged pages

enum ConsentState {
    Waiting,
    Approved(String),
    Denied,
}

/// A request to act on a flagged page, waiting for your answer in Keylo's window.
struct PendingConsent {
    id: String,
    link: String,
    browser: String,
    name: String,
    url: String,
    action: String,
    warning: SiteWarning,
    made: Instant,
    state: ConsentState,
    /// The programs that asked (the extension's `keylo` and the browser above it), read from the
    /// OS when the request came in: the entry written after you answer names them.
    callers: Vec<keylo_core::caller::ProcessInfo>,
}

static CONSENT_ASKS: LazyLock<Mutex<Vec<PendingConsent>>> = LazyLock::new(|| Mutex::new(Vec::new()));
/// Your one-use consents (keylo_core::browser::Consents): one login, page address and action each.
static CONSENTS: LazyLock<Mutex<browser::Consents>> = LazyLock::new(|| Mutex::new(browser::Consents::default()));
/// How long a request waits for your answer.
const CONSENT_WAIT: Duration = Duration::from_secs(120);

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConsentRequestDto {
    id: String,
    browser: String,
    name: String,
    url: String,
    action: String,
    kind: String,
    page_site: String,
    looks_like: Option<String>,
    message: String,
}

/// Requests to act on a flagged page (the window shows the first, over everything).
#[tauri::command]
pub async fn browser_consent_requests() -> Vec<ConsentRequestDto> {
    let mut asks = CONSENT_ASKS.lock().unwrap();
    asks.retain(|a| a.made.elapsed() < CONSENT_WAIT);
    asks.iter()
        .filter(|a| matches!(a.state, ConsentState::Waiting))
        .map(|a| ConsentRequestDto {
            id: a.id.clone(),
            browser: a.browser.clone(),
            name: a.name.clone(),
            url: a.url.clone(),
            action: a.action.clone(),
            kind: a.warning.kind.to_string(),
            page_site: a.warning.page_site.clone(),
            looks_like: a.warning.looks_like.clone(),
            message: a.warning.message(),
        })
        .collect()
}

/// Your answer. Going ahead takes the identity check every time (no session), and gives the
/// extension a consent for that one action, valid for a minute.
#[tauri::command]
pub async fn browser_consent_answer(window: WebviewWindow, id: String, approve: bool) -> Res<()> {
    let (name, site, browser_name, action) = {
        let mut asks = CONSENT_ASKS.lock().unwrap();
        let Some(a) = asks.iter_mut().find(|a| a.id == id && matches!(a.state, ConsentState::Waiting)) else {
            return Err("That request ended. Try again from your browser.".into());
        };
        if !approve {
            a.state = ConsentState::Denied;
            let _who = keylo_core::access::on_behalf_of(a.callers.clone());
            record_flagged(&a.name, &a.warning, &a.browser, "refused");
            return Ok(());
        }
        (a.name.clone(), a.warning.page_site.clone(), a.browser.clone(), a.action.clone())
    };
    let what = match (name.is_empty(), action.as_str()) {
        (true, "new-alias") => "a new email alias".to_string(),
        (true, _) => "a new password".to_string(),
        _ => format!("'{name}'"),
    };
    let result = crate::commands::confirm_always(&window, &format!("Keylo: use {what} on {site} in {browser_name}")).await;
    let mut asks = CONSENT_ASKS.lock().unwrap();
    let Some(a) = asks.iter_mut().find(|a| a.id == id) else { return Err("That request ended. Try again from your browser.".into()) };
    match result {
        Ok(()) => {
            let consent = CONSENTS.lock().unwrap().grant(&a.link, &a.name, &a.url, &a.action, Instant::now());
            a.state = ConsentState::Approved(consent);
            Ok(())
        }
        Err(e) => {
            a.state = ConsentState::Denied;
            let _who = keylo_core::access::on_behalf_of(a.callers.clone());
            record_flagged(&a.name, &a.warning, &a.browser, "refused");
            Err(e)
        }
    }
}

/// "filled on a flagged site (hacker.com, looks like google.com) in Google Chrome", in Activity
/// (and the audit log).
fn record_flagged(name: &str, w: &SiteWarning, browser_name: &str, what: &str) {
    let like = w.looks_like.as_deref().map(|l| format!(", looks like {l}")).unwrap_or_default();
    let action = format!("{what} on a flagged site ({}{like}) in {browser_name}", w.page_site);
    let names: Vec<String> = if name.is_empty() { Vec::new() } else { vec![name.to_string()] };
    let _ = keylo_core::access::audit(&action, &names, None, &format!("you (browser: {browser_name})"));
    if !name.is_empty() {
        let _ = Activity::default().record_use(name, &action);
    }
}

/// Whether the request carries your consent for this action on its flagged page (used up if so).
fn consented(r: &HostRequest, link: &browser::BrowserLink, name: &str, url: &str, action: &str) -> bool {
    r.str("consent").is_some_and(|id| CONSENTS.lock().unwrap().take(id, &link.id, name, url, action, Instant::now()))
}

fn needs_consent(w: &SiteWarning) -> Value {
    if !w.consentable() {
        return json!({ "ok": false, "flagged": true, "error": w.message() });
    }
    json!({ "ok": false, "flagged": true, "needsConsent": true, "error": format!("{} Keylo won't go ahead unless you approve it in Keylo.", w.message()) })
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

fn unlinked() -> Value {
    json!({ "ok": false, "unlinked": true, "error": "This browser isn't linked to Keylo. Link it again from the Keylo button." })
}

/// Answers one request from Safari's Keylo extension: a line of the extension's own JSON, from the
/// app extension inside Keylo.app (which Safari hands it to). `client` is the process that sent it.
/// Safari starts no `keylo`, so the few requests `keylo` answers itself are answered here.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn answer_safari(json: &str, client: u32) -> String {
    // What this request leads to is logged as Safari's app extension (and what started it), by its
    // process id.
    let _who = keylo_core::access::on_behalf_of_process(client);
    #[cfg(target_os = "macos")]
    let (ours, autofill) = {
        use keylo_platform::desktop_link::safari;
        (safari::client_is_extension(client), safari::client_is_autofill(client))
    };
    #[cfg(not(target_os = "macos"))]
    let (ours, autofill) = { let _ = client; (false, false) };
    let reply = if autofill {
        match serde_json::from_str::<Value>(json) {
            Ok(request) => autofill::answer(&request),
            Err(_) => no("Keylo didn't understand that request."),
        }
    } else if !ours {
        no("Keylo answers Safari only through its own app extension.")
    } else {
        match serde_json::from_str::<Value>(json) {
            Ok(Value::Object(mut fields)) => {
                fields.remove("id");
                match fields.get("type").and_then(Value::as_str).unwrap_or("") {
                    "hello" => json!({ "version": keylo_core::version::VERSION }),
                    "generate" => browser::generate_for(&fields),
                    // Keylo is open: it's answering.
                    "open" => json!({ "ok": true }),
                    _ => handle_request(HostRequest { origin: browser::SAFARI_ORIGIN.into(), browser: "Safari".into(), request: Value::Object(fields) }),
                }
            }
            _ => no("Keylo didn't understand that request."),
        }
    };
    serde_json::to_string(&reply).unwrap_or_else(|_| "{\"ok\":false}".into())
}

/// `from_keylo`: the request came from the `keylo` installed beside this app.
fn handle(json: &str, from_keylo: bool) -> Value {
    if !from_keylo {
        return no("Keylo answers browser requests only from its own keylo command.");
    }
    match HostRequest::parse(json) {
        Ok(r) => handle_request(r),
        Err(e) => no(&e),
    }
}

/// Answers one request, and says which extension protocol this app speaks (see
/// `browser::PROTOCOL`), on every answer, so the extension can tell when one of the two is too old.
fn handle_request(r: HostRequest) -> Value {
    let mut reply = answer_request(r);
    stamp_protocol(&mut reply);
    reply
}

fn stamp_protocol(reply: &mut Value) {
    if let Some(fields) = reply.as_object_mut() {
        fields.insert("protocol".into(), json!(browser::PROTOCOL));
        fields.insert("minProtocol".into(), json!(browser::MIN_EXTENSION_PROTOCOL));
    }
}

fn answer_request(r: HostRequest) -> Value {
    match r.kind() {
        "status" | "link" | "link-poll" => {
            let Some(app) = APP.get() else { return no("Keylo is starting. Try again in a moment.") };
            match r.kind() {
                "status" => status(app, &r),
                "link" => link(app, &r),
                _ => link_poll(&r),
            }
        }
        // Everything else needs a linked browser's token, checked before anything else is looked at.
        _ => {
            let Some(link) = linked(&r) else { return unlinked() };
            let Some(app) = APP.get() else { return no("Keylo is starting. Try again in a moment.") };
            match r.kind() {
                "unlock" => unlock(app, &link),
                "logins" => logins(app, &r),
                "fill" => fill(app, &r, &link),
                "search" => search(app, &r),
                "copy" => copy(app, &r, &link),
                "draft" => draft(app, &r, &link),
                "alias" => alias(app, &r, &link),
                "consent" => consent(app, &r, &link),
                "save-check" => save_check(app, &r),
                "save-login" => save_login(app, &r, &link),
                "passkeys" => passkeys(app, &r),
                "passkey-create" => passkey_create(app, &r, &link),
                "passkey-get" => passkey_get(app, &r, &link),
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
    let token = r.str("token").filter(|t| !t.is_empty())?;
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
    crate::commands::bring_forward(app)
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
fn candidates() -> keylo_core::Result<Vec<LoginEntry>> {
    browser::fillable_logins(&SecretStore::default(), &SecretTypeCatalog::default().all()?)
}

/// The first of a login's addresses that fits the page. `consented`: the page may be one you
/// approve in Keylo's window (http on your own network).
fn fitting(urls: &[String], page: &str, consented: bool) -> Option<String> {
    urls.iter()
        .flat_map(|u| keylo_core::types::addresses(u))
        .find(|a| if consented { sites::login_fits_consented_page(a, page) } else { sites::login_fits_page(a, page) })
        .map(str::to_string)
}

/// The first of a login's addresses on a site that shares its login with the page's
/// (keylo_core::related: a microsoft.com login on login.live.com). https only.
fn related_fitting(urls: &[String], page: &str) -> Option<String> {
    urls.iter().flat_map(|u| keylo_core::types::addresses(u)).find(|a| sites::login_fits_related_page(a, page)).map(str::to_string)
}

/// The form addresses the extension found for the fill (the form's action, the button's
/// formaction), resolved against the page.
fn form_actions(r: &HostRequest) -> Vec<String> {
    r.request
        .get("formActions")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).take(4).map(str::to_string).collect())
        .unwrap_or_default()
}

/// Why the page (or the form it sends to) may not be what it seems, judged against your own sites.
fn warning_for(url: &str, actions: &[String], found: &[LoginEntry]) -> Option<SiteWarning> {
    let saved = browser::saved_sites(found);
    sites::page_warning(url, &saved).or_else(|| actions.iter().find_map(|a| sites::form_warning(url, a, &saved)))
}

fn warning_json(w: &SiteWarning) -> Value {
    json!({ "kind": w.kind, "pageSite": w.page_site, "looksLike": w.looks_like, "message": w.message(), "consentable": w.consentable() })
}

/// Whether a login may be used on a flagged page once you consent: it fits the page, or it is a
/// login for the site the page looks like. Returns the site to show.
fn fits_flagged(e: &LoginEntry, url: &str, w: &SiteWarning) -> Option<String> {
    fitting(&e.urls, url, true).map(|a| sites::parse(&a).map(|a| a.host).unwrap_or(a)).or_else(|| {
        let like = w.looks_like.as_deref()?;
        e.sites().into_iter().find(|s| s == like)
    })
}

fn logins(app: &AppHandle, r: &HostRequest) -> Value {
    let Some(url) = r.str("url") else { return no("Which page?") };
    if !is_unlocked(app) {
        return json!({ "ok": false, "locked": true, "error": "Keylo is locked.", "verifier": platform::current().verifier_name() });
    }
    let found = match candidates() {
        Ok(c) => c,
        Err(e) => return no(&e.to_string()),
    };
    let warning = warning_for(url, &[], &found);
    if !sites::fillable_page(url) && warning.is_none() {
        return json!({ "ok": true, "fillable": false, "insecure": url.starts_with("http:"), "logins": [] });
    }
    let mut rows: Vec<(Value, String)> = found
        .iter()
        .filter_map(|e| {
            let mut related = false;
            let site = match &warning {
                Some(w) => fits_flagged(e, url, w)?,
                None => {
                    let a = match fitting(&e.urls, url, false) {
                        Some(a) => a,
                        None => {
                            // A login for a site that shares its sign-in with this one.
                            related = true;
                            related_fitting(&e.urls, url)?
                        }
                    };
                    sites::parse(&a).map(|a| a.host).unwrap_or(a)
                }
            };
            let mut row = e.row(Some(&site));
            if warning.is_some() {
                row["blocked"] = json!(true);
            }
            if related {
                row["related"] = json!(true);
            }
            Some((row, e.info.name.clone()))
        })
        .collect();
    // Logins saved for this site first, then ones for a site that shares its login; by name.
    rows.sort_by_key(|(v, _)| (v["related"].as_bool().unwrap_or(false), v["title"].as_str().unwrap_or("").to_lowercase()));
    // The one you used last comes first.
    let usage = Activity::default().usage();
    let last = rows
        .iter()
        .enumerate()
        .filter_map(|(i, (_, n))| usage.get(&n.to_lowercase()).map(|(_, t)| (i, *t)))
        .max_by_key(|(_, t)| *t)
        .map(|(i, _)| i);
    if let Some(i) = last {
        let mut row = rows.remove(i);
        row.0["last"] = json!(true);
        rows.insert(0, row);
    }
    json!({
        "ok": true,
        "fillable": true,
        "logins": rows.into_iter().map(|(v, _)| v).collect::<Vec<_>>(),
        "warning": warning.as_ref().map(warning_json),
        "verifier": platform::current().verifier_name(),
        "frame": frame_json(url, r.str("top")),
        // The connected email alias service, if any: the extension then offers a new alias.
        "alias": crate::email_alias::connected_service(),
    })
}

/// The page a sign-in form sits in, when it's in a frame: the main page's address (`top`), if it's
/// another page than the frame's own.
fn top_of<'a>(url: &str, top: Option<&'a str>) -> Option<&'a str> {
    top.filter(|t| !t.is_empty() && *t != url)
}

/// For a form in a frame: the frame's site, the main page's, whether they differ, and whether you
/// said Keylo may fill this pair without asking. Null for a form in the main page.
fn frame_json(url: &str, top: Option<&str>) -> Value {
    let Some(top) = top_of(url, top) else { return Value::Null };
    let cross = sites::cross_site_frame(url, top);
    json!({
        "site": sites::site_of_url(url),
        "topSite": sites::site_of_url(top),
        "crossSite": cross,
        "trusted": cross && KeyloConfig::load().is_ok_and(|c| browser::frame_trusted(&c, url, top)),
    })
}

/// A login's username or password, from its stored fields.
fn login_value(e: &LoginEntry, fields: &std::collections::BTreeMap<String, String>, kind: FieldKind) -> Option<String> {
    if kind == FieldKind::Username {
        if let Some(u) = e.info.username.clone().filter(|u| !u.is_empty()) {
            return Some(u);
        }
    }
    let t = SecretTypeCatalog::default().find(e.info.type_id.as_deref()).ok().flatten()?;
    t.fields.iter().filter(|f| f.kind == kind).find_map(|f| fields.get(&f.id).filter(|v| !v.is_empty()).cloned())
}

fn fill(app: &AppHandle, r: &HostRequest, link: &browser::BrowserLink) -> Value {
    let (Some(name), Some(url)) = (r.str("name"), r.str("url")) else { return no("Which login, for which page?") };
    let found = match candidates() {
        Ok(c) => c,
        Err(e) => return no(&e.to_string()),
    };
    let warning = warning_for(url, &form_actions(r), &found);
    if warning.is_none() && !sites::fillable_page(url) {
        return no("Keylo never fills passwords on insecure (http) pages.");
    }
    let Some(entry) = found.iter().find(|e| e.info.name == name) else {
        return no(&format!("No login named '{name}' can be filled here."));
    };
    let fits = match &warning {
        Some(w) => fits_flagged(entry, url, w).is_some(),
        None => fitting(&entry.urls, url, false).is_some() || related_fitting(&entry.urls, url).is_some(),
    };
    if !fits {
        return no(&format!("'{name}' is for another site, so Keylo won't fill it on this page."));
    }
    if let Some(w) = &warning {
        if !w.consentable() || !consented(r, link, name, url, "fill") {
            return needs_consent(w);
        }
    }
    // A sign-in frame from another site than the page around it: only once you've confirmed it in
    // Keylo's window on the page (`frameOk`), or said not to ask for this pair of sites again.
    let cross_top = top_of(url, r.str("top")).filter(|t| sites::cross_site_frame(url, t));
    if let Some(top) = cross_top {
        let trusted = KeyloConfig::load().is_ok_and(|c| browser::frame_trusted(&c, url, top));
        if !trusted && !r.flag("frameOk") {
            let (frame, page) = (sites::site_of_url(url).unwrap_or_default(), sites::site_of_url(top).unwrap_or_default());
            return json!({ "ok": false, "frameCheck": true, "error": format!("This sign-in form is from {frame}, inside {page}. Confirm it in Keylo's window first.") });
        }
    }
    if let Err(e) = ensure(app, &format!("Keylo: fill '{name}' in {}", link.browser), true) {
        return e;
    }
    if let Some(top) = cross_top.filter(|_| r.flag("remember")) {
        if let Ok(mut c) = KeyloConfig::load() {
            if browser::trust_frame(&mut c, url, top) {
                let _ = c.save();
            }
        }
    }
    let fields = match crate::commands::read_fields(&entry.info.name, true, None) {
        Ok(f) => f,
        Err(e) => return no(&e),
    };
    let username = login_value(entry, &fields, FieldKind::Username);
    let password = login_value(entry, &fields, FieldKind::Password);
    let code = login_value(entry, &fields, FieldKind::Totp);
    let via = format!("you (browser: {})", link.browser);
    let _ = keylo_core::access::audit("fill", std::slice::from_ref(&entry.info.name), None, &via);
    match &warning {
        Some(w) => record_flagged(&entry.info.name, w, &link.browser, "filled"),
        None => {
            let inside = cross_top.and_then(sites::site_of_url).map(|t| format!(", in a sign-in frame on {t}")).unwrap_or_default();
            let _ = Activity::default().record_use(&entry.info.name, &format!("filled in {}{inside}", link.browser));
        }
    }
    json!({ "ok": true, "username": username, "password": password, "code": code })
}

/// Any login matching the words: names, usernames and sites only. A result is never filled on a
/// page it isn't saved for; the extension can only copy it (`copy`).
fn search(app: &AppHandle, r: &HostRequest) -> Value {
    let query: String = r.str("query").unwrap_or("").chars().take(200).collect();
    if !is_unlocked(app) {
        return json!({ "ok": false, "locked": true, "error": "Keylo is locked." });
    }
    match candidates() {
        Ok(found) => json!({ "ok": true, "logins": browser::search_logins(&found, &query, 20) }),
        Err(e) => no(&e.to_string()),
    }
}

/// Puts text on the clipboard from here, so it clears itself after the usual time (Settings).
fn to_clipboard(text: &str) -> Result<i64, Value> {
    let text = zeroize::Zeroizing::new(text.to_string());
    let token = platform::current().clipboard().set_text(&text).map_err(|e| no(&e.to_string()))?;
    let seconds = KeyloConfig::load().map(|c| c.clipboard_seconds).unwrap_or(30);
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(seconds.max(1) as u64));
        platform::current().clipboard().clear_if_unchanged(token);
    });
    Ok(seconds)
}

/// Copies a login's username or password (from search), or a password Keylo just suggested that
/// isn't saved anywhere yet (`text`).
fn copy(app: &AppHandle, r: &HostRequest, link: &browser::BrowserLink) -> Value {
    if let Some(text) = r.str("text") {
        if text.is_empty() || text.chars().count() > 256 {
            return no("Keylo copies only a suggested password this way.");
        }
        return match to_clipboard(text) {
            Ok(seconds) => json!({ "ok": true, "seconds": seconds }),
            Err(e) => e,
        };
    }
    let (Some(name), Some(field)) = (r.str("name"), r.str("field")) else { return no("Which login, and which part of it?") };
    if field != "username" && field != "password" {
        return no("Keylo copies only a login's username or password here.");
    }
    let url = r.str("url").unwrap_or("");
    let found = match candidates() {
        Ok(c) => c,
        Err(e) => return no(&e.to_string()),
    };
    let Some(entry) = found.iter().find(|e| e.info.name == name) else { return no(&format!("No login named '{name}'.")) };
    if let Some(w) = warning_for(url, &[], &found) {
        if !w.consentable() || !consented(r, link, name, url, "copy") {
            return needs_consent(&w);
        }
        record_flagged(name, &w, &link.browser, &format!("copied its {field}"));
    }
    if field == "password" {
        if let Err(e) = ensure(app, &format!("Keylo: copy '{name}' for {}", link.browser), true) {
            return e;
        }
    } else if !is_unlocked(app) {
        return json!({ "ok": false, "locked": true, "error": "Keylo is locked." });
    }
    let fields = match crate::commands::read_fields(&entry.info.name, true, None) {
        Ok(f) => f,
        Err(e) => return no(&e),
    };
    let kind = if field == "password" { FieldKind::Password } else { FieldKind::Username };
    let Some(value) = login_value(entry, &fields, kind).map(zeroize::Zeroizing::new) else { return no(&format!("'{name}' has no {field}.")) };
    let seconds = match to_clipboard(&value) {
        Ok(s) => s,
        Err(e) => return e,
    };
    if field == "password" {
        let _ = keylo_core::access::audit("get", std::slice::from_ref(&entry.info.name), None, &format!("you (browser: {})", link.browser));
        let _ = Activity::default().record_use(&entry.info.name, &format!("copied in {}", link.browser));
    }
    json!({ "ok": true, "seconds": seconds })
}

/// Saves a password Keylo suggested, the moment the extension fills it, as a draft login for the
/// site: before the page's form is sent, so a failed sign-up doesn't lose it.
fn draft(app: &AppHandle, r: &HostRequest, link: &browser::BrowserLink) -> Value {
    let (Some(url), Some(password)) = (r.str("url"), r.str("password")) else { return no("Which page, and which password?") };
    let found = match candidates() {
        Ok(c) => c,
        Err(e) => return no(&e.to_string()),
    };
    if let Some(w) = warning_for(url, &form_actions(r), &found) {
        if !w.consentable() || !consented(r, link, "", url, "new-password") {
            return needs_consent(&w);
        }
    } else if !sites::fillable_page(url) {
        return no("Keylo never fills passwords on insecure (http) pages.");
    }
    let site = sites::parse(url).map(|a| sites::site_of(&a.host)).unwrap_or_default();
    if let Err(e) = ensure(app, &format!("Keylo: save a new password for {site}"), false) {
        return e;
    }
    let when = chrono::Local::now().format("%B %-d, %Y").to_string();
    match browser::save_draft(&SecretStore::default(), url, password, r.str("username"), &link.browser, &when) {
        Ok((info, created)) => {
            let via = format!("you (browser: {})", link.browser);
            let _ = keylo_core::access::audit(if created { "draft saved" } else { "draft updated" }, std::slice::from_ref(&info.name), None, &via);
            let _ = Activity::default().record_use(&info.name, &format!("saved as a draft in {}", link.browser));
            json!({ "ok": true, "name": info.name, "created": created })
        }
        Err(e) => no(&e.to_string()),
    }
}

/// Makes a new email alias for the page's site with the connected alias service (Settings →
/// Browser), for the extension to fill in the sign-up form's email field. The request carries the
/// service's API key, so it's made here and the extension gets only the address. Like saving a
/// suggested password: never on an insecure page, on a flagged page only with your consent, and
/// after the identity check (or within the session), since it uses a secret's value.
fn alias(app: &AppHandle, r: &HostRequest, link: &browser::BrowserLink) -> Value {
    let Some(url) = r.str("url") else { return no("Which page?") };
    let found = match candidates() {
        Ok(c) => c,
        Err(e) => return no(&e.to_string()),
    };
    if let Some(w) = warning_for(url, &form_actions(r), &found) {
        if !w.consentable() || !consented(r, link, "", url, "new-alias") {
            return needs_consent(&w);
        }
    } else if !sites::fillable_page(url) {
        return no("Keylo never fills a form on an insecure (http) page.");
    }
    let Some(site) = sites::parse(url).map(|a| sites::site_of(&a.host)).filter(|s| keylo_core::email_alias::valid_domain(s)) else {
        return no("Keylo makes an email alias only for a website.");
    };
    let Some(service) = crate::email_alias::connected_service() else {
        return no("No email alias service is connected. Connect one in Keylo: Settings, then Browser.");
    };
    if let Err(e) = ensure(app, &format!("Keylo: make a new {service} email alias for {site} in {}", link.browser), true) {
        return e;
    }
    let via = format!("you (browser: {})", link.browser);
    match crate::email_alias::make(&site, &via, &format!(" in {}", link.browser)) {
        Ok((email, service)) => json!({ "ok": true, "email": email, "service": service }),
        Err(e) => no(&e.to_string()),
    }
}

/// On a flagged page: asks you in Keylo's own window (never in the page), and with your identity
/// check returns a one-use consent for exactly this login, page and action. Waits for your answer.
fn consent(app: &AppHandle, r: &HostRequest, link: &browser::BrowserLink) -> Value {
    let (Some(url), Some(action)) = (r.str("url"), r.str("action")) else { return no("Which page, and what for?") };
    let name = r.str("name").unwrap_or("");
    if !matches!(action, "fill" | "copy" | "new-password" | "new-alias") {
        return no("Keylo can't ask about that.");
    }
    let found = match candidates() {
        Ok(c) => c,
        Err(e) => return no(&e.to_string()),
    };
    let Some(w) = warning_for(url, &form_actions(r), &found) else { return json!({ "ok": true, "needed": false }) };
    if !w.consentable() {
        return no(&w.message());
    }
    let any_login = matches!(action, "new-password" | "new-alias");
    if !any_login {
        let Some(entry) = found.iter().find(|e| e.info.name == name) else { return no(&format!("No login named '{name}'.")) };
        if action == "fill" && fits_flagged(entry, url, &w).is_none() {
            return no(&format!("'{name}' is for another site, so Keylo won't fill it on this page."));
        }
    }
    let (id, _) = keylo_core::desktop_run::new_token();
    {
        let mut asks = CONSENT_ASKS.lock().unwrap();
        asks.retain(|a| a.made.elapsed() < CONSENT_WAIT);
        if asks.iter().filter(|a| matches!(a.state, ConsentState::Waiting)).count() >= MAX_WAITING {
            return no("Keylo is already asking you about another page. Answer it in Keylo first.");
        }
        asks.push(PendingConsent {
            id: id.clone(),
            link: link.id.clone(),
            browser: link.browser.clone(),
            name: if any_login { String::new() } else { name.to_string() },
            url: url.to_string(),
            action: action.to_string(),
            warning: w,
            made: Instant::now(),
            state: ConsentState::Waiting,
            callers: keylo_core::access::caller_processes(),
        });
    }
    show_window(app);
    let _ = app.emit("keylo://browser-consent", ());
    let started = Instant::now();
    loop {
        std::thread::sleep(Duration::from_millis(250));
        let mut asks = CONSENT_ASKS.lock().unwrap();
        let Some(pos) = asks.iter().position(|a| a.id == id) else { return no("Keylo didn't get an answer. Try again.") };
        match &asks[pos].state {
            ConsentState::Waiting if started.elapsed() < CONSENT_WAIT => continue,
            ConsentState::Waiting => {
                asks.remove(pos);
                return no("Keylo didn't get an answer. Try again.");
            }
            ConsentState::Denied => {
                asks.remove(pos);
                return json!({ "ok": false, "refused": true, "error": "You chose not to go ahead in Keylo." });
            }
            ConsentState::Approved(consent) => {
                let consent = consent.clone();
                asks.remove(pos);
                return json!({ "ok": true, "needed": true, "consent": consent });
            }
        }
    }
}

/// The Mac's own password AutoFill (packaging/macos/autofill): an app extension inside Keylo.app that
/// macOS shows when you're in a sign-in field in Safari or another app. macOS tells it which site or
/// app's website the field is for (a "service identifier"), never the page itself, so:
/// - it lists only the logins saved for that site, as the browser extension does; a site Keylo flags
///   as a lookalike gets none (fill there from the browser extension, which can ask you first);
/// - filling one asks for the identity check, as every fill does, and is recorded in Activity;
/// - it answers nothing until Keylo is unlocked, and "unlock" asks you in Keylo's window.
///
/// Requests come only from the app extension inside this app's bundle (`answer_safari` checks).
mod autofill {
    use super::*;

    /// The pages macOS named: a URL as it is, a bare domain as its https page.
    fn pages(request: &Value) -> Vec<String> {
        let services = request.get("services").and_then(Value::as_array).map(Vec::as_slice).unwrap_or(&[]);
        services
            .iter()
            .take(20)
            .filter_map(|s| {
                let id = s.get("id")?.as_str()?.trim();
                if id.is_empty() || id.len() > 2048 {
                    return None;
                }
                Some(if s.get("kind").and_then(Value::as_str) == Some("url") || id.contains("://") { id.to_string() } else { format!("https://{id}/") })
            })
            .filter(|p| sites::fillable_page(p))
            .collect()
    }

    /// Where `e` fits: the first of `pages` it's saved for (or shares its sign-in with), and its site.
    fn fits(e: &LoginEntry, pages: &[String]) -> Option<(String, bool)> {
        pages.iter().find_map(|p| {
            fitting(&e.urls, p, false)
                .map(|a| (a, false))
                .or_else(|| related_fitting(&e.urls, p).map(|a| (a, true)))
        })
    }

    /// A login that fits, the site it fits, and whether that's a site sharing its sign-in.
    type Fit = (LoginEntry, String, bool);

    /// The logins for these pages, with none on a page Keylo flags (a lookalike).
    fn found(pages: &[String]) -> Result<(Vec<Fit>, bool), Value> {
        let all = candidates().map_err(|e| no(&e.to_string()))?;
        if pages.iter().any(|p| warning_for(p, &[], &all).is_some()) {
            return Ok((Vec::new(), true));
        }
        let mut out: Vec<Fit> = all
            .into_iter()
            .filter_map(|e| {
                let (address, related) = fits(&e, pages)?;
                let site = sites::parse(&address).map(|a| a.host).unwrap_or(address);
                Some((e, site, related))
            })
            .collect();
        out.sort_by_key(|(e, _, related)| (*related, e.info.name.rsplit('/').next().unwrap_or("").to_lowercase()));
        Ok((out, false))
    }

    pub fn answer(request: &Value) -> Value {
        let Some(app) = APP.get() else { return no("Keylo is starting. Try again in a moment.") };
        let kind = request.get("type").and_then(Value::as_str).unwrap_or("");
        match kind {
            "hello" => json!({ "ok": true, "version": keylo_core::version::VERSION }),
            "open" => json!({ "ok": true }),
            "autofill-unlock" => {
                if !is_unlocked(app) {
                    if let Err(e) = ensure(app, "Unlock Keylo for AutoFill", false) {
                        return e;
                    }
                }
                json!({ "ok": true, "unlocked": true })
            }
            "autofill-logins" | "autofill-fill" => {
                if !is_unlocked(app) {
                    return json!({ "ok": false, "locked": true, "error": "Keylo is locked.", "verifier": platform::current().verifier_name() });
                }
                let pages = pages(request);
                if pages.is_empty() {
                    return json!({ "ok": true, "logins": [], "noSite": true });
                }
                let (found, flagged) = match found(&pages) {
                    Ok(f) => f,
                    Err(e) => return e,
                };
                if kind == "autofill-logins" {
                    let rows: Vec<Value> = found.iter().map(|(e, site, related)| {
                        let mut row = e.row(Some(site));
                        if *related {
                            row["related"] = json!(true);
                        }
                        row
                    }).collect();
                    return json!({ "ok": true, "logins": rows, "flagged": flagged, "site": sites::site_of_url(&pages[0]) });
                }
                fill(app, request, &found)
            }
            other => no(&format!("Keylo doesn't know the request '{other}'.")),
        }
    }

    fn fill(app: &AppHandle, request: &Value, found: &[Fit]) -> Value {
        let Some(name) = request.get("name").and_then(Value::as_str) else { return no("Which login?") };
        // Only a login saved for the site macOS named: the extension can't pick another.
        let Some((entry, site, _)) = found.iter().find(|(e, _, _)| e.info.name == name) else {
            return no(&format!("'{name}' isn't saved for this site, so Keylo won't fill it here."));
        };
        if let Err(e) = super::ensure(app, &format!("Keylo: fill '{name}' with AutoFill"), true) {
            return e;
        }
        let fields = match crate::commands::read_fields(&entry.info.name, true, None) {
            Ok(f) => f,
            Err(e) => return no(&e),
        };
        let username = login_value(entry, &fields, FieldKind::Username).unwrap_or_default();
        let Some(password) = login_value(entry, &fields, FieldKind::Password) else {
            return no(&format!("'{name}' has no password to fill."));
        };
        let _ = keylo_core::access::audit("fill", std::slice::from_ref(&entry.info.name), None, "you (macOS AutoFill)");
        let _ = Activity::default().record_use(&entry.info.name, &format!("filled by macOS AutoFill on {site}"));
        json!({ "ok": true, "username": username, "password": password })
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn a_domain_is_its_https_page_and_http_is_dropped() {
            let r = json!({ "services": [
                { "kind": "domain", "id": "github.com" },
                { "kind": "url", "id": "https://accounts.example.com/login" },
                { "kind": "url", "id": "http://insecure.example.com/" },
                { "kind": "domain", "id": "" }
            ] });
            assert_eq!(pages(&r), vec!["https://github.com/".to_string(), "https://accounts.example.com/login".to_string()]);
            assert!(pages(&json!({})).is_empty());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_answer_says_which_protocol_the_app_speaks() {
        let mut answer = no("Keylo is starting. Try again in a moment.");
        stamp_protocol(&mut answer);
        assert_eq!(answer["protocol"], json!(browser::PROTOCOL));
        assert_eq!(answer["minProtocol"], json!(browser::MIN_EXTENSION_PROTOCOL));
        assert!(browser::MIN_EXTENSION_PROTOCOL <= browser::PROTOCOL);
    }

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
        assert_eq!(fitting(&urls, "https://gist.github.com/", false).as_deref(), Some("https://github.com/login"));
        assert_eq!(fitting(&urls, "https://github.com.evil.io/", false), None);
        let router = vec!["http://192.168.1.1".to_string()];
        assert_eq!(fitting(&router, "http://192.168.1.1/login", false), None, "http on your network: only with consent");
        assert!(fitting(&router, "http://192.168.1.1/login", true).is_some());
        assert_eq!(fitting(&["http://example.com".to_string()], "http://example.com/", true), None, "never on the internet over http");
        assert!(fitting(&["http://localhost:3000".to_string()], "http://localhost:3000/login", false).is_some(), "this computer, as before");
    }

    fn request(kind: &str, fields: Value) -> String {
        let mut request = json!({ "type": kind });
        request.as_object_mut().unwrap().extend(fields.as_object().unwrap().clone());
        let line = HostRequest { origin: format!("chrome-extension://{}/", browser::CHROME_EXTENSION_ID), browser: "Google Chrome".into(), request }.line();
        line.strip_prefix(browser::HOST_PREFIX).unwrap().to_string()
    }

    #[test]
    fn the_new_requests_need_a_linked_browser() {
        for kind in ["search", "copy", "draft", "alias", "consent", "logins", "fill", "unlock"] {
            for token in [json!({}), json!({ "token": "kyb_madeup" }), json!({ "token": "" })] {
                let mut fields = json!({ "url": "https://example.com/", "query": "x", "name": "x", "password": "p", "text": "p", "action": "fill" });
                fields.as_object_mut().unwrap().extend(token.as_object().unwrap().clone());
                let reply = handle(&request(kind, fields), true);
                assert_eq!(reply["ok"], false, "{kind}");
                assert_eq!(reply["unlinked"], true, "{kind}: {reply}");
            }
        }
        // Only from Keylo's own extension, through Keylo's own keylo.
        let theirs = HostRequest {
            origin: "chrome-extension://abcdefghijklmnopabcdefghijklmnop/".into(),
            browser: "x".into(),
            request: json!({ "type": "search", "query": "a" }),
        }
        .line();
        assert!(handle(theirs.strip_prefix(browser::HOST_PREFIX).unwrap(), true)["error"].as_str().unwrap().contains("isn't Keylo's"));
        assert_eq!(handle(&request("draft", json!({})), false)["ok"], false);
    }

    #[test]
    fn flagged_pages_need_a_consent_that_works_once() {
        let link = browser::BrowserLink { id: "l1".into(), browser: "Google Chrome".into(), created: String::new(), hash: String::new() };
        let other = browser::BrowserLink { id: "l2".into(), ..link.clone() };
        let page = "https://x35343$.google@hacker.com/";
        let req = |consent: Option<&str>| HostRequest {
            origin: String::new(),
            browser: String::new(),
            request: json!({ "type": "fill", "name": "Mail/google", "url": page, "consent": consent }),
        };
        assert!(!consented(&req(None), &link, "Mail/google", page, "fill"), "no consent: refused");
        let grant = || CONSENTS.lock().unwrap().grant("l1", "Mail/google", page, "fill", Instant::now());
        let id = grant();
        assert!(!consented(&req(Some(&id)), &link, "Mail/google", "https://hacker.com/", "fill"), "another page");
        let id = grant();
        assert!(!consented(&req(Some(&id)), &link, "Mail/other", page, "fill"), "another login");
        let id = grant();
        assert!(!consented(&req(Some(&id)), &other, "Mail/google", page, "fill"), "another browser");
        let id = grant();
        assert!(consented(&req(Some(&id)), &link, "Mail/google", page, "fill"));
        assert!(!consented(&req(Some(&id)), &link, "Mail/google", page, "fill"), "used up");
        // A matching login on a hidden address is flagged too, so it needs consent as well.
        let w = sites::page_warning("https://google.com@accounts.google.com/", &["google.com".to_string()]).unwrap();
        assert_eq!(needs_consent(&w)["needsConsent"], true);
        // http on your own network: consent; plain http to the internet: none offered.
        assert_eq!(needs_consent(&sites::page_warning("http://192.168.1.1/", &[]).unwrap())["needsConsent"], true);
        assert!(sites::page_warning("http://example.com/", &[]).is_none() && !sites::fillable_page("http://example.com/"));
        let w = sites::form_warning("https://shop.example/", "http://shop.example/login", &[]).unwrap();
        assert_eq!(needs_consent(&w)["needsConsent"], Value::Null);
        assert_eq!(needs_consent(&w)["flagged"], true);
    }
}

// ---------------------------------------------------------------------------- passkeys

/// The page (the browser's own address for the tab, never the page's word) and the site's request.
fn passkey_request(r: &HostRequest) -> Result<(&str, &str), Value> {
    match (r.str("url"), r.str("options")) {
        (Some(url), Some(options)) if options.len() <= 64 * 1024 => Ok((url, options)),
        _ => Err(no("Which page, and what did the site ask for?")),
    }
}

fn locked_reply() -> Value {
    json!({ "ok": false, "locked": true, "error": "Keylo is locked.", "verifier": platform::current().verifier_name() })
}

/// The page's origin, if it may use passkeys for `rp_id`.
fn passkey_origin(rp_id: &str, url: &str) -> Result<String, Value> {
    browser::passkey_origin(rp_id, url).ok_or_else(|| {
        let site = sites::parse(url).map(|a| a.host).unwrap_or_default();
        no(&format!("This page ({site}) can't use a passkey for {rp_id}, so Keylo won't make or use one here."))
    })
}

/// Your identity check for a passkey, every time: a passkey tells the site you were verified.
fn verify_passkey(app: &AppHandle, message: &str) -> Result<(), Value> {
    if !is_unlocked(app) {
        return Err(locked_reply());
    }
    let Some(window) = show_window(app) else { return Err(no("Keylo's window isn't open.")) };
    tauri::async_runtime::block_on(crate::commands::confirm_always(&window, message)).map_err(|e| no(&e))
}

/// What the site asks, for the extension's window: the site, the account, and your passkeys for it
/// (to sign in), or whether Keylo already has one the site listed (to make one).
fn passkeys(app: &AppHandle, r: &HostRequest) -> Value {
    let (url, options) = match passkey_request(r) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let create = r.str("kind") == Some("create");
    let (rp_id, allow, user, display) = if create {
        match keylo_core::passkey::CreateOptions::parse(options) {
            Ok(o) => (o.rp_id, o.exclude, Some(o.user_name), Some(o.display_name)),
            Err(e) => return no(&e.to_string()),
        }
    } else {
        match keylo_core::passkey::GetOptions::parse(options) {
            Ok(o) => (o.rp_id, o.allow, None, None),
            Err(e) => return no(&e.to_string()),
        }
    };
    if let Err(e) = passkey_origin(&rp_id, url) {
        return e;
    }
    if !is_unlocked(app) {
        return locked_reply();
    }
    let list = match SecretStore::default().list() {
        Ok(l) => l,
        Err(e) => return no(&e.to_string()),
    };
    // Making one: the site's "don't make another" list. Signing in: the passkeys it will take.
    let rows = if create && allow.is_empty() { Vec::new() } else { browser::passkeys_for(&list, &rp_id, &allow) };
    json!({
        "ok": true,
        "rpId": rp_id,
        "userName": user,
        "displayName": display,
        "passkeys": if create { Vec::new() } else { rows.clone() },
        "existing": if create { rows.first().map(|r| r.name.clone()) } else { None },
        "verifier": platform::current().verifier_name(),
    })
}

/// Makes a passkey for the site and saves it in Passkeys/, after your identity check. Returns the
/// site's reply (WebAuthn JSON), with client data for the page's real origin.
fn passkey_create(app: &AppHandle, r: &HostRequest, link: &browser::BrowserLink) -> Value {
    use keylo_core::passkey::{self as pk, ClientData, CreateOptions, Passkey};
    let (url, options) = match passkey_request(r) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let o = match CreateOptions::parse(options) {
        Ok(o) => o,
        Err(e) => return no(&e.to_string()),
    };
    let origin = match passkey_origin(&o.rp_id, url) {
        Ok(x) => x,
        Err(e) => return e,
    };
    if !is_unlocked(app) {
        return locked_reply();
    }
    if !o.exclude.is_empty() {
        match SecretStore::default().list() {
            Ok(list) => {
                if let Some(e) = browser::passkeys_for(&list, &o.rp_id, &o.exclude).first() {
                    return json!({ "ok": false, "exists": true, "error": format!("Keylo already has a passkey for this account on {} ({}).", o.rp_id, e.name) });
                }
            }
            Err(e) => return no(&e.to_string()),
        }
    }
    let who = if o.user_name.is_empty() { String::new() } else { format!(" ({})", o.user_name) };
    if let Err(e) = verify_passkey(app, &format!("Keylo: save a passkey for {}{who} in {}", o.rp_id, link.browser)) {
        return e;
    }
    let made = Passkey::generate(&o.rp_id, &o.user_handle, &o.user_name, &o.display_name)
        .and_then(|p| pk::registration_response(&p, &o, &ClientData::Origin(origin)).map(|reply| (p, reply)));
    let (p, reply) = match made {
        Ok(x) => x,
        Err(e) => return no(&e.to_string()),
    };
    let when = chrono::Local::now().format("%B %-d, %Y").to_string();
    match browser::save_passkey(&SecretStore::default(), &p, &link.browser, &when) {
        Ok(info) => {
            let via = format!("you (browser: {})", link.browser);
            let _ = keylo_core::access::audit("passkey made", std::slice::from_ref(&info.name), None, &via);
            let _ = Activity::default().record_use(&info.name, &format!("made in {}", link.browser));
            json!({ "ok": true, "name": info.name, "credential": reply })
        }
        Err(e) => no(&e.to_string()),
    }
}

/// Signs in with the passkey `name`, after your identity check.
fn passkey_get(app: &AppHandle, r: &HostRequest, link: &browser::BrowserLink) -> Value {
    use keylo_core::passkey::{self as pk, ClientData, GetOptions, Passkey};
    let (url, options) = match passkey_request(r) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let Some(name) = r.str("name") else { return no("Which passkey?") };
    let o = match GetOptions::parse(options) {
        Ok(o) => o,
        Err(e) => return no(&e.to_string()),
    };
    let origin = match passkey_origin(&o.rp_id, url) {
        Ok(x) => x,
        Err(e) => return e,
    };
    if !is_unlocked(app) {
        return locked_reply();
    }
    // Only a passkey this site would take: its own, and one it named if it named any.
    let fits = SecretStore::default().list().map(|l| browser::passkeys_for(&l, &o.rp_id, &o.allow).iter().any(|p| p.name == name)).unwrap_or(false);
    if !fits {
        return no(&format!("'{name}' isn't a passkey this site will take."));
    }
    if let Err(e) = verify_passkey(app, &format!("Keylo: sign in to {} with a passkey in {}", o.rp_id, link.browser)) {
        return e;
    }
    let fields = match crate::commands::read_fields(name, false, None) {
        Ok(f) => f,
        Err(e) => return no(&e),
    };
    let reply = Passkey::from_fields(&fields).and_then(|p| pk::assertion_response(&p, &o, &ClientData::Origin(origin)));
    match reply {
        Ok(reply) => {
            let via = format!("you (browser: {})", link.browser);
            let _ = keylo_core::access::audit("passkey used", &[name.to_string()], None, &via);
            let _ = Activity::default().record_use(name, &format!("signed in with it in {}", link.browser));
            json!({ "ok": true, "credential": reply })
        }
        Err(e) => no(&e.to_string()),
    }
}

// ---------------------------------------------------------------------------- saving after sign-in

/// The username and password a page just sent (from the extension, after you signed in).
fn sent_login(r: &HostRequest) -> Result<(&str, &str, &str), Value> {
    match (r.str("url"), r.str("password")) {
        (Some(url), Some(password)) if !password.is_empty() && password.chars().count() <= 512 => Ok((url, r.str("username").unwrap_or(""), password)),
        _ => Err(no("Which page, and which password?")),
    }
}

/// What to offer for a login sent from `url`, and the page's site. Nothing on a flagged page or an
/// insecure one. Reads the site's saved passwords here, to compare; none leaves the app.
fn offer_for(url: &str, username: &str, password: &str) -> Result<(browser::SaveOffer, String), Value> {
    let site = sites::parse(url).map(|a| sites::site_of(&a.host)).unwrap_or_default();
    let found = candidates().map_err(|e| no(&e.to_string()))?;
    let local_http = sites::insecure_local_page(url);
    if site.is_empty() || warning_for(url, &[], &found).is_some() || !(sites::fillable_page(url) || local_http) {
        return Ok((browser::SaveOffer::Nothing, site));
    }
    let known: Vec<browser::KnownLogin> = found
        .iter()
        .filter(|e| fitting(&e.urls, url, local_http).is_some())
        .filter_map(|e| {
            let fields = crate::commands::read_fields(&e.info.name, false, None).ok()?;
            Some(browser::KnownLogin {
                name: e.info.name.clone(),
                username: login_value(e, &fields, FieldKind::Username),
                password: login_value(e, &fields, FieldKind::Password),
            })
        })
        .collect();
    let store = SecretStore::default();
    let taken = |n: &str| store.find(n).ok().flatten().is_some();
    Ok((browser::save_offer(&known, &site, username, password, &taken), site))
}

/// Should the extension offer to save what you just signed in with? Locked: it offers, and Keylo
/// decides once you unlock.
fn save_check(app: &AppHandle, r: &HostRequest) -> Value {
    let (url, username, password) = match sent_login(r) {
        Ok(x) => x,
        Err(e) => return e,
    };
    if !is_unlocked(app) {
        let site = sites::parse(url).map(|a| sites::site_of(&a.host)).unwrap_or_default();
        return json!({ "ok": true, "offer": "unknown", "locked": true, "site": site });
    }
    match offer_for(url, username, password) {
        Ok((offer, site)) => {
            let mut v = serde_json::to_value(&offer).unwrap_or_else(|_| json!({ "offer": "nothing" }));
            v["ok"] = json!(true);
            v["site"] = json!(site);
            v
        }
        Err(e) => e,
    }
}

/// Saves what you signed in with, as [`save_check`] offered (worked out again here, not taken from
/// the extension).
fn save_login(app: &AppHandle, r: &HostRequest, link: &browser::BrowserLink) -> Value {
    let (url, username, password) = match sent_login(r) {
        Ok(x) => x,
        Err(e) => return e,
    };
    if !is_unlocked(app) {
        if let Err(e) = ensure(app, &format!("Unlock Keylo for {}", link.browser), false) {
            return e;
        }
    }
    let (offer, site) = match offer_for(url, username, password) {
        Ok(x) => x,
        Err(e) => return e,
    };
    if offer == browser::SaveOffer::Nothing {
        return json!({ "ok": true, "saved": false });
    }
    if let Err(e) = ensure(app, &format!("Keylo: save your login for {site}"), false) {
        return e;
    }
    let when = chrono::Local::now().format("%B %-d, %Y").to_string();
    match browser::save_login(&SecretStore::default(), &offer, url, username, password, &link.browser, &when) {
        Ok(info) => {
            let via = format!("you (browser: {})", link.browser);
            let what = match offer {
                browser::SaveOffer::Update { .. } => "password updated",
                browser::SaveOffer::Confirm { .. } => "draft kept",
                _ => "login saved",
            };
            let _ = keylo_core::access::audit(what, std::slice::from_ref(&info.name), None, &via);
            let _ = Activity::default().record_use(&info.name, &format!("{what} from {}", link.browser));
            json!({ "ok": true, "saved": true, "name": info.name })
        }
        Err(e) => no(&e.to_string()),
    }
}
