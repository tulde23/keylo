//! The browser extension's link to Keylo.
//!
//! The path a fill takes: the page → the Keylo extension → `keylo` (the "native messaging host" the
//! browser starts, only for the extension ids listed in the host's manifest) → the Keylo app, over
//! its local channel (`keylo_platform::desktop_link`), which checks that the program on the other end
//! is the `keylo` installed beside it. Safari has no native messaging hosts: its extension talks to
//! an app extension inside Keylo.app (KeyloSafari.appex), which relays to the Keylo app over a socket
//! of its own (`keylo_platform::desktop_link::safari`, which checks it's the extension in its bundle). The extension never holds the vault: the Keylo app decides
//! what goes out, shows its own prompts, and records each fill.
//!
//! This module has:
//! - registration: the host's manifest for each browser. Windows: a registry key per browser
//!   (HKCU\Software\…\NativeMessagingHosts\{name}) pointing at the manifest file, which Keylo
//!   keeps in its data folder. macOS and Linux: the manifest file itself, in a folder per browser.
//! - links: a browser profile is linked once (the extension shows a code, you approve it in Keylo),
//!   and then sends a token with every request. Only the token's hash is kept, in the signed
//!   config (`config.json`), so a program that writes Keylo's files can't link itself.
//! - the requests the host forwards to the Keylo app ([`HostRequest`]).
//!
//! Which logins fit a page is [`crate::sites::login_fits_page`].

use std::path::{Path, PathBuf};

use base64::Engine;
use rand::Rng;
use serde::{Deserialize, Serialize};

use crate::config::KeyloConfig;
use crate::{access, bail, paths, Error, Result};

/// The native messaging host's name, as the extension calls it.
pub const HOST_NAME: &str = "dev.keylo.browser";

/// The version of the messages between the browser extension and the Keylo app. The app and the
/// extension update separately (the stores review each extension version, which can take days), so
/// each says which version it speaks and the oldest it still understands. Raise `PROTOCOL` when the
/// app starts sending or expecting something an older extension can't handle, and
/// `MIN_EXTENSION_PROTOCOL` when the app stops understanding an older extension. The extension keeps
/// the same pair in browser/extension/keylo.js and asks you to update whichever side is behind.
pub const PROTOCOL: u32 = 1;
/// The oldest extension protocol this app still answers correctly.
pub const MIN_EXTENSION_PROTOCOL: u32 = 1;
/// The extension's id when loaded unpacked (from the release's browser-chrome.zip) in Chrome, Edge,
/// Brave and the other Chromium browsers: fixed by the public key in its manifest.
pub const CHROME_EXTENSION_ID: &str = "dhkipcgiinpgfnokinhdppcnnpcajein";
/// The extension's id in the Chrome Web Store (Chrome, Brave, Opera, Vivaldi install from there).
/// The store assigns it on the first upload. Paste it here, e.g. `Some("abcdefghijklmnopabcdefghijklmnop")`.
/// If that upload included the private key (browser/store/README.md), it's [`CHROME_EXTENSION_ID`].
pub const CHROME_WEB_STORE_ID: Option<&str> = Some("fnfmechocffgfcokphippppedfeajcfa");
/// The extension's id in Microsoft Edge Add-ons, which assigns its own on the first upload. Paste it
/// here the same way.
pub const EDGE_ADDONS_ID: Option<&str> = Some("knkphfnnkjpmhlhbhnbdafmlhhfjgdjd");

/// Every id Keylo's extension has in Chromium browsers: the one place that lists them. The host's
/// manifests allow these (`allowed_origins`), and the Keylo app takes requests only from them.
pub fn chromium_extension_ids() -> Vec<&'static str> {
    let mut ids = vec![CHROME_EXTENSION_ID];
    for id in [CHROME_WEB_STORE_ID, EDGE_ADDONS_ID].into_iter().flatten() {
        if valid_extension_id(id) && !ids.contains(&id) {
            ids.push(id);
        }
    }
    ids
}

/// A Chromium extension id: 32 letters a to p.
fn valid_extension_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| (b'a'..=b'p').contains(&b))
}

/// The origins Chromium browsers give Keylo's extension: "chrome-extension://ID/".
pub fn chromium_origins() -> Vec<String> {
    chromium_extension_ids().into_iter().map(|id| format!("chrome-extension://{id}/")).collect()
}
/// The extension's id in Firefox.
pub const FIREFOX_EXTENSION_ID: &str = "browser@keylo.dev";
/// The origin the Keylo app gives requests from Safari's Keylo extension. Safari's own origin for an
/// extension is random per install; the app knows a request is from Keylo's because it came from the
/// app extension inside its own bundle. `keylo` never takes this from its arguments (see
/// [`origin_from_args`]).
pub const SAFARI_ORIGIN: &str = "safari:io.github.tulde23.keylo.safari";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Browser {
    Chrome,
    Edge,
    Brave,
    Chromium,
    Firefox,
}

impl Browser {
    pub const ALL: [Browser; 5] = [Browser::Chrome, Browser::Edge, Browser::Brave, Browser::Chromium, Browser::Firefox];

    pub fn id(self) -> &'static str {
        match self {
            Browser::Chrome => "chrome",
            Browser::Edge => "edge",
            Browser::Brave => "brave",
            Browser::Chromium => "chromium",
            Browser::Firefox => "firefox",
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Browser::Chrome => "Google Chrome",
            Browser::Edge => "Microsoft Edge",
            Browser::Brave => "Brave",
            Browser::Chromium => "Chromium",
            Browser::Firefox => "Firefox",
        }
    }

    pub fn parse(id: &str) -> Option<Browser> {
        Browser::ALL.into_iter().find(|b| b.id().eq_ignore_ascii_case(id.trim()))
    }

    fn is_firefox(self) -> bool {
        self == Browser::Firefox
    }

    /// HKCU\{this}\{HOST_NAME} on Windows.
    #[cfg_attr(not(windows), allow(dead_code))]
    fn registry_key(self) -> &'static str {
        match self {
            Browser::Chrome => r"Software\Google\Chrome\NativeMessagingHosts",
            Browser::Edge => r"Software\Microsoft\Edge\NativeMessagingHosts",
            Browser::Brave => r"Software\BraveSoftware\Brave-Browser\NativeMessagingHosts",
            Browser::Chromium => r"Software\Chromium\NativeMessagingHosts",
            Browser::Firefox => r"Software\Mozilla\NativeMessagingHosts",
        }
    }

    /// Where the manifest file goes: on macOS and Linux the folder the browser reads; on Windows,
    /// Keylo's data folder (the registry points there).
    fn manifest_path(self) -> Option<PathBuf> {
        let file = format!("{HOST_NAME}.json");
        if cfg!(windows) {
            let kind = if self.is_firefox() { "firefox" } else { "chromium" };
            return Some(paths::data_dir().join("browser").join(kind).join(file));
        }
        let home = dirs::home_dir()?;
        let dir = if cfg!(target_os = "macos") {
            let support = home.join("Library/Application Support");
            match self {
                Browser::Chrome => support.join("Google/Chrome/NativeMessagingHosts"),
                Browser::Edge => support.join("Microsoft Edge/NativeMessagingHosts"),
                Browser::Brave => support.join("BraveSoftware/Brave-Browser/NativeMessagingHosts"),
                Browser::Chromium => support.join("Chromium/NativeMessagingHosts"),
                Browser::Firefox => support.join("Mozilla/NativeMessagingHosts"),
            }
        } else {
            let config = home.join(".config");
            match self {
                Browser::Chrome => config.join("google-chrome/NativeMessagingHosts"),
                Browser::Edge => config.join("microsoft-edge/NativeMessagingHosts"),
                Browser::Brave => config.join("BraveSoftware/Brave-Browser/NativeMessagingHosts"),
                Browser::Chromium => config.join("chromium/NativeMessagingHosts"),
                Browser::Firefox => home.join(".mozilla/native-messaging-hosts"),
            }
        };
        Some(dir.join(file))
    }

    /// Whether the browser seems to be installed (its program or profile folder exists).
    fn detected(self) -> bool {
        self.candidates().iter().any(|p| p.exists())
    }

    /// The browser's program (Windows) or app bundle (macOS), for its icon. None on Linux, where
    /// the profile folder is all Keylo looks for.
    pub fn program(self) -> Option<PathBuf> {
        if !cfg!(any(windows, target_os = "macos")) {
            return None;
        }
        self.candidates().into_iter().find(|p| p.exists())
    }

    fn candidates(self) -> Vec<PathBuf> {
        if cfg!(windows) {
            let env = |v: &str| std::env::var(v).ok().map(PathBuf::from);
            let roots: Vec<PathBuf> = ["ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"].iter().filter_map(|v| env(v)).collect();
            let rel = match self {
                Browser::Chrome => r"Google\Chrome\Application\chrome.exe",
                Browser::Edge => r"Microsoft\Edge\Application\msedge.exe",
                Browser::Brave => r"BraveSoftware\Brave-Browser\Application\brave.exe",
                Browser::Chromium => r"Chromium\Application\chrome.exe",
                Browser::Firefox => r"Mozilla Firefox\firefox.exe",
            };
            roots.into_iter().map(|r| r.join(rel)).collect()
        } else if cfg!(target_os = "macos") {
            let app = match self {
                Browser::Chrome => "Google Chrome.app",
                Browser::Edge => "Microsoft Edge.app",
                Browser::Brave => "Brave Browser.app",
                Browser::Chromium => "Chromium.app",
                Browser::Firefox => "Firefox.app",
            };
            let mut c = vec![PathBuf::from("/Applications").join(app)];
            if let Some(h) = dirs::home_dir() {
                c.push(h.join("Applications").join(app));
            }
            c
        } else {
            // The profile folder's parent exists once the browser has run.
            self.manifest_path().and_then(|p| p.parent().and_then(|d| d.parent()).map(Path::to_path_buf)).into_iter().collect()
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BrowserStatus {
    pub id: String,
    pub name: String,
    /// The browser seems to be installed.
    pub detected: bool,
    /// Keylo is registered as its native messaging host, pointing at this `keylo`.
    pub connected: bool,
    /// Registered, but for a `keylo` somewhere else (an older install).
    pub elsewhere: Option<String>,
}

/// Every browser Keylo knows, and whether it can talk to the extension.
pub fn status(keylo: &Path) -> Vec<BrowserStatus> {
    Browser::ALL
        .into_iter()
        .map(|b| {
            let registered = registered(b);
            let ours = registered.as_ref().is_some_and(|(p, _)| same_path(p, keylo));
            let connected = ours && registered.as_ref().is_some_and(|(_, current)| *current);
            BrowserStatus {
                id: b.id().into(),
                name: b.name().into(),
                detected: b.detected(),
                connected,
                elsewhere: registered.filter(|_| !ours).map(|(p, _)| p.display().to_string()),
            }
        })
        .collect()
}

/// Lets `browser` start `keylo` (this program's path) for the Keylo extension.
pub fn connect(browser: Browser, keylo: &Path) -> Result<()> {
    if !keylo.is_file() {
        bail!("{} wasn't found; the browser needs the keylo command installed next to Keylo.", keylo.display());
    }
    let manifest = browser.manifest_path().ok_or_else(|| Error::msg("Your home folder wasn't found."))?;
    let doc = host_manifest(browser, keylo);
    if let Some(dir) = manifest.parent() {
        std::fs::create_dir_all(dir)?;
    }
    std::fs::write(&manifest, serde_json::to_string_pretty(&doc).unwrap())?;
    #[cfg(windows)]
    reg(&["add", &format!(r"HKCU\{}\{HOST_NAME}", browser.registry_key()), "/ve", "/t", "REG_SZ", "/d", &manifest.display().to_string(), "/f"])?;
    set_turned_off(browser, false);
    Ok(())
}

/// The host's manifest for `browser`: which `keylo` to start, and for which extensions.
fn host_manifest(browser: Browser, keylo: &Path) -> serde_json::Value {
    let mut doc = serde_json::json!({
        "name": HOST_NAME,
        "description": "Keylo: fills your saved logins through the Keylo app",
        "path": keylo.display().to_string(),
        "type": "stdio",
    });
    let (key, allowed) = allowed_for(browser);
    doc.as_object_mut().unwrap().insert(key.into(), allowed);
    doc
}

/// The manifest's list of the extensions that may start the host: Firefox's add-on id, or the
/// Chromium browsers' extension origins.
fn allowed_for(browser: Browser) -> (&'static str, serde_json::Value) {
    if browser.is_firefox() {
        ("allowed_extensions", serde_json::json!([FIREFOX_EXTENSION_ID]))
    } else {
        ("allowed_origins", serde_json::json!(chromium_origins()))
    }
}

/// Browsers you turned off (Settings → Browser, `keylo browser disconnect`): the app doesn't set
/// them up again when it starts. In `state.json`: it grants nothing.
const OFF_STATE: &str = "browserHostOff";

fn turned_off() -> Vec<String> {
    crate::policy::state_in(&paths::data_dir()).get(OFF_STATE).and_then(|v| serde_json::from_value(v.clone()).ok()).unwrap_or_default()
}

fn set_turned_off(browser: Browser, off: bool) {
    let mut list = turned_off();
    list.retain(|id| id != browser.id());
    if off {
        list.push(browser.id().to_string());
    }
    let _ = crate::policy::set_state_in(&paths::data_dir(), OFF_STATE, serde_json::to_value(list).unwrap());
}

/// Stops `browser` from starting Keylo (and the app from setting it up again).
pub fn disconnect(browser: Browser) -> Result<()> {
    set_turned_off(browser, true);
    #[cfg(windows)]
    {
        let key = format!(r"HKCU\{}\{HOST_NAME}", browser.registry_key());
        if reg(&["query", &key, "/ve"]).is_ok() {
            reg(&["delete", &key, "/f"])?;
        }
        // The manifest file is shared by the Chromium browsers: keep it while another uses it.
        let still_used = Browser::ALL.into_iter().any(|b| b != browser && b.is_firefox() == browser.is_firefox() && registered_path(b).is_some());
        if !still_used {
            if let Some(m) = browser.manifest_path() {
                let _ = std::fs::remove_file(m);
            }
        }
    }
    #[cfg(not(windows))]
    if let Some(m) = browser.manifest_path() {
        let _ = std::fs::remove_file(m);
    }
    Ok(())
}

/// The `keylo` a browser would start, if Keylo is registered with it.
fn registered_path(browser: Browser) -> Option<PathBuf> {
    registered(browser).map(|(path, _)| path)
}

/// The `keylo` a browser would start, and whether its manifest lists every current extension id (an
/// older one, from before a store id was added, doesn't: the app writes it again).
fn registered(browser: Browser) -> Option<(PathBuf, bool)> {
    #[cfg(windows)]
    let manifest = {
        let out = reg(&["query", &format!(r"HKCU\{}\{HOST_NAME}", browser.registry_key()), "/ve"]).ok()?;
        // "    (Default)    REG_SZ    C:\...\io.github.tulde23.keylo.json"
        let line = out.lines().find(|l| l.contains("REG_SZ"))?;
        PathBuf::from(line.split("REG_SZ").nth(1)?.trim())
    };
    #[cfg(not(windows))]
    let manifest = browser.manifest_path()?;
    let doc: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(manifest).ok()?).ok()?;
    let path = doc.get("path").and_then(|p| p.as_str()).map(PathBuf::from)?;
    let (key, allowed) = allowed_for(browser);
    Some((path, doc.get(key) == Some(&allowed)))
}

fn same_path(a: &Path, b: &Path) -> bool {
    let canon = |p: &Path| std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    let (a, b) = (canon(a), canon(b));
    if cfg!(windows) {
        a.to_string_lossy().eq_ignore_ascii_case(&b.to_string_lossy())
    } else {
        a == b
    }
}

#[cfg(windows)]
fn reg(args: &[&str]) -> Result<String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let out = std::process::Command::new("reg").args(args).creation_flags(CREATE_NO_WINDOW).output()?;
    if !out.status.success() {
        bail!("reg {} failed: {}", args[0], String::from_utf8_lossy(&out.stderr).trim());
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Points the installed browsers at this `keylo`, except any you turned off (the Keylo app does this
/// when it starts, so the extension works as soon as it's added). Returns the ones it set up.
pub fn register_installed(keylo: &Path) -> Vec<Browser> {
    if !keylo.is_file() {
        return vec![];
    }
    let off = turned_off();
    status(keylo)
        .into_iter()
        .filter(|s| s.detected && !s.connected && !off.contains(&s.id))
        .filter_map(|s| Browser::parse(&s.id))
        .filter(|b| connect(*b, keylo).is_ok())
        .collect()
}

/// The browser a program is ("chrome.exe", "msedge", "Brave Browser"), from the processes that
/// started the host. Only for names shown to you: anything can be called chrome.exe.
pub fn from_program(name: &str) -> Option<Browser> {
    let n = name.to_ascii_lowercase();
    let n = n.rsplit(['/', '\\']).next().unwrap_or(&n).trim_end_matches(".exe");
    match n {
        "chrome" | "google chrome" | "google-chrome" | "google-chrome-stable" => Some(Browser::Chrome),
        "msedge" | "microsoft edge" | "microsoft-edge" | "microsoft-edge-stable" => Some(Browser::Edge),
        "brave" | "brave browser" | "brave-browser" => Some(Browser::Brave),
        "chromium" | "chromium-browser" => Some(Browser::Chromium),
        "firefox" | "firefox-bin" | "firefox-esr" => Some(Browser::Firefox),
        _ => None,
    }
}

// ---------------------------------------------------------------------------- who is asking

/// Who started the host: the extension's origin, as the browser passed it. Chrome, Edge and Brave
/// pass "chrome-extension://ID/" (and on Windows a --parent-window=N); Firefox passes the
/// manifest's path and the extension's id.
pub fn origin_from_args(argv: &[String]) -> Option<String> {
    if let Some(o) = argv.iter().find(|a| a.starts_with("chrome-extension://")) {
        return Some(o.clone());
    }
    let manifest = argv.first()?;
    let id = argv.get(1)?;
    (manifest.to_ascii_lowercase().ends_with(".json") && id.contains('@') && !id.starts_with('-')).then(|| id.clone())
}

/// Whether `origin` is Keylo's own extension.
pub fn is_keylo_extension(origin: &str) -> bool {
    origin == FIREFOX_EXTENSION_ID || origin == SAFARI_ORIGIN || chromium_origins().iter().any(|o| o == origin)
}

/// A page's password rules, from the field the password is for: its `passwordrules` attribute
/// ("rules"), and its `minlength` and `maxlength` ("minLength", "maxLength"). The stricter wins.
pub fn site_rules(fields: &serde_json::Map<String, serde_json::Value>) -> crate::password::Rules {
    let mut rules = crate::password::parse_rules(fields.get("rules").and_then(serde_json::Value::as_str).unwrap_or(""));
    let num = |k: &str| fields.get(k).and_then(serde_json::Value::as_u64).filter(|n| *n > 0).map(|n| n.min(1024) as usize);
    if let Some(min) = num("minLength") {
        rules.min_length = Some(rules.min_length.map_or(min, |m| m.max(min)));
    }
    if let Some(max) = num("maxLength") {
        rules.max_length = Some(rules.max_length.map_or(max, |m| m.min(max)));
    }
    rules
}

/// A new password for the extension's "generate" request: {length, symbols, rules?, minLength?,
/// maxLength?}. Nothing is read from the vault.
pub fn generate_for(fields: &serde_json::Map<String, serde_json::Value>) -> serde_json::Value {
    let length = fields.get("length").and_then(serde_json::Value::as_u64).unwrap_or(20).clamp(8, 128) as usize;
    let symbols = fields.get("symbols").and_then(serde_json::Value::as_bool).unwrap_or(true);
    let (password, bits) = crate::password::generate_with(length, symbols, &site_rules(fields));
    serde_json::json!({ "password": password, "bits": bits })
}

// ---------------------------------------------------------------------------- links

/// The config setting (in `other`) with the linked browsers.
const LINKS_SETTING: &str = "browserLinks";
/// When each link was last used, in `state.json` (bookkeeping: it grants nothing).
const USED_STATE: &str = "browserLinksUsed";
/// A link token starts with this.
pub const TOKEN_PREFIX: &str = "kyb_";

/// A browser profile linked to Keylo.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BrowserLink {
    pub id: String,
    /// The browser's name as shown ("Google Chrome").
    pub browser: String,
    /// RFC 3339.
    pub created: String,
    /// SHA-256 of the token (hex). The token itself is only in the browser.
    pub hash: String,
}

pub fn links(config: &KeyloConfig) -> Vec<BrowserLink> {
    config.other.get(LINKS_SETTING).and_then(|v| serde_json::from_value(v.clone()).ok()).unwrap_or_default()
}

fn set_links(config: &mut KeyloConfig, links: &[BrowserLink]) {
    if links.is_empty() {
        config.other.remove(LINKS_SETTING);
    } else {
        config.other.insert(LINKS_SETTING.into(), serde_json::to_value(links).unwrap());
    }
}

/// Adds a link for `browser`: returns the token to hand to the extension, once. The caller saves
/// the config (signed, so it needs the approval it just got).
pub fn add_link(config: &mut KeyloConfig, browser: &str) -> (String, BrowserLink) {
    let mut bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut bytes);
    let token = format!("{TOKEN_PREFIX}{}", base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes));
    let mut id = [0u8; 4];
    rand::rng().fill_bytes(&mut id);
    let link = BrowserLink {
        id: hex::encode(id),
        browser: browser.chars().filter(|c| !c.is_control()).take(60).collect(),
        created: chrono::Local::now().fixed_offset().to_rfc3339(),
        hash: access::hash_of(&token),
    };
    let mut all = links(config);
    all.push(link.clone());
    set_links(config, &all);
    (token, link)
}

/// Removes a link; the browser has to be linked again. The caller saves the config.
/// Removes every link for `browser` except `keep` (a browser linked again after its extension was
/// removed and reinstalled: the old token went with the old extension). Returns how many went.
pub fn remove_earlier_links(config: &mut KeyloConfig, browser: &str, keep: &str) -> usize {
    let mut all = links(config);
    let before = all.len();
    all.retain(|l| l.id == keep || l.browser != browser);
    set_links(config, &all);
    before - all.len()
}

pub fn remove_link(config: &mut KeyloConfig, id: &str) -> bool {
    let mut all = links(config);
    let before = all.len();
    all.retain(|l| l.id != id);
    set_links(config, &all);
    all.len() != before
}

// ---------------------------------------------------------------------------- sign-in frames

const FRAME_TRUST_SETTING: &str = "browserFrameTrust";

/// A sign-in frame from another site that you said Keylo may fill without asking: the frame's site
/// inside the page's site ("paymentco.com" inside "shop.com"). Sites, not addresses: the pair holds
/// for every page of the one and every frame of the other.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FrameTrust {
    pub frame: String,
    pub top: String,
    /// RFC 3339.
    pub added: String,
}

pub fn frame_trust(config: &KeyloConfig) -> Vec<FrameTrust> {
    config.other.get(FRAME_TRUST_SETTING).and_then(|v| serde_json::from_value(v.clone()).ok()).unwrap_or_default()
}

fn set_frame_trust(config: &mut KeyloConfig, all: &[FrameTrust]) {
    if all.is_empty() {
        config.other.remove(FRAME_TRUST_SETTING);
    } else {
        config.other.insert(FRAME_TRUST_SETTING.into(), serde_json::to_value(all).unwrap());
    }
}

/// Whether a frame at `frame_url` inside `top_url` may be filled without asking: the same site, or a
/// pair you trusted.
pub fn frame_trusted(config: &KeyloConfig, frame_url: &str, top_url: &str) -> bool {
    if !crate::sites::cross_site_frame(frame_url, top_url) {
        return true;
    }
    let (Some(frame), Some(top)) = (crate::sites::site_of_url(frame_url), crate::sites::site_of_url(top_url)) else { return false };
    frame_trust(config).iter().any(|t| t.frame == frame && t.top == top)
}

/// Trusts the frame's site inside the page's site. False when they're the same site, or already
/// trusted. The caller saves the config (signed).
pub fn trust_frame(config: &mut KeyloConfig, frame_url: &str, top_url: &str) -> bool {
    if frame_trusted(config, frame_url, top_url) {
        return false;
    }
    let (Some(frame), Some(top)) = (crate::sites::site_of_url(frame_url), crate::sites::site_of_url(top_url)) else { return false };
    let mut all = frame_trust(config);
    all.push(FrameTrust { frame, top, added: chrono::Local::now().fixed_offset().to_rfc3339() });
    set_frame_trust(config, &all);
    true
}

/// Asks again for this pair. The caller saves the config.
pub fn untrust_frame(config: &mut KeyloConfig, frame: &str, top: &str) -> bool {
    let mut all = frame_trust(config);
    let before = all.len();
    all.retain(|t| !(t.frame == frame && t.top == top));
    set_frame_trust(config, &all);
    all.len() != before
}

/// The link a token belongs to. None for a wrong, malformed or removed token.
pub fn find_link(config: &KeyloConfig, token: &str) -> Option<BrowserLink> {
    if !token.starts_with(TOKEN_PREFIX) || token.len() > 200 {
        return None;
    }
    let hash = access::hash_of(token);
    links(config).into_iter().find(|l| access::constant_time_eq(l.hash.as_bytes(), hash.as_bytes()))
}

/// Notes that a link was used now.
pub fn touch_link_in(dir: &Path, id: &str) {
    let mut used = last_used_in(dir);
    used.insert(id.to_string(), chrono::Local::now().fixed_offset().to_rfc3339());
    let _ = crate::policy::set_state_in(dir, USED_STATE, serde_json::to_value(used).unwrap());
}

/// When each link was last used (RFC 3339), by id.
pub fn last_used_in(dir: &Path) -> std::collections::BTreeMap<String, String> {
    crate::policy::state_in(dir).get(USED_STATE).and_then(|v| serde_json::from_value(v.clone()).ok()).unwrap_or_default()
}

/// A code the extension shows while linking, and the Keylo app shows beside it: "ABC-123".
pub fn valid_link_code(code: &str) -> bool {
    let b = code.as_bytes();
    b.len() == 7 && b[3] == b'-' && b.iter().enumerate().all(|(i, c)| i == 3 || c.is_ascii_uppercase() || c.is_ascii_digit())
}

// ---------------------------------------------------------------------------- native messaging

/// The longest native message `keylo` accepts from the browser.
pub const MAX_NATIVE_MESSAGE: usize = 1024 * 1024;

/// Reads one native message: its length (4 bytes, native byte order), then that much JSON. None at
/// the end of input or on a truncated or oversized message (over `max`, refused before reading
/// it); a body that isn't JSON reads as `null` (a bad request, answered as such).
pub fn read_native_message(r: &mut impl std::io::Read, max: usize) -> Option<serde_json::Value> {
    let mut len = [0u8; 4];
    r.read_exact(&mut len).ok()?;
    let len = u32::from_ne_bytes(len) as usize;
    if len > max {
        return None;
    }
    let mut body = vec![0u8; len];
    r.read_exact(&mut body).ok()?;
    Some(serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null))
}

/// Writes one native message.
pub fn write_native_message(w: &mut impl std::io::Write, message: &serde_json::Value) -> std::io::Result<()> {
    let out = serde_json::to_vec(message).unwrap();
    w.write_all(&(out.len() as u32).to_ne_bytes())?;
    w.write_all(&out)?;
    w.flush()
}

// ---------------------------------------------------------------------------- host ⇄ Keylo app

/// A browser request, as `keylo` (the host) forwards it to the Keylo app: this prefix, then the
/// [`HostRequest`] as JSON, on one line.
pub const HOST_PREFIX: &str = "browser:";

/// One request from the extension, with what the host knows about who sent it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostRequest {
    /// The extension's origin, as the browser passed it to the host.
    pub origin: String,
    /// The browser's name, from the processes that started the host ("Google Chrome"); shown to you
    /// when linking. Only a label.
    pub browser: String,
    /// The extension's request: {"type": ..., "token": ..., ...}.
    pub request: serde_json::Value,
}

impl HostRequest {
    /// The line the host sends.
    pub fn line(&self) -> String {
        format!("{HOST_PREFIX}{}", serde_json::to_string(self).unwrap())
    }

    /// Reads a forwarded request. Refuses one from any extension but Keylo's.
    pub fn parse(json: &str) -> std::result::Result<HostRequest, String> {
        let r: HostRequest = serde_json::from_str(json).map_err(|_| "Keylo didn't understand that request.".to_string())?;
        if !is_keylo_extension(&r.origin) {
            return Err("That extension isn't Keylo's.".into());
        }
        if !r.request.is_object() {
            return Err("Keylo didn't understand that request.".into());
        }
        Ok(r)
    }

    pub fn kind(&self) -> &str {
        self.request.get("type").and_then(|v| v.as_str()).unwrap_or("")
    }

    pub fn str(&self, name: &str) -> Option<&str> {
        self.request.get(name).and_then(|v| v.as_str())
    }

    /// A yes/no field: true only when it's JSON `true`.
    pub fn flag(&self, name: &str) -> bool {
        self.request.get(name).and_then(|v| v.as_bool()).unwrap_or(false)
    }
}

/// The types the extension fills: a Login, and a Password (a website's password without a
/// username), like the phone's autofill. API keys, databases, cards and the rest never go into a
/// sign-in form.
pub const FILLABLE_TYPES: &[&str] = &["login", "password"];

pub fn fillable_type(type_id: Option<&str>) -> bool {
    type_id.is_some_and(|t| FILLABLE_TYPES.iter().any(|f| f.eq_ignore_ascii_case(t)))
}

// ---------------------------------------------------------------------------- logins

/// A login the extension may offer: a Login or Password (not a link to another vault), its web
/// addresses, and whether it has a one-time code.
pub struct LoginEntry {
    pub info: crate::secrets::SecretInfo,
    pub urls: Vec<String>,
    pub has_code: bool,
}

/// Every login the extension may offer, with `types` the type catalog.
pub fn fillable_logins(store: &crate::store::SecretStore, types: &[crate::types::SecretTypeDefinition]) -> Result<Vec<LoginEntry>> {
    use crate::types::FieldKind;
    Ok(store
        .list()?
        .into_iter()
        .filter(|s| fillable_type(s.type_id.as_deref()) && !crate::links::is_linked(s))
        .filter_map(|s| {
            let t = types.iter().find(|t| s.type_id.as_deref().is_some_and(|id| t.id.eq_ignore_ascii_case(id)))?;
            let urls: Vec<String> = t.fields.iter().filter(|f| f.kind == FieldKind::Url).filter_map(|f| s.fields.get(&f.id).cloned()).collect();
            let has_code = t.fields.iter().any(|f| f.kind == FieldKind::Totp && s.fields.get(&f.id).is_some_and(|v| v == crate::types::TOTP_MARKER));
            Some(LoginEntry { info: s, urls, has_code })
        })
        .collect())
}

impl LoginEntry {
    /// The sites of its addresses ("google.com").
    pub fn sites(&self) -> Vec<String> {
        self.urls.iter().flat_map(|u| crate::types::addresses(u)).filter_map(crate::sites::parse).map(|a| crate::sites::site_of(&a.host)).collect()
    }

    /// What the extension may see of it: its name, title, username, a site and whether it has a
    /// one-time code. Never a value.
    pub fn row(&self, site: Option<&str>) -> serde_json::Value {
        let site = site.map(str::to_string).or_else(|| self.sites().into_iter().next());
        serde_json::json!({
            "name": self.info.name,
            "title": self.info.name.rsplit('/').next().unwrap_or(&self.info.name),
            "username": self.info.username,
            "site": site,
            "hasCode": self.has_code,
        })
    }
}

/// The site names of all your logins, for [`crate::sites::page_warning`].
pub fn saved_sites(entries: &[LoginEntry]) -> Vec<String> {
    let mut sites: Vec<String> = entries.iter().flat_map(|e| e.sites()).collect();
    sites.sort();
    sites.dedup();
    sites
}

/// Logins matching the words of `query` (Keylo's forgiving search, [`crate::search`]: names,
/// websites, usernames, notes and non-secret fields; nicknames and typos too), best first, as
/// [`LoginEntry::row`]s: at most `limit`.
pub fn search_logins(entries: &[LoginEntry], query: &str, limit: usize) -> Vec<serde_json::Value> {
    if query.trim().is_empty() {
        return Vec::new();
    }
    crate::search::rank_by(entries, Some(query), |e| &e.info).into_iter().take(limit).map(|e| e.row(None)).collect()
}

// ---------------------------------------------------------------------------- drafts

/// The folder suggested passwords are saved in until you confirm them.
pub const DRAFTS_FOLDER: &str = "Drafts";

/// Saves a password Keylo suggested and the extension filled on `page_url`, before the page's form
/// is sent: a Login named "Drafts/<site>", its website the page's origin. A second suggestion on
/// the same site updates the same draft (keeping a username it already had). Returns the secret
/// and whether it was new. `when` and `browser` go into its notes.
pub fn save_draft(
    store: &crate::store::SecretStore,
    page_url: &str,
    password: &str,
    username: Option<&str>,
    browser: &str,
    when: &str,
) -> Result<(crate::secrets::SecretInfo, bool)> {
    if !crate::sites::fillable_page(page_url) && !crate::sites::insecure_local_page(page_url) {
        bail!("Keylo saves drafts only for https pages (and http on this computer).");
    }
    if password.is_empty() || password.chars().count() > 512 {
        bail!("That isn't a password Keylo can save.");
    }
    let page = crate::sites::parse(page_url).ok_or_else(|| Error::msg("Which page?"))?;
    let site = crate::sites::site_of(&page.host);
    let origin = match page.port {
        Some(port) => format!("{}://{}:{port}", page.scheme, page.host),
        None => format!("{}://{}", page.scheme, page.host),
    };
    let name = format!("{DRAFTS_FOLDER}/{site}");
    let login = crate::types::built_in().into_iter().find(|t| t.id == "login").ok_or_else(|| Error::msg("No Login type."))?;
    let existing = store.find(&name)?;
    let mut kept_username = None;
    if let Some(info) = &existing {
        if !info.type_id.as_deref().is_some_and(|t| t.eq_ignore_ascii_case("login")) {
            bail!("'{name}' already exists and isn't a login, so Keylo won't replace it.");
        }
        let secret = store.get(&name)?;
        kept_username = crate::types::read_fields(&login, info, &secret.value, false).remove("username");
    }
    let mut fields = std::collections::BTreeMap::new();
    let username = username.map(str::trim).filter(|u| !u.is_empty()).map(str::to_string).or(kept_username);
    if let Some(u) = username {
        fields.insert("username".to_string(), u);
    }
    fields.insert("password".to_string(), password.to_string());
    fields.insert("url".to_string(), origin);
    let notes = format!("Suggested by Keylo in {browser} on {when}; not confirmed yet.");
    let draft = crate::types::typed_draft(&login, &site, &fields, Some(DRAFTS_FOLDER.to_string()), Some(notes), None, None)?;
    let saved = store.save(&draft, existing.as_ref().map(|i| i.name.as_str()))?;
    Ok((saved, existing.is_none()))
}

// ---------------------------------------------------------------------------- saving after sign-in

/// A login Keylo has for the page, with its values, for [`save_offer`].
#[derive(Debug, Clone)]
pub struct KnownLogin {
    pub name: String,
    pub username: Option<String>,
    pub password: Option<String>,
}

/// What to offer after you sign in (or sign up, or change a password) on a page.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "offer", rename_all = "camelCase")]
pub enum SaveOffer {
    /// Keylo already has this password for the site.
    Nothing,
    /// A new login, to be named `name`.
    Save { name: String },
    /// The saved login `name` has this username and another password.
    Update { name: String },
    /// Keylo's draft `name` (a password it suggested) has this password: keep it as the login `to`.
    Confirm { name: String, to: String },
}

/// The name a new login for `site` gets: the site, then "site (username)", then "site 2"…
fn login_name(site: &str, username: &str, taken: &dyn Fn(&str) -> bool) -> String {
    let base = site.replace('/', "-");
    if !taken(&base) {
        return base;
    }
    let with_user = if username.trim().is_empty() { base.clone() } else { format!("{base} ({})", username.trim().replace('/', "-")) };
    if !taken(&with_user) {
        return with_user;
    }
    (2..).map(|i| format!("{with_user} {i}")).find(|n| !taken(n)).unwrap_or(with_user)
}

/// What to offer for `username` and `password`, just sent from a page on `site`, given `known`: the
/// logins Keylo has for that page (its draft too, named "Drafts/<site>"). `taken` says whether a
/// name is in use.
pub fn save_offer(known: &[KnownLogin], site: &str, username: &str, password: &str, taken: &dyn Fn(&str) -> bool) -> SaveOffer {
    if password.is_empty() {
        return SaveOffer::Nothing;
    }
    let user = username.trim();
    let same_user = |k: &KnownLogin| k.username.as_deref().unwrap_or("").trim().eq_ignore_ascii_case(user);
    let is_draft = |k: &KnownLogin| k.name.starts_with(&format!("{DRAFTS_FOLDER}/"));
    let (drafts, saved): (Vec<&KnownLogin>, Vec<&KnownLogin>) = known.iter().partition(|k| is_draft(k));
    // Saved already: this password, for this username or for one with no username.
    if saved.iter().any(|k| k.password.as_deref() == Some(password) && (same_user(k) || k.username.as_deref().unwrap_or("").is_empty() || user.is_empty())) {
        return SaveOffer::Nothing;
    }
    if let Some(d) = drafts.iter().find(|k| k.password.as_deref() == Some(password)) {
        return SaveOffer::Confirm { name: d.name.clone(), to: login_name(site, user, taken) };
    }
    if !user.is_empty() {
        if let Some(k) = saved.iter().find(|k| same_user(k)) {
            return SaveOffer::Update { name: k.name.clone() };
        }
    } else if saved.len() == 1 {
        // No username on the page (a password-only step): the site's one login is the one.
        return SaveOffer::Update { name: saved[0].name.clone() };
    }
    SaveOffer::Save { name: login_name(site, user, taken) }
}

/// Does what `offer` says with the password sent from `page_url`: saves a new login, puts the new
/// password on a saved one (and the username, if it had none), or keeps a draft as a login. Returns
/// the login. `browser` and `when` go in its notes.
pub fn save_login(
    store: &crate::store::SecretStore,
    offer: &SaveOffer,
    page_url: &str,
    username: &str,
    password: &str,
    browser: &str,
    when: &str,
) -> Result<crate::secrets::SecretInfo> {
    if password.is_empty() || password.chars().count() > 512 {
        bail!("That isn't a password Keylo can save.");
    }
    let origin = page_origin(page_url).ok_or_else(|| Error::msg("Which page?"))?;
    let user = username.trim();
    let notes = format!("Saved by Keylo in {browser} on {when}.");
    let catalog = crate::types::built_in();
    let login = catalog.iter().find(|t| t.id == "login").ok_or_else(|| Error::msg("No Login type."))?;
    match offer {
        SaveOffer::Nothing => bail!("Keylo already has this login."),
        SaveOffer::Save { name } => {
            let mut fields = std::collections::BTreeMap::new();
            if !user.is_empty() {
                fields.insert("username".to_string(), user.to_string());
            }
            fields.insert("password".to_string(), password.to_string());
            fields.insert("url".to_string(), origin);
            let draft = crate::types::typed_draft(login, name, &fields, None, Some(notes), None, None)?;
            store.save(&draft, None)
        }
        SaveOffer::Update { name } | SaveOffer::Confirm { name, .. } => {
            let info = store.find(name)?.ok_or_else(|| Error::NotFound(name.clone()))?;
            let t = catalog
                .iter()
                .find(|t| info.type_id.as_deref().is_some_and(|id| t.id.eq_ignore_ascii_case(id)))
                .ok_or_else(|| Error::msg(format!("'{name}' isn't a login Keylo can update.")))?;
            let pw_field = t.fields.iter().find(|f| f.kind == crate::types::FieldKind::Password).ok_or_else(|| Error::msg(format!("'{name}' has no password field.")))?;
            let secret = store.get(name)?;
            let mut fields = crate::types::read_fields(t, &info, &secret.value, false);
            let old_password = fields.insert(pw_field.id.clone(), password.to_string()).filter(|o| !o.is_empty() && o != password);
            if !user.is_empty() && t.field("username").is_some() && fields.get("username").is_none_or(|u| u.trim().is_empty()) {
                fields.insert("username".to_string(), user.to_string());
            }
            let (leaf, category, notes) = match offer {
                SaveOffer::Confirm { to, .. } => (to.clone(), None, Some(notes)),
                _ => {
                    let leaf = info.name.rsplit('/').next().unwrap_or(&info.name).to_string();
                    (leaf, info.category.clone(), info.notes.clone())
                }
            };
            let mut draft = crate::types::typed_draft(t, &leaf, &fields, category, notes, info.icon.clone(), info.color.clone())?;
            // The password it replaces goes into the login's history.
            if let Some(old) = old_password {
                let mut older = vec![crate::history::Entry { field: pw_field.id.clone(), value: old, saved: info.updated_at, from: None }];
                older.extend(crate::history::read(&secret.value));
                if let Some(v) = crate::history::push(&draft.value, older) {
                    draft.value = v;
                }
            }
            store.save(&draft, Some(&info.name))
        }
    }
}

// ---------------------------------------------------------------------------- consents

/// How long a consent given in Keylo's window lasts.
pub const CONSENT_FOR: std::time::Duration = std::time::Duration::from_secs(60);

struct Consent {
    id: String,
    link: String,
    name: String,
    url: String,
    action: String,
    made: std::time::Instant,
}

/// Your one-use consents to act on a flagged page (see [`crate::sites::page_warning`]): each is
/// for one browser link, one login, one page address and one action, and lasts [`CONSENT_FOR`].
#[derive(Default)]
pub struct Consents(Vec<Consent>);

impl Consents {
    /// Records a consent; returns its id, which the extension sends with the action.
    pub fn grant(&mut self, link: &str, name: &str, url: &str, action: &str, now: std::time::Instant) -> String {
        let mut bytes = [0u8; 24];
        rand::rng().fill_bytes(&mut bytes);
        let id = format!("kyc_{}", base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes));
        self.0.retain(|c| now.duration_since(c.made) < CONSENT_FOR);
        self.0.push(Consent { id: id.clone(), link: link.into(), name: name.into(), url: url.into(), action: action.into(), made: now });
        id
    }

    /// Uses up a consent: true once, for exactly what it was given for, before it expires.
    pub fn take(&mut self, id: &str, link: &str, name: &str, url: &str, action: &str, now: std::time::Instant) -> bool {
        self.0.retain(|c| now.duration_since(c.made) < CONSENT_FOR);
        let Some(pos) = self.0.iter().position(|c| c.id == id) else { return false };
        let c = self.0.remove(pos);
        c.link == link && c.name == name && c.url == url && c.action == action
    }
}

// ---------------------------------------------------------------------------- passkeys in the browser

/// The folder browser passkeys are saved in, as on the phone.
pub const PASSKEYS_FOLDER: &str = "Passkeys";

/// A page's origin as a browser writes it in a passkey's client data: "https://example.com",
/// "http://localhost:8765".
pub fn page_origin(page_url: &str) -> Option<String> {
    let a = crate::sites::parse(page_url)?;
    Some(match a.port {
        Some(port) => format!("{}://{}:{port}", a.scheme, a.host),
        None => format!("{}://{}", a.scheme, a.host),
    })
}

/// The page's origin, when the page may use passkeys for `rp_id` (WebAuthn's rule): an https page
/// on that domain or under it, where `rp_id` is a real site and not a public suffix ("com",
/// "github.io") or an IP address; or a page on this computer (http://localhost) for "localhost".
/// The page itself never says what it is: `page_url` is the browser's own address for the tab.
pub fn passkey_origin(rp_id: &str, page_url: &str) -> Option<String> {
    let a = crate::sites::parse(page_url)?;
    let origin = page_origin(page_url)?;
    let rp = rp_id.trim().to_ascii_lowercase();
    if rp.is_empty() || rp.trim_start_matches('[').trim_end_matches(']').parse::<std::net::IpAddr>().is_ok() {
        return None;
    }
    if a.scheme == "http" {
        let local = a.host == "localhost" || a.host.ends_with(".localhost");
        return (local && rp == "localhost").then_some(origin);
    }
    if a.scheme != "https" || !crate::passkey::origin_fits(&rp, &origin) {
        return None;
    }
    let site = crate::sites::site_of(&a.host);
    (rp == site || rp.ends_with(&format!(".{site}"))).then_some(origin)
}

/// A passkey as the browser's chooser shows it: no key, just whose it is.
#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct PasskeyRow {
    /// The secret's name ("Passkeys/github.com").
    pub name: String,
    pub user_name: String,
    pub display_name: String,
    /// base64url, as the site knows it.
    pub credential_id: String,
}

/// The passkeys in `list` for `rp_id`, only those in `allow` when the site named any.
pub fn passkeys_for(list: &[crate::secrets::SecretInfo], rp_id: &str, allow: &[Vec<u8>]) -> Vec<PasskeyRow> {
    use base64::Engine as _;
    let allow: Vec<String> = allow.iter().map(|id| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(id)).collect();
    let mut rows: Vec<PasskeyRow> = list
        .iter()
        .filter(|s| s.type_id.as_deref().is_some_and(|t| t.eq_ignore_ascii_case(crate::passkey::TYPE_ID)))
        .filter_map(|s| {
            let field = |k: &str| s.fields.get(k).map(|v| v.trim().to_string()).unwrap_or_default();
            let id = field("credential_id").trim_end_matches('=').to_string();
            if !field("rp_id").eq_ignore_ascii_case(rp_id) || id.is_empty() || !(allow.is_empty() || allow.contains(&id)) {
                return None;
            }
            Some(PasskeyRow {
                name: s.name.clone(),
                user_name: s.username.clone().filter(|u| !u.is_empty()).unwrap_or_else(|| field("username")),
                display_name: field("display_name"),
                credential_id: id,
            })
        })
        .collect();
    rows.sort_by_key(|r| (r.user_name.to_lowercase(), r.name.to_lowercase()));
    rows
}

/// Saves a new passkey in [`PASSKEYS_FOLDER`], named after its site ("github.com", then
/// "github.com 2"…). `browser` and `when` go in its notes.
pub fn save_passkey(store: &crate::store::SecretStore, p: &crate::passkey::Passkey, browser: &str, when: &str) -> Result<crate::secrets::SecretInfo> {
    let t = crate::types::built_in().into_iter().find(|t| t.id == crate::passkey::TYPE_ID).ok_or_else(|| Error::msg("No Passkey type."))?;
    let taken: std::collections::HashSet<String> = store.list()?.into_iter().map(|s| s.name.to_lowercase()).collect();
    let base = p.rp_id.replace('/', "-");
    let mut leaf = base.clone();
    let mut i = 2;
    while taken.contains(&format!("{PASSKEYS_FOLDER}/{leaf}").to_lowercase()) {
        leaf = format!("{base} {i}");
        i += 1;
    }
    let notes = format!("Made by Keylo in {browser} on {when}.");
    let draft = crate::types::typed_draft(&t, &leaf, &p.to_fields(), Some(PASSKEYS_FOLDER.to_string()), Some(notes), None, None)?;
    store.save(&draft, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn browsers_parse_and_have_manifest_places() {
        for b in Browser::ALL {
            assert_eq!(Browser::parse(b.id()), Some(b));
            assert!(b.manifest_path().unwrap().ends_with(format!("{HOST_NAME}.json")));
        }
        assert_eq!(Browser::parse("nope"), None);
    }

    #[test]
    fn only_keylos_extension_is_let_in() {
        assert!(is_keylo_extension(&format!("chrome-extension://{CHROME_EXTENSION_ID}/")));
        assert!(is_keylo_extension(FIREFOX_EXTENSION_ID));
        assert!(!is_keylo_extension("chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/"));
        assert!(!is_keylo_extension(&format!("chrome-extension://{CHROME_EXTENSION_ID}")));
        assert!(!is_keylo_extension("evil@example.com"));
        let line = |origin: &str| format!(r#"{{"origin":"{origin}","browser":"Google Chrome","request":{{"type":"status"}}}}"#);
        assert!(HostRequest::parse(&line(&format!("chrome-extension://{CHROME_EXTENSION_ID}/"))).is_ok());
        assert!(HostRequest::parse(&line("chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/")).is_err());
        assert!(HostRequest::parse("{}").is_err());
        assert!(HostRequest::parse(r#"{"origin":"browser@keylo.dev","browser":"x","request":"status"}"#).is_err());
    }

    #[test]
    fn the_extension_id_list_holds_only_real_ids() {
        let ids = chromium_extension_ids();
        assert_eq!(ids[0], CHROME_EXTENSION_ID);
        // Every id is a real Chromium id (a pasted store id with a typo would never match), once.
        for id in &ids {
            assert!(valid_extension_id(id), "{id}");
            assert!(is_keylo_extension(&format!("chrome-extension://{id}/")));
        }
        let mut unique = ids.clone();
        unique.dedup();
        assert_eq!(unique.len(), ids.len());
        for id in [CHROME_WEB_STORE_ID, EDGE_ADDONS_ID].into_iter().flatten() {
            assert!(valid_extension_id(id), "the store id {id:?} isn't 32 letters a to p");
        }
        assert!(!valid_extension_id(""));
        assert!(!valid_extension_id("PASTE_THE_ID_HERE_PASTE_THE_ID_H"));
        assert!(!valid_extension_id("qhkipcgiinpgfnokinhdppcnnpcajein"));
        assert_eq!(chromium_origins().len(), ids.len());
    }

    #[test]
    fn host_manifests_list_every_extension_id() {
        let keylo = Path::new("/opt/keylo/keylo");
        let doc = host_manifest(Browser::Chrome, keylo);
        assert_eq!(doc["name"], HOST_NAME);
        assert_eq!(doc["allowed_origins"], serde_json::json!(chromium_origins()));
        assert!(doc.get("allowed_extensions").is_none());
        let doc = host_manifest(Browser::Firefox, keylo);
        assert_eq!(doc["allowed_extensions"], serde_json::json!([FIREFOX_EXTENSION_ID]));
        assert!(doc.get("allowed_origins").is_none());
    }

    #[test]
    fn safaris_origin_is_keylos_but_never_comes_from_arguments() {
        assert!(is_keylo_extension(SAFARI_ORIGIN));
        let argv = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(origin_from_args(&argv(&[SAFARI_ORIGIN])), None);
        assert_eq!(origin_from_args(&argv(&["/tmp/x.json", SAFARI_ORIGIN])), None);
    }

    #[test]
    fn the_host_finds_its_caller_in_its_arguments() {
        let args = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let chrome = format!("chrome-extension://{CHROME_EXTENSION_ID}/");
        assert_eq!(origin_from_args(&args(&[&chrome, "--parent-window=1234"])), Some(chrome.clone()));
        assert_eq!(origin_from_args(&args(&["C:/x/dev.keylo.browser.json", "browser@keylo.dev"])).as_deref(), Some("browser@keylo.dev"));
        assert_eq!(origin_from_args(&args(&["get", "github"])), None);
        assert_eq!(origin_from_args(&args(&[])), None);
        assert_eq!(from_program("C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe"), Some(Browser::Chrome));
        assert_eq!(from_program("msedge.exe"), Some(Browser::Edge));
        assert_eq!(from_program("cmd.exe"), None);
    }

    #[test]
    fn a_link_token_works_until_the_link_is_removed() {
        let mut config = KeyloConfig::default();
        let (token, link) = add_link(&mut config, "Google Chrome");
        let (other, _) = add_link(&mut config, "Microsoft Edge");
        assert!(token.starts_with(TOKEN_PREFIX));
        assert_eq!(find_link(&config, &token).map(|l| l.id), Some(link.id.clone()));
        assert!(!config.other[LINKS_SETTING].to_string().contains(&token), "only the hash is kept");
        // Wrong tokens: made up, almost right, the hash itself, empty.
        assert_eq!(find_link(&config, "kyb_madeup"), None);
        assert_eq!(find_link(&config, &format!("{token}x")), None);
        assert_eq!(find_link(&config, &link.hash), None);
        assert_eq!(find_link(&config, ""), None);
        // Removed: refused; the other browser still works.
        assert!(remove_link(&mut config, &link.id));
        assert_eq!(find_link(&config, &token), None);
        assert!(find_link(&config, &other).is_some());
        assert!(!remove_link(&mut config, &link.id));
    }

    #[test]
    fn a_frame_from_another_site_is_trusted_only_for_the_pair_you_chose() {
        let mut config = KeyloConfig::default();
        let (frame, top) = ("https://accounts.paymentco.com/sign-in", "https://www.shop.com/checkout");
        // The page's own site: always fine, and nothing to trust.
        assert!(frame_trusted(&config, "https://login.shop.com/", top));
        assert!(!trust_frame(&mut config, "https://login.shop.com/", top));
        // Another site: asked until you trust the pair, by site (any page, any subdomain).
        assert!(!frame_trusted(&config, frame, top));
        assert!(trust_frame(&mut config, frame, top));
        assert!(!trust_frame(&mut config, frame, top), "once");
        assert!(frame_trusted(&config, "https://pay.paymentco.com/x", "https://shop.com/cart"));
        assert_eq!(frame_trust(&config)[0].frame, "paymentco.com");
        assert_eq!(frame_trust(&config)[0].top, "shop.com");
        // The same frame inside another page, or another frame inside this page: asked.
        assert!(!frame_trusted(&config, frame, "https://lookalike-shop.com/"));
        assert!(!frame_trusted(&config, "https://evil.example/", top));
        // Removed: asked again.
        assert!(untrust_frame(&mut config, "paymentco.com", "shop.com"));
        assert!(!frame_trusted(&config, frame, top));
        assert!(!config.other.contains_key(FRAME_TRUST_SETTING));
    }

    #[test]
    fn linking_again_can_replace_the_same_browsers_earlier_links() {
        let mut config = KeyloConfig::default();
        let (old1, _) = add_link(&mut config, "Microsoft Edge");
        let (old2, _) = add_link(&mut config, "Microsoft Edge");
        let (chrome, _) = add_link(&mut config, "Google Chrome");
        let (new, link) = add_link(&mut config, "Microsoft Edge");
        assert_eq!(remove_earlier_links(&mut config, "Microsoft Edge", &link.id), 2);
        assert!(find_link(&config, &new).is_some(), "the new link stays");
        assert!(find_link(&config, &old1).is_none() && find_link(&config, &old2).is_none());
        assert!(find_link(&config, &chrome).is_some(), "other browsers are untouched");
        assert_eq!(remove_earlier_links(&mut config, "Microsoft Edge", &link.id), 0);
    }

    #[test]
    fn link_codes() {
        assert!(valid_link_code("ABC-123"));
        assert!(!valid_link_code("abc-123") && !valid_link_code("ABC123") && !valid_link_code("ABC-1234") && !valid_link_code("<b>-123"));
    }

    #[test]
    fn a_consent_works_once_for_exactly_what_it_was_given_for() {
        let now = std::time::Instant::now();
        let mut c = Consents::default();
        let page = "https://x.google@hacker.com/";
        let id = c.grant("link1", "Mail/google", page, "fill", now);
        assert!(!c.take("kyc_madeup", "link1", "Mail/google", page, "fill", now));
        assert!(c.take(&id, "link1", "Mail/google", page, "fill", now));
        assert!(!c.take(&id, "link1", "Mail/google", page, "fill", now), "used up");
        // Another login, page, action or browser: refused (and used up).
        for (link, name, url, action) in [
            ("link1", "Other", page, "fill"),
            ("link1", "Mail/google", "https://hacker.com/", "fill"),
            ("link1", "Mail/google", page, "copy"),
            ("link2", "Mail/google", page, "fill"),
        ] {
            let id = c.grant("link1", "Mail/google", page, "fill", now);
            assert!(!c.take(&id, link, name, url, action, now));
            assert!(!c.take(&id, "link1", "Mail/google", page, "fill", now));
        }
        // Expired.
        let id = c.grant("link1", "Mail/google", page, "fill", now);
        assert!(!c.take(&id, "link1", "Mail/google", page, "fill", now + CONSENT_FOR + std::time::Duration::from_secs(1)));
    }

    #[test]
    fn a_draft_is_saved_once_per_site_and_updated_after() {
        let dir = crate::testing::setup();
        let store = crate::store::SecretStore::new(Some(&dir), Some(&crate::testing::prefix()));
        let login = crate::types::built_in().into_iter().find(|t| t.id == "login").unwrap();
        let fields = |name: &str| {
            let info = store.find(name).unwrap().unwrap();
            let secret = store.get(name).unwrap();
            crate::types::read_fields(&login, &info, &secret.value, false)
        };
        let (first, new) = save_draft(&store, "https://signup.example.com/join?x=1", "pw-one", Some("me@example.com"), "Google Chrome", "2026-12-09").unwrap();
        assert!(new);
        assert_eq!(first.name, "Drafts/example.com");
        assert_eq!(first.type_id.as_deref(), Some("login"));
        assert!(first.notes.as_deref().unwrap().contains("Suggested by Keylo in Google Chrome on 2026-12-09"));
        let f = fields(&first.name);
        assert_eq!((f["password"].as_str(), f["url"].as_str(), f["username"].as_str()), ("pw-one", "https://signup.example.com", "me@example.com"));
        // Again on the same site: the same draft, updated; the username it had is kept.
        let (second, new) = save_draft(&store, "https://www.example.com/", "pw-two", None, "Google Chrome", "2026-12-10").unwrap();
        assert!(!new);
        assert_eq!(second.name, first.name);
        let f = fields(&first.name);
        assert_eq!((f["password"].as_str(), f["username"].as_str()), ("pw-two", "me@example.com"));
        assert_eq!(store.list().unwrap().len(), 1);
        // Not on a plain-http page, and not over something that isn't a login.
        assert!(save_draft(&store, "http://example.org/", "pw", None, "x", "y").is_err());
        store.save(&crate::secrets::SecretDraft { name: "Drafts/other.org".into(), value: zeroize::Zeroizing::new(b"k".to_vec()), ..Default::default() }, None).unwrap();
        assert!(save_draft(&store, "https://other.org/", "pw", None, "x", "y").is_err());
    }

    #[test]
    fn search_finds_logins_by_their_details_and_never_shows_a_value() {
        let dir = crate::testing::setup();
        let store = crate::store::SecretStore::new(Some(&dir), Some(&crate::testing::prefix()));
        let login = crate::types::built_in().into_iter().find(|t| t.id == "login").unwrap();
        let mut fields = std::collections::BTreeMap::new();
        fields.insert("username".to_string(), "jordan@example.com".to_string());
        fields.insert("password".to_string(), "hunter2-very-secret".to_string());
        fields.insert("url".to_string(), "https://northwind.example/sign-in".to_string());
        store.save(&crate::types::typed_draft(&login, "Northwind", &fields, Some("Shopping".into()), None, None, None).unwrap(), None).unwrap();
        store.save(&crate::secrets::SecretDraft { name: "northwind-api".into(), value: zeroize::Zeroizing::new(b"not-a-login".to_vec()), ..Default::default() }, None).unwrap();
        let entries = fillable_logins(&store, &crate::types::built_in()).unwrap();
        assert_eq!(entries.len(), 1, "only logins");
        assert_eq!(saved_sites(&entries), vec!["northwind.example".to_string()]);
        let rows = search_logins(&entries, "northwind", 20);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["name"], "Shopping/Northwind");
        assert_eq!(rows[0]["site"], "northwind.example");
        let text = serde_json::to_string(&rows).unwrap();
        assert!(!text.contains("hunter2"), "{text}");
        assert!(search_logins(&entries, "hunter2", 20).is_empty(), "values aren't searched");
        assert!(search_logins(&entries, "  ", 20).is_empty());
    }
    #[test]
    fn a_page_may_use_passkeys_only_for_its_own_site() {
        let ok = |rp: &str, page: &str| passkey_origin(rp, page);
        assert_eq!(ok("github.com", "https://github.com/login").as_deref(), Some("https://github.com"));
        assert_eq!(ok("github.com", "https://www.github.com:8443/x").as_deref(), Some("https://www.github.com:8443"));
        assert_eq!(ok("login.github.com", "https://login.github.com/").as_deref(), Some("https://login.github.com"));
        // Another site, a parent the page isn't under, a public suffix, an IP, plain http.
        for (rp, page) in [
            ("github.com", "https://github.com.evil.io/"),
            ("login.github.com", "https://github.com/"),
            ("com", "https://github.com/"),
            ("github.io", "https://me.github.io/"),
            ("10.0.0.5", "https://10.0.0.5/"),
            ("github.com", "http://github.com/"),
            ("github.com", "https://github.com:443@evil.io/"),
        ] {
            assert_eq!(ok(rp, page), None, "{rp} on {page}");
        }
        // This computer, for testing: only "localhost", only on localhost.
        assert_eq!(ok("localhost", "http://localhost:8765/passkey.html").as_deref(), Some("http://localhost:8765"));
        assert_eq!(ok("localhost", "http://192.168.1.5/"), None);
        assert_eq!(ok("example.com", "http://localhost:8765/"), None);
    }

    #[test]
    fn passkeys_are_listed_per_site_and_saved_in_their_folder() {
        let dir = crate::testing::setup();
        let store = crate::store::SecretStore::new(Some(&dir), Some(&crate::testing::prefix()));
        let a = crate::passkey::Passkey::generate("github.com", b"u1", "me@x.com", "Me").unwrap();
        let b = crate::passkey::Passkey::generate("github.com", b"u2", "work@x.com", "Work").unwrap();
        let other = crate::passkey::Passkey::generate("gitlab.com", b"u3", "me@x.com", "Me").unwrap();
        let first = save_passkey(&store, &a, "Microsoft Edge", "today").unwrap();
        let second = save_passkey(&store, &b, "Microsoft Edge", "today").unwrap();
        save_passkey(&store, &other, "Microsoft Edge", "today").unwrap();
        assert_eq!(first.name, "Passkeys/github.com");
        assert_eq!(second.name, "Passkeys/github.com 2");
        let list = store.list().unwrap();
        let rows = passkeys_for(&list, "github.com", &[]);
        assert_eq!(rows.iter().map(|r| r.user_name.as_str()).collect::<Vec<_>>(), ["me@x.com", "work@x.com"]);
        // The site named one: only that one.
        let only = passkeys_for(&list, "GitHub.com", std::slice::from_ref(&b.credential_id));
        assert_eq!(only.len(), 1);
        assert_eq!(only[0].name, "Passkeys/github.com 2");
        assert!(passkeys_for(&list, "example.com", &[]).is_empty());
    }

    #[test]
    fn after_sign_in_keylo_offers_to_save_update_or_confirm() {
        let k = |name: &str, user: Option<&str>, pw: &str| KnownLogin { name: name.into(), username: user.map(str::to_string), password: Some(pw.into()) };
        let none = |_: &str| false;
        let known = vec![k("github.com", Some("me@x.com"), "old"), k("Drafts/github.com", None, "suggested")];
        // The same password: nothing. Another password for the same username: update.
        assert_eq!(save_offer(&known, "github.com", "ME@x.com", "old", &none), SaveOffer::Nothing);
        assert_eq!(save_offer(&known, "github.com", "me@x.com", "new", &none), SaveOffer::Update { name: "github.com".into() });
        // Keylo's suggested password: keep the draft as the login.
        let taken = |n: &str| n == "github.com";
        assert_eq!(
            save_offer(&known, "github.com", "work@x.com", "suggested", &taken),
            SaveOffer::Confirm { name: "Drafts/github.com".into(), to: "github.com (work@x.com)".into() }
        );
        // Another account: a new login, named so it doesn't clash.
        assert_eq!(save_offer(&known, "github.com", "work@x.com", "other", &taken), SaveOffer::Save { name: "github.com (work@x.com)".into() });
        assert_eq!(save_offer(&[], "github.com", "me", "pw", &none), SaveOffer::Save { name: "github.com".into() });
        // A password-only step: the site's one login.
        assert_eq!(save_offer(&known[..1], "github.com", "", "newer", &none), SaveOffer::Update { name: "github.com".into() });
        assert_eq!(save_offer(&known, "github.com", "me@x.com", "", &none), SaveOffer::Nothing);
    }

    #[test]
    fn saving_after_sign_in_writes_the_login() {
        let dir = crate::testing::setup();
        let store = crate::store::SecretStore::new(Some(&dir), Some(&crate::testing::prefix()));
        let login = crate::types::built_in().into_iter().find(|t| t.id == "login").unwrap();
        let fields = |name: &str| {
            let info = store.find(name).unwrap().unwrap();
            let secret = store.get(name).unwrap();
            crate::types::read_fields(&login, &info, &secret.value, false)
        };
        let page = "https://github.com/login";
        let saved = save_login(&store, &SaveOffer::Save { name: "github.com".into() }, page, "me@x.com", "pw1", "Microsoft Edge", "today").unwrap();
        assert_eq!(saved.name, "github.com");
        assert_eq!(fields("github.com")["password"], "pw1");
        assert_eq!(fields("github.com")["url"], "https://github.com");
        save_login(&store, &SaveOffer::Update { name: "github.com".into() }, page, "me@x.com", "pw2", "Microsoft Edge", "today").unwrap();
        assert_eq!(fields("github.com")["password"], "pw2");
        assert_eq!(fields("github.com")["username"], "me@x.com");
        let earlier = crate::history::read(&store.get("github.com").unwrap().value);
        assert_eq!(earlier.iter().map(|e| e.value.as_str()).collect::<Vec<_>>(), ["pw1"], "the old password is kept");
        // A draft kept as a login: it moves out of Drafts, with the username.
        save_draft(&store, page, "pw3", None, "Microsoft Edge", "today").unwrap();
        let kept = save_login(&store, &SaveOffer::Confirm { name: "Drafts/github.com".into(), to: "github.com (work)".into() }, page, "work", "pw3", "Microsoft Edge", "today").unwrap();
        assert_eq!(kept.name, "github.com (work)");
        assert!(store.find("Drafts/github.com").unwrap().is_none());
        assert_eq!(fields("github.com (work)")["username"], "work");
        assert!(save_login(&store, &SaveOffer::Nothing, page, "me", "pw", "Edge", "today").is_err());
    }

}

/// Adversarial tests: a program posing as Keylo's extension, forged or replayed link tokens and
/// consents, and pages that try to borrow another site's passkeys (see the threat model's "A
/// compromised browser extension" and "A web page in your browser").
#[cfg(test)]
mod bad_actor {
    use super::*;

    fn argv(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| s.to_string()).collect()
    }

    fn keylo_origin() -> String {
        format!("chrome-extension://{CHROME_EXTENSION_ID}/")
    }

    // ------------------------------------------------------------ who is asking

    // Attack: the host started for another extension, or for an origin that only contains Keylo's id
    // (a suffix, a path, a subdomain-style ".evil", other case, padding). Defense: only the exact
    // origin counts as Keylo's.
    #[test]
    fn a_forged_extension_origin_is_not_keylos() {
        let id = CHROME_EXTENSION_ID;
        for origin in [
            "chrome-extension://abcdefghijklmnopabcdefghijklmnop/".to_string(),
            format!("chrome-extension://{id}.evil/"),
            format!("chrome-extension://{id}evil/"),
            format!("chrome-extension://{id}/evil"),
            format!("chrome-extension://{id}//"),
            format!("chrome-extension://{id}"),
            format!("chrome-extension://{}/", id.to_uppercase()),
            format!("CHROME-EXTENSION://{id}/"),
            format!(" chrome-extension://{id}/"),
            format!("chrome-extension://{id}/ "),
            format!("chrome-extension://{id}/\0"),
            format!("moz-extension://{id}/"),
            format!("https://{id}/"),
            "browser@keylo.dev.evil".to_string(),
            "evil@keylo.dev".to_string(),
            "BROWSER@KEYLO.DEV".to_string(),
            " browser@keylo.dev".to_string(),
            "safari:io.github.tulde23.keylo.safari.evil".to_string(),
            String::new(),
        ] {
            assert!(!is_keylo_extension(&origin), "{origin:?}");
            let line = serde_json::json!({ "origin": origin, "browser": "x", "request": { "type": "status" } }).to_string();
            assert!(HostRequest::parse(&line).is_err(), "{origin:?}");
        }
    }

    // Attack: arguments built so the host picks up a forged origin: another extension first, case
    // tricks, Keylo's origin glued to other text. Defense: the host takes the first
    // chrome-extension:// argument as is, and only Keylo's exact origin is let in.
    #[test]
    fn forged_arguments_never_yield_keylos_origin() {
        let ours = keylo_origin();
        let evil = "chrome-extension://abcdefghijklmnopabcdefghijklmnop/";
        for args in [
            argv(&[evil, &ours]),
            argv(&[&format!("{ours}x")]),
            argv(&[&format!("--origin={ours}")]),
            argv(&[&ours.to_uppercase()]),
            argv(&["evil.json", "evil@keylo.dev"]),
            argv(&["evil.json", "-browser@keylo.dev"]),
            argv(&["manifest.txt", FIREFOX_EXTENSION_ID]),
            argv(&["x.json", SAFARI_ORIGIN]),
            argv(&[SAFARI_ORIGIN]),
            argv(&["get", "github", "x.json", FIREFOX_EXTENSION_ID]),
        ] {
            let origin = origin_from_args(&args);
            assert!(!origin.as_deref().is_some_and(is_keylo_extension), "{args:?} gave {origin:?}");
        }
        // Extra arguments after the real one (Chrome adds --parent-window on Windows) are fine.
        assert_eq!(origin_from_args(&argv(&[&ours, "--parent-window=0", "--evil"])), Some(ours));
    }

    // Attack: a forwarded request that's malformed, names two origins, or nests deeply. Defense:
    // parse refuses it (a duplicate origin can't override the first), without crashing.
    #[test]
    fn malformed_forwarded_requests_are_refused() {
        let ours = keylo_origin();
        let evil = "chrome-extension://abcdefghijklmnopabcdefghijklmnop/";
        let dup = format!(r#"{{"origin":"{evil}","origin":"{ours}","browser":"x","request":{{"type":"status"}}}}"#);
        assert!(HostRequest::parse(&dup).is_err(), "a second origin is refused, not taken");
        let deep = format!(r#"{{"origin":"{ours}","browser":"x","request":{}{}}}"#, "[".repeat(100_000), "]".repeat(100_000));
        assert!(HostRequest::parse(&deep).is_err());
        for bad in ["", "null", "[]", "{", "\u{0}", r#"{"origin":1,"browser":"x","request":{}}"#] {
            assert!(HostRequest::parse(bad).is_err(), "{bad:?}");
        }
        for request in [r#""fill""#, "[]", "null", "1"] {
            let line = format!(r#"{{"origin":"{ours}","browser":"x","request":{request}}}"#);
            assert!(HostRequest::parse(&line).is_err(), "{request}");
        }
        // A type that isn't a string reads as no type; a flag that isn't JSON true is false.
        let line = format!(r#"{{"origin":"{ours}","browser":"x","request":{{"type":["fill"],"consent":"true"}}}}"#);
        let r = HostRequest::parse(&line).unwrap();
        assert_eq!(r.kind(), "");
        assert!(!r.flag("consent"));
    }

    // ------------------------------------------------------------ link tokens

    // Attack: guessing or deriving a link token: another prefix, other case, the stored hash with or
    // without the prefix, an oversized token, a token with padding. Defense: only the exact token
    // whose hash is kept matches.
    #[test]
    fn forged_link_tokens_find_no_link() {
        let mut config = KeyloConfig::default();
        let (token, link) = add_link(&mut config, "Google Chrome");
        let body = token.strip_prefix(TOKEN_PREFIX).unwrap();
        for forged in [
            body.to_string(),
            format!("KYB_{body}"),
            format!("kyb_{}", body.to_uppercase()),
            format!("{TOKEN_PREFIX}{}", link.hash),
            format!(" {token}"),
            format!("{token} "),
            format!("{token}\n"),
            token[..token.len() - 1].to_string(),
            format!("{token}{}", "A".repeat(300)),
            format!("{TOKEN_PREFIX}{}", "A".repeat(10_000)),
            TOKEN_PREFIX.to_string(),
        ] {
            assert_eq!(find_link(&config, &forged), None, "{forged:?}");
        }
        assert!(find_link(&config, &token).is_some());
    }

    // Attack: replaying a token after the browser was unlinked, or after linking again replaced it.
    // Defense: the token stops at once.
    #[test]
    fn a_replayed_token_stops_after_unlinking_or_relinking() {
        let mut config = KeyloConfig::default();
        let (old, old_link) = add_link(&mut config, "Google Chrome");
        let (new, new_link) = add_link(&mut config, "Google Chrome");
        assert_eq!(remove_earlier_links(&mut config, "Google Chrome", &new_link.id), 1);
        assert_eq!(find_link(&config, &old), None);
        assert!(find_link(&config, &new).is_some());
        assert!(remove_link(&mut config, &new_link.id));
        assert_eq!(find_link(&config, &new), None);
        assert!(!remove_link(&mut config, &old_link.id));
        assert!(links(&config).is_empty());
    }

    // Attack: a browser name with control characters or a huge label (shown in Keylo's window and in
    // Activity). Defense: control characters dropped, 60 characters at most.
    #[test]
    fn a_hostile_browser_name_is_tamed() {
        let mut config = KeyloConfig::default();
        let (_, link) = add_link(&mut config, &format!("Chrome\u{1b}[2J\r\nApproved\u{7}{}", "x".repeat(1000)));
        assert!(!link.browser.chars().any(char::is_control));
        assert!(link.browser.chars().count() <= 60);
    }

    // Attack: a link code built to look like another (lowercase, extra characters, Unicode digits).
    // Defense: exactly three letters or digits, a hyphen, three more, ASCII uppercase only.
    #[test]
    fn odd_link_codes_are_refused() {
        for code in ["abc-123", "ABC-1234", "ABC123", "ABC_123", "ABC-12", "AB\u{0}-123", "ABC-١٢٣", "ÀBC-123", " ABC-123", ""] {
            assert!(!valid_link_code(code), "{code:?}");
        }
        assert!(valid_link_code("ABC-123"));
    }

    // ------------------------------------------------------------ consents

    // Attack: reusing a consent on a near-identical address, or racing it after it expired.
    // Defense: a consent is for the exact address, once, for a minute.
    #[test]
    fn a_consent_never_stretches_to_a_similar_address() {
        let now = std::time::Instant::now();
        let mut c = Consents::default();
        let page = "https://x.google@hacker.com/login";
        for other in ["https://x.google@hacker.com/login?", "https://x.google@hacker.com/login#", "https://X.GOOGLE@HACKER.COM/login", "https://x.google@hacker.com/login/", " https://x.google@hacker.com/login"] {
            let id = c.grant("l", "Mail/google", page, "fill", now);
            assert!(!c.take(&id, "l", "Mail/google", other, "fill", now), "{other}");
        }
        let id = c.grant("l", "Mail/google", page, "fill", now);
        assert!(!c.take(&id, "l", "Mail/google", page, "fill", now + CONSENT_FOR));
    }

    // ------------------------------------------------------------ passkeys

    // Attack: a page asking for a passkey of a site it isn't on: a parent's sibling, a public suffix,
    // a look-alike, a hidden address, an http page, a scheme dressed as a host. Defense: the relying
    // party must be the page's own site or under it, on https.
    #[test]
    fn a_page_gets_no_passkey_origin_for_another_site() {
        for (rp, page) in [
            ("example.com", "https://example.com.evil.net/"),
            ("example.com", "https://evil-example.com/"),
            ("example.com", "https://example.com@evil.net/"),
            ("example.com", "https://xn--exmple-4nf.com/"),
            ("evil.net", "https://example.com/"),
            ("victim.github.io", "https://evil.github.io/"),
            ("github.io", "https://evil.github.io/"),
            ("co.uk", "https://bank.co.uk/"),
            ("example.com", "http://example.com/"),
            ("example.com", "http://127.0.0.1.example.com/"),
            ("localhost", "http://localhost.evil.com/"),
            ("example.com", "javascript:x.example.com:443"),
            ("example.com", "data:,x.example.com:443"),
            ("example.com", "data:text/html,https://example.com/"),
            ("example.com", "blob:https://example.com/uuid"),
            ("", "https://example.com/"),
            ("203.0.113.9", "https://203.0.113.9/"),
            ("[::1]", "https://[::1]/"),
        ] {
            assert_eq!(passkey_origin(rp, page), None, "{rp} on {page}");
        }
        assert_eq!(passkey_origin("EXAMPLE.COM", "https://login.example.com/").as_deref(), Some("https://login.example.com"));
    }

    // Attack: a draft saved from a page that isn't a real https page (plain http on the internet,
    // data:, a scheme dressed as a host). Defense: refused before anything is written.
    #[test]
    fn no_draft_from_a_non_https_page() {
        let dir = crate::testing::setup();
        let store = crate::store::SecretStore::new(Some(&dir), Some(&crate::testing::prefix()));
        for page in ["http://example.com/", "http://127.0.0.1.example.com/", "javascript:x.example.com:443", "data:,x.example.com:443", "file:///c:/x.html"] {
            assert!(save_draft(&store, page, "pw-123456", None, "x", "now").is_err(), "{page}");
        }
        assert!(store.list().unwrap().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
