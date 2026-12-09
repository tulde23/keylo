//! The browser extension's native messaging host. A browser starts `keylo` with the extension's
//! origin as its argument (Chrome, Edge, Brave: "chrome-extension://ID/"; Firefox: the manifest's
//! path and the extension's id), then exchanges JSON messages, each preceded by its length (4 bytes,
//! native byte order), on stdin and stdout. Nothing else may be written to stdout.
//!
//! This program holds nothing and decides nothing: it forwards each request to the Keylo app over
//! its local channel (keylo_platform::desktop_link, which checks that the app answering is the one
//! installed beside this `keylo`), with the extension's origin and the browser's name. The app checks
//! the link token, matches logins to the page, shows its prompts and records each fill (see the app's
//! browser.rs and keylo_core::browser).
//!
//! Requests: {"id": n, "type": ..., ...}. Every reply has the request's id and "ok", and on failure
//! "error", plus "notRunning" (the Keylo app isn't open), "locked" or "unlinked" when that's why.
//! Answered here:
//! - hello                  → this keylo's version
//! - open                   → starts the Keylo app
//! - generate {length, symbols, rules?, minLength?, maxLength?} → a new password and its strength
//!   in bits, keeping the page's `passwordrules` and length limits (nothing is read from the vault)
//!
//! Forwarded to the Keylo app:
//! - status                 → version, unlocked, linked, verifier
//! - link {code}            → the app shows the code and asks you; returns a request id
//! - link-poll {pending}    → "waiting", or "linked" with the token (once)
//! - unlock {token}         → the app's unlock prompt; waits for it
//! - logins {token, url}    → logins for the page (names, usernames, sites; never values)
//! - fill {token, name, url, consent?} → username, password and the current one-time code, only for a
//!   login that belongs to the page, after the identity check or within the session
//! - search {token, query}  → any logins matching the words (names, usernames, sites; never values)
//! - copy {token, url, name, field, consent?} or {token, text} → onto the clipboard, from the Keylo
//!   app, which clears it after the usual time
//! - draft {token, url, password, username?, consent?} → saves a password Keylo suggested and the
//!   extension filled, as a draft login for the site
//! - consent {token, url, name, action} → on a flagged page (see keylo_core::sites::page_warning),
//!   Keylo's own window asks you; with your identity check, a one-use consent for that action
//! - passkeys {token, url, kind, options} → a site's passkey request read for Keylo's window: the
//!   site, the account, and your passkeys it would take (names only)
//! - passkey-create {token, url, options} → makes and saves a passkey, after the identity check;
//!   returns the site's reply (WebAuthn JSON)
//! - passkey-get {token, url, options, name} → signs in with that passkey, after the identity check

use std::io::{Read, Write};

use keylo_core::browser::{self, HostRequest};
use serde_json::{json, Map, Value};

/// The longest message accepted from the browser.
const MAX_MESSAGE: usize = 1024 * 1024;

/// Whether `keylo` was started by a browser for an extension: its origin.
pub fn caller(argv: &[String]) -> Option<String> {
    browser::origin_from_args(argv)
}

/// Reads one message: its length (4 bytes, native byte order), then that much JSON. None at the
/// end of input or on a malformed or oversized message.
pub fn read_message(r: &mut impl Read) -> Option<Value> {
    let mut len = [0u8; 4];
    r.read_exact(&mut len).ok()?;
    let len = u32::from_ne_bytes(len) as usize;
    if len > MAX_MESSAGE {
        return None;
    }
    let mut body = vec![0u8; len];
    r.read_exact(&mut body).ok()?;
    Some(serde_json::from_slice(&body).unwrap_or(Value::Null))
}

/// Writes one message.
pub fn write_message(w: &mut impl Write, message: &Value) -> std::io::Result<()> {
    let out = serde_json::to_vec(message).unwrap();
    w.write_all(&(out.len() as u32).to_ne_bytes())?;
    w.write_all(&out)?;
    w.flush()
}

pub fn serve(argv: &[String]) -> i32 {
    let origin = caller(argv).unwrap_or_default();
    let name = browser_name();
    let mut stdin = std::io::stdin().lock();
    let mut stdout = std::io::stdout().lock();
    while let Some(request) = read_message(&mut stdin) {
        let id = request.get("id").cloned().unwrap_or(Value::Null);
        let mut reply = match handle(&origin, &name, request) {
            Value::Object(m) => m,
            other => Map::from_iter([("result".to_string(), other)]),
        };
        reply.entry("ok").or_insert(json!(true));
        reply.insert("id".into(), id);
        if write_message(&mut stdout, &Value::Object(reply)).is_err() {
            return 1;
        }
    }
    0
}

fn no(message: &str) -> Value {
    json!({ "ok": false, "error": message })
}

fn handle(origin: &str, browser_name: &str, mut request: Value) -> Value {
    if !browser::is_keylo_extension(origin) {
        return no("Keylo talks only to its own extension.");
    }
    let Some(fields) = request.as_object_mut() else { return no("Keylo didn't understand that request.") };
    fields.remove("id");
    match fields.get("type").and_then(Value::as_str).unwrap_or("") {
        "hello" => json!({ "version": keylo_core::version::VERSION }),
        "generate" => {
            let length = fields.get("length").and_then(Value::as_u64).unwrap_or(20).clamp(8, 128) as usize;
            let symbols = fields.get("symbols").and_then(Value::as_bool).unwrap_or(true);
            let (password, bits) = keylo_core::password::generate_with(length, symbols, &site_rules(fields));
            json!({ "password": password, "bits": bits })
        }
        "open" => match open_app() {
            Ok(()) => json!({ "ok": true }),
            Err(e) => no(&e),
        },
        _ => {
            let line = HostRequest { origin: origin.to_string(), browser: browser_name.to_string(), request }.line();
            match keylo_platform::desktop_link::request(&line).and_then(|a| serde_json::from_str::<Value>(&a).ok()) {
                Some(answer @ Value::Object(_)) => answer,
                _ => json!({ "ok": false, "notRunning": true, "error": "Keylo isn't open. Open Keylo, then try again." }),
            }
        }
    }
}

/// A page's password rules, from the field the password is for: its `passwordrules` attribute
/// ("rules"), and its `minlength` and `maxlength` ("minLength", "maxLength"). The stricter wins.
fn site_rules(fields: &Map<String, Value>) -> keylo_core::password::Rules {
    let mut rules = keylo_core::password::parse_rules(fields.get("rules").and_then(Value::as_str).unwrap_or(""));
    let num = |k: &str| fields.get(k).and_then(Value::as_u64).filter(|n| *n > 0).map(|n| n.min(1024) as usize);
    if let Some(min) = num("minLength") {
        rules.min_length = Some(rules.min_length.map_or(min, |m| m.max(min)));
    }
    if let Some(max) = num("maxLength") {
        rules.max_length = Some(rules.max_length.map_or(max, |m| m.min(max)));
    }
    rules
}

/// The browser that started this host, for the name shown when linking: the first known browser
/// among the processes above this one (Chrome on Windows starts hosts through cmd.exe).
fn browser_name() -> String {
    keylo_core::platform::current()
        .processes()
        .current(6)
        .iter()
        .find_map(|p| browser::from_program(&p.executable_name))
        .map(|b| b.name().to_string())
        .unwrap_or_else(|| "your browser".into())
}

/// Starts the Keylo app installed beside this program.
fn open_app() -> Result<(), String> {
    let me = std::env::current_exe().map_err(|e| e.to_string())?;
    let app = me.with_file_name(if cfg!(windows) { "keylow.exe" } else { "keylow" });
    if !app.is_file() {
        return Err("The Keylo app wasn't found beside keylo.".into());
    }
    let mut cmd = std::process::Command::new(app);
    cmd.stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        cmd.creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP);
    }
    cmd.spawn().map(|_| ()).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn messages_are_length_prefixed_json() {
        let mut buf = Vec::new();
        write_message(&mut buf, &json!({ "type": "status", "id": 1 })).unwrap();
        write_message(&mut buf, &json!({ "type": "hello" })).unwrap();
        let body_len = u32::from_ne_bytes(buf[..4].try_into().unwrap()) as usize;
        let body: Value = serde_json::from_slice(&buf[4..4 + body_len]).unwrap();
        assert_eq!(body, json!({ "type": "status", "id": 1 }));
        let mut r = buf.as_slice();
        assert_eq!(read_message(&mut r).unwrap()["type"], "status");
        assert_eq!(read_message(&mut r).unwrap()["type"], "hello");
        assert!(read_message(&mut r).is_none(), "the end of input ends the host");
        // A short message, and one claiming to be huge, end it too.
        let mut short: &[u8] = &[10, 0, 0, 0, b'{'];
        assert!(read_message(&mut short).is_none());
        let huge = ((MAX_MESSAGE + 1) as u32).to_ne_bytes();
        assert!(read_message(&mut huge.as_slice()).is_none());
        // Not JSON: answered as a bad request, not a crash.
        let mut junk = Vec::new();
        junk.extend_from_slice(&3u32.to_ne_bytes());
        junk.extend_from_slice(b"abc");
        assert_eq!(read_message(&mut junk.as_slice()), Some(Value::Null));
    }

    #[test]
    fn another_extension_gets_nothing() {
        let reply = handle("chrome-extension://abcdefghijklmnopabcdefghijklmnop/", "Google Chrome", json!({ "type": "generate" }));
        assert_eq!(reply["ok"], false);
        let ours = format!("chrome-extension://{}/", browser::CHROME_EXTENSION_ID);
        assert!(handle(&ours, "Google Chrome", json!({ "type": "generate", "length": 24 }))["password"].as_str().is_some_and(|p| p.len() == 24));
        assert_eq!(handle(&ours, "Google Chrome", json!("status"))["ok"], false);
        let r = handle(&ours, "Google Chrome", json!({ "type": "generate", "length": 30, "maxLength": 14, "rules": "required: digit; maxlength: 20" }));
        let p = r["password"].as_str().unwrap();
        assert!(p.len() == 14 && p.chars().all(|c| c.is_ascii_digit()), "{p}");
        assert!(r["bits"].as_u64().unwrap() > 30);
    }
}
