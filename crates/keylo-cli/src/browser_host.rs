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
        "generate" => browser::generate_for(fields),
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

/// Adversarial tests: what a program posing as the browser, or as Keylo's extension, can feed the
/// host on its arguments and stdin (see the threat model's "A compromised browser extension").
#[cfg(test)]
mod bad_actor {
    use super::*;

    fn frame(body: &[u8]) -> Vec<u8> {
        let mut out = (body.len() as u32).to_ne_bytes().to_vec();
        out.extend_from_slice(body);
        out
    }

    fn ours() -> String {
        format!("chrome-extension://{}/", browser::CHROME_EXTENSION_ID)
    }

    /// A reader that, after its header, would go on forever: reading the body it claims would hang.
    struct Endless {
        header: [u8; 4],
        at: usize,
        read: usize,
    }

    impl Read for Endless {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let n = if self.at < 4 {
                let n = (4 - self.at).min(buf.len());
                buf[..n].copy_from_slice(&self.header[self.at..self.at + n]);
                self.at += n;
                n
            } else {
                buf.fill(b' ');
                buf.len()
            };
            self.read += n;
            Ok(n)
        }
    }

    // Attack: a length prefix of 0xFFFFFFFF (or just over the limit). Defense: refused before any
    // allocation or read of the body, so no gigabytes and no hang.
    #[test]
    fn an_oversized_length_prefix_is_refused_without_reading() {
        for len in [u32::MAX, (MAX_MESSAGE + 1) as u32, 0x8000_0000] {
            let mut r = Endless { header: len.to_ne_bytes(), at: 0, read: 0 };
            let started = std::time::Instant::now();
            assert!(read_message(&mut r).is_none(), "{len:#x}");
            assert_eq!(r.read, 4, "only the header is read");
            assert!(started.elapsed() < std::time::Duration::from_secs(1));
        }
    }

    // Attack: a frame that claims more than it sends, or a header cut short. Defense: the host ends
    // (None), never reads past the input or waits on a partial body as a message.
    #[test]
    fn truncated_frames_end_the_host() {
        let mut short_header: &[u8] = &[5, 0];
        assert!(read_message(&mut short_header).is_none());
        let mut body_short = 100u32.to_ne_bytes().to_vec();
        body_short.extend_from_slice(b"{\"type\":\"hello\"}");
        assert!(read_message(&mut body_short.as_slice()).is_none());
        let mut at_limit = (MAX_MESSAGE as u32).to_ne_bytes().to_vec();
        at_limit.extend_from_slice(&[b' '; 1000]);
        assert!(read_message(&mut at_limit.as_slice()).is_none());
    }

    // Attack: empty, non-UTF-8, malformed and deeply nested bodies. Defense: each reads as a bad
    // request (null) without crashing, and the framing stays in step for the next message.
    #[test]
    fn junk_bodies_are_bad_requests_and_framing_holds() {
        let deep = format!("{}{}", "[".repeat(200_000), "]".repeat(200_000));
        let mut stream = Vec::new();
        for body in [&b""[..], &[0xff, 0xfe, 0x00, 0x80], b"{\"type\":", b"\xef\xbb\xbf{}", deep.as_bytes(), b"{\"type\":\"hello\"}"] {
            stream.extend(frame(body));
        }
        let mut r = stream.as_slice();
        for _ in 0..5 {
            assert_eq!(read_message(&mut r), Some(Value::Null));
        }
        assert_eq!(read_message(&mut r).unwrap()["type"], "hello", "the next message is read whole");
        assert!(read_message(&mut r).is_none());
        // A bad request is answered as one, even with Keylo's own origin.
        assert_eq!(handle(&ours(), "x", Value::Null)["ok"], false);
    }

    // Attack: a huge line inside an accepted message (a big string field). Defense: the message is
    // read once, up to the 1 MiB limit, and a request the host answers itself stays bounded.
    #[test]
    fn a_huge_field_within_the_limit_is_handled() {
        let big = "a".repeat(MAX_MESSAGE - 64);
        let body = serde_json::to_vec(&json!({ "type": "generate", "rules": big })).unwrap();
        assert!(body.len() <= MAX_MESSAGE);
        let msg = read_message(&mut frame(&body).as_slice()).unwrap();
        let r = handle(&ours(), "x", msg);
        assert!(r["password"].as_str().is_some_and(|p| (8..=128).contains(&p.len())));
    }

    // Attack: absurd generator settings (lengths in the billions, negative or fractional). Defense:
    // clamped, so the host answers fast with a bounded password.
    #[test]
    fn absurd_generator_settings_are_clamped() {
        for req in [
            json!({ "type": "generate", "length": u64::MAX }),
            json!({ "type": "generate", "length": -5 }),
            json!({ "type": "generate", "length": 1.5e300 }),
            json!({ "type": "generate", "length": "999999999" }),
            json!({ "type": "generate", "minLength": u64::MAX, "maxLength": 1 }),
            json!({ "type": "generate", "minLength": 4_000_000_000u64 }),
            json!({ "type": "generate", "rules": "minlength: 99999999; maxlength: 99999999; required: [-]" }),
        ] {
            let r = handle(&ours(), "x", req.clone());
            let p = r["password"].as_str().unwrap_or_else(|| panic!("{req}"));
            assert!(!p.is_empty() && p.len() <= 1024, "{req}: {}", p.len());
        }
    }

    // Attack: a program that starts the host for another extension, or with a forged origin, and
    // sends every request type. Defense: every one is refused here, before anything is forwarded to
    // the Keylo app (the refusal is the host's own, not "Keylo isn't open").
    #[test]
    fn a_forged_origin_gets_nothing_for_any_request() {
        let id = browser::CHROME_EXTENSION_ID;
        let forged = [
            "chrome-extension://abcdefghijklmnopabcdefghijklmnop/".to_string(),
            format!("chrome-extension://{id}.evil/"),
            format!("chrome-extension://{}/", id.to_uppercase()),
            format!("chrome-extension://{id}/x"),
            browser::SAFARI_ORIGIN.to_string() + " ",
            "evil@keylo.dev".to_string(),
            String::new(),
        ];
        for origin in &forged {
            for kind in ["hello", "generate", "open", "status", "link", "link-poll", "unlock", "logins", "fill", "search", "copy", "draft", "consent", "passkey-get", "nope"] {
                let r = handle(origin, "Google Chrome", json!({ "type": kind, "token": "kyb_x", "url": "https://example.com/" }));
                assert_eq!(r["ok"], false, "{origin} {kind}");
                assert!(r.get("password").is_none() && r.get("version").is_none(), "{origin} {kind}");
                assert_eq!(r["error"], "Keylo talks only to its own extension.", "{origin} {kind}");
            }
        }
        // And from arguments: a forged origin never becomes the caller.
        let args = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        for a in [args(&["chrome-extension://abcdefghijklmnopabcdefghijklmnop/"]), args(&["x.json", "evil@example.com"])] {
            assert!(!caller(&a).is_some_and(|o| browser::is_keylo_extension(&o)), "{a:?}");
        }
    }

    // Attack: a request that tries to name its own origin or browser inside the message. Defense:
    // the forwarded line carries the host's origin; a field in the request can't replace it.
    #[test]
    fn a_request_cannot_rename_its_origin() {
        let request = json!({ "type": "fill", "origin": "chrome-extension://abcdefghijklmnopabcdefghijklmnop/", "browser": "Keylo" });
        let line = HostRequest { origin: ours(), browser: "Google Chrome".into(), request }.line();
        let parsed = HostRequest::parse(line.strip_prefix(browser::HOST_PREFIX).unwrap()).unwrap();
        assert_eq!(parsed.origin, ours());
        assert_eq!(parsed.browser, "Google Chrome");
        // And the other way: a request from another extension stays refused even if it names Keylo's.
        let request = json!({ "type": "fill", "origin": ours() });
        let line = HostRequest { origin: "chrome-extension://abcdefghijklmnopabcdefghijklmnop/".into(), browser: "x".into(), request }.line();
        assert!(HostRequest::parse(line.strip_prefix(browser::HOST_PREFIX).unwrap()).is_err());
    }

    // Attack: a reply carrying a forged length or extra bytes on stdout. Defense: each reply is one
    // frame whose length is exactly its body.
    #[test]
    fn replies_are_exact_frames() {
        let mut out = Vec::new();
        write_message(&mut out, &json!({ "text": "\u{0}\n\r\u{ffff}".repeat(1000) })).unwrap();
        let len = u32::from_ne_bytes(out[..4].try_into().unwrap()) as usize;
        assert_eq!(len, out.len() - 4);
        assert!(serde_json::from_slice::<Value>(&out[4..]).is_ok());
    }
}
