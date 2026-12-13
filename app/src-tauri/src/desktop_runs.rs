//! Runs of apps started from this window (see keylo_core::desktop_run): their tokens live here, in
//! memory only, and the `keylo` command asks about them over keylo_platform::desktop_link. (The same
//! channel carries the browser extension's requests: see browser.rs.)
//!
//! A run ends when its `keylo launch` process does (a watcher notices), and all of them end when
//! Keylo quits: an app started here then asks you, like any other, until you start it again.

use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

use keylo_core::access;
use keylo_core::config::KeyloConfig;
use keylo_core::desktop_run::{self, Answer, Request, RunInfo};
use keylo_core::gate::AccessGate;
use keylo_platform::apps as os_apps;

struct Run {
    hash: String,
    info: RunInfo,
    /// The app's name, for the Activity entry when it ends.
    name: String,
    /// `keylo launch` took it (a run is claimed once).
    claimed: bool,
    made: Instant,
}

static RUNS: LazyLock<Mutex<Vec<Run>>> = LazyLock::new(|| Mutex::new(Vec::new()));

/// How long a run made here may wait for its `keylo launch` to take it.
const CLAIM_WITHIN: Duration = Duration::from_secs(60);

/// Starts serving `keylo` and the watcher that ends finished runs. Called once at startup.
pub fn start() {
    std::thread::spawn(|| {
        if let Err(e) = keylo_platform::desktop_link::serve(answer) {
            eprintln!("keylo: apps started from Keylo will ask before each start ({e})");
        }
    });
    // Safari's Keylo extension, through the app extension inside Keylo.app (see browser.rs).
    #[cfg(target_os = "macos")]
    std::thread::spawn(|| {
        if let Err(e) = keylo_platform::desktop_link::safari::serve(crate::browser::answer_safari) {
            eprintln!("keylo: Safari can't reach Keylo ({e})");
        }
    });
    std::thread::spawn(|| loop {
        std::thread::sleep(Duration::from_secs(3));
        end_finished();
    });
}

fn answer(line: &str, client: u32) -> String {
    // Whatever this request leads to is logged as the program that sent it (the extension's `keylo`
    // and the browser above it, say), as the OS names it by the connection's process id: never as
    // this app, and never from what the request says about itself.
    let _who = keylo_core::access::on_behalf_of_process(client);
    // The browser extension, through `keylo` (see browser.rs).
    if let Some(request) = line.strip_prefix(keylo_core::browser::HOST_PREFIX) {
        return crate::browser::answer(request, client);
    }
    let answer = match serde_json::from_str::<Request>(line) {
        Ok(Request::Verify { token }) => verify(&token),
        Ok(Request::Claim { token, app_id }) => claim(&token, &app_id, client),
        Ok(Request::Start { app_id }) => start_for_shortcut(&app_id, client),
        Err(_) => Answer::no("Keylo didn't understand that request."),
    };
    serde_json::to_string(&answer).unwrap_or_else(|_| "{\"ok\":false}".into())
}

fn found(info: &RunInfo) -> Answer {
    Answer { ok: true, run: Some(info.clone()), ..Default::default() }
}

fn verify(token: &str) -> Answer {
    let hash = access::hash_of(token);
    let runs = RUNS.lock().unwrap();
    match runs.iter().find(|r| access::constant_time_eq(r.hash.as_bytes(), hash.as_bytes())) {
        Some(r) if r.claimed => found(&r.info),
        _ => Answer::no("That run isn't live."),
    }
}

fn claim(token: &str, app_id: &str, client: u32) -> Answer {
    let hash = access::hash_of(token);
    let mut runs = RUNS.lock().unwrap();
    match runs.iter_mut().find(|r| access::constant_time_eq(r.hash.as_bytes(), hash.as_bytes())) {
        Some(r) if !r.claimed && r.info.app_id == app_id => {
            r.claimed = true;
            r.info.launcher = client;
            found(&r.info)
        }
        _ => Answer::no("That start was already used, or is for another app."),
    }
}

/// A shortcut's start: only with "Shortcuts start apps without asking" on, Keylo unlocked, and the
/// app's program unchanged.
fn start_for_shortcut(app_id: &str, client: u32) -> Answer {
    let Ok(config) = KeyloConfig::load() else { return Answer::no("Keylo couldn't read its settings.") };
    if !desktop_run::shortcuts_start_without_asking(&config) {
        return Answer::no("Shortcuts ask before they start an app.");
    }
    if !AccessGate::new(&config).is_unlocked() {
        return Answer::no("Keylo is locked.");
    }
    let Some(app) = config.apps.iter().find(|a| a.id == app_id) else { return Answer::no("That app was removed.") };
    if keylo_core::apps::fingerprint(std::path::Path::new(&app.program)).ok().as_deref() != Some(app.fingerprint.as_str()) {
        return Answer::no("The app's program changed since you approved it.");
    }
    let (token, info) = add(app_id, &app.name, client, true);
    Answer { ok: true, run: Some(info), token: Some(token), reason: None }
}

fn add(app_id: &str, name: &str, launcher: u32, claimed: bool) -> (String, RunInfo) {
    let (token, key_id) = desktop_run::new_token();
    let info = RunInfo { app_id: app_id.to_string(), key_id, created: desktop_run::now(), launcher };
    RUNS.lock().unwrap().push(Run { hash: access::hash_of(&token), info: info.clone(), name: name.to_string(), claimed, made: Instant::now() });
    (token, info)
}

/// A run for a start from this window: its token, for `keylo launch` to claim.
pub fn make(app_id: &str, name: &str) -> String {
    add(app_id, name, 0, false).0
}

/// The `keylo launch` process started for a run (so the watcher can tell when it ends).
pub fn set_launcher(token: &str, pid: u32) {
    let hash = access::hash_of(token);
    if let Some(r) = RUNS.lock().unwrap().iter_mut().find(|r| r.hash == hash) {
        r.info.launcher = pid;
    }
}

/// Drops a run that never started (its `keylo launch` couldn't be started).
pub fn drop_run(token: &str) {
    let hash = access::hash_of(token);
    RUNS.lock().unwrap().retain(|r| r.hash != hash);
}

/// Runs going on now for an app.
pub fn running(app_id: &str) -> usize {
    RUNS.lock().unwrap().iter().filter(|r| r.info.app_id == app_id && r.claimed).count()
}

fn end_finished() {
    let ended: Vec<Run> = {
        let mut runs = RUNS.lock().unwrap();
        let (gone, live): (Vec<Run>, Vec<Run>) = runs.drain(..).partition(|r| {
            if r.claimed || r.info.launcher != 0 {
                r.info.launcher == 0 || !os_apps::process_alive(r.info.launcher)
            } else {
                r.made.elapsed() > CLAIM_WITHIN
            }
        });
        *runs = live;
        gone
    };
    let dir = keylo_core::paths::data_dir();
    for r in ended.into_iter().filter(|r| r.claimed) {
        record_end(&dir, &r);
    }
}

fn record_end(dir: &std::path::Path, r: &Run) {
    use keylo_core::changes::{record, Change};
    record(dir, Change::new("key-revoke").target(&format!("{} ({})", r.name, r.info.key_id)));
}

/// Ends every run (Keylo is quitting).
pub fn end_all() {
    let ended: Vec<Run> = RUNS.lock().unwrap().drain(..).collect();
    let dir = keylo_core::paths::data_dir();
    for r in ended.into_iter().filter(|r| r.claimed) {
        record_end(&dir, &r);
    }
}
