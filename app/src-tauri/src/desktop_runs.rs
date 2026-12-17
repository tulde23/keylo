//! Runs of apps started from this window (see keylo_core::desktop_run): their tokens live here, in
//! memory only, and the `keylo` command asks about them over keylo_platform::desktop_link. (The same
//! channel carries the browser extension's requests: see browser.rs.)
//!
//! A run ends when its `keylo launch` process does (a watcher notices). When Keylo quits (or
//! restarts for an update), the runs it holds wait instead: their hashes, apps and launchers are
//! kept in the data folder (keylo_core::desktop_run::RUNS_FILE). When Keylo starts again, a run
//! whose launcher is still the same process comes back the first time its app asks, after a fresh
//! check that names the app. Nothing kept on disk makes a run live by itself.

use std::sync::{LazyLock, Mutex, OnceLock};
use std::time::{Duration, Instant};

use keylo_core::access;
use keylo_core::config::KeyloConfig;
use keylo_core::desktop_run::{self, Answer, Request, RunInfo, RunRecord};
use keylo_core::gate::AccessGate;
use keylo_platform::apps as os_apps;
use tauri::{AppHandle, Manager};

use crate::AppState;

struct Run {
    hash: String,
    info: RunInfo,
    /// The app's name, for the Activity entry when it ends.
    name: String,
    /// `keylo launch` took it (a run is claimed once).
    claimed: bool,
    made: Instant,
    /// When its launcher started (ms since 1970), to know it again after a restart.
    launcher_started_ms: Option<i64>,
}

static RUNS: LazyLock<Mutex<Vec<Run>>> = LazyLock::new(|| Mutex::new(Vec::new()));
/// Runs from before Keylo restarted, waiting for their app's next request and your approval.
static WAITING: LazyLock<Mutex<Vec<RunRecord>>> = LazyLock::new(|| Mutex::new(Vec::new()));
/// One "keep this run?" prompt at a time.
static ASKING: Mutex<()> = Mutex::new(());
static APP: OnceLock<AppHandle> = OnceLock::new();

/// How long a run made here may wait for its `keylo launch` to take it.
const CLAIM_WITHIN: Duration = Duration::from_secs(60);

/// Starts serving `keylo` and the watcher that ends finished runs. Called once at startup.
pub fn start(app: AppHandle) {
    let _ = APP.set(app);
    restore();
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
    // An app's update makes its shortcuts anew, so they start it directly and it asks for every
    // secret: point them at Keylo again. Soon after Keylo starts, then every few minutes.
    std::thread::spawn(|| {
        std::thread::sleep(Duration::from_secs(20));
        loop {
            if let Ok(config) = KeyloConfig::load() {
                let keylo = std::path::PathBuf::from(crate::commands::keylo_path());
                for a in config.apps.iter().filter(|a| !a.shortcuts.is_empty()) {
                    keylo_platform::apps::repair_shortcuts_logged(a, &keylo);
                }
            }
            std::thread::sleep(Duration::from_secs(300));
        }
    });
}

/// When process `pid` started, if it's a Keylo program running as you (a `keylo launch`).
fn launcher_started(pid: u32) -> Option<i64> {
    if pid == 0 {
        return None;
    }
    let table = keylo_platform::processes::system();
    let d = table.open(pid)?.details()?;
    (d.own_user && keylo_platform::processes::program_of(&d.image).is_some()).then_some(d.started_ms)
}

/// At startup: the runs kept when Keylo last quit whose launcher is still running wait for their
/// app; the rest are over.
fn restore() {
    let dir = keylo_core::paths::data_dir();
    let kept = desktop_run::load_runs_in(&dir);
    if kept.is_empty() {
        return;
    }
    let config = KeyloConfig::load().unwrap_or_default();
    let (waiting, over) = desktop_run::restorable(&config, kept, &launcher_started);
    for r in &over {
        record_end(&dir, &r.name, &r.info.key_id);
    }
    *WAITING.lock().unwrap() = waiting;
    save();
}

/// Keeps the list of live (and waiting) runs in the data folder, so they can go on after a restart.
fn save() {
    let mut records: Vec<RunRecord> = RUNS
        .lock()
        .unwrap()
        .iter()
        .filter(|r| r.claimed && r.info.launcher != 0)
        .filter_map(|r| {
            Some(RunRecord { hash: r.hash.clone(), name: r.name.clone(), info: r.info.clone(), launcher_started_ms: r.launcher_started_ms? })
        })
        .collect();
    records.extend(WAITING.lock().unwrap().iter().cloned());
    if let Err(e) = desktop_run::save_runs_in(&keylo_core::paths::data_dir(), &records) {
        keylo_core::diag::warn("apps", format!("couldn't keep the list of running apps: {e}"));
    }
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

fn live(hash: &str) -> Option<RunInfo> {
    let runs = RUNS.lock().unwrap();
    runs.iter().find(|r| r.claimed && access::constant_time_eq(r.hash.as_bytes(), hash.as_bytes())).map(|r| r.info.clone())
}

fn waiting(hash: &str) -> Option<RunRecord> {
    WAITING.lock().unwrap().iter().find(|r| access::constant_time_eq(r.hash.as_bytes(), hash.as_bytes())).cloned()
}

fn verify(token: &str) -> Answer {
    let hash = access::hash_of(token);
    if let Some(info) = live(&hash) {
        return found(&info);
    }
    if waiting(&hash).is_some() {
        return resume(token, &hash);
    }
    Answer::no("That run isn't live.")
}

/// A run from before Keylo restarted, asked about by its app: it goes on only if its launcher is
/// still the same process and you say yes with a fresh check (which also unlocks Keylo, so the
/// app's reads ride it from then on, as before the restart).
fn resume(token: &str, hash: &str) -> Answer {
    let _turn = ASKING.lock().unwrap_or_else(|e| e.into_inner());
    // Another request for the same run may have asked while this one waited.
    if let Some(info) = live(hash) {
        return found(&info);
    }
    let Some(record) = waiting(hash) else { return Answer::no("That run isn't live.") };
    let drop_waiting = |declined: bool, reason: &str| {
        WAITING.lock().unwrap().retain(|r| r.hash != record.hash);
        save();
        record_end(&keylo_core::paths::data_dir(), &record.name, &record.info.key_id);
        Answer { declined, ..Answer::no(reason) }
    };
    if launcher_started(record.info.launcher) != Some(record.launcher_started_ms) {
        return drop_waiting(false, "That run ended.");
    }
    let Ok(config) = KeyloConfig::load() else { return Answer::no("Keylo couldn't read its settings.") };
    let Some(app) = config.apps.iter().find(|a| a.id == record.info.app_id) else { return drop_waiting(false, "That app was removed.") };
    if keylo_core::apps::fingerprint(std::path::Path::new(&app.program)).ok().as_deref() != Some(app.fingerprint.as_str()) {
        return drop_waiting(false, "The app's program changed since you approved it.");
    }
    let Some(handle) = APP.get() else { return Answer::no("Keylo is starting. Try again in a moment.") };
    // A passphrase vault opens only in Keylo's window: show it, and keep the run waiting.
    if keylo_platform::vault_has_passphrase().unwrap_or(false) && !keylo_platform::unlock_vault(None).unwrap_or(true) {
        show_window(handle);
        return Answer::no("Keylo is locked. Enter your passphrase in Keylo's window, then try again.");
    }
    let Some(window) = show_window(handle) else { return Answer::no("Keylo's window isn't open.") };
    let message = format!("Keylo restarted while {} was running. Let it keep using its secrets until it closes?", app.name);
    if let Err(e) = tauri::async_runtime::block_on(crate::commands::confirm(&window, &message)) {
        return drop_waiting(true, &format!("You didn't let {} keep using its secrets ({e}).", app.name));
    }
    let state = handle.state::<AppState>();
    let _ = state.gate.lock().unwrap().mark_verified();
    WAITING.lock().unwrap().retain(|r| r.hash != record.hash);
    RUNS.lock().unwrap().push(Run {
        hash: record.hash.clone(),
        info: record.info.clone(),
        name: record.name.clone(),
        claimed: true,
        made: Instant::now(),
        launcher_started_ms: Some(record.launcher_started_ms),
    });
    save();
    if let Some(key) = desktop_run::key_for(&config, token, &record.info) {
        let _ = access::audit("launch", &[], Some(&key), "you (kept after Keylo restarted)");
    }
    found(&record.info)
}

fn show_window(app: &AppHandle) -> Option<tauri::WebviewWindow> {
    let w = app.get_webview_window("main")?;
    let _ = w.unminimize();
    let _ = w.show();
    let _ = w.set_focus();
    Some(w)
}

fn claim(token: &str, app_id: &str, client: u32) -> Answer {
    let hash = access::hash_of(token);
    let claimed = {
        let mut runs = RUNS.lock().unwrap();
        match runs.iter_mut().find(|r| access::constant_time_eq(r.hash.as_bytes(), hash.as_bytes())) {
            Some(r) if !r.claimed && r.info.app_id == app_id => {
                r.claimed = true;
                r.info.launcher = client;
                r.launcher_started_ms = launcher_started(client);
                Some(r.info.clone())
            }
            _ => None,
        }
    };
    match claimed {
        Some(info) => {
            save();
            found(&info)
        }
        None => Answer::no("That start was already used, or is for another app."),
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
    Answer { ok: true, run: Some(info), token: Some(token), ..Default::default() }
}

fn add(app_id: &str, name: &str, launcher: u32, claimed: bool) -> (String, RunInfo) {
    let (token, key_id) = desktop_run::new_token();
    let info = RunInfo { app_id: app_id.to_string(), key_id, created: desktop_run::now(), launcher };
    let launcher_started_ms = if claimed { launcher_started(launcher) } else { None };
    RUNS.lock().unwrap().push(Run { hash: access::hash_of(&token), info: info.clone(), name: name.to_string(), claimed, made: Instant::now(), launcher_started_ms });
    if claimed {
        save();
    }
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
    // Waiting runs whose launcher has ended are over too.
    let over: Vec<RunRecord> = {
        let mut waiting = WAITING.lock().unwrap();
        let (over, still): (Vec<RunRecord>, Vec<RunRecord>) = waiting.drain(..).partition(|r| !os_apps::process_alive(r.info.launcher));
        *waiting = still;
        over
    };
    let dir = keylo_core::paths::data_dir();
    let changed = ended.iter().any(|r| r.claimed) || !over.is_empty();
    for r in ended.into_iter().filter(|r| r.claimed) {
        record_end(&dir, &r.name, &r.info.key_id);
    }
    for r in over {
        record_end(&dir, &r.name, &r.info.key_id);
    }
    if changed {
        save();
    }
}

fn record_end(dir: &std::path::Path, name: &str, key_id: &str) {
    use keylo_core::changes::{record, Change};
    record(dir, Change::new("key-revoke").target(&format!("{name} ({key_id})")));
}

/// Ends every run for good (the panic cutoff): none of them comes back after a restart, and reads
/// remembered for apps end too.
pub fn end_all() {
    let ended: Vec<Run> = RUNS.lock().unwrap().drain(..).collect();
    let waiting: Vec<RunRecord> = WAITING.lock().unwrap().drain(..).collect();
    let dir = keylo_core::paths::data_dir();
    for r in ended.into_iter().filter(|r| r.claimed) {
        record_end(&dir, &r.name, &r.info.key_id);
    }
    for r in waiting {
        record_end(&dir, &r.name, &r.info.key_id);
    }
    let _ = desktop_run::save_runs_in(&dir, &[]);
    keylo_core::app_reads::forget_in(&dir);
    keylo_core::program_reads::forget_in(&dir);
}

/// Keylo is quitting (or restarting for an update): the runs stop working now, and wait in the
/// data folder for Keylo to start again (see the module docs).
pub fn suspend_all() {
    save();
    RUNS.lock().unwrap().clear();
    WAITING.lock().unwrap().clear();
}
