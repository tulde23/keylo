//! The **Sandboxes** view's backend: runs `keylo shell` in a pseudo-terminal and streams it to the
//! window.
//!
//! The app never runs the agent itself. It asks for your presence, mints the sandbox's scoped,
//! sealed, ephemeral key (as `keylo shell` would), and starts the very same `keylo shell` process the
//! command line does, handing it the key's token in `KEYLO_SHELL_KEY`. That process builds the sandbox
//! (env scrub, credential-store shield, kernel file/network isolation) and runs the agent inside it.
//! The app only draws the terminal and follows the shell's `--events` log (its boundary, each refused
//! connection); secret uses come from the audit log, by the sandbox's key id.
//!
//! Stopping a sandbox kills its process tree and revokes its key here, in case `keylo shell` didn't
//! get to. Quitting the app stops them all.

use std::io::{Read, Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::sync::{LazyLock, Mutex};

use base64::Engine;
use keylo_core::access::{self, KeyScope};
use keylo_core::config::KeyloConfig;
use keylo_core::sandbox_profiles::{self as profiles, SandboxProfile};
use keylo_core::{eq_ic, paths};
use portable_pty::{native_pty_system, ChildKiller, CommandBuilder, MasterPty, PtySize};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tauri::{AppHandle, Emitter, State, WebviewWindow};

use crate::commands::{confirm, err, require_unlocked, Res};
use crate::AppState;

/// How much of a sandbox's output is kept, so the terminal can be redrawn after leaving the view.
const SCROLLBACK: usize = 512 * 1024;

struct Sandbox {
    id: u32,
    title: String,
    folder: String,
    command: Vec<String>,
    started: String,
    running: bool,
    exit_code: Option<i32>,
    key_id: String,
    events: Vec<Value>,
    output: Vec<u8>,
    writer: Option<Box<dyn Write + Send>>,
    master: Option<Box<dyn MasterPty + Send>>,
    killer: Option<Box<dyn ChildKiller + Send + Sync>>,
    /// "app" (its terminal is drawn here) or "terminal" (it runs in your own terminal).
    mode: &'static str,
    /// The `keylo shell` process, once known (to stop a terminal sandbox, and to notice it's gone).
    pid: Option<u32>,
}

static SANDBOXES: LazyLock<Mutex<Vec<Sandbox>>> = LazyLock::new(|| Mutex::new(Vec::new()));
static NEXT_ID: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(1);

#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct SandboxSummary {
    id: u32,
    title: String,
    folder: String,
    command: Vec<String>,
    started: String,
    running: bool,
    exit_code: Option<i32>,
    key_id: String,
    events: Vec<Value>,
    mode: &'static str,
}

impl Sandbox {
    fn summary(&self) -> SandboxSummary {
        SandboxSummary {
            id: self.id,
            title: self.title.clone(),
            folder: self.folder.clone(),
            command: self.command.clone(),
            started: self.started.clone(),
            running: self.running,
            exit_code: self.exit_code,
            key_id: self.key_id.clone(),
            events: self.events.clone(),
            mode: self.mode,
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SandboxInput {
    #[serde(default)]
    secrets: Vec<String>,
    #[serde(default)]
    categories: Vec<String>,
    #[serde(default)]
    isolate_fs: bool,
    #[serde(default)]
    isolate_net: bool,
    #[serde(default)]
    allow_hosts: Vec<String>,
    #[serde(default)]
    shares: Vec<String>,
    folder: String,
    /// The program and its arguments; empty means your shell.
    #[serde(default)]
    command: Vec<String>,
    #[serde(default)]
    title: Option<String>,
    /// Also save these settings as a profile with this name.
    #[serde(default)]
    save_as: Option<String>,
    #[serde(default)]
    expires_days: Option<i64>,
    /// Run it in your own terminal instead of inside Keylo.
    #[serde(default)]
    in_terminal: bool,
    #[serde(default)]
    cols: u16,
    #[serde(default)]
    rows: u16,
}

/// What the launcher needs to know about this machine.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SandboxDefaults {
    /// The shell a "Shell" sandbox runs.
    shell: String,
    home: String,
    /// `--isolate-fs` works here (bubblewrap on Linux, sandbox-exec on macOS).
    files_supported: bool,
    /// Why not, when it isn't.
    files_note: Option<String>,
    /// "kernel" (Linux with bubblewrap, macOS) or "proxy" (a cooperative proxy only).
    network: String,
    /// Terminal coding agents found on this machine (claude, codex, gemini): the Agents page shows its
    /// Sandboxes section when there's one, or a sandbox profile.
    agents_installed: Vec<String>,
    /// What "your terminal" is called here.
    terminal_name: String,
}

fn which(program: &str) -> bool {
    keylo_core::links::process::which(program).is_some()
}

fn default_shell() -> String {
    if cfg!(windows) {
        if which("pwsh") { "pwsh".into() } else { "powershell".into() }
    } else {
        std::env::var("SHELL").ok().filter(|s| !s.is_empty()).unwrap_or_else(|| "/bin/bash".into())
    }
}

#[tauri::command]
pub async fn sandbox_defaults() -> SandboxDefaults {
    let home = std::env::var("HOME").or_else(|_| std::env::var("USERPROFILE")).unwrap_or_default();
    let (files_supported, files_note, network) = if cfg!(target_os = "linux") {
        let bwrap = which("bwrap");
        (
            bwrap,
            (!bwrap).then(|| "Install bubblewrap (e.g. 'apt install bubblewrap') to protect your files.".to_string()),
            if bwrap { "kernel" } else { "proxy" },
        )
    } else if cfg!(target_os = "macos") {
        (true, None, "kernel")
    } else {
        (
            false,
            Some("On Windows, file protection is a command-line preview ('keylo shell --isolate-fs') that AI agents and PowerShell can't run in yet. Your cloud logins are still shielded and credential variables removed; for a hard boundary, run the agent in WSL.".to_string()),
            "proxy",
        )
    };
    let mut agents_installed: Vec<String> = Vec::new();
    if keylo_core::claude_code::find_cli().is_some() {
        agents_installed.push("claude".into());
    }
    for a in ["codex", "gemini"] {
        if which(a) {
            agents_installed.push(a.into());
        }
    }
    let terminal_name = if cfg!(windows) { "your terminal" } else if cfg!(target_os = "macos") { "Terminal" } else { "your terminal" };
    SandboxDefaults { shell: default_shell(), home, files_supported, files_note, network: network.into(), agents_installed, terminal_name: terminal_name.into() }
}

/// On macOS and Linux an app started from the desktop doesn't get your shell's PATH, so `claude` (or
/// whatever you run) wouldn't be found. Ask your login shell for it once.
pub(crate) fn login_path() -> Option<String> {
    static PATH: LazyLock<Option<String>> = LazyLock::new(|| {
        if cfg!(windows) {
            return None;
        }
        let shell = default_shell();
        let out = std::process::Command::new(&shell).args(["-lic", "printf '%s' \"$PATH\""]).stdin(std::process::Stdio::null()).output().ok()?;
        let path = String::from_utf8_lossy(&out.stdout).lines().last().unwrap_or("").trim().to_string();
        (!path.is_empty()).then_some(path)
    });
    PATH.clone()
}

#[tauri::command]
pub async fn sandbox_pick_folder(window: WebviewWindow) -> Res<Option<String>> {
    use tauri_plugin_dialog::DialogExt;
    Ok(window
        .dialog()
        .file()
        .set_parent(&window)
        .set_title("Choose the folder the sandbox works in")
        .blocking_pick_folder()
        .and_then(|p| p.into_path().ok())
        .map(|p| p.display().to_string()))
}

#[tauri::command]
pub async fn sandbox_profiles(state: State<'_, AppState>) -> Res<Vec<SandboxProfile>> {
    require_unlocked(&state)?;
    Ok(profiles::load())
}

#[tauri::command]
pub async fn save_sandbox_profile(window: WebviewWindow, state: State<'_, AppState>, profile: SandboxProfile) -> Res<Vec<SandboxProfile>> {
    require_unlocked(&state)?;
    if profile.name.trim().is_empty() {
        return Err("Give the profile a name.".into());
    }
    confirm(&window, &format!("Keylo: save sandbox profile '{}'", profile.name.trim())).await?;
    let mut list = profiles::load();
    profiles::upsert(&mut list, SandboxProfile { name: profile.name.trim().to_string(), ..profile });
    profiles::save_to(&paths::data_dir(), &list).map_err(err)?;
    Ok(list)
}

#[tauri::command]
pub async fn delete_sandbox_profile(window: WebviewWindow, state: State<'_, AppState>, name: String) -> Res<Vec<SandboxProfile>> {
    require_unlocked(&state)?;
    confirm(&window, &format!("Keylo: delete sandbox profile '{name}'")).await?;
    let mut list = profiles::load();
    list.retain(|p| !eq_ic(&p.name, &name));
    profiles::save_to(&paths::data_dir(), &list).map_err(err)?;
    Ok(list)
}

#[tauri::command]
pub async fn sandboxes() -> Vec<SandboxSummary> {
    SANDBOXES.lock().unwrap().iter().map(Sandbox::summary).collect()
}

/// The terminal output kept for a sandbox (base64), to redraw it.
#[tauri::command]
pub async fn sandbox_output(id: u32) -> Res<String> {
    let list = SANDBOXES.lock().unwrap();
    let s = list.iter().find(|s| s.id == id).ok_or("That sandbox is gone.")?;
    Ok(base64::engine::general_purpose::STANDARD.encode(&s.output))
}

#[tauri::command]
pub async fn sandbox_start(window: WebviewWindow, app: AppHandle, state: State<'_, AppState>, input: SandboxInput) -> Res<SandboxSummary> {
    require_unlocked(&state)?;
    if input.secrets.is_empty() && input.categories.is_empty() {
        return Err("Pick at least one secret or folder for the sandbox to use.".into());
    }
    if input.isolate_fs && cfg!(windows) {
        return Err("On Windows, protecting your files is a command-line preview for now: 'keylo shell --isolate-fs'.".into());
    }
    let folder = input.folder.trim().to_string();
    if folder.is_empty() || !std::path::Path::new(&folder).is_dir() {
        return Err(format!("'{folder}' isn't a folder."));
    }
    let command = if input.command.is_empty() { vec![default_shell()] } else { input.command.clone() };
    let program = std::path::Path::new(&command[0]).file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
    let mut scope: Vec<String> = input.secrets.clone();
    scope.extend(input.categories.iter().map(|c| format!("folder {c}")));

    // The app mints the sandbox's key (after its own presence prompt) when it can hand the token to
    // `keylo shell` privately: always inside Keylo, and on Windows in your terminal too (the app starts
    // that process). On macOS/Linux your terminal is started by the OS, so `keylo shell` asks for
    // Touch ID itself there and mints its own key.
    let premint = !input.in_terminal || cfg!(windows);
    // Profiles are signed policy, so saving one needs the approval too.
    let saving = input.save_as.as_ref().is_some_and(|n| !n.trim().is_empty());
    if premint || saving {
        confirm(&window, &format!("Keylo: start a sandbox for '{program}' that may use {}", scope.join(", "))).await?;
    }

    let id = NEXT_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let title = input.title.clone().filter(|t| !t.trim().is_empty()).unwrap_or_else(|| {
        let base = std::path::Path::new(&folder).file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
        format!("{program} · {base}")
    });

    // The sandbox's key: scoped, sealed and short-lived. `keylo shell` revokes it when the sandbox
    // ends; so does Stop, and quitting the app.
    let (key_id, token) = if premint {
        let mut config = KeyloConfig::load().map_err(err)?;
        // A sandbox in your terminal outlives the app, so its key isn't one the startup sweep of
        // orphaned "keylo sandbox" keys may revoke; `keylo shell` revokes it when it ends.
        let name = if input.in_terminal {
            format!("keylo shell (terminal) {}-{id}", std::process::id())
        } else {
            format!("keylo sandbox {} #{id}", std::process::id())
        };
        let (mut key, token) = access::create(&name, Some(input.expires_days.filter(|d| *d > 0).unwrap_or(1)));
        key.scope = KeyScope::Selected;
        key.secrets = input.secrets.clone();
        key.categories = input.categories.clone();
        key.sandboxed = true;
        let key_id = key.id.clone();
        config.access_keys.push(key);
        config.save().map_err(err)?;
        (key_id, Some(zeroize::Zeroizing::new(token)))
    } else {
        (String::new(), None) // learned from the shell's start event
    };

    if let Some(name) = input.save_as.as_ref().map(|n| n.trim()).filter(|n| !n.is_empty()) {
        let mut list = profiles::load();
        profiles::upsert(
            &mut list,
            SandboxProfile {
                name: name.to_string(),
                secrets: input.secrets.clone(),
                categories: input.categories.clone(),
                all: false,
                isolate_fs: input.isolate_fs,
                isolate_net: input.isolate_net,
                allow_hosts: input.allow_hosts.clone(),
                shares: input.shares.clone(),
                folder: Some(folder.clone()),
                command: input.command.clone(),
                expires_days: input.expires_days,
            },
        );
        let _ = profiles::save_to(&paths::data_dir(), &list);
    }

    let events_path = std::env::temp_dir().join(format!("keylo-sandbox-{}-{id}.jsonl", std::process::id()));
    let _ = std::fs::remove_file(&events_path);
    let mut args: Vec<String> = vec!["shell".into(), "--events".into(), events_path.to_string_lossy().into_owned()];
    // `keylo shell` isolates by default; only an opt-out is passed. Where file isolation can't run,
    // unchecked isn't a choice, so it isn't reported as one (the shell warns it's not enforced here).
    if !input.isolate_fs && (cfg!(target_os = "macos") || (cfg!(target_os = "linux") && which("bwrap"))) {
        args.push("--no-isolate-fs".into());
    }
    if !input.isolate_net {
        args.push("--no-isolate-net".into());
    }
    for h in &input.allow_hosts {
        args.extend(["--allow-host".into(), h.clone()]);
    }
    for s in &input.shares {
        args.extend(["--share".into(), s.clone()]);
    }
    if token.is_none() {
        for s in &input.secrets {
            args.extend(["--secret".into(), s.clone()]);
        }
        for c in &input.categories {
            args.extend(["--category".into(), c.clone()]);
        }
    }
    args.push("--".into());
    args.extend(command.iter().cloned());

    if input.in_terminal {
        let pid = match open_in_terminal(&folder, &args, token.as_deref().map(|t| t.as_str())) {
            Ok(pid) => pid,
            Err(e) => {
                if !key_id.is_empty() {
                    revoke(&key_id);
                }
                return Err(format!("Couldn't open your terminal: {e}"));
            }
        };
        let summary = {
            let mut list = SANDBOXES.lock().unwrap();
            list.push(Sandbox {
                id,
                title,
                folder,
                command,
                started: chrono::Utc::now().to_rfc3339(),
                running: true,
                exit_code: None,
                key_id,
                events: Vec::new(),
                output: Vec::new(),
                writer: None,
                master: None,
                killer: None,
                mode: "terminal",
                pid: pid.as_ref().map(|c| c.id()),
            });
            list.last().unwrap().summary()
        };
        follow_events(app.clone(), id, events_path);
        if let Some(child) = pid {
            wait_for_process(app, id, child);
        }
        return Ok(summary);
    }

    let token = token.expect("minted for an in-app sandbox");
    let started = start_pty(id, &folder, &args, &token, input.cols, input.rows);
    let (master, writer, killer, child) = match started {
        Ok(parts) => parts,
        Err(e) => {
            revoke(&key_id);
            return Err(format!("Couldn't start the sandbox: {e}"));
        }
    };
    let reader = master.try_clone_reader().map_err(|e| e.to_string())?;

    let summary = {
        let mut list = SANDBOXES.lock().unwrap();
        list.push(Sandbox {
            id,
            title,
            folder,
            command,
            started: chrono::Utc::now().to_rfc3339(),
            running: true,
            exit_code: None,
            key_id: key_id.clone(),
            events: Vec::new(),
            output: Vec::new(),
            writer: Some(writer),
            master: Some(master),
            killer: Some(killer),
            mode: "app",
            pid: None,
        });
        list.last().unwrap().summary()
    };

    pump_output(app.clone(), id, reader);
    follow_events(app.clone(), id, events_path.clone());
    wait_for_exit(app, id, child);
    Ok(summary)
}

/// Variables `keylo shell` shouldn't inherit from the app: a NO_COLOR, or an agent session's markers,
/// from whatever started Keylo.
const UNINHERITED_ENV: &[&str] =
    &["NO_COLOR", "CLAUDECODE", "CLAUDE_CODE_ENTRYPOINT", "CLAUDE_CODE_SESSION_ID", "CLAUDE_CODE_CHILD_SESSION", "CLAUDE_PID", "CLAUDE_CODE_MESSAGING_TOKEN", "AI_AGENT"];

/// Starts `keylo shell ARGS` in your own terminal, in `folder`. On Windows the app starts it in a new
/// console (your default terminal, e.g. Windows Terminal), passing the minted key, and returns the
/// process; on macOS/Linux it asks the OS to open Terminal (or your terminal emulator), which runs it
/// — there's no process to return, and `keylo shell` asks for presence itself.
fn open_in_terminal(folder: &str, args: &[String], token: Option<&str>) -> Result<Option<std::process::Child>, String> {
    let keylo = crate::commands::keylo_path();
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NEW_CONSOLE: u32 = 0x0000_0010;
        let mut cmd = std::process::Command::new(&keylo);
        // Not the app's own (piped) stdio: `keylo shell` switches to its new window's console
        // (KEYLO_SHELL_CONSOLE), so the agent gets a real terminal instead of a pipe.
        cmd.args(args)
            .current_dir(folder)
            .creation_flags(CREATE_NEW_CONSOLE)
            .env("KEYLO_SHELL_CONSOLE", "1")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        for v in UNINHERITED_ENV {
            cmd.env_remove(v);
        }
        if let Some(t) = token {
            cmd.env("KEYLO_SHELL_KEY", t);
        }
        return cmd.spawn().map(Some).map_err(|e| e.to_string());
    }
    #[cfg(not(windows))]
    {
        let _ = token; // never put a token on a command line or in a script a terminal shows
        let q = |s: &str| format!("'{}'", s.replace('\'', "'\\''"));
        let line = format!("cd {} && exec {} {}", q(folder), q(&keylo), args.iter().map(|a| q(a)).collect::<Vec<_>>().join(" "));
        #[cfg(target_os = "macos")]
        {
            let apple = line.replace('\\', "\\\\").replace('"', "\\\"");
            let status = std::process::Command::new("osascript")
                .args(["-e", "tell application \"Terminal\" to activate", "-e", &format!("tell application \"Terminal\" to do script \"{apple}\"")])
                .status()
                .map_err(|e| e.to_string())?;
            return if status.success() { Ok(None) } else { Err("Terminal didn't open (allow Keylo to control Terminal in System Settings → Privacy & Security → Automation).".into()) };
        }
        #[cfg(not(target_os = "macos"))]
        {
            let tries: [(&str, &[&str]); 5] = [
                ("x-terminal-emulator", &["-e", "sh", "-c"]),
                ("gnome-terminal", &["--", "sh", "-c"]),
                ("konsole", &["-e", "sh", "-c"]),
                ("xfce4-terminal", &["-x", "sh", "-c"]),
                ("xterm", &["-e", "sh", "-c"]),
            ];
            for (term, pre) in tries {
                if which(term) {
                    std::process::Command::new(term).args(pre).arg(&line).spawn().map_err(|e| e.to_string())?;
                    return Ok(None);
                }
            }
            Err("No terminal emulator was found (tried x-terminal-emulator, gnome-terminal, konsole, xfce4-terminal, xterm).".into())
        }
    }
}

/// For a terminal sandbox the app started itself (Windows): waits for it, then marks it ended and
/// makes sure its key is revoked.
fn wait_for_process(app: AppHandle, id: u32, mut child: std::process::Child) {
    std::thread::spawn(move || {
        let code = child.wait().ok().and_then(|s| s.code());
        mark_ended(&app, id, code);
    });
}

/// Marks a sandbox ended (once), revokes its key, and tells the window.
fn mark_ended(app: &AppHandle, id: u32, code: Option<i32>) {
    let key = {
        let mut list = SANDBOXES.lock().unwrap();
        let Some(s) = list.iter_mut().find(|s| s.id == id) else { return };
        if !s.running {
            return;
        }
        s.running = false;
        s.exit_code = code;
        s.writer = None;
        s.killer = None;
        s.master = None;
        s.key_id.clone()
    };
    if !key.is_empty() {
        revoke(&key);
    }
    let _ = app.emit("keylo://sandbox-exit", ExitEvent { id, code });
}

/// Whether process `pid` is still running (macOS/Linux terminal sandboxes, which the app didn't start).
#[cfg(unix)]
fn alive(pid: u32) -> bool {
    std::process::Command::new("kill").args(["-0", &pid.to_string()]).stderr(std::process::Stdio::null()).status().is_ok_and(|s| s.success())
}

type PtyParts =(Box<dyn MasterPty + Send>, Box<dyn Write + Send>, Box<dyn ChildKiller + Send + Sync>, Box<dyn portable_pty::Child + Send + Sync>);

fn start_pty(_id: u32, folder: &str, args: &[String], token: &str, cols: u16, rows: u16) -> Result<PtyParts, String> {
    let pty = native_pty_system();
    let size = PtySize { rows: rows.max(5), cols: cols.max(20), pixel_width: 0, pixel_height: 0 };
    let pair = pty.openpty(size).map_err(|e| e.to_string())?;
    let mut cmd = CommandBuilder::new(crate::commands::keylo_path());
    cmd.args(args);
    cmd.cwd(folder);
    cmd.env("KEYLO_SHELL_KEY", token);
    cmd.env("TERM", "xterm-256color");
    cmd.env("COLORTERM", "truecolor");
    // This is a color terminal: a NO_COLOR the app inherited from whatever started it wasn't chosen
    // for it. And if Keylo was started from inside an agent session, that session's markers would make
    // the agent in the sandbox think it's nested in it.
    for v in UNINHERITED_ENV {
        cmd.env_remove(v);
    }
    if let Some(path) = login_path() {
        cmd.env("PATH", path);
    }
    let child = pair.slave.spawn_command(cmd).map_err(|e| e.to_string())?;
    drop(pair.slave);
    let killer = child.clone_killer();
    let writer = pair.master.take_writer().map_err(|e| e.to_string())?;
    Ok((pair.master, writer, killer, child))
}

#[derive(Serialize, Clone)]
struct OutputEvent {
    id: u32,
    data: String,
}

fn pump_output(app: AppHandle, id: u32, mut reader: Box<dyn Read + Send>) {
    std::thread::spawn(move || {
        let mut buf = [0u8; 16 * 1024];
        loop {
            let n = match reader.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            let chunk = &buf[..n];
            if let Some(s) = SANDBOXES.lock().unwrap().iter_mut().find(|s| s.id == id) {
                s.output.extend_from_slice(chunk);
                if s.output.len() > SCROLLBACK {
                    let cut = s.output.len() - SCROLLBACK;
                    s.output.drain(..cut);
                }
            }
            let data = base64::engine::general_purpose::STANDARD.encode(chunk);
            let _ = app.emit("keylo://sandbox-output", OutputEvent { id, data });
        }
    });
}

#[derive(Serialize, Clone)]
struct SandboxEvent {
    id: u32,
    event: Value,
}

/// Reads any complete new lines of the events log from `offset`, records and announces them.
fn read_events(app: &AppHandle, id: u32, path: &PathBuf, offset: &mut u64, partial: &mut String) {
    let Ok(mut f) = std::fs::File::open(path) else { return };
    if f.seek(SeekFrom::Start(*offset)).is_err() {
        return;
    }
    let mut text = String::new();
    let Ok(n) = f.read_to_string(&mut text) else { return };
    *offset += n as u64;
    partial.push_str(&text);
    while let Some(nl) = partial.find('\n') {
        let line: String = partial.drain(..=nl).collect();
        let Ok(event) = serde_json::from_str::<Value>(line.trim()) else { continue };
        let mut ended: Option<Option<i32>> = None;
        if let Some(s) = SANDBOXES.lock().unwrap().iter_mut().find(|s| s.id == id) {
            s.events.push(event.clone());
            match event["event"].as_str() {
                // A terminal sandbox's key (when `keylo shell` minted it) and process come from here.
                Some("start") => {
                    if s.key_id.is_empty() {
                        s.key_id = event["keyId"].as_str().unwrap_or_default().to_string();
                    }
                    if s.pid.is_none() {
                        s.pid = event["pid"].as_u64().map(|p| p as u32);
                    }
                }
                Some("end") if s.mode == "terminal" => ended = Some(event["code"].as_i64().map(|c| c as i32)),
                _ => {}
            }
        }
        let _ = app.emit("keylo://sandbox-event", SandboxEvent { id, event });
        if let Some(code) = ended {
            mark_ended(app, id, code);
        }
    }
}

fn follow_events(app: AppHandle, id: u32, path: PathBuf) {
    std::thread::spawn(move || {
        let (mut offset, mut partial) = (0u64, String::new());
        let mut tick = 0u32;
        loop {
            read_events(&app, id, &path, &mut offset, &mut partial);
            let (running, _terminal_pid) = SANDBOXES
                .lock()
                .unwrap()
                .iter()
                .find(|s| s.id == id)
                .map(|s| (s.running, if s.mode == "terminal" { s.pid } else { None }))
                .unwrap_or((false, None));
            // A sandbox in your terminal that the app didn't start (macOS/Linux) can be closed without
            // an "end" event (the window closed): notice its process is gone.
            #[cfg(unix)]
            if running && tick % 8 == 7 {
                if let Some(pid) = _terminal_pid {
                    if !alive(pid) {
                        read_events(&app, id, &path, &mut offset, &mut partial);
                        mark_ended(&app, id, None);
                    }
                }
            }
            tick = tick.wrapping_add(1);
            if !running {
                read_events(&app, id, &path, &mut offset, &mut partial);
                let _ = std::fs::remove_file(&path);
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(250));
        }
    });
}

#[derive(Serialize, Clone)]
struct ExitEvent {
    id: u32,
    code: Option<i32>,
}

fn wait_for_exit(app: AppHandle, id: u32, mut child: Box<dyn portable_pty::Child + Send + Sync>) {
    std::thread::spawn(move || {
        let code = child.wait().ok().map(|s| s.exit_code() as i32);
        // `keylo shell` revokes its key on the way out; mark_ended makes sure, in case it was killed,
        // and closes the terminal (anything still attached to it ends too).
        mark_ended(&app, id, code);
    });
}

/// Removes the sandbox's key if it's still there (no prompt: revoking only takes access away).
fn revoke(key_id: &str) {
    if let Ok(mut c) = KeyloConfig::load() {
        if c.access_keys.iter().any(|k| k.id == key_id) {
            let _ = c.revoke_key(key_id);
        }
    }
}

#[tauri::command]
pub async fn sandbox_write(id: u32, data: String) -> Res<()> {
    let mut list = SANDBOXES.lock().unwrap();
    let s = list.iter_mut().find(|s| s.id == id).ok_or("That sandbox is gone.")?;
    if let Some(w) = s.writer.as_mut() {
        w.write_all(data.as_bytes()).map_err(|e| e.to_string())?;
        let _ = w.flush();
    }
    Ok(())
}

#[tauri::command]
pub async fn sandbox_resize(id: u32, cols: u16, rows: u16) -> Res<()> {
    let list = SANDBOXES.lock().unwrap();
    let s = list.iter().find(|s| s.id == id).ok_or("That sandbox is gone.")?;
    if let Some(m) = s.master.as_ref() {
        m.resize(PtySize { rows: rows.max(5), cols: cols.max(20), pixel_width: 0, pixel_height: 0 }).map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// Stops a sandbox: kills `keylo shell` and closes its terminal (which ends whatever it ran), then
/// revokes its key.
#[tauri::command]
pub async fn sandbox_stop(app: AppHandle, id: u32) -> Res<()> {
    let (key_id, terminal_pid) = {
        let mut list = SANDBOXES.lock().unwrap();
        let s = list.iter_mut().find(|s| s.id == id).ok_or("That sandbox is gone.")?;
        if let Some(k) = s.killer.as_mut() {
            let _ = k.kill();
        }
        s.writer = None;
        s.master = None;
        (s.key_id.clone(), if s.mode == "terminal" { s.pid } else { None })
    };
    // Revoke first: whatever still runs loses Keylo at once, even if ending the process fails.
    if !key_id.is_empty() {
        revoke(&key_id);
    }
    if let Some(pid) = terminal_pid {
        kill_tree(pid);
        mark_ended(&app, id, None);
    }
    Ok(())
}

/// Ends a terminal sandbox's `keylo shell` and what it runs.
fn kill_tree(pid: u32) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let _ = std::process::Command::new("taskkill")
            .args(["/PID", &pid.to_string(), "/T", "/F"])
            .creation_flags(0x0800_0000)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
    }
    #[cfg(unix)]
    {
        let _ = std::process::Command::new("kill").arg(pid.to_string()).status();
    }
}

/// Forgets a finished sandbox (its output and events).
#[tauri::command]
pub async fn sandbox_dismiss(id: u32) -> Res<()> {
    let mut list = SANDBOXES.lock().unwrap();
    if list.iter().any(|s| s.id == id && s.running) {
        return Err("Stop the sandbox first.".into());
    }
    list.retain(|s| s.id != id);
    Ok(())
}

/// At startup: revokes the keys of sandboxes an earlier run of the app started but couldn't stop (it
/// crashed or was killed). Only one Keylo window runs at a time and a sandbox's terminal closes with
/// the app, so no sandbox is still using one of these.
pub fn revoke_orphaned_keys() {
    let Ok(mut c) = KeyloConfig::load() else { return };
    let orphans: Vec<String> =
        c.access_keys.iter().filter(|k| k.sandboxed && k.name.starts_with("keylo sandbox ")).map(|k| k.id.clone()).collect();
    for id in orphans {
        let _ = c.revoke_key(&id);
    }
}

/// Stops every sandbox drawn inside the app (the app is quitting). Sandboxes in your own terminal keep
/// running: they aren't the app's, and `keylo shell` revokes their keys when they end.
pub fn stop_all() {
    let keys: Vec<String> = {
        let mut list = SANDBOXES.lock().unwrap();
        list.iter_mut()
            .filter(|s| s.running && s.mode == "app")
            .map(|s| {
                if let Some(k) = s.killer.as_mut() {
                    let _ = k.kill();
                }
                s.writer = None;
                s.master = None;
                s.key_id.clone()
            })
            .collect()
    };
    for k in keys {
        revoke(&k);
    }
}
