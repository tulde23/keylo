//! Agents → Launched by Keylo: apps Keylo starts with access to chosen secrets (see
//! keylo_core::apps). Adding one is a single screen: the app from the installed list, what it may
//! use, what happens to API calls that change something, its command rules and its shortcuts, all
//! saved under one approval.

use std::path::{Path, PathBuf};

use keylo_core::access::{ChangePolicy, KeyScope};
use keylo_core::apps::{self, ConnectedApp, InstalledApp};
use keylo_core::categories::CategoryCatalog;
use keylo_core::config::KeyloConfig;
use keylo_core::secrets::{SecretDraft, SecretInfo};
use keylo_core::store::SecretStore;
use keylo_core::visibility::Visibility;
use keylo_platform::apps::{self as os_apps, FoundShortcut};
use serde::{Deserialize, Serialize};
use tauri::{State, WebviewWindow};

use crate::commands::{confirm, err, keylo_path, require_unlocked, Res};
use crate::AppState;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppDto {
    id: String,
    name: String,
    program: String,
    scope: KeyScope,
    categories: Vec<String>,
    secrets: Vec<String>,
    changes: ChangePolicy,
    created: String,
    /// Shortcuts Keylo changed to start it.
    shortcuts: Vec<String>,
    /// Those that start it directly again (an update made them anew) and couldn't be repaired.
    shortcuts_reset: Vec<String>,
    /// Runs going on now.
    running: usize,
    /// The program isn't where it was.
    missing: bool,
    /// The program changed since you approved it (an update?): the next launch asks.
    changed: bool,
}

fn dto(config: &KeyloConfig, a: &ConnectedApp) -> AppDto {
    let path = Path::new(&a.program);
    let missing = !path.is_file();
    AppDto {
        id: a.id.clone(),
        name: a.name.clone(),
        program: a.program.clone(),
        scope: a.scope,
        categories: a.categories.clone(),
        secrets: a.secrets.clone(),
        changes: a.changes,
        created: a.created.to_rfc3339(),
        shortcuts: a.shortcuts.iter().map(|s| s.path.clone()).collect(),
        shortcuts_reset: os_apps::reset_shortcuts(a),
        running: apps::running(config, &a.id) + crate::desktop_runs::running(&a.id),
        missing,
        changed: !missing && apps::fingerprint(path).is_ok_and(|f| f != a.fingerprint),
    }
}

#[tauri::command]
pub async fn connected_apps(state: State<'_, AppState>) -> Res<Vec<AppDto>> {
    require_unlocked(&state)?;
    tauri::async_runtime::spawn_blocking(|| {
        let mut config = KeyloConfig::load().map_err(err)?;
        // Runs whose launcher was killed: their keys go (revoking needs no approval).
        for id in apps::stale_launch_keys(&config, &os_apps::process_alive) {
            let _ = config.revoke_key(&id);
        }
        let keylo = PathBuf::from(keylo_path());
        for a in &config.apps {
            os_apps::repair_shortcuts_logged(a, &keylo);
        }
        Ok(config.apps.iter().map(|a| dto(&config, a)).collect())
    })
    .await
    .map_err(|e| e.to_string())?
}

/// A program's icon for the page, from Keylo's icon cache (read from the program the first time,
/// and again when it changes; a missing program keeps the icon saved earlier).
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IconDto {
    /// A data: URL (PNG; SVG for some Linux apps).
    data_url: String,
    /// The file it came from ("doughjo.exe").
    source: String,
    /// The program is gone: this is the icon saved earlier.
    saved: bool,
}

pub(crate) fn icon_of(program: &str, app_name: Option<&str>) -> Option<IconDto> {
    use base64::Engine;
    let c = keylo_core::app_icons::icon(program, || keylo_platform::app_icons::read(program, app_name))?;
    Some(IconDto {
        data_url: format!("data:{};base64,{}", c.mime, base64::engine::general_purpose::STANDARD.encode(&c.bytes)),
        source: c.source,
        saved: c.saved,
    })
}

/// The icon of an app you added (None: it has none, and the page draws a lettered tile).
#[tauri::command]
pub async fn app_icon(state: State<'_, AppState>, id: String) -> Res<Option<IconDto>> {
    require_unlocked(&state)?;
    let config = KeyloConfig::load().map_err(err)?;
    let Some(app) = config.apps.iter().find(|a| a.id == id).cloned() else { return Ok(None) };
    tauri::async_runtime::spawn_blocking(move || icon_of(&app.program, Some(&app.name))).await.map_err(|e| e.to_string())
}

/// The icon of an installed program (the suggestions on the empty Apps page).
#[tauri::command]
pub async fn program_icon(state: State<'_, AppState>, path: String) -> Res<Option<IconDto>> {
    require_unlocked(&state)?;
    if !Path::new(&path).is_file() {
        return Ok(None);
    }
    tauri::async_runtime::spawn_blocking(move || icon_of(&path, None)).await.map_err(|e| e.to_string())
}

/// The program of a connected AI app (an MCP client's id, or `claude-code`), for its icon on the
/// Agents page: its usual install folder or command first, else the system's list of installed apps.
/// With no id (a plain access key), `name` is looked up in that list, by its exact name.
#[tauri::command]
pub async fn agent_program(state: State<'_, AppState>, id: Option<String>, name: String) -> Res<Option<String>> {
    require_unlocked(&state)?;
    tauri::async_runtime::spawn_blocking(move || {
        if let Some(p) = id.as_deref().and_then(keylo_core::mcp_clients::find_program) {
            return Some(p.to_string_lossy().into_owned());
        }
        let names: Vec<String> = match id.as_deref() {
            Some(id) => keylo_core::mcp_clients::program_hints(id).map(|h| h.names.iter().map(|n| n.to_string()).collect()).unwrap_or_default(),
            None => vec![name],
        };
        if names.iter().all(|n| n.trim().is_empty()) {
            return None;
        }
        os_apps::installed()
            .into_iter()
            .find(|a| names.iter().any(|n| n.trim().eq_ignore_ascii_case(a.name.trim())) && Path::new(&a.program).is_file())
            .map(|a| a.program)
    })
    .await
    .map_err(|e| e.to_string())
}

/// The installed apps, from the system's own list (filtered in the UI).
#[tauri::command]
pub async fn installed_apps(state: State<'_, AppState>) -> Res<Vec<InstalledApp>> {
    require_unlocked(&state)?;
    tauri::async_runtime::spawn_blocking(os_apps::installed).await.map_err(|e| e.to_string())
}

/// A program on this computer, offered as a command rule (Command control's picker).
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalProgram {
    /// The rule that allows it ("fastlane"): its base name, which is what rules match.
    rule: String,
    /// Where it is, for its icon and for people to see which program the name finds.
    path: String,
    /// An app's own name ("Fluxon"), for apps in Keylo → Apps and installed apps.
    label: Option<String>,
    /// "app" (in Keylo → Apps), "installed" (the system's list) or "path" (on PATH).
    source: &'static str,
    /// It runs any script it's given (a shell, `node`, `python`): allowing it allows them all.
    runs_any: bool,
}

/// The programs on this computer, for the command picker: your apps in Keylo → Apps first, then
/// installed apps, then everything on PATH. One entry per rule, as a rule matches by name.
#[tauri::command]
pub async fn local_programs(state: State<'_, AppState>) -> Res<Vec<LocalProgram>> {
    require_unlocked(&state)?;
    let config = KeyloConfig::load().map_err(err)?;
    tauri::async_runtime::spawn_blocking(move || {
        use keylo_core::command::{path_programs, rule_for, runs_any_script};
        let mut seen = std::collections::HashSet::new();
        let mut out = Vec::new();
        let mut add = |path: String, label: Option<String>, source: &'static str| {
            let rule = rule_for(&path);
            if !rule.is_empty() && seen.insert(rule.clone()) {
                out.push(LocalProgram { runs_any: runs_any_script(&rule), rule, path, label, source });
            }
        };
        for a in &config.apps {
            add(a.program.clone(), Some(a.name.clone()), "app");
        }
        for a in os_apps::installed() {
            if Path::new(&a.program).is_file() {
                add(a.program, Some(a.name), "installed");
            }
        }
        if let Some(path) = std::env::var_os("PATH") {
            for (_, p) in path_programs(&path) {
                add(p.to_string_lossy().into_owned(), None, "path");
            }
        }
        out
    })
    .await
    .map_err(|e| e.to_string())
}

/// A program file, for an app that isn't in the list.
#[tauri::command]
pub async fn pick_program(window: WebviewWindow) -> Res<Option<String>> {
    use tauri_plugin_dialog::DialogExt;
    let mut d = window.dialog().file().set_parent(&window).set_title("Choose the app's program");
    if cfg!(windows) {
        d = d.add_filter("Programs", &["exe"]);
    }
    let picked: Option<PathBuf> = d.blocking_pick_file().and_then(|p| p.into_path().ok());
    Ok(picked.map(|p| {
        let s = std::fs::canonicalize(&p).unwrap_or(p).to_string_lossy().into_owned();
        s.strip_prefix(r"\\?\").map(str::to_string).unwrap_or(s)
    }))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppInput {
    /// None: a new app.
    id: Option<String>,
    name: String,
    program: String,
    scope: KeyScope,
    categories: Vec<String>,
    secrets: Vec<String>,
    #[serde(default)]
    changes: ChangePolicy,
    /// Add the program to the command rules that leave it out.
    #[serde(default)]
    allow_commands: bool,
    /// Change its shortcuts to start it through Keylo.
    #[serde(default)]
    shortcuts: bool,
}

/// What saving would do, for the screen to show before you approve: its shortcuts, and the secrets
/// whose command rules leave the program out.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppPlan {
    shortcuts: Vec<FoundShortcut>,
    shortcuts_supported: bool,
    blocked_by_commands: Vec<String>,
    command_rule: String,
}

fn reachable() -> Res<Vec<SecretInfo>> {
    let config = KeyloConfig::load().map_err(err)?;
    let v = Visibility::load(&config);
    Ok(SecretStore::default().list().map_err(err)?.into_iter().filter(|s| !v.is_app_only(s)).collect())
}

fn draft(input: &AppInput) -> ConnectedApp {
    let mut a = ConnectedApp::new(&input.name, &input.program, String::new());
    a.scope = input.scope;
    a.categories = input.categories.clone();
    a.secrets = input.secrets.clone();
    a.changes = input.changes;
    a
}

#[tauri::command]
pub async fn app_plan(state: State<'_, AppState>, input: AppInput) -> Res<AppPlan> {
    require_unlocked(&state)?;
    tauri::async_runtime::spawn_blocking(move || {
        let a = draft(&input);
        let key = a.scope_key();
        let covered: Vec<SecretInfo> = reachable()?.into_iter().filter(|s| key.covers(s)).collect();
        let name = KeyloConfig::load().ok().and_then(|c| input.id.as_ref().and_then(|id| c.apps.iter().find(|x| &x.id == id).map(|x| x.name.clone()))).unwrap_or_else(|| a.name.clone());
        Ok(AppPlan {
            shortcuts: if input.program.is_empty() { Vec::new() } else { os_apps::find_shortcuts(&input.program, &name) },
            shortcuts_supported: os_apps::shortcuts_supported(),
            blocked_by_commands: a.blocked_by_command_rules(&covered, &CategoryCatalog::default()),
            command_rule: a.command_rule(),
        })
    })
    .await
    .map_err(|e| e.to_string())?
}

/// What saving did besides the app itself, for the screen to report.
#[derive(Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct SaveReport {
    id: String,
    rules_added: Vec<String>,
    shortcuts_changed: Vec<String>,
    problems: Vec<String>,
}

fn rewrite(app: &mut ConnectedApp, report: &mut SaveReport) {
    let keylo = PathBuf::from(keylo_path());
    for s in os_apps::find_shortcuts(&app.program, &app.name).into_iter().filter(|s| !s.through_keylo) {
        match os_apps::rewrite_shortcut(&s.path, &keylo, &app.name, &app.program) {
            Ok(rec) => {
                report.shortcuts_changed.push(format!("{} ({})", s.path, s.place));
                app.shortcuts.retain(|r| r.path != rec.path);
                app.shortcuts.push(rec);
            }
            Err(e) => report.problems.push(format!("Couldn't change {}: {e}", s.path)),
        }
    }
    // One taskbar ID on all of them, which `keylo launch` starts the app with (see align_app_ids).
    let fallback = app.default_app_id();
    app.app_id = os_apps::align_app_ids(&app.program, &app.name, app.app_id.take(), &fallback);
}

fn restore(app: &mut ConnectedApp, report: &mut SaveReport) {
    let mut kept = Vec::new();
    for rec in app.shortcuts.drain(..) {
        if let Err(e) = os_apps::restore_shortcut(&rec) {
            report.problems.push(format!("Couldn't put back {}: {e}", rec.path));
            kept.push(rec);
        }
    }
    app.shortcuts = kept;
}

/// Adds or changes an app: everything on the screen, under one approval.
#[tauri::command]
pub async fn save_app(window: WebviewWindow, state: State<'_, AppState>, input: AppInput) -> Res<SaveReport> {
    require_unlocked(&state)?;
    let config = KeyloConfig::load().map_err(err)?;
    let existing = input.id.as_ref().and_then(|id| config.apps.iter().find(|a| &a.id == id)).cloned();
    if input.id.is_some() && existing.is_none() {
        return Err("That app was removed.".into());
    }
    apps::check_name(&config, &input.name, input.id.as_deref()).map_err(err)?;
    if !Path::new(&input.program).is_file() {
        return Err(format!("{} isn't a program file.", input.program));
    }
    if let Some(other) = config.apps.iter().find(|a| apps::same_program(&a.program, &input.program) && Some(&a.id) != input.id.as_ref()) {
        return Err(format!("That program is already the app '{}'.", other.name));
    }
    let message = match &existing {
        None => format!("Keylo: add the app '{}'", input.name.trim()),
        Some(a) => format!("Keylo: change the app '{}'", a.name),
    };
    confirm(&window, &message).await?;
    tauri::async_runtime::spawn_blocking(move || {
        let mut config = KeyloConfig::load().map_err(err)?;
        let mut report = SaveReport::default();
        let fingerprint = apps::fingerprint(Path::new(&input.program)).map_err(err)?;
        let mut app = match existing {
            Some(mut a) => {
                let renamed = a.name != input.name.trim();
                a.name = input.name.trim().to_string();
                if !apps::same_program(&a.program, &input.program) || a.fingerprint != fingerprint {
                    a.program = input.program.clone();
                    a.fingerprint = fingerprint;
                }
                a.scope = input.scope;
                a.categories = input.categories.clone();
                a.secrets = input.secrets.clone();
                a.changes = input.changes;
                // Shortcuts carry the name: a renamed app's are rewritten (put back, then changed).
                if renamed && !a.shortcuts.is_empty() {
                    restore(&mut a, &mut report);
                }
                a
            }
            None => {
                let mut a = draft(&input);
                a.fingerprint = fingerprint;
                a
            }
        };
        if input.allow_commands {
            let key = app.scope_key();
            let covered: Vec<SecretInfo> = reachable()?.into_iter().filter(|s| key.covers(s)).collect();
            let store = SecretStore::default();
            let rule = app.command_rule();
            for name in app.blocked_by_command_rules(&covered, &CategoryCatalog::default()) {
                let result = store.get(&name).and_then(|secret| {
                    let mut rules = secret.info.commands.clone();
                    rules.push(rule.clone());
                    let mut d = SecretDraft::from_secret(&secret);
                    d.commands = Some(rules);
                    store.save(&d, Some(&name))
                });
                match result {
                    Ok(_) => report.rules_added.push(name),
                    Err(e) => report.problems.push(format!("Couldn't add {rule} to the command rule of '{name}': {e}")),
                }
            }
        }
        if input.shortcuts && os_apps::shortcuts_supported() {
            rewrite(&mut app, &mut report);
        } else if !input.shortcuts && !app.shortcuts.is_empty() {
            restore(&mut app, &mut report);
        }
        report.id = app.id.clone();
        // Read its icon now, while the program is surely there, so it stays if the program moves.
        let _ = icon_of(&app.program, Some(&app.name));
        match config.apps.iter_mut().find(|a| a.id == app.id) {
            Some(slot) => *slot = app,
            None => config.apps.push(app),
        }
        config.save().map_err(err)?;
        Ok(report)
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Removes an app: its shortcuts are put back and a run in progress loses access.
#[tauri::command]
pub async fn remove_app(window: WebviewWindow, state: State<'_, AppState>, id: String) -> Res<Vec<String>> {
    require_unlocked(&state)?;
    let config = KeyloConfig::load().map_err(err)?;
    let Some(app) = config.apps.iter().find(|a| a.id == id).cloned() else { return Ok(Vec::new()) };
    confirm(&window, &format!("Keylo: remove the app '{}'", app.name)).await?;
    tauri::async_runtime::spawn_blocking(move || {
        let mut config = KeyloConfig::load().map_err(err)?;
        let mut app = app;
        let mut report = SaveReport::default();
        restore(&mut app, &mut report);
        let runs: Vec<String> = config.access_keys.iter().filter(|k| k.app.as_ref().is_some_and(|a| a.id == id)).map(|k| k.id.clone()).collect();
        config.apps.retain(|a| a.id != id);
        config.save().map_err(err)?;
        for k in runs {
            let _ = config.revoke_key(&k);
        }
        Ok(report.problems)
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Starts an app through Keylo (`keylo launch`). Your click is the approval, so it doesn't ask: this
/// window makes the run and hands `keylo launch` its token (see crate::desktop_runs). A program that
/// changed since you approved it still asks, there.
#[tauri::command]
pub async fn launch_app(state: State<'_, AppState>, id: String) -> Res<()> {
    require_unlocked(&state)?;
    let config = KeyloConfig::load().map_err(err)?;
    let Some(app) = config.apps.iter().find(|a| a.id == id) else { return Err("That app was removed.".into()) };
    let unchanged = apps::fingerprint(Path::new(&app.program)).is_ok_and(|f| f == app.fingerprint);
    let mut cmd = std::process::Command::new(keylo_path());
    cmd.args(["launch", &app.name]).stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null());
    // What this window runs under must not reach the app (it gets its own key).
    cmd.env_remove(keylo_core::access::ENVIRONMENT_VARIABLE).env_remove(keylo_core::gate::SEALED_ENV).env_remove("KEYLO_SHELL_KEY");
    let token = unchanged.then(|| crate::desktop_runs::make(&app.id, &app.name));
    if let Some(t) = &token {
        cmd.env(keylo_core::desktop_run::RUN_ENV, t);
    }
    if let Some(dir) = Path::new(&app.program).parent() {
        cmd.current_dir(dir);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // no console window
    }
    match cmd.spawn() {
        Ok(child) => {
            if let Some(t) = &token {
                crate::desktop_runs::set_launcher(t, child.id());
            }
            Ok(())
        }
        Err(e) => {
            if let Some(t) = &token {
                crate::desktop_runs::drop_run(t);
            }
            Err(format!("Couldn't start keylo: {e}"))
        }
    }
}
