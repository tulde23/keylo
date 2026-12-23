//! keylo apps / keylo launch / keylo call: apps Keylo launches with access to chosen secrets. See
//! keylo_core::apps for the model and keylo_platform::apps for installed apps and shortcuts.

use std::path::Path;

use keylo_core::access::{self, AccessKey, ChangePolicy, KeyScope};
use keylo_core::apps::{self, ConnectedApp};
use keylo_core::categories::CategoryCatalog;
use keylo_core::config::KeyloConfig;
use keylo_core::desktop_run;
use keylo_core::secrets::{SecretDraft, SecretInfo};
use keylo_core::eq_ic;
use keylo_platform::apps as os_apps;
use serde_json::{json, Map, Value};

use crate::args::{Args, CliResult};
use crate::terminal::info;
use crate::{color, fail, usage, Context};

pub fn apps_cmd(c: &mut Context, args: &Args) -> CliResult<i32> {
    let action = args.optional_positional(0).map(|a| a.to_lowercase()).unwrap_or_else(|| "list".into());
    match action.as_str() {
        "list" | "ls" => list(c, args),
        "installed" => installed(args),
        "add" => add(c, args),
        "set" | "edit" | "change" => set(c, args),
        "remove" | "rm" | "delete" => remove(c, args),
        "shortcuts" => shortcuts(c, args),
        "approve" => approve(c, args),
        other => usage!("Unknown 'keylo apps' action '{other}'. Use list, installed, add, set, remove, shortcuts or approve (see keylo help)."),
    }
}

/// An app Keylo started rides your unlock: while Keylo is unlocked its uses go through without a
/// prompt; once Keylo locks (by hand, the screen locking, the session running out, or quitting the
/// Keylo app), the next use asks you to unlock, and the ones after it go through again.
pub fn ride_unlock(config: &KeyloConfig, key: &AccessKey, what: &str) -> keylo_core::Result<()> {
    if key.app.is_none() {
        return Ok(());
    }
    let mut gate = keylo_core::gate::AccessGate::new(config);
    gate.ensure(0, &format!("Unlock Keylo: {} wants to {what}", key.name), false)
}

/// When an app Keylo launched reads a value, the secret's command rules still apply: the app's
/// program has to be on the list, as any other program would.
pub fn check_app_read(config: &KeyloConfig, key: &AccessKey, secrets: &[SecretInfo]) -> CliResult<()> {
    let Some(launch) = &key.app else { return Ok(()) };
    let Some(app) = config.apps.iter().find(|a| a.id == launch.id) else {
        fail!("This app was removed from Keylo, so it can't read secrets any more.")
    };
    let catalog = CategoryCatalog::default();
    if let Some(d) = catalog.deny_command(secrets, std::slice::from_ref(&app.program)) {
        fail!(
            "'{}' may only go to: {}. The app '{}' isn't on that list, so it can't read it. To allow it: keylo apps set '{}' --allow-commands (or keylo set '{}' --allow-command {}).",
            d.secret,
            d.allowed,
            app.name,
            app.name,
            d.secret,
            app.command_rule()
        );
    }
    Ok(())
}

/// Whether a read by an app without a live run may use (or start) a remembered approval
/// (keylo_core::app_reads): its entry covers every secret, the secrets' command rules let its program
/// have them, and its program is still the one you approved.
pub fn app_read_fits(app: &ConnectedApp, secrets: &[SecretInfo], catalog: &CategoryCatalog) -> bool {
    keylo_core::app_reads::covers(app, secrets)
        && catalog.deny_command(secrets, std::slice::from_ref(&app.program)).is_none()
        && apps::fingerprint(Path::new(&app.program)).ok().as_deref() == Some(app.fingerprint.as_str())
}

/// An app Keylo launched asked for secrets its entry in Keylo → Apps doesn't give it. Apps get only
/// what you chose for them: Keylo refuses (no prompt), and says so in a window as well when the app
/// was started from a shortcut and has no console to show it.
pub fn refuse_app(config: &KeyloConfig, key: &AccessKey, secrets: &[SecretInfo]) -> CliResult<()> {
    let Some(launch) = &key.app else { return Ok(()) };
    let message = match config.apps.iter().find(|a| a.id == launch.id) {
        None => "This app was removed from Keylo, so it can't use secrets any more.".to_string(),
        Some(app) => {
            let missing: Vec<&str> = secrets.iter().filter(|s| !key.covers(s)).map(|s| s.name.as_str()).collect();
            let names = if missing.is_empty() { secrets.iter().map(|s| s.name.as_str()).collect() } else { missing };
            format!(
                "Keylo blocked {}: it doesn't have access to {}. To allow it, open Keylo, go to Apps, edit {} and add {}.",
                app.name,
                names.join(", "),
                app.name,
                if names.len() == 1 { "it" } else { "them" }
            )
        }
    };
    alert_app_user(&message);
    fail!("{message}")
}

/// Shows an error in a window when `keylo` runs inside an app it launched (`KEYLO_APP` is set) and
/// has no console to print it to: a shortcut-started app's error would otherwise go nowhere.
pub fn alert_app_user(message: &str) {
    use std::io::IsTerminal;
    if std::env::var_os("KEYLO_APP").is_some() && !std::io::stderr().is_terminal() {
        show_error_box(message);
    }
}

#[cfg(windows)]
fn show_error_box(message: &str) {
    use windows::core::PCWSTR;
    use windows::Win32::UI::WindowsAndMessaging::*;
    let t: Vec<u16> = "Keylo".encode_utf16().chain([0]).collect();
    let m: Vec<u16> = message.encode_utf16().chain([0]).collect();
    unsafe { MessageBoxW(None, PCWSTR(m.as_ptr()), PCWSTR(t.as_ptr()), MB_OK | MB_ICONERROR | MB_SETFOREGROUND | MB_TOPMOST) };
}
#[cfg(not(windows))]
fn show_error_box(_message: &str) {}

// ------------------------------------------------------------------------------ list / installed

fn scope_text(app: &ConnectedApp) -> String {
    if app.scope == KeyScope::All {
        return "every secret".into();
    }
    let mut parts: Vec<String> = app.categories.iter().map(|c| format!("{c}/")).collect();
    parts.extend(app.secrets.iter().cloned());
    if parts.is_empty() { "no secrets".into() } else { parts.join(", ") }
}

fn list(c: &mut Context, args: &Args) -> CliResult<i32> {
    let json = args.flag("json");
    args.throw_on_unknown(Some(1))?;
    if json {
        let rows: Vec<Value> = c
            .config
            .apps
            .iter()
            .map(|a| {
                json!({
                    "name": a.name, "program": a.program, "scope": a.scope, "categories": a.categories, "secrets": a.secrets,
                    "changes": a.changes.as_str(), "shortcuts": a.shortcuts.iter().map(|s| s.path.clone()).collect::<Vec<_>>(),
                    "shortcutsReset": os_apps::reset_shortcuts(a),
                    "running": apps::running(&c.config, &a.id),
                })
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&rows).unwrap_or_default());
        return Ok(0);
    }
    if c.config.apps.is_empty() {
        info("No apps yet. Add one with: keylo apps add NAME --program PATH --secret SECRET (keylo apps installed lists your apps).");
        return Ok(0);
    }
    for a in &c.config.apps {
        let running = apps::running(&c.config, &a.id);
        println!("{}{}", color::bold(&a.name), if running > 0 { format!("  (running{})", if running > 1 { format!(" ×{running}") } else { String::new() }) } else { String::new() });
        println!("  program    {}", a.program);
        println!("  can use    {}", scope_text(a));
        if a.changes != ChangePolicy::Allow {
            println!("  changes    {}", if a.changes == ChangePolicy::Ask { "ask each time" } else { "blocked (read-only)" });
        }
        if !a.shortcuts.is_empty() {
            let reset = os_apps::reset_shortcuts(a).len();
            println!("  shortcuts  {} start it through Keylo", a.shortcuts.len() - reset);
            if reset > 0 {
                println!("             {}", color::yellow(&format!("{reset} start it directly again, so it asks for each secret. Fix: keylo apps shortcuts \"{}\" --rewrite", a.name)));
            }
        }
        println!("  start it   keylo launch \"{}\"", a.name);
    }
    Ok(0)
}

fn installed(args: &Args) -> CliResult<i32> {
    let json = args.flag("json");
    let filter = args.positionals_from(1).join(" ");
    args.throw_on_unknown(None)?;
    let found: Vec<_> = os_apps::installed().into_iter().filter(|a| a.matches(&filter)).collect();
    if json {
        println!("{}", serde_json::to_string_pretty(&found).unwrap_or_default());
        return Ok(0);
    }
    if found.is_empty() {
        info(if filter.is_empty() { "Found no installed apps." } else { "No installed app matches that." });
        return Ok(0);
    }
    let width = found.iter().map(|a| a.name.chars().count()).max().unwrap_or(0).min(40);
    for a in &found {
        println!("{:width$}  {}", a.name, a.program);
    }
    Ok(0)
}

// ------------------------------------------------------------------------------ add / set

/// A program given as a path, or as the name of an installed app.
fn resolve_program(text: &str) -> CliResult<String> {
    let p = Path::new(text.trim().trim_matches('"'));
    if p.is_file() {
        let full = std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
        let s = full.to_string_lossy().into_owned();
        return Ok(s.strip_prefix(r"\\?\").map(str::to_string).unwrap_or(s));
    }
    if p.exists() {
        usage!("{} is a folder; give the program file itself.", p.display());
    }
    let all = os_apps::installed();
    if let Some(a) = all.iter().find(|a| eq_ic(&a.name, text.trim())) {
        return Ok(a.program.clone());
    }
    let hits: Vec<_> = all.iter().filter(|a| a.matches(text)).collect();
    match hits.as_slice() {
        [one] => Ok(one.program.clone()),
        [] => usage!("'{text}' isn't a file or an installed app. List them with: keylo apps installed [FILTER]."),
        many => usage!(
            "'{text}' matches {} installed apps: {}. Give the exact name or the program's path.",
            many.len(),
            many.iter().take(6).map(|a| a.name.as_str()).collect::<Vec<_>>().join(", ")
        ),
    }
}

/// --all / --secret / --category / --changes, as given (None: not given).
struct ScopeArgs {
    all: bool,
    secrets: Vec<String>,
    categories: Vec<String>,
    changes: Option<ChangePolicy>,
}

fn scope_args(args: &Args) -> CliResult<ScopeArgs> {
    let changes = match args.option("changes") {
        None => None,
        Some(t) => match ChangePolicy::parse(&t) {
            Some(p) => Some(p),
            None => usage!("--changes takes allow, ask or block."),
        },
    };
    Ok(ScopeArgs { all: args.flag("all"), secrets: args.options("secret"), categories: args.options("category"), changes })
}

impl ScopeArgs {
    fn given(&self) -> bool {
        self.all || !self.secrets.is_empty() || !self.categories.is_empty()
    }

    /// Applies the scope, checking every secret and folder exists (secrets by their full path).
    fn apply(&self, c: &mut Context, app: &mut ConnectedApp) -> CliResult<()> {
        if self.given() {
            let mut names = Vec::new();
            for s in &self.secrets {
                match c.store.resolve(s)? {
                    Some(i) => {
                        c.refuse_app_only(&i)?;
                        if !names.iter().any(|n: &String| eq_ic(n, &i.name)) {
                            names.push(i.name);
                        }
                    }
                    None => usage!("No secret '{s}'."),
                }
            }
            let catalog = CategoryCatalog::default();
            let all = c.store.list()?;
            for f in &self.categories {
                if !catalog.exists(f.trim().trim_end_matches('/'), &all) {
                    usage!("No folder '{f}'.");
                }
            }
            app.scope = if self.all { KeyScope::All } else { KeyScope::Selected };
            app.secrets = names;
            app.categories = self.categories.iter().map(|f| f.trim().trim_end_matches('/').to_string()).collect();
        }
        if let Some(p) = self.changes {
            app.changes = p;
        }
        Ok(())
    }
}

/// The secrets an app covers.
fn covered(c: &Context, app: &ConnectedApp) -> CliResult<Vec<SecretInfo>> {
    let key = app.scope_key();
    let v = c.visibility();
    Ok(c.store.list()?.into_iter().filter(|s| key.covers(s) && !v.is_app_only(s)).collect())
}

/// Adds the app's program to the command rules that leave it out (for its covered secrets), or warns.
fn fix_command_rules(c: &mut Context, app: &ConnectedApp, allow: bool) -> CliResult<()> {
    let catalog = CategoryCatalog::default();
    let blocked = app.blocked_by_command_rules(&covered(c, app)?, &catalog);
    if blocked.is_empty() {
        return Ok(());
    }
    if !allow {
        info(&color::yellow(&format!(
            "⚠ {} {} a command rule that doesn't list {}, so the app can't read {} directly (it can still hand {} to an allowed program with keylo run). Add --allow-commands to list it.",
            blocked.join(", "),
            if blocked.len() == 1 { "has" } else { "have" },
            app.command_rule(),
            if blocked.len() == 1 { "it" } else { "them" },
            if blocked.len() == 1 { "it" } else { "them" },
        )));
        return Ok(());
    }
    let rule = app.command_rule();
    for name in &blocked {
        let secret = c.store.get(name)?;
        let mut rules = secret.info.commands.clone();
        rules.push(rule.clone());
        let mut d = SecretDraft::from_secret(&secret);
        d.commands = Some(rules);
        c.store.save(&d, Some(name))?;
        info(&format!("Added {rule} to the command rule of '{name}'."));
    }
    Ok(())
}

fn rewrite_shortcuts(app: &mut ConnectedApp) {
    if !os_apps::shortcuts_supported() {
        info("Shortcuts can't be changed on this system. Start the app with: keylo launch NAME.");
        return;
    }
    let keylo = std::path::PathBuf::from(crate::self_path());
    let found = os_apps::find_shortcuts(&app.program, &app.name);
    if found.is_empty() {
        info("Found no shortcuts that start it. Start it with: keylo launch NAME (or make a shortcut to that).");
        return;
    }
    for s in found {
        if s.through_keylo {
            info(&format!("{} ({}) already starts it through Keylo.", s.path, s.place));
            continue;
        }
        match os_apps::rewrite_shortcut(&s.path, &keylo, &app.name, &app.program) {
            Ok(rec) => {
                info(&format!("Changed {} ({}) to start it through Keylo.", s.path, s.place));
                app.shortcuts.retain(|r| r.path != rec.path);
                app.shortcuts.push(rec);
            }
            Err(e) => info(&color::yellow(&format!("⚠ Couldn't change {}: {e}", s.path))),
        }
    }
    // One taskbar ID on all of them, which `keylo launch` starts the app with: then a pinned
    // shortcut and the app's window are one taskbar button.
    let fallback = app.default_app_id();
    app.app_id = os_apps::align_app_ids(&app.program, &app.name, app.app_id.take(), &fallback);
}

fn add(c: &mut Context, args: &Args) -> CliResult<i32> {
    let name = args.positional(1, "app name")?;
    let program = args.option("program");
    let scope = scope_args(args)?;
    let allow_commands = args.flag("allow-commands");
    let with_shortcuts = args.flag("shortcuts");
    args.throw_on_unknown(Some(2))?;
    let Some(program) = program else { usage!("Say which program: keylo apps add NAME --program PATH (or the name of an installed app; keylo apps installed lists them).") };
    apps::check_name(&c.config, &name, None)?;
    let program = resolve_program(&program)?;
    if let Some(other) = c.config.apps.iter().find(|a| apps::same_program(&a.program, &program)) {
        usage!("{program} is already the app '{}'. Change it with: keylo apps set '{}' …", other.name, other.name);
    }
    let mut app = ConnectedApp::new(&name, &program, apps::fingerprint(Path::new(&program))?);
    scope.apply(c, &mut app)?;
    c.mutate_guard(&format!("add the app '{}' ({program}), which may use {}", app.name, scope_text(&app)))?;
    fix_command_rules(c, &app, allow_commands)?;
    if with_shortcuts {
        rewrite_shortcuts(&mut app);
    }
    let name = app.name.clone();
    c.config.apps.push(app);
    c.config.save()?;
    info(&format!("Added '{name}'. Start it with: keylo launch \"{name}\"{}", if with_shortcuts { " (or its shortcuts)." } else { "." }));
    Ok(0)
}

fn find_index(c: &Context, name: &str) -> CliResult<usize> {
    match apps::find(&c.config, name) {
        Some(a) => Ok(c.config.apps.iter().position(|x| x.id == a.id).unwrap_or(0)),
        None => usage!("No app '{name}'. 'keylo apps' lists them."),
    }
}

fn set(c: &mut Context, args: &Args) -> CliResult<i32> {
    let name = args.positional(1, "app name")?;
    let program = args.option("program");
    let rename = args.option("rename");
    let scope = scope_args(args)?;
    let allow_commands = args.flag("allow-commands");
    args.throw_on_unknown(Some(2))?;
    let i = find_index(c, &name)?;
    let mut app = c.config.apps[i].clone();
    if let Some(r) = &rename {
        apps::check_name(&c.config, r, Some(&app.id))?;
        app.name = r.trim().to_string();
    }
    if let Some(p) = &program {
        app.program = resolve_program(p)?;
        app.fingerprint = apps::fingerprint(Path::new(&app.program))?;
    }
    scope.apply(c, &mut app)?;
    if app == c.config.apps[i] && !allow_commands {
        usage!("Nothing to change. Use --program, --rename, --secret/--category/--all, --changes or --allow-commands.");
    }
    c.mutate_guard(&format!("change the app '{}'", c.config.apps[i].name))?;
    fix_command_rules(c, &app, allow_commands)?;
    if rename.is_some() && !app.shortcuts.is_empty() {
        info("Its shortcuts use the old name: run keylo apps shortcuts NAME --rewrite to update them.");
    }
    c.config.apps[i] = app;
    c.config.save()?;
    info("Saved. A run that's already going keeps what it had; the next launch gets this.");
    Ok(0)
}

// ------------------------------------------------------------------------------ remove / shortcuts / approve

fn restore_all(app: &mut ConnectedApp) {
    let mut kept = Vec::new();
    for rec in app.shortcuts.drain(..) {
        match os_apps::restore_shortcut(&rec) {
            Ok(()) => info(&format!("Put back {}.", rec.path)),
            Err(e) => {
                info(&color::yellow(&format!("⚠ Couldn't put back {}: {e}", rec.path)));
                kept.push(rec);
            }
        }
    }
    app.shortcuts = kept;
}

fn remove(c: &mut Context, args: &Args) -> CliResult<i32> {
    let name = args.positional(1, "app name")?;
    args.throw_on_unknown(Some(2))?;
    let i = find_index(c, &name)?;
    let mut app = c.config.apps[i].clone();
    c.mutate_guard(&format!("remove the app '{}'", app.name))?;
    restore_all(&mut app);
    let running: Vec<String> = c.config.access_keys.iter().filter(|k| k.app.as_ref().is_some_and(|a| a.id == app.id)).map(|k| k.id.clone()).collect();
    c.config.apps.remove(i);
    c.config.save()?;
    for id in running {
        let _ = c.config.revoke_key(&id);
    }
    info(&format!("Removed '{}'. It can't use your secrets any more, including a run that's still going.", app.name));
    Ok(0)
}

fn shortcuts(c: &mut Context, args: &Args) -> CliResult<i32> {
    let name = args.positional(1, "app name")?;
    let rewrite = args.flag("rewrite");
    let restore = args.flag("restore");
    args.throw_on_unknown(Some(2))?;
    if rewrite && restore {
        usage!("Pick one: --rewrite or --restore.");
    }
    let i = find_index(c, &name)?;
    let mut app = c.config.apps[i].clone();
    if !rewrite && !restore {
        if !os_apps::shortcuts_supported() {
            info("Shortcuts can't be changed on this system.");
            return Ok(0);
        }
        let found = os_apps::find_shortcuts(&app.program, &app.name);
        if found.is_empty() {
            info("Found no shortcuts that start it.");
        }
        for s in &found {
            println!("{}  {}  ({})", if s.through_keylo { "through Keylo" } else { "direct       " }, s.path, s.place);
        }
        if found.iter().any(|s| !s.through_keylo) {
            info(&format!("Change them with: keylo apps shortcuts \"{}\" --rewrite", app.name));
        }
        return Ok(0);
    }
    c.mutate_guard(&format!("{} the shortcuts of '{}'", if rewrite { "change" } else { "put back" }, app.name))?;
    if rewrite {
        rewrite_shortcuts(&mut app);
    } else {
        restore_all(&mut app);
    }
    c.config.apps[i] = app;
    c.config.save()?;
    Ok(0)
}

fn approve(c: &mut Context, args: &Args) -> CliResult<i32> {
    let name = args.positional(1, "app name")?;
    args.throw_on_unknown(Some(2))?;
    let i = find_index(c, &name)?;
    let now = apps::fingerprint(Path::new(&c.config.apps[i].program))?;
    if now == c.config.apps[i].fingerprint {
        info("It hasn't changed since you approved it.");
        return Ok(0);
    }
    c.mutate_guard(&format!("allow the new version of '{}' ({})", c.config.apps[i].name, c.config.apps[i].program))?;
    c.config.apps[i].fingerprint = now;
    c.config.save()?;
    info("Approved this version.");
    Ok(0)
}

// ------------------------------------------------------------------------------ launch

pub fn launch_cmd(c: &mut Context, args: &Args) -> CliResult<i32> {
    // Shortcuts Keylo rewrote pass --shortcut (see keylo_core::apps::launch_arguments).
    let from_shortcut = args.flag("shortcut");
    let name = args.positional(0, "app name")?;
    args.throw_on_unknown(Some(1))?;
    if access::is_present_in_environment() || keylo_core::gate::is_sealed_context() {
        usage!("An app or agent can't launch another app through Keylo; start it yourself.");
    }
    let i = find_index(c, &name)?;
    let app = c.config.apps[i].clone();
    if !Path::new(&app.program).is_file() {
        fail!("{} isn't there any more. If the app moved, point Keylo at it: keylo apps set \"{}\" --program PATH", app.program, app.name);
    }
    // Clear out keys of earlier runs whose launcher was killed (revoking needs no approval).
    for id in apps::stale_launch_keys(&c.config, &os_apps::process_alive) {
        let _ = c.config.revoke_key(&id);
    }
    let now = apps::fingerprint(Path::new(&app.program))?;
    let changed = now != app.fingerprint;

    // A start the Keylo app vouches for skips the approval: you started it there (the click is the
    // consent), or a shortcut did while Keylo is unlocked and you allowed that. A changed program
    // never does. The run's key then lives in the Keylo app's memory, not in the config.
    let run = if changed { None } else { vouched_run(&app, from_shortcut) };

    let (token, key, via) = match run {
        Some((token, run)) => {
            let Some(key) = desktop_run::key_for(&c.config, &token, &run) else { fail!("{} was removed from Keylo.", app.name) };
            (token, key, if from_shortcut { "shortcut" } else { "you (app)" })
        }
        None => {
            if changed {
                info(&color::yellow(&format!("{} changed since you approved it (an update?). Approve this version to start it.", app.program)));
                c.mutate_guard(&format!("start '{}': its program changed since you approved it. Allow this version?", app.name))?;
                c.config.apps[i].fingerprint = now;
            } else {
                c.mutate_guard(&format!("start '{}', which may use {}", app.name, scope_text(&app)))?;
            }
            let (key, token) = app.launch_key(std::process::id());
            c.config.access_keys.push(key.clone());
            c.config.save()?;
            (token, key, "you (cli)")
        }
    };
    let stored = c.config.access_keys.iter().any(|k| k.id == key.id);
    let _ = access::audit("launch", &[], Some(&key), via);

    detach_console();
    // Windows: started with the taskbar ID its shortcuts carry, so it groups under a pinned one.
    let app_id = app.app_id.clone().or_else(os_apps::own_app_id);
    let me = crate::self_path();
    let result = os_apps::spawn_and_wait(
        &app.program,
        &args.rest,
        &[(access::ENVIRONMENT_VARIABLE, token.as_str()), ("KEYLO_APP", app.name.as_str()), ("KEYLO_EXE", me.as_str())],
        &["KEYLO_SHELL_KEY", keylo_core::gate::SEALED_ENV, desktop_run::RUN_ENV],
        app_id.as_deref(),
    );
    // The run is over: its key goes, whatever happened. (A run the Keylo app holds ends there when
    // this process does.)
    if stored {
        let _ = c.config.revoke_key(&key.id);
    }
    match result {
        Ok(code) => Ok(code),
        Err(e) => {
            // The console is gone (detach_console), so say it in a window as well.
            let message = format!("Couldn't start {}: {e}", app.program);
            if !std::io::IsTerminal::is_terminal(&std::io::stderr()) {
                show_error_box(&message);
            }
            fail!("{message}")
        }
    }
}

/// The run the Keylo app vouches for, if any: the one it made when you started the app there
/// (`KEYLO_DESKTOP_RUN`), or, from a shortcut, a new one when "Shortcuts start apps without asking"
/// is on and Keylo is unlocked. A start from a terminal or an agent gets none, and asks.
fn vouched_run(app: &ConnectedApp, from_shortcut: bool) -> Option<(String, desktop_run::RunInfo)> {
    use desktop_run::{ask, Request};
    if let Some(token) = std::env::var(desktop_run::RUN_ENV).ok().filter(|t| !t.trim().is_empty()) {
        let answer = ask(&Request::Claim { token: token.clone(), app_id: app.id.clone() });
        return match answer {
            Some(a) if a.ok => a.run.map(|r| (token, r)),
            _ => {
                info("keylo: Keylo couldn't confirm this start; asking instead.");
                None
            }
        };
    }
    if !from_shortcut || !desktop_run::shortcuts_start_without_asking(&KeyloConfig::load().ok()?) {
        return None;
    }
    let a = ask(&Request::Start { app_id: app.id.clone() }).filter(|a| a.ok)?;
    Some((a.token?, a.run?))
}

/// Started from a shortcut, keylo has a console window of its own: let it go, so only the app shows.
/// (From a terminal, the console is shared and stays.)
#[cfg(windows)]
fn detach_console() {
    use windows::Win32::System::Console::{FreeConsole, GetConsoleProcessList};
    let mut pids = [0u32; 4];
    if unsafe { GetConsoleProcessList(&mut pids) } == 1 {
        let _ = unsafe { FreeConsole() };
    }
}
#[cfg(not(windows))]
fn detach_console() {}

// ------------------------------------------------------------------------------ call

/// keylo call [METHOD] URL --auth SECRET …: an API call with a secret, made by Keylo. For an app Keylo
/// launched (or any holder of an access key); the app never sees the secret.
pub fn call_cmd(c: &mut Context, args: &Args) -> CliResult<i32> {
    let auth = args.option("auth");
    let scheme = args.option("scheme");
    let auth_name = args.option("auth-name");
    let username = args.option("username");
    let headers = args.options("header");
    let query = args.options("query");
    let uses = args.options("use");
    let body = args.option("body");
    let reason = args.option("reason");
    let timeout = args.option("timeout");
    args.throw_on_unknown(Some(2))?;
    if c.key().is_none() {
        usage!("keylo call is for apps Keylo starts and for agents: it needs their access key in {}. To call an API yourself, use keylo run with curl.", access::ENVIRONMENT_VARIABLE);
    }
    let (method, url) = match (args.optional_positional(0), args.optional_positional(1)) {
        (Some(m), Some(u)) => (m.to_uppercase(), u),
        (Some(u), None) => ("GET".to_string(), u),
        _ => usage!("Use: keylo call [METHOD] URL --auth SECRET (see keylo help)."),
    };
    let mut m = Map::new();
    m.insert("url".into(), json!(url));
    m.insert("method".into(), json!(method));
    if let Some(secret) = auth {
        let mut a = Map::new();
        a.insert("secret".into(), json!(secret));
        if let Some(s) = scheme {
            a.insert("scheme".into(), json!(s.to_lowercase()));
        }
        if let Some(n) = auth_name {
            a.insert("name".into(), json!(n));
        }
        if let Some(u) = username {
            a.insert("username".into(), json!(u));
        }
        m.insert("auth".into(), Value::Object(a));
    }
    let pairs = |list: &[String], sep: char, what: &str| -> CliResult<Map<String, Value>> {
        let mut out = Map::new();
        for item in list {
            let Some((k, v)) = item.split_once(sep) else { usage!("{what} expects {}, got '{item}'.", if sep == ':' { "'Name: value'" } else { "NAME=VALUE" }) };
            out.insert(k.trim().to_string(), json!(v.trim()));
        }
        Ok(out)
    };
    if !headers.is_empty() {
        m.insert("headers".into(), Value::Object(pairs(&headers, ':', "--header")?));
    }
    if !query.is_empty() {
        m.insert("query".into(), Value::Object(pairs(&query, '=', "--query")?));
    }
    if !uses.is_empty() {
        m.insert("secrets".into(), Value::Object(pairs(&uses, '=', "--use")?));
    }
    if let Some(b) = body {
        // JSON stays JSON (sent with Content-Type: application/json); anything else is sent as text.
        let v = serde_json::from_str::<Value>(&b).ok().filter(|v| v.is_object() || v.is_array()).unwrap_or(Value::String(b));
        m.insert("body".into(), v);
    }
    if let Some(r) = reason {
        m.insert("reason".into(), json!(r));
    }
    if let Some(t) = timeout {
        match t.parse::<i64>() {
            Ok(n) => m.insert("timeout_seconds".into(), json!(n)),
            Err(_) => usage!("--timeout takes a number of seconds."),
        };
    }
    crate::mcp::call_once(m)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::args::CliError;
    use keylo_core::access::SecretOperation;

    fn info(name: &str, category: &str) -> SecretInfo {
        SecretInfo {
            custom_fields: Vec::new(),
            tags: Vec::new(),
            visibility: None,
            name: name.into(),
            category: Some(category.into()),
            username: None,
            notes: None,
            updated_at: chrono::Utc::now(),
            created_at: None,
            secret_changed_at: None,
            last_used_at: None,
            size: 0,
            storage: keylo_core::secrets::StorageKind::CredentialManager,
            icon: None,
            color: None,
            type_id: None,
            fields: Default::default(),
            egress: Vec::new(),
            commands: Vec::new(),
            policy_tampered: false,
            binary: None,
        }
    }

    fn message(r: CliResult<()>) -> String {
        match r {
            Err(CliError::Keylo(e)) => e.to_string(),
            Err(CliError::Usage(m)) => m,
            Ok(()) => panic!("expected a refusal"),
        }
    }

    #[test]
    fn an_app_is_refused_secrets_it_was_not_given() {
        let mut config = KeyloConfig::default();
        let mut app = ConnectedApp::new("Doughjo", r"C:\Apps\doughjo.exe", String::new());
        app.scope = KeyScope::Selected;
        app.categories = vec!["Chrome".into()];
        config.apps.push(app.clone());
        let (key, _) = app.launch_key(1);

        let chrome = info("Chrome/site", "Chrome");
        let etrade = info("brokers/etrade", "brokers");
        assert!(key.allows(SecretOperation::Run, std::slice::from_ref(&chrome)));
        let both = [chrome, etrade];
        assert!(!key.allows(SecretOperation::Run, &both));

        let m = message(refuse_app(&config, &key, &both));
        assert!(m.contains("Keylo blocked Doughjo: it doesn't have access to brokers/etrade."), "{m}");
        assert!(!m.contains("Chrome/site"), "{m}");

        config.apps.clear();
        assert!(message(refuse_app(&config, &key, &both)).contains("was removed from Keylo"));
    }

    #[test]
    fn a_remembered_read_fits_only_the_apps_own_secrets_and_its_approved_program() {
        let dir = std::env::temp_dir().join(format!("keylo-app-read-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let program = dir.join("doughjo.exe");
        std::fs::write(&program, b"version 1").unwrap();
        let mut app = ConnectedApp::new("Doughjo", &program.to_string_lossy(), apps::fingerprint(&program).unwrap());
        app.categories = vec!["Chrome".into()];
        let catalog = CategoryCatalog::in_dir(&dir);
        let chrome = info("Chrome/site", "Chrome");
        let etrade = info("brokers/etrade", "brokers");
        assert!(app_read_fits(&app, std::slice::from_ref(&chrome), &catalog));
        assert!(!app_read_fits(&app, &[chrome.clone(), etrade], &catalog), "outside its entry");
        assert!(!app_read_fits(&app, &[], &catalog));
        // A secret limited to another program.
        let mut aws_only = chrome.clone();
        aws_only.commands = vec!["aws".into()];
        assert!(!app_read_fits(&app, &[aws_only], &catalog), "command rules bind it");
        // The program changed (an update you haven't approved).
        std::fs::write(&program, b"version 2").unwrap();
        assert!(!app_read_fits(&app, &[chrome], &catalog), "changed program");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn only_an_apps_run_token_is_an_app_caller() {
        let mut config = KeyloConfig::default();
        config.apps.push(ConnectedApp::new("Doughjo", r"C:\Apps\doughjo.exe", String::new()));
        let (run, _) = desktop_run::new_token();
        assert!(keylo_core::app_reads::caller(&config, Some(&run), Some("Doughjo")).is_some());
        // An agent's access key, or the MCP server's: never.
        let (_, agent) = access::create("Claude Code", None);
        assert!(keylo_core::app_reads::caller(&config, Some(&agent), Some("Doughjo")).is_none());
        assert!(keylo_core::app_reads::caller(&config, None, Some("Doughjo")).is_none());
    }
}
