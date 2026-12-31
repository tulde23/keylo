//! keylo: the command line for Keylo's secrets, and (keylo mcp) the MCP server for AI agents.

mod apps_cmd;
mod args;
mod browser_host;
mod color;
mod headless_cmd;
mod help;
mod log_cmd;
mod logo;
mod mcp;
mod mfa_cmd;
mod policy_cmd;
mod proxy;
mod runner;
mod shell_agent;
mod ssh_agent_cmd;
mod sync_cmd;
mod tag_cmd;
mod taint;
mod terminal;
mod vaults;
#[cfg(windows)]
mod win_sandbox;

use std::collections::BTreeMap;
use std::process::ExitCode;

use args::{Args, CliError, CliResult};
use keylo_core::access::{self, AccessKey, KeyScope, SecretOperation};
use keylo_core::config::{HelloMode, KeyloConfig};
use keylo_core::gate::{verifier_name, AccessGate, ChangeKind};
use keylo_core::platform;
use keylo_core::posture::{self, PostureLevel};
use keylo_core::links::{self, VaultEnvironment};
use keylo_core::refs::SecretReference;
use keylo_core::secrets::{SecretDraft, SecretInfo};
use keylo_core::store::{normalize_name, SecretStore};
use keylo_core::types::{self, SecretTypeCatalog, SecretTypeDefinition};
use keylo_core::categories::CategoryCatalog;
use keylo_core::visibility::{self, Visibility};
use keylo_core::{backup, eq_ic, paths, search, Error};
use terminal::info;
use zeroize::Zeroizing;

const FLAGS: &[&str] = &[
    "clip", "yes", "overwrite", "delete-originals", "flat", "plain", "all", "json", "force", "dry-run",
    "password-stdin", "new-passphrase", "both", "add-to-claude", "help", "stdio", "ask", "no-ask", "check", "set",
    "sync", "off", "verbose", "allow-clear", "clear", "allow-command-clear", "no-scrub-env", "no-shield-fs", "isolate-fs", "isolate-net", "no-isolate-fs", "no-isolate-net", "reveal",
    "follow", "path", "delete-missing", "restore-missing", "local", "allow-commands", "shortcuts", "rewrite", "restore", "devices", "readers", "alerts", "verify",
    "new-vault",
];

/// De-duplicates rules case-insensitively, keeping first-seen order.
fn dedupe_rules(rules: Vec<String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for r in rules {
        if !out.iter().any(|o| o.eq_ignore_ascii_case(&r)) {
            out.push(r);
        }
    }
    out
}

/// Reads `--allow <rule>`, `--allow-service <id>` (both repeatable) and `--allow-clear` into an
/// egress-allowlist override. `None` leaves the secret's current policy unchanged; `Some(rules)`
/// replaces it (empty clears).
fn egress_override(args: &Args) -> CliResult<Option<Vec<String>>> {
    if args.flag("allow-clear") {
        return Ok(Some(Vec::new()));
    }
    let mut allow = args.options("allow");
    for id in args.options("allow-service") {
        match keylo_core::services::find(&id) {
            Some(svc) => allow.extend(svc.egress),
            None => usage!("No known service '{id}'. Run `keylo services` for the list."),
        }
    }
    if allow.is_empty() {
        return Ok(None);
    }
    for r in &allow {
        if !keylo_core::egress::valid(r) {
            return Err(CliError::Usage(format!(
                "Invalid rule '{r}'. Use host[/path] with optional methods, e.g. 'api.github.com', '*.github.com', or 'GET,POST api.github.com/repos/'."
            )));
        }
    }
    Ok(Some(dedupe_rules(allow)))
}

/// Reads `--allow-command <rule>`, `--command-service <id>` (both repeatable) and
/// `--allow-command-clear` into a command-allowlist override, the `run_with_secrets` counterpart of
/// [`egress_override`]. `None` leaves the current policy unchanged; `Some(rules)` replaces it.
fn command_override(args: &Args) -> CliResult<Option<Vec<String>>> {
    if args.flag("allow-command-clear") {
        return Ok(Some(Vec::new()));
    }
    let mut allow = args.options("allow-command");
    for id in args.options("command-service") {
        match keylo_core::services::find(&id) {
            Some(svc) if !svc.commands.is_empty() => allow.extend(svc.commands),
            Some(_) => usage!("'{id}' has no known CLI to allow (it's an API-only service). Use --allow-service for its egress instead."),
            None => usage!("No known service '{id}'. Run `keylo services` for the list."),
        }
    }
    if allow.is_empty() {
        return Ok(None);
    }
    for r in &allow {
        if !keylo_core::command::valid(r) {
            return Err(CliError::Usage(format!(
                "Invalid command rule '{r}'. Use a program name, optionally with leading arguments, e.g. 'aws' or 'git push'."
            )));
        }
    }
    Ok(Some(dedupe_rules(allow)))
}

fn usage_text() -> String {
    help::usage_text()
}

fn main() -> ExitCode {
    keylo_platform::install();
    // Started by the app in a terminal window of its own (Windows): use that window's console, not
    // the handles the app passed, and keep the window open after a failure so it can be read. Removed
    // here so nothing the sandbox runs inherits it.
    let own_console = std::env::var_os("KEYLO_SHELL_CONSOLE").is_some();
    if own_console {
        std::env::remove_var("KEYLO_SHELL_CONSOLE");
        adopt_console();
    }
    let code = main_inner();
    if own_console && code != 0 {
        info("
Press Enter to close this window.");
        let _ = std::io::stdin().read_line(&mut String::new());
    }
    ExitCode::from(code)
}

/// Points stdin/stdout/stderr at this process's own console window (what a child inherits too).
#[cfg(windows)]
fn adopt_console() {
    use std::os::windows::io::IntoRawHandle;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::System::Console::{SetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE};
    let open = |name: &str| std::fs::OpenOptions::new().read(true).write(true).open(name).ok().map(|f| HANDLE(f.into_raw_handle()));
    if let (Some(input), Some(output)) = (open("CONIN$"), open("CONOUT$")) {
        unsafe {
            let _ = SetStdHandle(STD_INPUT_HANDLE, input);
            let _ = SetStdHandle(STD_OUTPUT_HANDLE, output);
            let _ = SetStdHandle(STD_ERROR_HANDLE, output);
        }
    }
}
#[cfg(not(windows))]
fn adopt_console() {}

fn main_inner() -> u8 {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    // Started by a browser for the Keylo extension (native messaging): no terminal, JSON on stdio,
    // and every request goes on to the Keylo app.
    if browser_host::caller(&argv).is_some() {
        keylo_platform::set_terminal_prompts(false);
        keylo_core::diag::init("browser");
        return browser_host::serve(&argv) as u8;
    }
    // A store that needs a passphrase (Linux's vault file) may ask on the terminal, except from the
    // MCP server (its stdin and stdout are the agent's) and the clipboard clearer.
    let command = argv.first().map(|a| a.to_lowercase()).unwrap_or_default();
    keylo_platform::set_terminal_prompts(!matches!(command.as_str(), "mcp" | "__clip-clear"));
    // The diagnostic log names the process "mcp" for the MCP server, "cli" otherwise. (Not the
    // in-sandbox network bridge: it runs inside a namespace without the data folder.)
    if command != "__net-bridge" {
        keylo_core::diag::init(if command == "mcp" { "mcp" } else { "cli" });
        keylo_core::diag::install_panic_hook();
    }
    // Who the audit log says made this process's changes (the MCP server names its key in `serve`).
    keylo_core::changes::set_actor("you (cli)");
    match run(&argv) {
        Ok(code) => code as u8,
        Err(CliError::Usage(m)) => {
            info(&format!("{} {m}", color::red("keylo:")));
            2
        }
        Err(CliError::Keylo(e)) => {
            keylo_core::diag::log_error(if command.is_empty() { "keylo" } else { &command }, &e);
            info(&format!("{} {e}", color::red("keylo:")));
            if let Some(hint) = vault_problem_hint(&e.to_string(), &command) {
                info(&format!("{}  {hint}", color::dim("      ")));
            }
            1
        }
    }
}

/// A plain next step under an error that means the vault itself can't be used (damaged, changed
/// outside Keylo, its key gone), so `keylo list` on a broken vault points somewhere instead of
/// ending at SQLite's words. Not for a missing vault (its message already names 'keylo recover'),
/// nor under `keylo recover` itself.
fn vault_problem_hint(message: &str, command: &str) -> Option<&'static str> {
    use keylo_core::vault_marker::{classify, Problem};
    if command == "recover" {
        return None;
    }
    Some(match classify(message)? {
        Problem::Missing => return None,
        Problem::Damaged => "Keylo's vault file looks damaged. Run 'keylo recover' to see the ways back.",
        Problem::Untrusted => "Keylo's vault was changed outside Keylo. Run 'keylo recover' to see the ways back.",
        Problem::KeyMissing => "The key that opens Keylo's vault is gone. Run 'keylo recover' to see the ways back.",
    })
}

fn run(argv: &[String]) -> CliResult<i32> {
    let Some(first) = argv.first() else {
        logo::print_banner(2);
        println!();
        println!("{}", usage_text());
        return Ok(0);
    };
    let command = first.to_lowercase();
    let args = Args::parse(&argv[1..], FLAGS)?;
    if args.flag("help") || matches!(command.as_str(), "help" | "-h" | "--help" | "/?") {
        println!("{}", usage_text());
        return Ok(0);
    }

    // Before the vault opens: without a keyring that asks for a passphrase, and scripts, package checks
    // and install.sh only want the version.
    if matches!(command.as_str(), "version" | "--version" | "-v") {
        println!("keylo {}", keylo_core::build_version!());
        return Ok(0);
    }

    // Internal: the in-netns egress forwarder for the Linux kernel-enforced sandbox. Runs *inside*
    // bwrap's network namespace (no vault access needed), so handle it before Context init.
    if command == "__net-bridge" {
        return net_bridge_cmd(&args);
    }
    // The diagnostic log needs no vault, so it works even when the rest of Keylo can't start.
    if matches!(command.as_str(), "log" | "logs") {
        return log_cmd::log_cmd(&args);
    }
    // Where to send feedback: links only, no vault.
    if command == "feedback" {
        args.throw_on_unknown(None)?;
        let version = keylo_core::build_version!();
        let platform = keylo_core::feedback::system();
        let s = keylo_core::feedback::Source { app: "Command line", version: &version, platform: &platform };
        println!("Report a problem:  {}", keylo_core::feedback::bug_url(s));
        println!("Suggest an idea:   {}", keylo_core::feedback::idea_url());
        println!("Ask a question:    {}", keylo_core::feedback::question_url());
        println!("Email:             {}", keylo_core::feedback::SUPPORT_EMAIL);
        println!("\nThe links fill in your Keylo version and system, nothing else. Never paste a secret's value.");
        return Ok(0);
    }
    // The SSH agent runs in the Keylo app; its relay and status read no secrets (the agent asks you).
    if command == "ssh-agent" {
        return ssh_agent_cmd::ssh_agent_cmd(&args);
    }
    // Registering the browser extension's host reads no secrets either.
    if matches!(command.as_str(), "browser" | "browsers") {
        return browser_cmd(&args);
    }

    let mut c = Context::new()?;
    // While the screen is locked nobody is at the keyboard: end the unlock (the session, the change
    // window, a master-passphrase vault's shared key) as the app does when the screen locks, so a
    // CLI-only setup is covered too and nothing started meanwhile can ride it.
    if keylo_platform::is_screen_locked() {
        c.gate.lock();
        keylo_platform::lock_store();
    }
    // A command an agent started (its shell tool, or anything without a terminal) uses a value only
    // after a fresh presence check, never on the strength of your unlock session. The MCP server is
    // an agent by definition and authorizes through its access key instead.
    if command != "mcp" {
        c.gate.set_agent_context(agent_context());
    }
    policy_cmd::warn_if_tampered(&command, &args);
    refuse_if_left_out(&c.config, &command)?;
    match command.as_str() {
        "list" | "ls" | "search" => list(&mut c, &args),
        "categories" | "cats" => categories(&mut c, &args),
        "folder" | "folders" => folder_cmd(&mut c, &args),
        "services" | "apis" => services_cmd(&c, &args),
        "types" => types_cmd(&c, &args),
        "get" => get(&mut c, &args),
        "otp" | "totp" => otp_cmd(&mut c, &args),
        "mfa" => mfa_cmd::mfa_cmd(&mut c, &args),
        "set" | "add" => set(&mut c, &args),
        "edit" => edit(&mut c, &args),
        "rm" | "delete" | "remove" => remove(&mut c, &args),
        "mv" | "move" | "rename" => move_cmd(&mut c, &args),
        "tag" => tag_cmd::tag_cmd(&mut c, &args, false),
        "tags" => tag_cmd::tag_cmd(&mut c, &args, true),
        "run" => run_cmd(&mut c, &args),
        "apps" | "app" => apps_cmd::apps_cmd(&mut c, &args),
        "launch" => apps_cmd::launch_cmd(&mut c, &args),
        "call" => apps_cmd::call_cmd(&mut c, &args),
        "shell" | "sandbox" => shell_cmd(&mut c, &args),
        "keys" | "key" => keys(&mut c, &args),
        "mcp" => {
            if args.flag("stdio") || terminal::input_redirected() {
                mcp::serve(c)
            } else {
                mcp::explain(&c.config);
                Ok(0)
            }
        }
        "unlock" => unlock(&mut c, &args),
        "passphrase" => passphrase_cmd(&mut c, &args),
        "lock" => {
            args.throw_on_unknown(None)?;
            c.gate.lock();
            keylo_platform::lock_store();
            info("Locked.");
            Ok(0)
        }
        "status" => status(&c, &args),
        "audit" | "security" => audit(&mut c, &args),
        "update" => update_cmd(&args),
        "sync" => sync_cmd::sync_cmd(&mut c, &args),
        "headless" => headless_cmd::headless_cmd(&mut c, &args),
        "policy" => policy_cmd::policy_cmd(&mut c, &args),
        "config" => config_cmd(&mut c, &args),
        "__clip-clear" => clip_clear(&args),
        "__hello-selftest" => {
            args.throw_on_unknown(None)?;
            info(&keylo_platform::hello_selftest()?);
            Ok(0)
        }
        "import" => import_cmd(&mut c, &args),
        "backup" | "export" => backup_cmd(&mut c, &args),
        "restore" => restore_cmd(&mut c, &args),
        "recover" => recover_cmd(&mut c, &args),
        "export-passwords" => export_passwords_cmd(&mut c, &args),
        "link" => vaults::link(&mut c, &args),
        "push" => vaults::push(&mut c, &args),
        "provider" | "providers" => vaults::provider_cmd(&mut c, &args),
        _ => usage!("Unknown command '{first}'. Run 'keylo help'."),
    }
}

/// Refuses the command when Keylo is set not to be used this way (Settings → Security profile → How
/// will you use Keylo?): the command line at all, or agents, apps and sandboxes. The refusal is logged
/// to the activity log. Commands that read no secrets and change nothing (version, status, lock,
/// update) always work.
fn refuse_if_left_out(config: &KeyloConfig, command: &str) -> CliResult<()> {
    use keylo_core::profile::{check, usage, Integration, Usage};
    if usage(config) == Usage::All || matches!(command, "version" | "--version" | "-v" | "status" | "lock" | "update" | "__clip-clear" | "__hello-selftest") {
        return Ok(());
    }
    let agent = agent_context();
    let (integration, who) = match command {
        "mcp" => (Integration::Agent, "an MCP client".to_string()),
        "launch" => (Integration::App, "an app (keylo launch)".to_string()),
        "shell" | "sandbox" => (Integration::Sandbox, "a sandbox (keylo shell)".to_string()),
        _ if access::is_present_in_environment() => (Integration::Agent, "an access key".to_string()),
        _ => match agent {
            Some(why) => (Integration::Agent, format!("an agent ({why})")),
            None => (Integration::CommandLine, "you (cli)".to_string()),
        },
    };
    check(&keylo_core::paths::data_dir(), integration, &[], &who)?;
    Ok(())
}

/// Whether an AI agent started this command: an agent's markers, an access key or an agent program
/// among the ancestors. A program that merely has no terminal (a script, a build tool) isn't one, so
/// it isn't asked for `--reason`.
fn ai_agent() -> bool {
    let ancestors: Vec<String> = platform::current().processes().current(24).into_iter().map(|p| p.executable_name).collect();
    keylo_core::gate::agent_reason(&|n| std::env::var_os(n).is_some_and(|v| !v.is_empty()), &ancestors, true).is_some()
}

/// An agent's reason as the identity prompt shows it: one line, at most 200 characters.
fn clip_reason(reason: &str) -> String {
    let line = reason.split_whitespace().collect::<Vec<_>>().join(" ");
    if line.chars().count() > 200 { line.chars().take(200).collect::<String>() + "…" } else { line }
}

/// Why this command looks like an agent's rather than yours, if it does (see
/// [`keylo_core::gate::agent_reason`]).
fn agent_context() -> Option<String> {
    use std::io::IsTerminal;
    let interactive = std::io::stdin().is_terminal() || std::io::stdout().is_terminal() || std::io::stderr().is_terminal();
    let ancestors: Vec<String> = platform::current().processes().current(24).into_iter().map(|p| p.executable_name).collect();
    keylo_core::gate::agent_reason(&|n| std::env::var_os(n).is_some_and(|v| !v.is_empty()), &ancestors, interactive)
}

/// The program that called this command ([`Context::calling_program`]).
struct CallingProgram {
    pid: u32,
    started_ms: i64,
    image: String,
}

pub struct Context {
    pub config: KeyloConfig,
    pub store: SecretStore,
    pub types: SecretTypeCatalog,
    pub gate: AccessGate,
    /// A fresh presence check was made in this process (so a change can be signed now).
    fresh: bool,
    /// You just allowed an agent's one-time code use with a fresh check ([`Context::code_rule`]): the
    /// authorization that follows doesn't ask a second time.
    code_approved: bool,
    /// This use isn't one to remember for a program (a one-time code): it asks each time.
    one_use: bool,
    /// What `keylo run`, `get` or `set` tells the approval window when an agent started it
    /// ([`Context::agent_window`]). None for every other command, which asks as before.
    pub ask: Option<AgentAsk>,
}

/// What an agent's `keylo run`, `get` or `set` shows in Keylo's approval window: the reason it gave
/// (`--reason`), the command `keylo run` will start, and for `keylo set` whether it adds a secret or
/// overwrites one.
#[derive(Default)]
pub struct AgentAsk {
    pub reason: Option<String>,
    pub command: Option<String>,
    /// `keylo set`: "add" or "overwrite", and the secret's name.
    pub write: Option<(&'static str, String)>,
}

impl AgentAsk {
    /// The `--reason` option (blank counts as none).
    pub fn from(args: &Args) -> Self {
        let reason = args.option("reason").map(|r| r.trim().to_string()).filter(|r| !r.is_empty());
        AgentAsk { reason, ..Default::default() }
    }
}

/// A command line as the approval window shows it: arguments with spaces or quotes are quoted.
fn shown_command(argv: &[String]) -> String {
    argv.iter()
        .map(|a| if a.is_empty() || a.chars().any(|c| c.is_whitespace() || c == '"' || c == '\'') { format!("\"{}\"", a.replace('"', "\\\"")) } else { a.clone() })
        .collect::<Vec<_>>()
        .join(" ")
}

impl Context {
    pub fn new() -> CliResult<Self> {
        let mut config = KeyloConfig::load()?;
        let store = SecretStore::default();
        // One-time upgrade to path identity (a secret's name is its full folder path). Gated by a
        // config marker, so only the first launch after the upgrade scans the store; best-effort —
        // a transient failure just retries next launch, and it never touches secret values.
        let _ = keylo_core::migrate::to_paths_if_needed(&store, &mut config, &keylo_core::paths::data_dir());
        let gate = AccessGate::new(&config);
        Ok(Context { config, store, types: SecretTypeCatalog::default(), gate, fresh: false, code_approved: false, one_use: false, ask: None })
    }

    /// The access key in KEYLO_ACCESS_KEY, if it's valid and unexpired.
    pub fn key(&self) -> Option<AccessKey> {
        access::from_environment(&self.config).cloned()
    }

    /// For read-only commands: unlock for browsing (names and details, never values). Access keys
    /// never apply, and a standing session unlock is accepted.
    pub fn browse(&mut self) -> CliResult<()> {
        Ok(self.gate.ensure(0, "Unlock Keylo", false)?)
    }

    /// For commands that change a GUARD (allowlists, access keys, apps, app-only visibility,
    /// settings, providers, environments, sync, headless, policy, sandboxes, a restore): always a
    /// FRESH presence check, never a standing session unlock or the change window. Held to
    /// proof-of-presence so a co-resident process (an agent sharing your unlocked session) can't
    /// weaken a guard silently. Access keys never apply to a change. One fresh check per process
    /// covers it: a data change that turns out to touch a guard asks once, not twice.
    pub fn mutate_guard(&mut self, what: &str) -> CliResult<()> {
        if self.fresh {
            return Ok(());
        }
        self.gate.confirm_change(0, &format!("Keylo: {what}"), ChangeKind::Guard)?;
        self.fresh = true;
        Ok(())
    }

    /// For commands that change a secret's DATA (add, edit, move, rename, delete it, set its one-time
    /// code, link it): a fresh presence check, which opens the change window; inside the window
    /// these go through without asking (`change-window-minutes`, 0 = always ask). The window never
    /// covers a guard: a command whose change touches one also calls [`Context::mutate_guard`], and
    /// a signed write made while riding the window asks for its own approval (see keylo_core::policy).
    pub fn mutate_data(&mut self, what: &str) -> CliResult<()> {
        if self.fresh {
            return Ok(());
        }
        // An agent's `keylo set`: Keylo's approval window says whether it adds or overwrites. The
        // window verified you, but not in this process: like riding the change window, that gives
        // this process no power to sign a rule change (one asks for its own approval).
        if let Some((_, name)) = self.ask.as_ref().and_then(|a| a.write.clone()) {
            let names = [name];
            if self.agent_window(SecretOperation::Run, &names)? {
                keylo_core::policy::note_riding_window();
                let _ = access::audit("set", &names, self.key().as_ref(), "you allowed it in the approval window");
                return Ok(());
            }
        }
        self.fresh = self.gate.confirm_change(0, &format!("Keylo: {what}"), ChangeKind::Data)?;
        Ok(())
    }

    /// Whether moving `info` to `target` touches a guard: its own rules move with it (signed), or the
    /// move changes its folder's rules, grants or sandbox profiles.
    pub fn move_touches_guard(&self, info: &SecretInfo, target: &str) -> bool {
        if info.name == target {
            return false;
        }
        let own_rules = !info.egress.is_empty() || !info.commands.is_empty() || info.visibility.is_some();
        own_rules || keylo_core::relocate::rename_needs_approval(&keylo_core::paths::data_dir(), &info.name, target)
    }

    /// What this caller may see: everything but app-only secrets once unlocked; for a caller with an
    /// access key, only what the key covers (without prompting); otherwise prompts. App-only secrets
    /// are never listed here: only the Keylo app shows them.
    pub fn visible_secrets(&mut self) -> CliResult<Vec<SecretInfo>> {
        if !self.gate.is_unlocked() {
            if let Some(key) = self.key() {
                let covered = self.store.list()?.into_iter().filter(|s| key.covers(s)).collect();
                return Ok(self.visibility().reachable(covered));
            }
        }
        self.browse()?;
        Ok(self.visibility().reachable(self.store.list()?))
    }

    /// Which secrets only the Keylo app may show.
    pub fn visibility(&self) -> Visibility {
        Visibility::load(&self.config)
    }

    /// Refuses a secret that's set to Keylo app only: the CLI can't read, use or change it.
    pub fn refuse_app_only(&self, info: &SecretInfo) -> CliResult<()> {
        self.refuse_any_app_only(std::slice::from_ref(info))
    }

    pub fn refuse_any_app_only(&self, secrets: &[SecretInfo]) -> CliResult<()> {
        let v = self.visibility();
        if let Some(s) = secrets.iter().find(|s| v.is_app_only(s)) {
            fail!("{}", visibility::refusal(&s.name));
        }
        Ok(())
    }

    /// Allows a value operation via the access key (audited) or the identity check.
    pub fn authorize(&mut self, op: SecretOperation, secrets: &[SecretInfo], what: &str) -> CliResult<()> {
        let names: Vec<String> = secrets.iter().map(|s| s.name.clone()).collect();
        self.authorize_uses(op, secrets, what, false, &names)
    }

    /// As [`authorize`], for uses that may be in an environment: with `always_ask` (an "always ask"
    /// environment such as prod) the key doesn't count. `logged` names them for the audit log
    /// ("orders-db@prod").
    pub fn authorize_uses(&mut self, op: SecretOperation, secrets: &[SecretInfo], what: &str, always_ask: bool, logged: &[String]) -> CliResult<()> {
        self.refuse_any_app_only(secrets)?;
        let code_ok = std::mem::take(&mut self.code_approved);
        if let Some(key) = self.key() {
            let allowed = key.allows(op, secrets);
            if !always_ask && allowed {
                if op == SecretOperation::Get {
                    apps_cmd::check_app_read(&self.config, &key, secrets)?;
                }
                apps_cmd::ride_unlock(&self.config, &key, what)?;
                access::audit(op.as_str(), logged, Some(&key), if key.app.is_some() { "app" } else { "access key" })?;
                return Ok(());
            }
            // An app gets only the secrets you gave it in Keylo → Apps; anything else is refused, not
            // asked about. (A secret it has in an "always ask" environment still asks, below.)
            if key.app.is_some() && !allowed {
                apps_cmd::refuse_app(&self.config, &key, secrets)?;
            }
        } else if access::refused_by_sandbox(&self.config) {
            fail!("this runs inside a Keylo sandbox (keylo shell), where only the sandbox's own access key works; {} holds a different one.", access::ENVIRONMENT_VARIABLE);
        } else if access::is_present_in_environment() {
            info(&format!(
                "keylo: {} isn't a valid, unexpired access key; asking {} instead.",
                access::ENVIRONMENT_VARIABLE,
                platform::current().verifier_name()
            ));
        }
        if code_ok {
            // You just allowed it with a fresh check (code_rule): once is enough.
            let _ = access::audit(op.as_str(), logged, self.key().as_ref(), "you allowed it");
            return Ok(());
        }
        // An app Keylo started whose run the Keylo app no longer vouches for (it quit, or you said
        // no to keeping the run after it restarted): a read you approve is remembered for that app
        // for a few minutes. Never for an "always ask" environment.
        if !always_ask && self.app_read(op, secrets, what, logged)? {
            return Ok(());
        }
        let one_use = std::mem::take(&mut self.one_use);
        let program = self.calling_program();
        if let Some(p) = program.as_ref().filter(|_| !always_ask && !one_use) {
            if self.program_read(p, op, secrets, what, logged)? {
                return Ok(());
            }
        }
        // An app you added, started some other way: say why it asks, and fix its shortcuts if an
        // update reset them.
        let started_directly = program.as_ref().and_then(|p| self.config.apps.iter().find(|a| keylo_core::apps::same_program(&a.program, &p.image)));
        let what = &match started_directly {
            Some(app) => {
                keylo_platform::apps::repair_shortcuts_logged(app, std::path::Path::new(&self_path()));
                format!("{what}. {0} wasn't started from Keylo, so it asks each time. Start {0} from Keylo to stop this", app.name)
            }
            None => what.to_string(),
        };
        // An agent's `keylo run` or `get`: Keylo's approval window, as for MCP, with the command and
        // the reason. The window verifies you itself.
        if self.agent_window(op, logged)? {
            let _ = access::audit(op.as_str(), logged, self.key().as_ref(), "you allowed it in the approval window");
            return Ok(());
        }
        let what = &match self.ask.as_ref().and_then(|a| a.reason.as_deref()) {
            Some(r) if self.gate.agent_context().is_some() => format!("{what} (reason given: {})", clip_reason(r)),
            _ => what.to_string(),
        };
        // Reveal operations (printing/copying/exporting a value) always require a FRESH presence check
        // — they never ride a standing session unlock, so a co-resident process can't silently read a
        // value out of an unlocked vault; only a human proving presence right now can. Use operations
        // (run) may ride the session unlock for your convenience, bounded by the command allowlist.
        if op.reveals_value() {
            self.gate.confirm(0, &format!("Keylo: {what}"))?;
        } else {
            self.gate.ensure(0, &format!("Keylo: {what}"), true)?;
        }
        // Your own direct access is logged too, so the audit trail is complete.
        let _ = access::audit(op.as_str(), logged, None, "you (cli)");
        Ok(())
    }

    /// A read by an app Keylo started, without a live run (see keylo_core::app_reads): rides an
    /// approval remembered for that run of that app, or asks you once (naming the app) and remembers
    /// it. False when this isn't such a read, or it's one the app's entry doesn't cover: the caller
    /// then asks as before.
    fn app_read(&mut self, op: SecretOperation, secrets: &[SecretInfo], what: &str, logged: &[String]) -> CliResult<bool> {
        use keylo_core::app_reads;
        if op == SecretOperation::Browse || self.gate.is_sealed() || self.key().is_some() {
            return Ok(false);
        }
        let token = std::env::var(access::ENVIRONMENT_VARIABLE).ok();
        let name = std::env::var("KEYLO_APP").ok();
        let Some((run, app)) = app_reads::caller(&self.config, token.as_deref(), name.as_deref()) else { return Ok(false) };
        let app = app.clone();
        if keylo_core::desktop_run::declined() {
            fail!("You didn't let {} keep using its secrets after Keylo restarted. Close it and start it again from Keylo.", app.name);
        }
        let minutes = app_reads::minutes(&self.config);
        if minutes == 0 || !apps_cmd::app_read_fits(&app, secrets, &keylo_core::categories::CategoryCatalog::default()) {
            return Ok(false);
        }
        let dir = keylo_core::paths::data_dir();
        if app_reads::remembered_in(&dir, &run, &app, minutes, self.gate.session_expires_at()).is_some() {
            let _ = access::audit(op.as_str(), logged, None, &format!("{} (you allowed it earlier)", app.name));
            return Ok(true);
        }
        self.gate.confirm(0, &format!("Keylo: {} wants to {what}", app.name))?;
        // The fresh check is the stronger proof: it starts the unlock session if none is open, which
        // bounds how long it's remembered.
        if self.gate.session_expires_at().is_none() {
            let _ = self.gate.mark_verified();
        }
        let _ = app_reads::remember_in(&dir, &run, &app, minutes, self.gate.session_expires_at());
        let _ = access::audit(op.as_str(), logged, None, &format!("you allowed {}", app.name));
        Ok(true)
    }

    /// `keylo run`, `get` or `set` started by an agent ([`keylo_core::gate::agent_reason`]) that is
    /// about to ask you: shows Keylo's approval window, as an MCP request does, with the secrets, the
    /// command, the agent's reason and why Keylo thinks an agent asked. The window verifies you
    /// itself, so true means allowed. False when it doesn't apply (another command, a person in a
    /// terminal, a sandbox, the check turned off, or no Keylo app next to `keylo`): the caller asks
    /// as before. An AI agent has to give `--reason`: without one it's refused before anything asks.
    fn agent_window(&mut self, op: SecretOperation, names: &[String]) -> CliResult<bool> {
        let Some(ask) = self.ask.as_ref() else { return Ok(false) };
        let Some(why) = self.gate.agent_context().map(str::to_string) else { return Ok(false) };
        if self.gate.is_sealed() || self.gate.mode() == HelloMode::Never {
            return Ok(false);
        }
        if ask.reason.is_none() && ai_agent() {
            fail!(
                "Keylo asks the person at this computer before an agent uses or changes a secret, and shows them why. Add --reason \"…\" saying what you need it for (this command looks like {why}). Keylo doesn't ask without one."
            );
        }
        let Some(app) = mcp::app_path() else { return Ok(false) };
        let key = self.key();
        let request = keylo_core::approval::ApprovalRequest {
            operation: keylo_core::approval::ApprovalRequest::op_code(op),
            secrets: names.to_vec(),
            key_id: key.as_ref().map(|k| k.id.clone()),
            key_name: key.as_ref().map(|k| k.name.clone()),
            reason: ask.reason.clone(),
            command: ask.command.clone(),
            cli: true,
            requester: Some(why),
            write: ask.write.as_ref().map(|(w, _)| w.to_string()),
            ..Default::default()
        };
        use keylo_core::approval::{ALLOWED_ALWAYS, ALLOWED_AND_TRUSTED, ALLOWED_ONCE};
        match mcp::run_approval_app(&app, &request) {
            Some(ALLOWED_ONCE | ALLOWED_ALWAYS | ALLOWED_AND_TRUSTED) => Ok(true),
            _ => {
                let _ = access::audit(&format!("refused {}", if ask.write.is_some() { "set" } else { op.as_str() }), names, key.as_ref(), "you denied it");
                fail!("The person at this computer denied it in Keylo's approval window. Don't retry; ask them if it's needed.")
            }
        }
    }

    /// The program that ran this command by itself (no terminal, no access key, no sign of an AI
    /// agent), if it did and the system says which one it is.
    fn calling_program(&self) -> Option<CallingProgram> {
        use std::io::IsTerminal;
        if self.gate.is_sealed() || self.gate.agent_context().is_none() {
            return None;
        }
        let interactive = std::io::stdin().is_terminal() || std::io::stdout().is_terminal() || std::io::stderr().is_terminal();
        let chain = platform::current().processes().current(24);
        let names: Vec<String> = chain.iter().map(|p| p.executable_name.clone()).collect();
        if !keylo_core::gate::is_plain_program(&|n| std::env::var_os(n).is_some_and(|v| !v.is_empty()), &names, interactive) {
            return None;
        }
        let pid = chain.first()?.process_id;
        let d = keylo_platform::processes::system().open(pid)?.details()?;
        (d.own_user && !d.image.is_empty() && !keylo_core::program_reads::is_shell(&d.image)).then_some(CallingProgram { pid, started_ms: d.started_ms, image: d.image })
    }

    /// A use by a program that wasn't started from Keylo, with "Remember an approval for a program"
    /// on (see keylo_core::program_reads): goes through on an approval remembered for that running
    /// program and those secrets, or asks you once and remembers it. False when that doesn't apply
    /// here (it's off, every use asks, or a command rule leaves the program out): the caller asks as
    /// before.
    fn program_read(&mut self, p: &CallingProgram, op: SecretOperation, secrets: &[SecretInfo], what: &str, logged: &[String]) -> CliResult<bool> {
        use keylo_core::program_reads::{self, Program};
        let minutes = program_reads::minutes(&self.config);
        if minutes == 0 || self.gate.mode() != HelloMode::Session || op == SecretOperation::Browse {
            return Ok(false);
        }
        if keylo_core::categories::CategoryCatalog::default().deny_command(secrets, std::slice::from_ref(&p.image)).is_some() {
            return Ok(false);
        }
        let Ok(fingerprint) = keylo_core::apps::fingerprint(std::path::Path::new(&p.image)) else { return Ok(false) };
        let program = Program { pid: p.pid, started_ms: p.started_ms, path: p.image.clone(), fingerprint };
        let name = program.name();
        let dir = keylo_core::paths::data_dir();
        if program_reads::remembered_in(&dir, &program, logged, minutes, self.gate.session_expires_at()) {
            let _ = access::audit(op.as_str(), logged, None, &format!("{name} (you allowed it earlier)"));
            return Ok(true);
        }
        let time = if minutes == 1 { "1 minute".to_string() } else { format!("{minutes} minutes") };
        self.gate.confirm(0, &format!("Keylo: let {name} {what}, and use the same secrets without asking for {time}"))?;
        // As for an app's remembered read: the fresh check starts the session that bounds it.
        if self.gate.session_expires_at().is_none() {
            let _ = self.gate.mark_verified();
        }
        let _ = program_reads::remember_in(&dir, &program, logged, minutes, self.gate.session_expires_at());
        let _ = access::audit(op.as_str(), logged, None, &format!("you allowed {name} for {time}"));
        Ok(true)
    }

    /// One-time codes (2FA) and access keys: an agent's key gets a secret's code only when the code was
    /// allowed for it by name (never through its scope), and each use asks you with a fresh check.
    /// A sandbox can't ask, so it never gets one. An app Keylo starts (`keylo launch`) uses the codes
    /// of the logins you gave it, as before. Without an access key nothing changes here: your own
    /// command, or an agent's without a key, is checked as any value is.
    pub fn code_rule(&mut self, uses: &[(&SecretInfo, Option<&str>)], what: &str) -> CliResult<()> {
        use keylo_core::two_factor::{self, CodeAnswer};
        let codes: Vec<(&SecretInfo, &str)> = uses
            .iter()
            .filter(|(i, f)| {
                let t = self.types.find(i.type_id.as_deref()).ok().flatten();
                two_factor::is_code_field(t.as_ref(), i, *f)
            })
            .map(|(i, f)| (*i, f.unwrap_or("totp")))
            .collect();
        self.one_use = !codes.is_empty();
        let Some(key) = self.key() else { return Ok(()) };
        let names: Vec<String> = codes.iter().map(|(i, _)| format!("{}{}", i.name, access::CODE_SUFFIX)).collect();
        match two_factor::agent_code_answer(&key, self.gate.is_sealed(), &codes) {
            CodeAnswer::AsBefore => Ok(()),
            CodeAnswer::Refuse { why, message } => {
                let _ = access::audit("refused get", &names, Some(&key), &format!("refused: {why}"));
                fail!("{message}")
            }
            CodeAnswer::Ask => {
                let list = codes.iter().map(|(i, _)| format!("'{}'", i.name)).collect::<Vec<_>>().join(", ");
                self.gate.confirm(0, &format!("Keylo: let '{}' use the one-time code of {list} ({what})", key.name))?;
                let _ = access::audit("get", &names, Some(&key), "you allowed this one-time code");
                self.code_approved = true;
                Ok(())
            }
        }
    }

    /// "NAME", "NAME:FIELD", "NAME@ENV" or "NAME@ENV:FIELD", and for a per-environment link the
    /// environment it reads from (the named one, else the default).
    pub fn find_reference(&self, text: &str) -> CliResult<(SecretInfo, SecretReference, Option<VaultEnvironment>)> {
        // Reach the store first, so a locked vault or a wrong passphrase says so instead of "not found".
        self.store.exists(text.trim())?;
        // A reference may be an exact path or a bare leaf (unique); resolve carries that fallback and
        // errors clearly on an ambiguous leaf.
        let r = SecretReference::parse(text, |n| self.store.resolvable(n).unwrap_or(false))
            .ok_or_else(|| CliError::Keylo(Error::NotFound(text.to_string())))?;
        let info = self.store.resolve(&r.name)?.ok_or_else(|| CliError::Keylo(Error::NotFound(r.name.clone())))?;
        self.refuse_app_only(&info)?;
        // Canonicalise to the resolved full path so approvals and the audit log record the real identity.
        let r = SecretReference { name: info.name.clone(), ..r };
        let env = links::environment_for(&info, &self.config, r.environment.as_deref())?;
        Ok((info, r, env))
    }

    /// A secret's main value, or one field, as text (a linked secret's read from its vault, in
    /// `environment` for a per-environment link).
    pub fn field_value(&self, info: &SecretInfo, field: Option<&str>, environment: Option<&str>) -> CliResult<Zeroizing<String>> {
        self.refuse_app_only(info)?;
        if let Some(link) = links::read(info) {
            let values = links::resolve(info, &self.config, environment)?;
            return Ok(Zeroizing::new(links::pick(info, &link, &values, field)?));
        }
        let field = field.map(str::to_lowercase);
        if matches!(field.as_deref(), Some("username" | "key")) {
            return match &info.username {
                Some(u) => Ok(Zeroizing::new(u.clone())),
                None => fail!("'{}' has no username.", info.name),
            };
        }
        let t = self.types.find(info.type_id.as_deref())?;
        let secret = self.store.get(&info.name)?;
        let Some(t) = t else {
            if !matches!(field.as_deref(), None | Some("value")) {
                fail!("'{}' is a plain secret; it only has value and username.", info.name);
            }
            return match types::decode_text(&secret.value) {
                Some(v) => Ok(Zeroizing::new(v)),
                None => fail!("'{}' is binary and can't be an environment variable. Use --file VAR={} to deliver it to the command as a file instead.", info.name, info.name),
            };
        };
        if let Some(custom) = custom_field(&t, &secret.value, field.as_deref()) {
            return Ok(custom);
        }
        let chosen = pick_field(&t, &info.name, field.as_deref(), &secret.value)?;
        let mut fields = types::read_fields(&t, info, &secret.value, true);
        match chosen.and_then(|f| fields.remove(&f.id)) {
            Some(v) => Ok(Zeroizing::new(v)),
            None => fail!("'{}' has no {}.", info.name, chosen.map(|f| f.label.as_str()).unwrap_or("value")),
        }
    }

    /// A secret's value or field as raw bytes, for delivery as a file. Unlike `field_value`, a plain
    /// secret's binary main value is allowed — a file can hold any bytes. Typed fields, usernames and
    /// linked secrets are always text, so they go through `field_value`.
    pub fn field_bytes(&self, info: &SecretInfo, field: Option<&str>, environment: Option<&str>) -> CliResult<Zeroizing<Vec<u8>>> {
        self.refuse_app_only(info)?;
        let f = field.map(str::to_lowercase);
        let plain_main = links::read(info).is_none()
            && !matches!(f.as_deref(), Some("username") | Some("key"))
            && self.types.find(info.type_id.as_deref())?.is_none();
        if plain_main {
            if !matches!(f.as_deref(), None | Some("value")) {
                fail!("'{}' is a plain secret; it only has value and username.", info.name);
            }
            return Ok(self.store.get(&info.name)?.value.clone());
        }
        Ok(Zeroizing::new(self.field_value(info, field, environment)?.as_bytes().to_vec()))
    }
}

/// `keylo get A B C --json`: reads every name with one approval (one prompt, not one each) and
/// prints `{"A": "…", "B": "…"}`, keyed by the names as given (`name:field`, `name@env` too). For an
/// app that needs several values at once, such as a build that signs with a key, its id and issuer.
fn get_many(c: &mut Context, args: &Args) -> CliResult<i32> {
    let mut given: Vec<String> = Vec::new();
    while let Some(n) = args.optional_positional(given.len()) {
        given.push(n);
    }
    let _ = args.flag("json");
    c.ask = Some(AgentAsk::from(args));
    args.throw_on_unknown(Some(given.len()))?;
    if given.is_empty() {
        usage!("Name at least one secret: keylo get NAME [NAME...] --json");
    }
    let mut refs = Vec::new();
    for g in &given {
        let (info, reference, env) = c.find_reference(g)?;
        refs.push((g.clone(), info, reference.field.map(|f| f.to_lowercase()), env));
    }
    let uses: Vec<(&SecretInfo, Option<&str>)> = refs.iter().map(|(_, i, f, _)| (i, f.as_deref())).collect();
    let what = format!("read {} secrets", refs.len());
    c.code_rule(&uses, &what)?;
    let infos: Vec<SecretInfo> = refs.iter().map(|r| r.1.clone()).collect();
    let logged: Vec<String> = refs.iter().map(|(_, i, _, e)| e.as_ref().map(|e| format!("{}@{}", i.name, e.name)).unwrap_or_else(|| i.name.clone())).collect();
    let always_ask = refs.iter().any(|r| r.3.as_ref().is_some_and(|e| e.always_ask));
    c.authorize_uses(SecretOperation::Get, &infos, &what, always_ask, &logged)?;

    let mut out = serde_json::Map::new();
    for (g, info, field, env) in &refs {
        let value: Zeroizing<String> = if let Some(link) = links::read(info) {
            let values = links::resolve(info, &c.config, env.as_ref().map(|e| e.name.as_str()))?;
            Zeroizing::new(links::pick(info, &link, &values, field.as_deref())?)
        } else if matches!(field.as_deref(), Some("username" | "key")) {
            let Some(user) = info.username.clone() else { fail!("'{g}' has no username.") };
            Zeroizing::new(user)
        } else {
            let secret = c.store.get(&info.name)?;
            match c.types.find(info.type_id.as_deref())? {
                None => {
                    if !matches!(field.as_deref(), None | Some("value")) {
                        usage!("'{g}' is a plain secret; its field must be value or username.");
                    }
                    let Some(text) = types::decode_text(&secret.value) else {
                        fail!("'{g}' is binary, so it can't go in JSON; read it with keylo get '{g}' --out FILE.")
                    };
                    Zeroizing::new(text)
                }
                Some(t) => {
                    if let Some(custom) = custom_field(&t, &secret.value, field.as_deref()) {
                        out.insert(g.clone(), serde_json::Value::String(custom.to_string()));
                        continue;
                    }
                    let chosen = pick_field(&t, g, field.as_deref(), &secret.value)?;
                    let mut fields = types::read_fields(&t, info, &secret.value, true);
                    let Some(v) = chosen.and_then(|f| fields.remove(&f.id)) else {
                        fail!("'{g}' has no {}.", chosen.map(|f| f.label.as_str()).unwrap_or("value"))
                    };
                    Zeroizing::new(v)
                }
            }
        };
        out.insert(g.clone(), serde_json::Value::String(value.to_string()));
    }
    let text = Zeroizing::new(serde_json::to_string(&out).unwrap_or_default());
    for v in out.values_mut() {
        if let serde_json::Value::String(s) = v {
            zeroize::Zeroize::zeroize(s);
        }
    }
    println!("{}", *text);
    Ok(0)
}

/// `field` as one of the secret's custom fields (keylo_core::custom_fields), when it isn't one of
/// its type's own: type fields come first.
fn custom_field(t: &SecretTypeDefinition, value: &[u8], field: Option<&str>) -> Option<Zeroizing<String>> {
    let f = field.filter(|f| *f != "value" && t.field(f).is_none())?;
    keylo_core::custom_fields::find(value, f).map(|c| Zeroizing::new(c.value.clone()))
}

fn pick_field<'a>(
    t: &'a SecretTypeDefinition,
    name: &str,
    field: Option<&str>,
    value: &[u8],
) -> CliResult<Option<&'a types::FieldDefinition>> {
    match field {
        None | Some("value") => Ok(t.primary()),
        Some(f) => match t.field(f) {
            Some(d) => Ok(Some(d)),
            None => {
                let mut ids: Vec<String> = t.fields.iter().map(|f| f.id.clone()).collect();
                ids.extend(keylo_core::custom_fields::read(value).iter().map(|c| c.name.clone()));
                fail!("{} '{name}' has no field '{f}'. Fields: {}.", t.name, ids.join(", "))
            }
        },
    }
}

// ---------------------------------------------------------------------------- commands

fn list(c: &mut Context, args: &Args) -> CliResult<i32> {
    let category = args.option("category");
    let json = args.flag("json");
    args.throw_on_unknown(None)?;
    let query = args.positionals_from(0).join(" ");
    let all = c.visible_secrets()?;
    let secrets = search::filter(&all, Some(&query), category.as_deref());

    if json {
        println!("{}", serde_json::to_string_pretty(&secrets).unwrap());
        return Ok(0);
    }
    if secrets.is_empty() {
        if query.trim().is_empty() && category.is_none() {
            info("No secrets yet. Add one with 'keylo set NAME'.");
            return Ok(0);
        }
        let scope: Vec<_> = all.iter().filter(|s| category.as_deref().is_none_or(|c| s.category.as_deref().is_some_and(|sc| eq_ic(sc, c)))).cloned().collect();
        match search::did_you_mean(&scope, &query) {
            Some(close) => info(&format!("No matching secrets. Did you mean '{close}'?")),
            None => info("No matching secrets."),
        }
        return Ok(0);
    }
    let rows: Vec<Vec<String>> = secrets
        .iter()
        .map(|s| {
            vec![
                s.name.clone(),
                s.type_id.clone().unwrap_or_default(),
                s.category.clone().unwrap_or_default(),
                s.username.clone().unwrap_or_default(),
                s.updated_at.with_timezone(&chrono::Local).format("%Y-%m-%d %H:%M").to_string(),
            ]
        })
        .collect();
    terminal::print_table(&["NAME", "TYPE", "CATEGORY", "USERNAME", "UPDATED"], &rows);
    Ok(0)
}

fn categories(c: &mut Context, args: &Args) -> CliResult<i32> {
    args.throw_on_unknown(None)?;
    let mut groups: Vec<(String, usize)> = Vec::new();
    for s in c.visible_secrets()? {
        let key = s.category.unwrap_or_else(|| "(none)".into());
        match groups.iter_mut().find(|(k, _)| eq_ic(k, &key)) {
            Some(g) => g.1 += 1,
            None => groups.push((key, 1)),
        }
    }
    groups.sort_by_key(|(k, _)| (k == "(none)", k.to_lowercase()));
    let rows: Vec<Vec<String>> = groups.into_iter().map(|(k, n)| vec![k, n.to_string()]).collect();
    terminal::print_table(&["CATEGORY", "SECRETS"], &rows);
    Ok(0)
}

/// `keylo services [filter]` — the bundled catalog of known services and their egress hosts, used to
/// fill an egress allowlist with `--service` / `--allow-service`.
fn services_cmd(_c: &Context, args: &Args) -> CliResult<i32> {
    let filter = args.optional_positional(0).map(|s| s.to_lowercase());
    args.throw_on_unknown(Some(1))?;
    let rows: Vec<Vec<String>> = keylo_core::services::all()
        .into_iter()
        .filter(|s| filter.as_ref().is_none_or(|f| s.id.to_lowercase().contains(f) || s.name.to_lowercase().contains(f)))
        .map(|s| vec![s.id, s.name, s.egress.join(", ")])
        .collect();
    if rows.is_empty() {
        info("No matching services.");
        return Ok(0);
    }
    terminal::print_table(&["ID", "SERVICE", "EGRESS"], &rows);
    println!();
    println!("Use one: keylo folder allow <folder> --service <id>  ·  keylo set|edit <name> --allow-service <id>");
    Ok(0)
}

/// `keylo folder allow <path> [rule...] | --clear` — the egress allowlist for a whole folder. It
/// applies to every secret in the folder (and its subfolders) as a floor they can add to but not
/// escape. `keylo folder show <path>` prints the folder's own rules and what effectively applies.
fn folder_cmd(c: &mut Context, args: &Args) -> CliResult<i32> {
    let action = args.positional(0, "action ('allow', 'allow-command', 'describe' or 'show')")?;
    let path = args.positional(1, "folder path")?;
    // Changing a folder's egress/command policy (above all *clearing* it) weakens the floor every
    // secret inside relies on — an escalation, so it always takes a fresh presence check and never
    // rides a standing session unlock. (Reading it, 'show', does not.)
    if matches!(action.as_str(), "allow" | "allow-command") {
        c.gate.confirm(0, &format!("Keylo: change the security policy on folder '{path}'"))?;
    }
    let mut catalog = CategoryCatalog::default();
    match action.as_str() {
        "allow" => {
            let clear = args.flag("clear");
            let mut rules = args.positionals_from(2);
            for id in args.options("service") {
                match keylo_core::services::find(&id) {
                    Some(svc) => rules.extend(svc.egress),
                    None => usage!("No known service '{id}'. Run `keylo services` for the list."),
                }
            }
            args.throw_on_unknown(None)?;
            if clear {
                catalog.set_egress(&path, &[])?;
                info(&format!("Cleared the egress allowlist on '{path}'. Its secrets are no longer limited by the folder."));
                return Ok(0);
            }
            if rules.is_empty() {
                usage!("List the sites to allow, e.g. keylo folder allow '{path}' api.github.com (or --service stripe), or --clear to remove the limit.");
            }
            for r in &rules {
                if !keylo_core::egress::valid(r) {
                    usage!("'{r}' isn't a valid destination. Use host[/path] with optional methods, e.g. 'api.github.com', '*.github.com', or 'GET,POST api.github.com/repos/'.");
                }
            }
            let rules = dedupe_rules(rules);
            catalog.set_egress(&path, &rules)?;
            info(&format!("'{path}' now limits its secrets to: {}.", keylo_core::egress::describe(&rules)));
            Ok(0)
        }
        "allow-command" => {
            let clear = args.flag("clear");
            let mut rules = args.positionals_from(2);
            for id in args.options("command-service") {
                match keylo_core::services::find(&id) {
                    Some(svc) if !svc.commands.is_empty() => rules.extend(svc.commands),
                    Some(_) => usage!("'{id}' has no known CLI to allow (it's an API-only service). Use 'folder allow' for its egress instead."),
                    None => usage!("No known service '{id}'. Run `keylo services` for the list."),
                }
            }
            args.throw_on_unknown(None)?;
            if clear {
                catalog.set_commands(&path, &[])?;
                info(&format!("Cleared the command allowlist on '{path}'. Its secrets are no longer limited to specific commands by the folder."));
                return Ok(0);
            }
            if rules.is_empty() {
                usage!("List the commands to allow, e.g. keylo folder allow-command '{path}' aws (or --command-service github), or --clear to remove the limit.");
            }
            for r in &rules {
                if !keylo_core::command::valid(r) {
                    usage!("'{r}' isn't a valid command rule. Use a program name with optional leading args, e.g. 'aws' or 'git push'.");
                }
            }
            let rules = dedupe_rules(rules);
            catalog.set_commands(&path, &rules)?;
            info(&format!("'{path}' now limits its secrets to the commands: {}.", keylo_core::command::describe(&rules)));
            Ok(0)
        }
        "describe" => {
            // Plain metadata, not policy: an unlock, not a presence check. Never from a sandbox or
            // with an access key (agents read descriptions; they don't write them).
            let clear = args.flag("clear");
            let text = args.positionals_from(2).join(" ");
            args.throw_on_unknown(None)?;
            if keylo_core::gate::is_sealed_context() || access::is_present_in_environment() {
                fail!("Folder descriptions are set by you, not by an agent or a sandbox.");
            }
            c.browse()?;
            if clear {
                catalog.set_description(&path, None)?;
                info(&format!("Cleared the description of '{path}'."));
            } else if text.trim().is_empty() {
                match catalog.description_of(&path) {
                    Some(d) => println!("{d}"),
                    None => info(&format!("'{path}' has no description. Set one: keylo folder describe '{path}' TEXT")),
                }
            } else {
                catalog.set_description(&path, Some(&text))?;
                info(&format!("Described '{path}'. Agents see this text: don't put secrets in it."));
            }
            Ok(0)
        }
        "show" => {
            args.throw_on_unknown(Some(2))?;
            let summary = catalog.all(&c.visible_secrets()?).into_iter().find(|s| eq_ic(&s.name, &path));
            if let Some(d) = summary.as_ref().and_then(|s| s.description.as_deref()) {
                info(&format!("'{path}': {d}"));
            }
            match summary {
                Some(s) => {
                    let mut any = false;
                    if !s.inherited_egress.is_empty() {
                        any = true;
                        info(&format!("'{}' API egress limit: {}.", s.name, keylo_core::egress::describe(&s.inherited_egress)));
                        if s.own_egress.len() != s.inherited_egress.len() {
                            let own = if s.own_egress.is_empty() { "(none; all inherited from a parent)".to_string() } else { keylo_core::egress::describe(&s.own_egress) };
                            info(&format!("  set on this folder: {own}"));
                        }
                    }
                    if !s.inherited_commands.is_empty() {
                        any = true;
                        info(&format!("'{}' command limit: {}.", s.name, keylo_core::command::describe(&s.inherited_commands)));
                        if s.own_commands.len() != s.inherited_commands.len() {
                            let own = if s.own_commands.is_empty() { "(none; all inherited from a parent)".to_string() } else { keylo_core::command::describe(&s.own_commands) };
                            info(&format!("  set on this folder: {own}"));
                        }
                    }
                    if !any {
                        info(&format!("'{path}' has no egress or command limit; its secrets can be sent anywhere and used with any command."));
                    }
                }
                _ => info(&format!("'{path}' has no egress or command limit; its secrets can be sent anywhere and used with any command.")),
            }
            Ok(0)
        }
        other => usage!("Unknown folder action '{other}'. Use 'allow', 'allow-command', 'describe' or 'show'."),
    }
}

fn types_cmd(c: &Context, args: &Args) -> CliResult<i32> {
    args.throw_on_unknown(None)?;
    for t in c.types.all()? {
        println!("{}  {}", color::brand_bold(&t.id), color::dim(&format!("({}{})", t.name, if t.is_built_in { "" } else { ", custom" })));
        let primary = t.primary().map(|p| p.id.clone());
        for f in &t.fields {
            let main = if Some(&f.id) == primary.as_ref() { ", main value" } else { "" };
            let opts = f.options.as_ref().filter(|o| !o.is_empty()).map(|o| format!("  [{}]", o.join(", "))).unwrap_or_default();
            let id = color::cyan(&format!("{:<20}", f.id)); // pad first, then colorize
            println!("    {id} {}", color::dim(&format!("{:?}{main}{opts}", f.kind)));
        }
    }
    println!();
    println!("Add one: keylo set NAME --type login --field username=alice --field url=https://…  (the main value is prompted)");
    println!("Custom types are managed in the app (Settings → Secret types).");
    Ok(0)
}

fn get(c: &mut Context, args: &Args) -> CliResult<i32> {
    // Several names, or --json: all of them with one approval, as one JSON object.
    if args.flag("json") || args.optional_positional(1).is_some() {
        return get_many(c, args);
    }
    let name = args.positional(0, "secret name")?;
    let clip = args.flag("clip");
    let mut field = args.option("field").map(|f| f.to_lowercase());
    let out_file = args.option("out");
    let both = args.flag("both");
    c.ask = Some(AgentAsk::from(args));
    args.throw_on_unknown(Some(1))?;
    if both && (clip || out_file.is_some() || field.is_some()) {
        usage!("--both prints to the terminal; it can't be combined with --clip, --out or --field.");
    }

    let (info, reference, env) = c.find_reference(&name)?;
    if field.is_none() {
        field = reference.field.map(|f| f.to_lowercase());
    }
    if let Some(link) = links::read(&info) {
        let label = match &env {
            Some(e) => format!("{}@{}", info.name, e.name),
            None => info.name.clone(),
        };
        let always_ask = env.as_ref().is_some_and(|e| e.always_ask);
        let code_fields: Vec<String> = if both { link.fields.iter().filter(|f| link.is_code_field(&f.id)).map(|f| f.id.clone()).collect() } else { field.iter().cloned().collect() };
        let uses: Vec<(&SecretInfo, Option<&str>)> = if code_fields.is_empty() { vec![(&info, None)] } else { code_fields.iter().map(|f| (&info, Some(f.as_str()))).collect() };
        c.code_rule(&uses, &format!("read '{label}'"))?;
        c.authorize_uses(SecretOperation::Get, std::slice::from_ref(&info), &format!("read '{label}'"), always_ask, std::slice::from_ref(&label))?;
        let values = links::resolve(&info, &c.config, env.as_ref().map(|e| e.name.as_str()))?;
        if both {
            let in_env = env.as_ref().map(|e| format!(", environment {}", e.name)).unwrap_or_default();
            println!("type: link ({}: {}{in_env})", link.target.provider, link.title);
            for (id, v) in &values {
                println!("{id}: {v}");
            }
            return Ok(0);
        }
        let value = Zeroizing::new(links::pick(&info, &link, &values, field.as_deref())?);
        if let Some(path) = out_file {
            std::fs::write(&path, value.as_bytes())?;
            terminal::info(&format!("Wrote it to {}", absolute(&path)));
            return Ok(0);
        }
        if clip {
            return copy_with_timeout(c, &value, "Value");
        }
        println!("{}", *value);
        return Ok(0);
    }
    let t = c.types.find(info.type_id.as_deref())?;

    if matches!(field.as_deref(), Some("username" | "key")) {
        let Some(user) = info.username.clone() else { fail!("'{name}' has no username.") };
        c.authorize(SecretOperation::Get, std::slice::from_ref(&info), &format!("read the username of '{name}'"))?;
        return if clip { copy_with_timeout(c, &user, "Username") } else {
            println!("{user}");
            Ok(0)
        };
    }
    if t.is_none() && !matches!(field.as_deref(), None | Some("value")) {
        usage!("'{name}' is a plain secret; --field must be value or username.");
    }

    // --both prints every field, its one-time code too.
    let code_id = t.as_ref().and_then(|t| keylo_core::two_factor::code_field(t)).map(|f| f.id.clone());
    let read_field = if both { code_id.as_deref() } else { field.as_deref() };
    c.code_rule(&[(&info, read_field)], &format!("read '{name}'"))?;
    c.authorize(SecretOperation::Get, std::slice::from_ref(&info), &format!("read '{name}'"))?;
    let secret = c.store.get(&info.name)?;

    if both {
        match &t {
            None => {
                let Some(value) = types::decode_text(&secret.value).map(Zeroizing::new) else {
                    fail!("'{name}' is binary; use --out FILE instead.")
                };
                if let Some(u) = &info.username {
                    println!("key: {u}");
                }
                println!("value: {}", *value);
            }
            Some(t) => {
                let fields = types::read_fields(t, &info, &secret.value, true);
                println!("type: {}", t.id);
                for f in &t.fields {
                    if let Some(v) = fields.get(&f.id) {
                        println!("{}: {v}", f.id);
                    }
                }
            }
        }
        return Ok(0);
    }

    let Some(t) = t else {
        if let Some(path) = out_file {
            std::fs::write(&path, &*secret.value)?;
            terminal::info(&format!("Wrote {} bytes to {}", secret.value.len(), absolute(&path)));
            return Ok(0);
        }
        if clip {
            let Some(text) = types::decode_text(&secret.value).map(Zeroizing::new) else {
                fail!("'{name}' is binary; use --out FILE instead.")
            };
            return copy_with_timeout(c, &text, "Value");
        }
        terminal::write_raw(&secret.value)?;
        return Ok(0);
    };

    if let Some(value) = custom_field(&t, &secret.value, field.as_deref()) {
        let label = field.clone().unwrap_or_default();
        if let Some(path) = out_file {
            std::fs::write(&path, value.as_bytes())?;
            terminal::info(&format!("Wrote {label} to {}", absolute(&path)));
            return Ok(0);
        }
        if clip {
            return copy_with_timeout(c, &value, &label);
        }
        terminal::write_raw(value.as_bytes())?;
        return Ok(0);
    }
    let chosen = pick_field(&t, &name, field.as_deref(), &secret.value)?;
    let mut fields = types::read_fields(&t, &info, &secret.value, true);
    let Some((label, value)) = chosen.and_then(|f| fields.remove(&f.id).map(|v| (f.label.clone(), Zeroizing::new(v)))) else {
        fail!("'{name}' has no {}.", chosen.map(|f| f.label.as_str()).unwrap_or("value"))
    };
    if let Some(path) = out_file {
        std::fs::write(&path, value.as_bytes())?;
        terminal::info(&format!("Wrote {label} to {}", absolute(&path)));
        return Ok(0);
    }
    if clip {
        return copy_with_timeout(c, &value, &label);
    }
    println!("{}", *value);
    Ok(0)
}

fn absolute(path: &str) -> String {
    std::path::absolute(path).map(|p| p.display().to_string()).unwrap_or_else(|_| path.to_string())
}

fn parse_field_args(t: &SecretTypeDefinition, pairs: &[String]) -> CliResult<BTreeMap<String, String>> {
    let mut fields = BTreeMap::new();
    for pair in pairs {
        let Some(eq) = pair.find('=').filter(|&e| e > 0) else { usage!("--field expects NAME=VALUE, got '{pair}'.") };
        let id = pair[..eq].trim();
        let Some(f) = t.field(id) else {
            let ids: Vec<&str> = t.fields.iter().map(|f| f.id.as_str()).collect();
            usage!("{} has no field '{id}'. Fields: {}.", t.name, ids.join(", "));
        };
        if f.is_secret() {
            info(&format!("keylo: note that '{}' given on the command line is visible in your shell history.", f.id));
        }
        fields.insert(f.id.clone(), pair[eq + 1..].to_string());
    }
    Ok(fields)
}

fn set(c: &mut Context, args: &Args) -> CliResult<i32> {
    let name = normalize_name(&args.positional(0, "secret name")?)?;
    let category = args.option("category");
    let username = args.option("username");
    let notes = args.option("notes");
    let file = args.option("file");
    let type_name = args.option("type");
    let field_args = args.options("field");
    let egress = egress_override(args)?;
    let commands = command_override(args)?;
    let mut ask = AgentAsk::from(args);
    args.throw_on_unknown(Some(1))?;
    // The prompt says whether this adds a secret or overwrites one.
    let verb = if c.store.find(&name)?.is_some() { "overwrite" } else { "add" };
    ask.write = Some((verb, name.clone()));
    c.ask = Some(ask);
    // Setting allowlists changes a guard; the rest is the secret's data.
    if egress.is_some() || commands.is_some() {
        c.mutate_guard(&format!("{verb} '{name}' and its allowlists"))?;
        // You approved these programs where they are now: later runs must find them there.
        if let Some(rules) = &commands {
            runner::pin_rules(rules);
        }
    } else {
        c.mutate_data(&format!("{verb} '{name}'"))?;
    }

    let existing = c.store.find(&name)?;
    if let Some(e) = &existing {
        c.refuse_app_only(e)?;
        // A new folder moves it: that may touch a guard (its rules, its folder's rules, grants).
        if let Some(cat) = &category {
            let target = keylo_core::store::compose_path(Some(cat), &name)?;
            if c.move_touches_guard(e, &target) {
                c.mutate_guard(&format!("move '{}' to '{target}'", e.name))?;
            }
        }
    }
    let original = existing.as_ref().map(|e| e.name.clone());
    if type_name.is_none() && field_args.is_empty() {
        let value = match &file {
            Some(f) => Zeroizing::new(std::fs::read(f)?),
            None => terminal::read_secret(
                &if existing.is_none() { format!("Value for '{name}': ") } else { format!("New value for '{name}': ") },
                true,
            )?,
        };
        let e = existing.as_ref();
        let draft = SecretDraft {
            name: name.clone(),
            value,
            category: category.or_else(|| e.and_then(|e| e.category.clone())),
            username: username.or_else(|| e.and_then(|e| e.username.clone())),
            notes: notes.or_else(|| e.and_then(|e| e.notes.clone())),
            icon: e.and_then(|e| e.icon.clone()),
            color: e.and_then(|e| e.color.clone()),
            egress: egress.clone(),
            commands: commands.clone(),
            ..Default::default()
        };
        keylo_core::two_factor::save_checked(&c.store, &draft, original.as_deref())?;
    } else {
        let t = match &type_name {
            Some(n) => c.types.resolve(n)?,
            None => c.types.find(existing.as_ref().and_then(|e| e.type_id.as_deref()))?,
        };
        let Some(t) = t else {
            match type_name {
                None => usage!("--field needs --type (e.g. --type login). See 'keylo types'."),
                Some(n) => usage!("No type '{n}'. See 'keylo types'."),
            }
        };
        let mut fields = parse_field_args(&t, &field_args)?;
        if let (Some(u), Some(uf)) = (username, t.username_field()) {
            fields.insert(uf.id.clone(), u);
        }
        if let Some(p) = t.primary() {
            if !fields.contains_key(&p.id) {
                let v = match &file {
                    Some(f) => std::fs::read_to_string(f)?,
                    None => String::from_utf8_lossy(&terminal::read_secret(&format!("{} for '{name}': ", p.label), true)?).into_owned(),
                };
                fields.insert(p.id.clone(), v);
            }
        }
        let e = existing.as_ref();
        let mut draft = types::typed_draft(
            &t,
            &name,
            &fields,
            category.or_else(|| e.and_then(|e| e.category.clone())),
            notes.or_else(|| e.and_then(|e| e.notes.clone())),
            e.and_then(|e| e.icon.clone()),
            e.and_then(|e| e.color.clone()),
        )?;
        draft.egress = egress.clone();
        draft.commands = commands.clone();
        keylo_core::two_factor::save_checked(&c.store, &draft, original.as_deref())?;
    }
    info(&if existing.is_none() { format!("Added '{name}'.") } else { format!("Updated '{name}'.") });
    Ok(0)
}

fn edit(c: &mut Context, args: &Args) -> CliResult<i32> {
    let name = args.positional(0, "secret name")?;
    let rename = args.option("rename");
    let category = args.option("category");
    let username = args.option("username");
    let notes = args.option("notes");
    let field_args = args.options("field");
    let egress = egress_override(args)?;
    let commands = command_override(args)?;
    args.throw_on_unknown(Some(1))?;
    if rename.is_none() && category.is_none() && username.is_none() && notes.is_none() && field_args.is_empty() && egress.is_none() && commands.is_none() {
        usage!("Nothing to change. Use --rename, --category, --username, --notes, --field, --allow(-clear) or --allow-command(-clear).");
    }
    // Changing allowlists changes a guard; the rest is the secret's data.
    if egress.is_some() || commands.is_some() {
        c.mutate_guard(&format!("edit '{name}' and its allowlists"))?;
        // You approved these programs where they are now: later runs must find them there.
        if let Some(rules) = &commands {
            runner::pin_rules(rules);
        }
    } else {
        c.mutate_data(&format!("edit '{name}'"))?;
    }
    // Resolve a bare leaf to its full path (a secret's name is its folder path now).
    let found = match c.store.resolve(&name)? {
        Some(found) => {
            c.refuse_app_only(&found)?;
            found
        }
        None => return Err(Error::NotFound(name).into()),
    };
    let name = found.name.clone();
    let secret = c.store.get(&name)?;
    let i = &secret.info;
    let t = c.types.find(i.type_id.as_deref())?;

    let mut draft = if !field_args.is_empty() {
        let Some(t) = t else { usage!("'{name}' is a plain secret; --field only applies to typed secrets.") };
        let mut fields = types::read_fields(&t, i, &secret.value, false);
        fields.extend(parse_field_args(&t, &field_args)?); // "" clears
        if let (Some(u), Some(uf)) = (username, t.username_field()) {
            fields.insert(uf.id.clone(), u);
        }
        fields.retain(|_, v| !v.is_empty());
        types::typed_draft(
            &t,
            rename.as_deref().unwrap_or(&i.name),
            &fields,
            category.or_else(|| i.category.clone()),
            notes.or_else(|| i.notes.clone()),
            i.icon.clone(),
            i.color.clone(),
        )?
    } else {
        let mut d = SecretDraft::from_secret(&secret);
        if let Some(r) = rename {
            d.name = r;
        }
        if category.is_some() {
            d.category = category;
        }
        if username.is_some() {
            d.username = username;
        }
        if notes.is_some() {
            d.notes = notes;
        }
        d
    };
    if egress.is_some() {
        draft.egress = egress;
    }
    if commands.is_some() {
        draft.commands = commands;
    }
    let original = i.name.clone();
    // A rename or new folder moves it: that may touch a guard (its rules, its folder's rules, grants).
    let target = keylo_core::store::compose_path(draft.category.as_deref(), &draft.name)?;
    if c.move_touches_guard(&found, &target) {
        c.mutate_guard(&format!("move '{original}' to '{target}'"))?;
    }
    let saved = keylo_core::two_factor::save_checked(&c.store, &draft, Some(&original))?;
    if saved.name != original {
        let (_, warnings) = keylo_core::relocate::after_rename(&keylo_core::paths::data_dir(), &original, &saved.name);
        for w in warnings {
            info(&format!("{} {w}", color::red("warning:")));
        }
    }
    info(&format!("Updated '{}'.", saved.name));
    Ok(0)
}

/// keylo update [--check] [--yes]: the newest release, and on Windows installs it in place (the app and
/// this command; the same signed zip and checks as the app's Install).
fn update_cmd(args: &Args) -> CliResult<i32> {
    use keylo_core::updates;
    let check_only = args.flag("check");
    let yes = args.flag("yes");
    args.throw_on_unknown(Some(0))?;

    let manifest = updates::check()?;
    if !manifest.is_newer() {
        info(&format!("Keylo is up to date ({}).", updates::CURRENT));
        return Ok(0);
    }
    let latest = manifest.latest().to_string();
    info(&format!("Keylo {latest} is available (you have {}).", updates::CURRENT));
    if check_only {
        return Ok(0);
    }
    let dir = updates::program_dir()?;
    if let Some(reason) = updates::install_blocker(&dir) {
        info(&format!("{reason}\nDownload it from {}", updates::RELEASES_PAGE));
        return Ok(1);
    }
    if !cfg!(windows) {
        info(&format!("Open Keylo and choose Install and restart, or download it from {}", updates::RELEASES_PAGE));
        return Ok(1);
    }
    let Some(download) = manifest.download() else {
        info(&format!("The release has no update for this computer. Download it from {}", updates::RELEASES_PAGE));
        return Ok(1);
    };
    if !yes && !terminal::confirm(&format!("Install Keylo {latest} in {}?", dir.display())) {
        info("Not updated.");
        return Ok(1);
    }
    updates::remove_old_programs(&dir);
    info("Downloading…");
    let zip = updates::download_verified(download)?;
    updates::swap_in_place(&zip, &dir)?;
    info(&format!(
        "Updated to Keylo {latest}. If the app is open, restart it; keylo mcp servers that are running update when Claude Code restarts them."
    ));
    Ok(0)
}

/// keylo otp NAME [--clip]: a secret's current two-factor code. keylo otp NAME --set: stores the
/// setup key (asked for, so it stays out of shell history). keylo otp NAME --remove: removes it (after
/// you've moved it to an authenticator app).
fn otp_cmd(c: &mut Context, args: &Args) -> CliResult<i32> {
    let name = args.positional(0, "secret name")?;
    let clip = args.flag("clip");
    let set = args.flag("set");
    let remove = args.flag("remove");
    let yes = args.flag("yes");
    args.throw_on_unknown(Some(1))?;
    if [clip, set, remove].iter().filter(|f| **f).count() > 1 {
        usage!("Use one of --set (store a setup key), --clip (copy a code) or --remove (remove the code).");
    }

    let found = c.store.resolve(&name)?.ok_or_else(|| Error::NotFound(name.clone()))?;
    c.refuse_app_only(&found)?;
    if links::is_linked(&found) {
        fail!("'{name}' is linked to another vault; Keylo doesn't keep one-time codes for linked secrets.");
    }
    let Some(t) = c.types.find(found.type_id.as_deref())? else {
        fail!("'{name}' is a plain secret. One-time codes belong to logins: keylo set NAME --type login, then keylo otp NAME --set.")
    };
    let Some(field) = t.fields.iter().find(|f| f.kind == types::FieldKind::Totp).cloned() else {
        fail!("{} secrets have no one-time code field ('{name}' is one). Logins do, and custom types can.", t.name)
    };

    if remove {
        let has = c.store.get(&found.name).ok().is_some_and(|s| keylo_core::two_factor::has_code(&t, &s.info));
        if !has {
            fail!("'{name}' has no one-time code.");
        }
        if !yes {
            info("Set up this account in your authenticator app FIRST (scan the site's QR code again, or add the setup key there), and check that it shows the same codes. Once the code is gone from Keylo, Keylo can't make codes for this account.");
            if !terminal::confirm(&format!("Remove the one-time code from '{}'?", found.name)) {
                info("Not removed.");
                return Ok(1);
            }
        }
        c.mutate_data(&format!("remove the one-time code of '{name}'"))?;
        keylo_core::two_factor::remove_code(&c.store, &c.types, &found.name)?;
        info(&format!("Removed the one-time code from '{}'. Its password and everything else stay.", found.name));
        return Ok(0);
    }

    if set {
        keylo_core::two_factor::check_add_code(&c.store, &found.name)?;
        c.mutate_data(&format!("set the one-time code of '{name}'"))?;
        let key = terminal::read_secret("Setup key or otpauth:// link (from the site's two-factor setup): ", false)?;
        let key = String::from_utf8_lossy(&key).trim().to_string();
        let totp = keylo_core::totp::Totp::parse(&key)?;
        let secret = c.store.get(&found.name)?;
        let mut fields = types::read_fields(&t, &found, &secret.value, false);
        fields.insert(field.id.clone(), key);
        let draft = types::typed_draft(&t, &found.name, &fields, found.category.clone(), found.notes.clone(), found.icon.clone(), found.color.clone())?;
        keylo_core::two_factor::save_checked(&c.store, &draft, Some(&found.name))?;
        let now = totp.now();
        info(&format!("Saved. To finish turning on two-factor sign-in, enter the code {} ({}s left) on the site.", now.code, now.seconds_left));
        return Ok(0);
    }

    c.code_rule(&[(&found, Some(field.id.as_str()))], &format!("read the one-time code of '{name}'"))?;
    c.authorize(SecretOperation::Get, std::slice::from_ref(&found), &format!("read the one-time code of '{name}'"))?;
    let secret = c.store.get(&found.name)?;
    let Some(key) = types::read_fields(&t, &found, &secret.value, false).remove(&field.id) else {
        fail!("'{name}' has no one-time code yet. Add its setup key with: keylo otp {name} --set")
    };
    let now = keylo_core::totp::Totp::parse(&key)?.now();
    if clip {
        copy_with_timeout(c, &now.code, "Code")?;
    } else {
        println!("{}", now.code);
    }
    info(&format!("Valid for {} more seconds.", now.seconds_left));
    Ok(0)
}

/// keylo mv FROM TO | keylo mv NAME... FOLDER/: moves secrets and folders, rewriting what refers to
/// them (see keylo_core::relocate). Not offered to agents: an access key can't run it.
fn move_cmd(c: &mut Context, args: &Args) -> CliResult<i32> {
    use keylo_core::relocate::{Relocator, Request};
    let dry_run = args.flag("dry-run");
    let overwrite = args.flag("overwrite");
    let mut paths = args.positionals_from(0);
    args.throw_on_unknown(None)?;
    if paths.len() < 2 {
        usage!("Use: keylo mv FROM TO, or keylo mv NAME... FOLDER/ (see keylo help).");
    }
    let dest = paths.pop().unwrap();
    // Names and folders only; moving is a mutation, so it takes a fresh check (below) and never an
    // access key.
    c.browse()?;
    let secrets = c.store.list()?;
    let catalog = CategoryCatalog::default();
    let is_folder = |p: &str| {
        let p = p.trim().trim_end_matches('/');
        !p.is_empty() && catalog.exists(p, &secrets)
    };
    let dest_is_folder = dest.trim().ends_with('/') || paths.len() > 1 || is_folder(&dest);
    let dest_folder = dest.trim().trim_end_matches('/').trim().to_string();

    let mut request = Request { overwrite, ..Default::default() };
    for from in &paths {
        let trimmed = from.trim();
        // A secret (exact path, or a unique leaf) unless it's written as a folder ("x/") or only a
        // folder has that path.
        let secret = if trimmed.ends_with('/') { None } else { c.store.resolve(trimmed)? };
        match secret {
            Some(s) => {
                let to = if dest_is_folder {
                    let leaf = keylo_core::category::leaf(&s.name);
                    if dest_folder.is_empty() { leaf.to_string() } else { format!("{dest_folder}/{leaf}") }
                } else {
                    dest.trim().to_string()
                };
                request.secrets.push((s.name, to));
            }
            None if is_folder(trimmed) => {
                let folder = trimmed.trim_end_matches('/').to_string();
                // Into an existing folder (or several things into one): keep the folder's own name.
                let to = if paths.len() > 1 || (is_folder(&dest) && !eq_ic(&dest_folder, &folder)) {
                    let leaf = keylo_core::category::leaf(&folder);
                    if dest_folder.is_empty() { leaf.to_string() } else { format!("{dest_folder}/{leaf}") }
                } else {
                    dest_folder.clone()
                };
                if to.is_empty() {
                    usage!("A folder needs a folder to move to.");
                }
                request.folders.push((folder, to));
            }
            None => return Err(Error::NotFound(trimmed.to_string()).into()),
        }
    }

    let store = SecretStore::default();
    let relocator = Relocator::new(&store, &keylo_core::paths::data_dir()).audited("you (cli)");
    let plan = relocator.plan(&request)?;
    for r in &plan.renames {
        if let Some(s) = secrets.iter().find(|s| eq_ic(&s.name, &r.from)) {
            c.refuse_app_only(s)?;
        }
    }
    for (from, _) in &request.folders {
        if catalog.all(&secrets).iter().any(|f| f.own_app_only && keylo_core::category::is_under(&f.name, from)) {
            fail!("The folder '{from}' holds a folder set to Keylo app only. Move it in the Keylo app.");
        }
    }
    if plan.is_empty() {
        info("Nothing to move: those are already there.");
        return Ok(0);
    }
    for r in &plan.renames {
        let note = if r.replaces { color::red(" (replaces it)") } else { String::new() };
        println!("{} -> {}{note}", r.from, r.to);
    }
    for (from, to) in plan.folders.iter().filter(|(f, t)| f != t) {
        println!("folder {from}/ -> {to}/");
    }
    let refs = &plan.references;
    let mut lines: Vec<String> = Vec::new();
    let mut add = |n: usize, what: &str| {
        if n > 0 {
            lines.push(format!("{n} {what}"));
        }
    };
    add(refs.grants, "access-key secret grant(s)");
    add(refs.folder_grants, "access-key folder grant(s)");
    add(refs.headless, "headless entr(ies)");
    add(refs.pins, "pin(s)");
    add(refs.sandbox_entries, "sandbox profile entr(ies)");
    add(refs.folder_entries, "folder setting(s)");
    add(refs.secret_rules, "signed secret allowlist(s)");
    if !lines.is_empty() {
        info(&format!("Will also update: {}.", lines.join(", ")));
    }
    if refs.floor_changes > 0 {
        info(&format!("{} secret(s) move to a folder with different folder allowlists.", refs.floor_changes));
    }
    info("References outside Keylo (keylo: refs in projects, fluxon.yaml) keep the old paths: update them yourself.");
    if dry_run {
        info(&format!("Dry run: nothing moved ({} secret(s) would).", plan.renames.len()));
        return Ok(0);
    }
    let n = plan.renames.len();
    let what = format!("move {n} secret{}", if n == 1 { "" } else { "s" });
    // A move that rewrites signed policy (grants, profiles, allowlists, a folder's rules) changes a
    // guard; a plain move is the secrets' data.
    if plan.needs_approval {
        c.mutate_guard(&what)?;
    } else {
        c.mutate_data(&what)?;
    }
    let outcome = relocator.apply(&plan)?;
    for w in &outcome.warnings {
        info(&format!("{} {w}", color::red("warning:")));
    }
    let outcome = outcome.into_result()?;
    info(&format!("Moved {} secret{}.", outcome.moved.len(), if outcome.moved.len() == 1 { "" } else { "s" }));
    Ok(0)
}

fn remove(c: &mut Context, args: &Args) -> CliResult<i32> {
    let name = args.positional(0, "secret name")?;
    let yes = args.flag("yes");
    args.throw_on_unknown(Some(1))?;
    // Resolve a bare leaf to its full path (a secret's name is its folder path now).
    let Some(found) = c.store.resolve(&name)? else {
        return Err(Error::NotFound(name).into());
    };
    c.refuse_app_only(&found)?;
    // Deleting a secret with its own rules rewrites the signed rules: a guard change.
    if !found.egress.is_empty() || !found.commands.is_empty() || found.visibility.is_some() {
        c.mutate_guard(&format!("delete '{}' and its rules", found.name))?;
    } else {
        c.mutate_data(&format!("delete '{}'", found.name))?;
    }
    let name = found.name;
    if !yes && !terminal::confirm(&format!("Delete '{name}'?")) {
        info("Not deleted.");
        return Ok(1);
    }
    c.store.delete(&name)?;
    info(&format!("Deleted '{name}'."));
    Ok(0)
}

fn import_cmd(_c: &mut Context, _args: &Args) -> CliResult<i32> {
    // Bulk import and export are reveal-adjacent, high-blast-radius operations (a CSV import/export
    // moves many secrets as plain text at once). They live in the desktop app only, behind its
    // identity check and a visible window — never on the automation surface where an agent could
    // drive them unattended. The CLI stays a pure broker: it uses secrets, it doesn't bulk-move them.
    fail!("Import moved to the Keylo app (it's a bulk, plain-text operation that belongs behind the app's identity check). Open Keylo and use Import. To add one secret from the CLI: keylo set NAME.")
}

#[allow(dead_code)]
fn backup_cmd(c: &mut Context, args: &Args) -> CliResult<i32> {
    let path = backup::with_extension(std::path::Path::new(&absolute(&args.positional(0, "backup file")?)));
    let force = args.flag("force");
    let from_stdin = args.flag("password-stdin");
    args.throw_on_unknown(Some(1))?;
    if path.exists() && !force {
        usage!("{} exists. Use --force to replace it.", path.display());
    }

    // Exports every value, so it always verifies: no session shortcut.
    c.gate.confirm(0, "Keylo: back up all secrets")?;
    let password = terminal::read_password("Backup password: ", true, from_stdin)?;
    if let Some(problem) = backup::check_password(&password) {
        usage!("{problem}");
    }

    info("Encrypting\u{2026}");
    let contents = backup::collect(&c.store, &CategoryCatalog::default(), &c.types, &paths::data_dir())?;
    let s = backup::write(&contents, &path, &password, backup::DEFAULT_ITERATIONS)?;
    info(&format!(
        "Backed up {} secrets, {} categories and {} icons to {} ({:.1} KB).",
        s.secrets, s.categories, s.icons, s.path, s.bytes as f64 / 1024.0
    ));
    info("Keep the password somewhere other than Keylo. Without it the backup can't be opened.");
    Ok(0)
}

fn export_passwords_cmd(_c: &mut Context, _args: &Args) -> CliResult<i32> {
    // A plain-text export is a whole-vault dump in one command — the single highest-blast-radius leak
    // in the product. It is deliberately not on the CLI/automation surface, where an agent sharing an
    // unlocked session could drive it. It lives in the desktop app only, behind its identity check and
    // a visible window. For an encrypted, password-protected archive, use `keylo backup` instead.
    fail!("Plain-text export moved to the Keylo app (it dumps every secret as plain text — it belongs behind the app's identity check, not on the automation surface). For an encrypted archive, use: keylo backup FILE.")
}

fn restore_cmd(c: &mut Context, args: &Args) -> CliResult<i32> {
    let path = std::path::PathBuf::from(absolute(&args.positional(0, "backup file")?));
    let overwrite = args.flag("overwrite");
    let dry_run = args.flag("dry-run");
    let from_stdin = args.flag("password-stdin");
    args.throw_on_unknown(Some(1))?;
    if !path.is_file() {
        usage!("{} doesn't exist.", path.display());
    }
    c.mutate_guard("restore a backup into the vault")?;
    let password = terminal::read_password("Backup password: ", false, from_stdin)?;

    info("Decrypting\u{2026}");
    let contents = backup::read(&path, &password)?;
    let mut existing = 0;
    for s in &contents.secrets {
        if c.store.exists(&s.name)? {
            existing += 1;
        }
    }
    let total = contents.secrets.len();
    info(&format!(
        "Backup from {}: {total} secrets ({existing} already here), {} categories, {} icons.",
        contents.created_at.with_timezone(&chrono::Local).format("%Y-%m-%d %H:%M"),
        contents.categories.len(),
        contents.icons.len()
    ));
    if dry_run {
        let verb = if existing > 0 && !overwrite { "skip" } else { "replace" };
        info(&format!("Would add {} and {verb} {existing}. Nothing was changed (--dry-run).", total - existing));
        return Ok(0);
    }

    let mut catalog = CategoryCatalog::default();
    let r = backup::restore(&c.store, &mut catalog, &c.types, &paths::data_dir(), &contents, overwrite)?;
    let hint = if r.skipped > 0 && !overwrite { " (use --overwrite to replace them)" } else { "" };
    info(&format!(
        "Restored: {} added, {} replaced, {} skipped{hint}; {} new categories.",
        r.added, r.replaced, r.skipped, r.categories_added
    ));
    for e in &r.errors {
        info(&format!("  ! {e}"));
    }
    Ok(if r.errors.is_empty() { 0 } else { 1 })
}

/// `keylo run --env VAR=NAME [--file VAR=NAME]... [--reveal] -- CMD [ARGS]` — run CMD with secrets in
/// its environment. Its output is **redacted by default**, for everyone: a secret printed to the
/// console is a leak even on your own unlocked machine, so each value is replaced with `[keylo:name]`
/// as the output streams by. `--reveal` turns that off for your own run (loudly, and audited); an
/// access key (an agent) can never use it. `keylo run --check --env ...` resolves the mappings exactly
/// as a run would — same access checks, prompts and audit — but runs nothing and prints only what
/// would be delivered (a length or size, never any part of the value).
fn run_cmd(c: &mut Context, args: &Args) -> CliResult<i32> {
    let env_maps = args.options("env");
    let file_maps = args.options("file");
    let reveal = args.flag("reveal");
    let check = args.flag("check");
    let mut ask = AgentAsk::from(args);
    args.throw_on_unknown(None)?;
    if env_maps.is_empty() && file_maps.is_empty() {
        usage!("Map at least one secret: --env VAR=NAME (or --file VAR=NAME to hand it over as a temporary file).");
    }
    if args.positional_count() > 0 {
        usage!("Put the command after '--': keylo run --env VAR=NAME -- CMD");
    }
    if check {
        if !args.rest.is_empty() {
            usage!("--check runs no command; drop everything after '--' (or drop --check to run it).");
        }
        if reveal {
            usage!("--check never shows a value; --reveal doesn't apply to it.");
        }
    } else if args.rest.is_empty() {
        usage!("Nothing to run. Put the command after '--': keylo run --env VAR=NAME -- CMD (or use --check to just test the mappings).");
    }
    if args.rest.first().map(String::as_str) == Some("YOUR-COMMAND") {
        usage!("Replace YOUR-COMMAND with the program that needs the secret, e.g. ... -- node deploy.js (it reads the variables from its environment).");
    }
    let keyed = c.key().is_some();
    if reveal && keyed {
        usage!("--reveal isn't available with an access key: output of a run an agent starts is always redacted.");
    }

    // (var, info, field, environment, as_file)
    let mut pairs = Vec::new();
    for (m, as_file) in env_maps.iter().map(|m| (m, false)).chain(file_maps.iter().map(|m| (m, true))) {
        let opt = if as_file { "--file" } else { "--env" };
        let Some(eq) = m.find('=').filter(|&e| e > 0 && e < m.len() - 1) else { usage!("{opt} expects VAR=NAME, got '{m}'.") };
        let (info, r, environment) = c.find_reference(&m[eq + 1..])?;
        pairs.push((m[..eq].to_string(), info, r.field, environment, as_file));
    }
    let mut infos: Vec<SecretInfo> = Vec::new();
    let mut labels: Vec<String> = Vec::new();
    for (_, i, _, e, _) in &pairs {
        if !infos.iter().any(|x| eq_ic(&x.name, &i.name)) {
            infos.push(i.clone());
        }
        let label = match e {
            Some(e) => format!("{}@{}", i.name, e.name),
            None => i.name.clone(),
        };
        if !labels.iter().any(|l| eq_ic(l, &label)) {
            labels.push(label);
        }
    }
    let always_ask = pairs.iter().any(|(_, _, _, e, _)| e.as_ref().is_some_and(|e| e.always_ask));
    ask.command = (!check).then(|| shown_command(&args.rest));
    c.ask = Some(ask);
    let what = if check { format!("check delivery of {}", labels.join(", ")) } else { format!("run with {}", labels.join(", ")) };
    let uses: Vec<(&SecretInfo, Option<&str>)> = pairs.iter().map(|(_, i, f, _, _)| (i, f.as_deref())).collect();
    c.code_rule(&uses, &what)?;
    c.authorize_uses(SecretOperation::Run, &infos, &what, always_ask, &labels)?;

    if check {
        // Read each value exactly as a run would, report only its size, and wipe it.
        for (var, info, field, environment, as_file) in &pairs {
            let env_name = environment.as_ref().map(|e| e.name.as_str());
            if *as_file {
                let bytes = c.field_bytes(info, field.as_deref(), env_name)?;
                println!("{var}: file ({})", human_size(bytes.len()));
            } else {
                let value = c.field_value(info, field.as_deref(), env_name)?;
                let n = value.chars().count();
                if n == 0 {
                    println!("{var}: {}", color::yellow("delivered, but empty (0 chars)"));
                } else {
                    println!("{var}: delivered ({n} char{})", if n == 1 { "" } else { "s" });
                }
            }
        }
        return Ok(0);
    }

    // Command allowlist — the same gate run_with_secrets uses, enforced here for EVERY principal (you
    // or an access key), before any value is read. A command-locked secret can't be fed to a program
    // its allowlist forbids through either surface. `keylo run` executes the program directly (no
    // shell), so `args.rest` is exactly the argv that will run.
    let categories = keylo_core::categories::CategoryCatalog::default();
    if let Some(d) = categories.deny_command(&infos, &args.rest) {
        usage!(
            "'{}' may only be run with: {}.{} The command '{}' isn't allowed — refused before the value was read. Widen it with: keylo set '{}' --allow-command <program>.",
            d.secret,
            d.allowed,
            if d.from_folder { " Some of these come from its folder." } else { "" },
            d.attempted,
            d.secret
        );
    }
    // A command-locked secret goes only to the program checked here: pinned to where it ran before,
    // never a planted copy ahead of it on PATH, with no option or variable that would make it run
    // another program (see runner::locked_command_check).
    let launch = if infos.iter().any(|i| !categories.effective_commands_for(i).is_empty()) {
        if let Some((program, now, was)) = runner::moved_program(&args.rest) {
            c.mutate_guard(&format!("run '{program}' from {} (Keylo ran it from {} before)", now.display(), was.display()))?;
            runner::pin_program(&program, &now);
        }
        match runner::locked_launch(&args.rest, None) {
            Ok(l) => Some(l),
            Err(why) => usage!("{why} Refused before the value was read."),
        }
    } else {
        None
    };

    // Opting out of redaction is explicit and loud, like turning off a sandbox protection.
    if reveal {
        info(&color::red("⚠ --reveal: secret values will appear in this command's output."));
        let _ = access::audit("run with output redaction off (--reveal)", &labels, None, "you (cli)");
    }

    // Secrets delivered as files live in a private directory that is wiped when `files` is dropped,
    // after the command exits.
    let mut files = if pairs.iter().any(|p| p.4) { Some(runner::SecretFiles::new()?) } else { None };
    let mut env = BTreeMap::new();
    // The actual secret values in play, redacted from the command's output (unless --reveal).
    // File-delivered secrets contribute only a temp path, which isn't sensitive.
    let mut redact: Vec<(String, String)> = Vec::new();
    for (var, info, field, environment, as_file) in &pairs {
        let env_name = environment.as_ref().map(|e| e.name.as_str());
        if *as_file {
            let bytes = c.field_bytes(info, field.as_deref(), env_name)?;
            let path = files.as_mut().unwrap().add(var, &bytes)?;
            env.insert(var.clone(), path.to_string_lossy().into_owned());
        } else {
            let value = c.field_value(info, field.as_deref(), env_name)?.to_string();
            redact.push((info.name.clone(), value.clone()));
            env.insert(var.clone(), value);
        }
    }
    let shown: &[(String, String)] = if reveal { &[] } else { &redact };
    let code = match &launch {
        Some(l) => runner::run_locked(l, &env, shown),
        None => runner::run(&args.rest, &env, shown),
    };
    for v in env.values_mut() {
        zeroize::Zeroize::zeroize(v);
    }
    for (_, v) in redact.iter_mut() {
        zeroize::Zeroize::zeroize(v);
    }
    drop(files); // wipe and remove the temporary files
    code
}

/// A byte count for people: "812 B", "1.2 KB", "3.4 MB".
fn human_size(n: usize) -> String {
    match n {
        0..=1023 => format!("{n} B"),
        1024..=1_048_575 => format!("{:.1} KB", n as f64 / 1024.0),
        _ => format!("{:.1} MB", n as f64 / 1_048_576.0),
    }
}

/// `keylo shell [--all | --secret S... --category C...] [--expires-days N] -- <command>` — run a
/// command (an agent, a build, anything untrusted) as a **distinct, lesser principal**: a scoped,
/// ephemeral access key, in a *sealed* context that can't ride your session unlock. Inside the shell a
/// secret can be *used* through the broker (run_with_secrets / call_with_secrets) within the key's
/// scope and allowlists, but never revealed or changed — so even though your own vault is unlocked,
/// the child is use-only and bounded. This is Phase 1 of the sandbox (ARCHITECTURE.md, "The sandbox"):
/// the software boundary. Filesystem/network isolation come in later phases.
fn shell_cmd(c: &mut Context, args: &Args) -> CliResult<i32> {
    use keylo_core::sandbox_profiles::{self as profiles, SandboxProfile};
    let mut all = args.flag("all");
    let mut cats = args.options("category");
    let mut secrets = args.options("secret");
    let mut expires = args.option("expires-days");
    let keep_env = args.options("keep-env");
    let no_scrub = args.flag("no-scrub-env");
    let no_shield = args.flag("no-shield-fs");
    // Secure by default: files and network are isolated unless you opt out (--no-isolate-fs /
    // --no-isolate-net). --isolate-fs/--isolate-net still say "I require it": then a missing backend
    // is an error rather than a warning.
    let require_fs = args.flag("isolate-fs");
    let require_net = args.flag("isolate-net");
    let no_isolate_fs = args.flag("no-isolate-fs");
    let no_isolate_net = args.flag("no-isolate-net");
    let mut isolate_fs = !no_isolate_fs;
    let mut isolate_net = !no_isolate_net;
    let mut allow_host = args.options("allow-host");
    let mut shares = args.options("share");
    let profile_name = args.option("profile");
    let save_as = args.option("save-profile");
    let events = ShellEvents::open(args.option("events"));
    args.throw_on_unknown(None)?;
    if args.positional_count() > 0 {
        usage!("Put the command after '--': keylo shell --secret NAME -- <command>");
    }
    if (require_fs && no_isolate_fs) || (require_net && no_isolate_net) {
        usage!("Pick one: --isolate-fs/--isolate-net require a protection, --no-isolate-fs/--no-isolate-net turn it off.");
    }
    // macOS lets a process read the startup environment of your other (non-Apple) programs, its
    // parent's included, and sandbox-exec can't stop it. So before anything else this shell starts
    // itself again without the credentials the sandbox scrubs: the agent can't read them back from it.
    #[cfg(target_os = "macos")]
    if !no_scrub {
        let names: Vec<String> = std::env::vars_os().map(|(k, _)| k.to_string_lossy().into_owned()).collect();
        reexec_without(&keylo_core::sandbox::scrub_list(names.iter().map(String::as_str), &keep_env));
    }
    let mut rest = args.rest.clone();
    let user_hosts = allow_host.clone(); // what --save-profile keeps (not the agent's own API host)

    // A saved profile fills in what the command line doesn't say: by name (--profile), or — with no
    // scope given — the profile saved for this folder (or the nearest folder above it).
    let explicit_scope = all || !cats.is_empty() || !secrets.is_empty();
    let saved = profiles::load();
    let cwd = std::env::current_dir().unwrap_or_default();
    let chosen: Option<SandboxProfile> = match &profile_name {
        Some(n) => match profiles::find(&saved, n) {
            Some(p) => Some(p.clone()),
            None => usage!("No sandbox profile named '{n}'. Save one with --save-profile NAME, or in the app's Sandboxes view."),
        },
        None if !explicit_scope => profiles::for_folder(&saved, &cwd).cloned(),
        None => None,
    };
    if let Some(p) = &chosen {
        if !explicit_scope {
            secrets = p.secrets.clone();
            cats = p.categories.clone();
            all = p.all;
        }
        // A profile can carry an opt-out (saved deliberately); the command line's --isolate-* wins.
        if !p.isolate_fs && !require_fs {
            isolate_fs = false;
        }
        if !p.isolate_net && !require_net {
            isolate_net = false;
        }
        for h in &p.allow_hosts {
            if !allow_host.iter().any(|x| eq_ic(x, h)) {
                allow_host.push(h.clone());
            }
        }
        for s in &p.shares {
            if !shares.contains(s) {
                shares.push(s.clone());
            }
        }
        if rest.is_empty() {
            rest = p.command_or_default();
        }
        if expires.is_none() {
            expires = p.expires_days.map(|d| d.to_string());
        }
        info(&format!("Using sandbox profile '{}'.", p.name));
    }
    // Started by the app: it has already asked for your presence and minted the sandbox's key, and
    // passes its token here. The key (which must be a live *sandboxed* key) then sets the scope, and no
    // second prompt is needed — holding a sandboxed token grants nothing the token doesn't already.
    let preminted: Option<(AccessKey, String)> = match std::env::var("KEYLO_SHELL_KEY") {
        Err(_) => None,
        Ok(t) => match access::find(&c.config, Some(&t)).filter(|k| k.sandboxed) {
            Some(k) => Some((k.clone(), t)),
            None => usage!("KEYLO_SHELL_KEY isn't a live sandbox key (it may have been revoked)."),
        },
    };
    if let Some((k, _)) = &preminted {
        all = k.scope == KeyScope::All;
        secrets = k.secrets.clone();
        cats = k.categories.clone();
    }
    if rest.is_empty() {
        usage!("Give a command to run in the sandbox, after '--', e.g. keylo shell --secret github-token -- claude (or save a profile and use --profile NAME).");
    }
    if !all && cats.is_empty() && secrets.is_empty() {
        usage!("Scope the sandbox: --secret NAME… and/or --category C…, or --all (or --profile NAME). The command can only use what you list.");
    }
    // What the profile keeps (your choices), before this machine's limits are applied.
    let (saved_fs, saved_net) = (isolate_fs, isolate_net);
    // What this machine can enforce. A default protection it can't is reported loudly and the sandbox
    // runs with the rest; one you required (--isolate-fs) is an error instead (apply_isolation says why).
    // On Linux without bubblewrap, Landlock takes over when the kernel has it (see
    // keylo_core::sandbox_landlock): files always, the network from Landlock ABI 4 (Linux 6.7).
    let landlock_abi = landlock_engine_abi();
    let kernel = kernel_sandbox_available();
    // Windows: the AppContainer sandbox, opt-in with --isolate-fs. Not the default there, because the
    // common agents can't run inside one yet (see keylo_core::sandbox_appcontainer::compatibility).
    let win_ac = cfg!(windows) && require_fs;
    let kernel_fs = kernel || landlock_abi.is_some() || win_ac;
    let kernel_net_ok = kernel || landlock_abi.is_some_and(keylo_core::sandbox_landlock::can_limit_network) || (win_ac && isolate_net);
    let mut not_enforced: Vec<String> = Vec::new();
    if isolate_fs && !kernel_fs && !require_fs {
        isolate_fs = false;
        not_enforced.push(if cfg!(windows) {
            "file isolation and write protection (on Windows they're opt-in: --isolate-fs runs the command in an AppContainer, but Node.js and Bun agents such as Claude Code, Codex and Gemini CLI, PowerShell and Git Bash can't run inside one yet; run those agents in WSL2 for a sandbox)".to_string()
        } else if cfg!(target_os = "linux") {
            "file isolation (install bubblewrap: e.g. 'sudo apt install bubblewrap'; Landlock isn't enabled in this kernel either)".to_string()
        } else {
            "file isolation (no kernel sandbox found)".to_string()
        });
    }
    // Write protection (startup files, agent settings and hooks, git hooks and config, PATH folders,
    // Keylo's own files) is on whenever a kernel sandbox can enforce it, whether or not your credential
    // folders are hidden (--no-isolate-fs turns off only the hiding). Landlock grants by folder, so
    // without file isolation it has nothing to enforce it with.
    let protect_files = kernel || (landlock_abi.is_some() && isolate_fs) || win_ac;
    if !protect_files && kernel_fs {
        not_enforced.push("write protection for your startup files, agent settings and git hooks (with file isolation off, it needs bubblewrap)".to_string());
    }
    if isolate_net && !kernel_net_ok {
        not_enforced.push(match landlock_abi {
            Some(abi) => format!("a kernel network boundary (Landlock on this kernel, ABI {abi}, can't limit the network: that needs Linux 6.7+, or install bubblewrap. The egress proxy still limits HTTP(S) clients, but a raw socket can go around it)"),
            None => "a kernel network boundary (the egress proxy still limits HTTP(S) clients, but a raw socket can go around it)".to_string(),
        });
    }
    let mut opted_out: Vec<&str> = Vec::new();
    if !saved_fs {
        opted_out.push("file isolation");
    }
    if !saved_net {
        opted_out.push("network limit");
    }
    if no_scrub {
        opted_out.push("environment scrub");
    }
    if no_shield {
        opted_out.push("credential-store shield");
    }
    // A known agent needs its own model API: add it, so a network-limited Claude Code just works.
    if isolate_net {
        for h in profiles::agent_hosts(&rest[0]) {
            if !allow_host.iter().any(|x| eq_ic(x, h)) {
                allow_host.push(h.to_string());
            }
        }
    }
    // A short expiry backstops cleanup: if this process is killed before it can revoke the key, the
    // key still lapses on its own.
    let days = match &expires {
        None => 1,
        Some(d) => match d.parse::<i64>() {
            Ok(n) if n > 0 => n,
            _ => usage!("--expires-days must be a positive number."),
        },
    };
    let scope = if all {
        "every secret".to_string()
    } else {
        let mut parts = Vec::new();
        if !secrets.is_empty() {
            parts.push(secrets.join(", "));
        }
        if !cats.is_empty() {
            parts.push(format!("categories {}", cats.join(", ")));
        }
        parts.join("; ")
    };
    let program = std::path::Path::new(&rest[0])
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| rest[0].clone());
    // Windows: undo what a sandbox that didn't close left in your files' permissions.
    #[cfg(windows)]
    for line in win_sandbox::sweep_stale() {
        info(&color::yellow(&format!("⚠ Keylo {line}.")));
    }
    // Windows AppContainer: refuse a program that can't do its job inside, before anything is set up.
    let mut win_caveat: Option<&'static str> = None;
    if win_ac {
        use keylo_core::sandbox_appcontainer::{compatibility, Compat};
        match compatibility(&rest[0]) {
            Compat::Refuse(why) => usage!(
                "'{program}' can't run in Keylo's Windows sandbox: {why}. Run it in WSL2 with 'keylo shell --isolate-fs' (a full sandbox), or here without --isolate-fs (your cloud logins shielded and credential variables removed, but no file or network boundary)."
            ),
            Compat::Caveat(why) => win_caveat = Some(why),
            Compat::Works => {}
        }
    }
    // Minting a key writes config and is privileged — a fresh presence check: you authorize the box.
    // The prompt names what you're authorizing, since a profile may have chosen it.
    if preminted.is_none() {
        c.mutate_guard(&format!("start a sandbox for '{program}' that may use {scope}"))?;
    }
    if let Some(name) = &save_as {
        let mut list = saved.clone();
        profiles::upsert(
            &mut list,
            SandboxProfile {
                name: name.clone(),
                secrets: secrets.clone(),
                categories: cats.clone(),
                all,
                isolate_fs: saved_fs,
                isolate_net: saved_net,
                allow_hosts: user_hosts,
                shares: shares.clone(),
                folder: Some(cwd.to_string_lossy().into_owned()),
                command: rest.clone(),
                expires_days: expires.as_ref().and(Some(days)),
            },
        );
        match profiles::save_to(&paths::data_dir(), &list) {
            Ok(()) => info(&format!("Saved sandbox profile '{name}': start it again with 'keylo shell --profile {name}', or 'keylo shell' in this folder.")),
            Err(e) => info(&format!("Couldn't save the profile: {e}.")),
        }
    }
    let (key, token) = match preminted {
        Some(pair) => pair,
        None => {
            let (mut key, token) = access::create(&format!("keylo shell {}", std::process::id()), Some(days));
            key.categories = dedup_ic(cats.clone());
            key.secrets = dedup_ic(secrets.clone());
            key.scope = if all { KeyScope::All } else { KeyScope::Selected };
            key.sandboxed = true; // the seal rides the key, so clearing KEYLO_NO_AMBIENT can't lift it
            c.config.access_keys.push(key.clone());
            c.config.save()?;
            (key, token)
        }
    };
    let key_id = key.id.clone();
    let key_name = key.name.clone();
    // Register the sandbox, so every Keylo process inside it accepts only its key (an app's standing
    // key read from its settings, or your unlock, doesn't widen it). Removed when this returns.
    let expires = key.expires.map(|e| e.with_timezone(&chrono::Utc)).unwrap_or_else(|| chrono::Utc::now() + chrono::Duration::days(days.into()));
    // Windows: this shell and everything the sandbox starts go in a job object a process inside can't
    // leave or loosen, so clearing the environment and detaching from the process tree doesn't take a
    // process outside (see keylo_core::sandbox_lock).
    let sandbox_id = keylo_core::sandbox_lock::new_id();
    let job = if cfg!(windows) {
        let name = format!(r"Local\KeyloSandbox-{sandbox_id}");
        match keylo_platform::enter_sandbox_job(&name) {
            Ok(true) => Some(name),
            Ok(false) => None,
            Err(e) => {
                info(&color::yellow(&format!("⚠ {e}. The sandbox falls back to the process tree to tell what's inside it.")));
                None
            }
        }
    } else {
        None
    };
    let lock = match keylo_core::sandbox_lock::register_as(&paths::data_dir(), &sandbox_id, &key_id, std::process::id(), expires, job) {
        Ok(l) => l,
        Err(e) => {
            let _ = c.config.revoke_key(&key_id);
            fail!("couldn't register the sandbox ({e}), so it wasn't started.");
        }
    };
    let coverage = key; // to compute the sandbox's egress union

    info(&format!(
        "Sandbox: '{program}' runs as a use-only key scoped to {scope}. It can use those secrets through the broker — not reveal or change them — and can't touch anything else, even though your vault is unlocked."
    ));
    // Weakened protections are loud, and on the record.
    if !opted_out.is_empty() {
        let source = match &chosen {
            Some(p) if (!p.isolate_fs || !p.isolate_net) => format!(" (profile '{}' or the command line)", p.name),
            _ => String::new(),
        };
        info(&color::red(&format!("⚠ Protection turned OFF{source}: {}. This sandbox is weaker than the default.", opted_out.join(", "))));
        let _ = access::audit(&format!("sandbox started with {} off", opted_out.join(", ")), &coverage.secrets, Some(&coverage), &coverage.name);
    }
    for what in &not_enforced {
        info(&color::yellow(&format!("⚠ Not enforced on this machine: {what}.")));
    }
    let original_command = rest.clone();

    // So an MCP agent is confined to the sandbox too (not just its Bash `keylo` calls): write an
    // ephemeral MCP registration pointing at a `keylo mcp` server that inherits THIS child's scoped
    // ephemeral key + KEYLO_NO_AMBIENT. Expose it as KEYLO_MCP_CONFIG, and for Claude Code pass
    // --strict-mcp-config so its standing (broad baked-key) registration is ignored in favor of ours.
    let mcp_json = serde_json::json!({
        "mcpServers": { "keylo": { "type": "stdio", "command": self_path(), "args": ["mcp"] } }
    });
    let cfg_path = std::env::temp_dir().join(format!("keylo-shell-mcp-{}.json", std::process::id()));
    let wrote_cfg = std::fs::write(&cfg_path, serde_json::to_string(&mcp_json).unwrap_or_default()).is_ok();
    let cfg_str = cfg_path.to_string_lossy().into_owned();

    let mut command = rest.clone();
    let is_claude = command
        .first()
        .and_then(|p| std::path::Path::new(p).file_stem().and_then(|s| s.to_str()))
        .is_some_and(|s| s.eq_ignore_ascii_case("claude"));
    if is_claude && wrote_cfg {
        command.splice(1..1, ["--strict-mcp-config".to_string(), "--mcp-config".to_string(), cfg_str.clone()]);
        info("Claude will reach Keylo only through the sandbox's scoped MCP server (its standing registration is ignored here).");
    }

    // Environment isolation: a sandboxed agent gets its secrets through the broker, so strip the
    // credential-bearing variables you've exported in your own shell (AWS keys, a GitHub token, a
    // database URL…). Keylo's own vars and the agent's model auth are never scrubbed. --no-scrub-env
    // disables this; --keep-env VAR keeps a specific one.
    let scrub: Vec<String> = if no_scrub {
        Vec::new()
    } else {
        let names: Vec<String> = std::env::vars().map(|(k, _)| k).collect();
        let mut list = keylo_core::sandbox::scrub_list(names.iter().map(String::as_str), &keep_env);
        // Scrubbed already, by the restart without them (macOS): their names came along.
        for n in std::env::var(CLEAN_ENV_MARKER).unwrap_or_default().split(',').filter(|n| !n.is_empty()) {
            if !list.iter().any(|x| x == n) {
                list.push(n.to_string());
            }
        }
        list
    };
    if !scrub.is_empty() {
        info(&format!("Scrubbed {} ambient credential variable(s) from the sandbox: {}.", scrub.len(), scrub.join(", ")));
    }
    // The child gets the app's token as KEYLO_ACCESS_KEY only. Not reported as scrubbed: it's Keylo's
    // own hand-off, not one of your credentials.
    let mut env_remove = scrub.clone();
    if std::env::var_os("KEYLO_SHELL_KEY").is_some() {
        env_remove.push("KEYLO_SHELL_KEY".to_string());
    }
    env_remove.push(CLEAN_ENV_MARKER.to_string());

    // Credential-store shield: point the common credential-reading CLIs at an empty sandbox directory,
    // so they find no ambient logins (your real ~/.aws, ~/.config/gcloud… stay out of reach via the
    // cooperative path). Best-effort, not a kernel boundary; --no-shield-fs disables it.
    let shield_dir = std::env::temp_dir().join(format!("keylo-shell-fs-{}", std::process::id()));
    let cred_env: Vec<(String, String)> = if no_shield {
        Vec::new()
    } else {
        let _ = std::fs::create_dir_all(&shield_dir);
        keylo_core::sandbox::credential_store_env(&shield_dir)
    };
    if !cred_env.is_empty() {
        info("Credential-store shield on: cloud CLIs in the sandbox see no ambient logins (use --no-shield-fs to allow them).");
    }

    // Network isolation (Phase 4, opt-in --isolate-net): bound where the sandbox's traffic may go to
    // its egress allowlist — the union of the in-scope secrets' effective rules, plus any --allow-host
    // (e.g. the agent's own API). Two strengths: a *cooperative* proxy everywhere (HTTP_PROXY env — a
    // raw socket can ignore it), and a *kernel-enforced* boundary on Linux with bwrap (the child runs
    // network-less but for loopback; the only way out is a forwarder to the proxy's bound-in UNIX
    // socket). The proxy stays alive for the shell's lifetime (bound to `_proxy`).
    let mut proxy_env: Vec<(String, String)> = Vec::new();
    let mut _proxy: Option<proxy::EgressProxy> = None;
    let mut net_shim_dir: Option<std::path::PathBuf> = None;
    // On Linux with bwrap, (proxy UNIX socket, in-netns bridge address) for the kernel-enforced path.
    let mut kernel_net: Option<(String, String)> = None;
    // On macOS with sandbox-exec, the loopback proxy's port: the kernel profile denies every other
    // outbound connection, so the proxy is the only route out.
    let mut mac_net_port: Option<u16> = None;
    // On Linux with Landlock (no bubblewrap) and ABI 4+, the loopback proxy's port: the only TCP port
    // the sandbox may connect to.
    let mut landlock_port: Option<u16> = None;
    // On Windows with the AppContainer: its private temp folder, and the proxy's UNIX socket in it.
    let win_tmp = std::env::temp_dir().join(format!("keylo-shell-tmp-{}", std::process::id()));
    let mut win_net_sock: Option<String> = None;
    // For the events log: how the network is bounded ("off", "unbounded", "kernel", "proxy") and to what.
    let mut net_mode = "off";
    let mut net_hosts: Vec<String> = Vec::new();
    if isolate_net {
        // Fail closed: a secret with no egress allowlist adds no hosts (it can't be sent anywhere from
        // in here), and with no hosts at all nothing gets out.
        let (rules, unlisted) = sandbox_egress_union(c, &coverage, &allow_host);
        net_hosts = rules.clone();
        net_mode = if kernel_net_ok { "kernel" } else { "proxy" };
        if !unlisted.is_empty() {
            info(&color::yellow(&format!(
                "{} {} no egress allowlist, so the sandbox can't send {} anywhere. Allow a site with 'keylo set NAME --allow HOST' (or --allow-host HOST for this run).",
                unlisted.join(", "),
                if unlisted.len() == 1 { "has" } else { "have" },
                if unlisted.len() == 1 { "it" } else { "them" },
            )));
        }
        let allowed = if rules.is_empty() { "no hosts at all (add --allow-host HOST to open one)".to_string() } else { keylo_core::egress::describe(&rules) };
        let kernel_ok = cfg!(target_os = "linux") && keylo_core::links::process::which("bwrap").is_some();
        if win_ac {
            // Kernel-enforced (Windows AppContainer): the container has no network capability, so the
            // kernel refuses every connection out. The proxy listens on a UNIX socket in the sandbox's
            // temp folder, the one thing outside it can reach; `keylo __net-bridge` inside presents it
            // as a loopback proxy.
            let _ = std::fs::create_dir_all(&win_tmp);
            let sock = win_tmp.join("egress.sock");
            match start_unix_proxy(rules.clone(), sock.clone()) {
                Ok(p) => {
                    // The in-container forwarder puts the run's token in the proxy address it gives the program.
                    proxy_env.push((proxy::TOKEN_VAR.to_string(), p.token().to_string()));
                    _proxy = Some(p);
                    win_net_sock = Some(sock.to_string_lossy().into_owned());
                    info(&format!(
                        "Network isolation on (kernel-enforced via the Windows AppContainer): the sandbox has no network but a proxy limited to {} — a raw socket to anywhere else is refused.",
                        allowed
                    ));
                }
                Err(e) => usage!("Couldn't start the egress proxy: {e}."),
            }
        } else if kernel_ok {
            // Kernel-enforced: proxy on a UNIX socket bound into the (otherwise network-less)
            // sandbox; an in-netns forwarder presents it as a loopback proxy. Nothing else has
            // a route out — the kernel enforces the allowlist, not the child's cooperation.
            let dir = std::env::temp_dir().join(format!("keylo-shell-net-{}", std::process::id()));
            let _ = std::fs::create_dir_all(&dir);
            let sock = dir.join("egress.sock");
            match start_unix_proxy(rules.clone(), sock.clone()) {
                Ok(p) => {
                    // The in-sandbox forwarder puts the run's token in the proxy address it gives the agent.
                    proxy_env.push((proxy::TOKEN_VAR.to_string(), p.token().to_string()));
                    _proxy = Some(p);
                    kernel_net = Some((sock.to_string_lossy().into_owned(), "127.0.0.1:3128".to_string()));
                    net_shim_dir = Some(dir);
                    info(&format!(
                        "Network isolation on (kernel-enforced via bubblewrap): the sandbox has no network but a proxy limited to {} — a raw socket to anywhere else has no route.",
                        allowed
                    ));
                }
                Err(e) => usage!("Couldn't start the egress proxy: {e}."),
            }
        } else {
            // Loopback TCP proxy + the proxy env vars for HTTP clients. On macOS with
            // sandbox-exec the kernel profile then denies every other outbound connection
            // (kernel-enforced); elsewhere it's cooperative.
            let mac_kernel = cfg!(target_os = "macos") && keylo_core::links::process::which("sandbox-exec").is_some();
            match proxy::EgressProxy::start(rules.clone()) {
                Ok(p) => {
                    let ep = p.proxy_url();
                    for v in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"] {
                        proxy_env.push((v.to_string(), ep.clone()));
                    }
                    for v in ["NO_PROXY", "no_proxy"] {
                        proxy_env.push((v.to_string(), "localhost,127.0.0.1,::1".to_string()));
                    }
                    // Node's own fetch and http use the proxy only when asked (Node 22.21+, 24.5+).
                    proxy_env.push(("NODE_USE_ENV_PROXY".to_string(), "1".to_string()));
                    let port = p.endpoint().rsplit(':').next().and_then(|s| s.parse::<u16>().ok());
                    let landlock_net = landlock_abi.and_then(|abi| keylo_core::sandbox_landlock::connect_port(abi, true, port));
                    if landlock_net.is_some() {
                        landlock_port = landlock_net;
                        info(&format!(
                            "Network isolation on (kernel-enforced via Landlock): TCP connections may only go to the egress proxy, limited to {} — a raw TCP connection anywhere else is refused (Landlock doesn't cover UDP).",
                            allowed
                        ));
                    } else if mac_kernel && port.is_some() {
                        mac_net_port = port;
                        info(&format!(
                            "Network isolation on (kernel-enforced via sandbox-exec): the sandbox may only connect out through a proxy limited to {} — a raw socket to anywhere else is refused.",
                            allowed
                        ));
                    } else {
                        info(&format!(
                            "Network isolation on: the sandbox's HTTP(S) traffic may only reach {} (via a local egress proxy). A program that opens a raw socket and ignores the proxy isn't bounded — on Linux (bwrap) and macOS (sandbox-exec) this is a kernel boundary.",
                            allowed
                        ));
                    }
                    _proxy = Some(p);
                }
                Err(e) => usage!("Couldn't start the egress proxy: {e}."),
            }
        }
    }

    // Kernel isolation (filesystem and/or network) wraps the command under the OS sandbox. `--isolate-fs`
    // hides your credential dirs (bubblewrap/sandbox-exec); the Linux kernel-net path adds --unshare-net
    // and a forwarder; the macOS one denies outbound but the proxy port. On a platform without a
    // backend, --isolate-fs is a clear error, not a no-op.
    let mut pre_exec: Option<runner::PreExec> = None;
    let mut private_tmp: Option<std::path::PathBuf> = None;
    // What write protection covers, worked out once from absolute, resolved paths (never from where
    // the child later `cd`s). Also what the integrity sweep checks afterwards.
    let guard = if protect_files { write_guard(&shares, &original_command[0]) } else { None };
    // Paths the backend can't hold read-only while the agent runs, checked and undone at the end.
    let mut sweep_paths: Vec<String> = Vec::new();
    #[cfg(windows)]
    let mut win_box: Option<win_sandbox::Sandbox> = None;
    #[cfg(windows)]
    if win_ac {
        let Some(program_path) = runner::resolve(&command[0]) else { usage!("'{}' wasn't found on PATH.", command[0]) };
        let protect = guard.as_ref().map(|g| g.protect.clone()).unwrap_or_default();
        let read_files: Vec<String> = if wrote_cfg { vec![cfg_str.clone()] } else { Vec::new() };
        let rw_dirs: Vec<String> = if cred_env.is_empty() { Vec::new() } else { vec![shield_dir.to_string_lossy().into_owned()] };
        let plan = win_sandbox::Plan { program: &program_path, shares: &shares, tmp: &win_tmp, lock: &lock, protect: &protect, read_files: &read_files, rw_dirs: &rw_dirs, path: &std::env::var("PATH").unwrap_or_default() };
        let started = std::time::Instant::now();
        match win_sandbox::Sandbox::prepare(&plan) {
            Ok(sb) => {
                private_tmp = Some(win_tmp.clone());
                sweep_paths = sb.policy.sweep.clone();
                info("Filesystem isolation on (Windows AppContainer): the command may write only its working folder, its own settings and a private temp folder; the rest of your home folder, credential folders included, can't be opened. --share PATH opens another path.");
                if started.elapsed() > std::time::Duration::from_secs(3) {
                    info(&format!("(Setting the sandbox's file permissions took {:.0} s: Windows applies them to every file in the working folder.)", started.elapsed().as_secs_f64()));
                }
                for s in &sb.policy.skipped {
                    info(&color::yellow(&format!("⚠ {s}.")));
                }
                if !sb.not_granted.is_empty() {
                    info(&color::yellow(&format!(
                        "⚠ Couldn't open {} to the sandbox (they belong to an administrator), so programs there won't run inside: {}.",
                        if sb.not_granted.len() == 1 { "this folder" } else { "these folders" },
                        sb.not_granted.join(", ")
                    )));
                }
                if let Some(why) = win_caveat {
                    info(&color::yellow(&format!("⚠ {why}. Run Node.js agents in WSL2 for a sandbox that works with them.")));
                }
                // Run the program by its full path (the container can't search PATH folders it
                // can't read); behind the network bridge when the network is isolated.
                let mut argv = vec![program_path.to_string_lossy().into_owned()];
                argv.extend(command[1..].iter().cloned());
                if let Some(sock) = &win_net_sock {
                    let mut wrapped = vec![self_path(), "__net-bridge".to_string(), "127.0.0.1:0".to_string(), sock.clone(), "--".to_string()];
                    wrapped.extend(argv);
                    argv = wrapped;
                }
                command = argv;
                win_box = Some(sb);
            }
            Err(why) => usage!("{why}"),
        }
    }
    // The sandbox's own SSH agent, for the SSH keys its key covers (none: no agent). Windows: a pipe
    // the sandbox's AppContainer may open. Elsewhere: a socket in a folder of its own, made before
    // the sandbox so bubblewrap can bind it in.
    #[cfg(windows)]
    let place = shell_agent::Place::Pipe {
        container: if win_box.is_some() { keylo_platform::appcontainer::sid_for(&format!("Keylo.Sandbox.{}", lock.id)).ok().map(|s| s.to_string_sid()) } else { None },
    };
    #[cfg(not(windows))]
    let place = shell_agent::Place::Socket(std::env::temp_dir().join(format!("keylo-shell-agent-{}", std::process::id())));
    let visibility = c.visibility();
    let shell_ssh = match shell_agent::start(&coverage, &|v| visibility.reachable(v), place) {
        Ok(a) => a,
        Err(e) => {
            info(&color::yellow(&format!("⚠ {e} SSH keys won't work in the sandbox.")));
            None
        }
    };
    if shell_ssh.is_some() {
        let keys = shell_agent::keys_for(&coverage, &|v| visibility.reachable(v));
        info(&format!("SSH: the sandbox has an SSH agent of its own, with {}. Each key signs in only to its hosts, and every signature is logged.", keys.join(", ")));
    }
    if win_ac {
        // Handled above (Windows).
    } else if let Some(abi) = landlock_abi.filter(|_| isolate_fs || landlock_port.is_some()) {
        let tmp = std::env::temp_dir().join(format!("keylo-shell-tmp-{}", std::process::id()));
        let extra_read: Vec<String> = if wrote_cfg { vec![cfg_str.clone()] } else { Vec::new() };
        let extra_rw: Vec<String> = if cred_env.is_empty() { Vec::new() } else { vec![shield_dir.to_string_lossy().into_owned()] };
        match landlock_isolation(abi, &command, &shares, isolate_fs, landlock_port, &lock, &tmp, &extra_read, &extra_rw) {
            Ok((hook, skipped, writable)) => {
                pre_exec = Some(hook);
                if isolate_fs {
                    private_tmp = Some(tmp);
                    info("Filesystem isolation on (Landlock; bubblewrap isn't installed): the command may write only its working folder, its own settings and a private temp folder; the rest of your home folder, credential directories included, is off limits (access is refused). --share PATH opens another path.");
                    // Landlock grants whole folders: protected settings, hooks and git config inside
                    // the working folder or the agent's state folder are checked and undone afterwards.
                    if let Some(g) = &guard {
                        sweep_paths = keylo_core::sandbox_sweep::inside_writable(&g.protect, &writable, &keylo_core::sandbox::probe_path);
                    }
                    if ["/var/run/docker.sock", "/run/docker.sock"].iter().any(|s| std::path::Path::new(s).exists()) {
                        info(&color::yellow("⚠ Landlock can't stop a connection to Docker's socket, and a container can reach your files and the network. Install bubblewrap for a sandbox that hides it."));
                    }
                }
                for s in skipped {
                    info(&color::yellow(&format!("⚠ {s}.")));
                }
            }
            Err(why) if require_fs => usage!("{why}"),
            Err(why) => info(&color::yellow(&format!("⚠ Not enforced on this machine: Landlock isolation ({why})."))),
        }
    } else if isolate_fs || kernel_net.is_some() || mac_net_port.is_some() || guard.is_some() {
        match apply_isolation(&command, &shares, isolate_fs, kernel_net.as_ref(), mac_net_port, &lock, guard.as_ref(), shell_ssh.as_ref().map(|a| a.address.as_str())) {
            Ok(wrapped) => {
                command = wrapped;
                if isolate_fs {
                    info("Filesystem isolation on: the command runs under a kernel sandbox with your credential directories hidden.");
                }
                // bubblewrap mounts over what exists: a missing startup file and a symlinked dotfile's
                // link are checked and undone afterwards. (sandbox-exec denies both outright.)
                if cfg!(target_os = "linux") {
                    if let Some(g) = &guard {
                        let home = std::env::var("HOME").unwrap_or_default();
                        sweep_paths = keylo_core::sandbox_sweep::unmountable(&g.protect, &home, &keylo_core::sandbox::probe_path);
                    }
                }
            }
            Err(why) => usage!("{why}"),
        }
    }
    if guard.is_some() && !command.is_empty() {
        info("Write protection on: your startup files, agent settings and hooks, git hooks and config, PATH folders and Keylo's own files are read-only inside (--share PATH lets the sandbox write one).");
    }
    let sweep_before = keylo_core::sandbox_sweep::snapshot(&sweep_paths);
    // Claude Code saves its state in ~/.claude.json, so it stays writable for it; the fields there that
    // grant something (MCP servers, allowed tools, trust) are put back afterwards.
    let claude_json = claude_json_watch(&original_command[0], &shares);
    // Keylo's own process: not readable or traceable by a same-user process (Linux).
    keylo_core::sandbox::harden_process();

    // Run the child sealed (KEYLO_NO_AMBIENT + sandbox key) with its key, then revoke the ephemeral key
    // no matter how the child exited.
    let mut env: Vec<(&str, &str)> = vec![("KEYLO_ACCESS_KEY", token.as_str()), (keylo_core::gate::SEALED_ENV, "1")];
    // ssh in the sandbox uses its own agent; without one, none (never yours).
    env.push(("SSH_AUTH_SOCK", shell_ssh.as_ref().map(|a| a.address.as_str()).unwrap_or("")));
    if wrote_cfg {
        env.push(("KEYLO_MCP_CONFIG", cfg_str.as_str()));
    }
    let tmp_str = private_tmp.as_ref().map(|p| p.to_string_lossy().into_owned());
    if let Some(t) = &tmp_str {
        env.push(("TMPDIR", t.as_str()));
        if cfg!(windows) {
            env.push(("TEMP", t.as_str()));
            env.push(("TMP", t.as_str()));
        }
    }
    for (k, v) in &cred_env {
        env.push((k.as_str(), v.as_str()));
    }
    for (k, v) in &proxy_env {
        env.push((k.as_str(), v.as_str()));
    }
    // The events log (for the app's Sandboxes view): what this sandbox is, then each refused
    // connection as it happens, then how it ended. Secret uses are in the audit log, by key id.
    if events.is_on() {
        let (hidden, read_only) = isolation_summary(&shares, isolate_fs, guard.as_ref());
        events.emit(serde_json::json!({
            "event": "start",
            "pid": std::process::id(),
            "keyId": key_id,
            "keyName": key_name,
            "profile": chosen.as_ref().map(|p| p.name.clone()),
            "command": original_command,
            "secrets": secrets,
            "categories": cats,
            "all": all,
            "isolateFs": isolate_fs,
            "fsEngine": if !isolate_fs { None } else if win_ac { Some("appcontainer") } else if landlock_abi.is_some() { Some("landlock") } else if kernel { Some(if cfg!(target_os = "macos") { "sandbox-exec" } else { "bubblewrap" }) } else { None },
            "net": net_mode,
            "hosts": net_hosts,
            "scrubbed": scrub,
            "shield": !cred_env.is_empty(),
            "hidden": hidden,
            "readOnly": read_only,
        }));
        if let Some(p) = &_proxy {
            let ev = events.clone();
            p.on_deny(Box::new(move |host| ev.emit(serde_json::json!({ "event": "blocked", "host": host }))));
        }
    }
    #[cfg(windows)]
    let result = match &win_box {
        Some(sb) => {
            // The container gets this environment, with the scrubbed variables removed and Keylo's added.
            let mut full: Vec<(String, String)> = std::env::vars().filter(|(k, _)| !env_remove.iter().any(|r| r.eq_ignore_ascii_case(k))).collect();
            for (k, v) in &env {
                full.retain(|(x, _)| !x.eq_ignore_ascii_case(k));
                full.push((k.to_string(), v.to_string()));
            }
            runner::ignore_ctrl_c();
            let cwd = std::env::current_dir().unwrap_or_default();
            sb.run(&command, &full, &cwd, !isolate_net).map_err(crate::args::CliError::Usage)
        }
        None => runner::run_with_env_pre(&command, &env, &env_remove, pre_exec),
    };
    #[cfg(not(windows))]
    let result = runner::run_with_env_pre(&command, &env, &env_remove, pre_exec);
    events.emit(serde_json::json!({ "event": "end", "code": result.as_ref().ok().copied() }));
    // The integrity sweep: undo what the backend couldn't block while the sandbox ran.
    let stamp = chrono::Utc::now().format("%Y%m%d-%H%M%S").to_string();
    let quarantine = paths::data_dir().join("quarantine").join(&stamp);
    let mut undone: Vec<String> = keylo_core::sandbox_sweep::sweep(&sweep_before, &quarantine, &stamp)
        .into_iter()
        .map(|f| format!("{} ({}): {}", f.path, f.change, f.action))
        .collect();
    if let Some((path, before)) = &claude_json {
        if let Some(line) = claude_json_restore(path, before, &quarantine) {
            undone.push(line);
        }
    }
    if !undone.is_empty() {
        info(&color::red(&format!("⚠ The sandbox changed {} protected path(s); Keylo undid it:", undone.len())));
        for u in &undone {
            info(&color::red(&format!("  {u}")));
        }
        info("If you meant the change, apply it outside the sandbox, or start the sandbox with --share PATH.");
        let _ = access::audit(&format!("sandbox changed protected paths, undone: {}", undone.join("; ")), &coverage.secrets, Some(&coverage), &coverage.name);
    }
    #[cfg(windows)]
    if let Some(mut sb) = win_box.take() {
        let failed = sb.close();
        if !failed.is_empty() {
            info(&color::red(&format!("⚠ Couldn't remove all the sandbox's file permissions (the next 'keylo shell' tries again): {}", failed.join("; "))));
            let _ = access::audit(&format!("sandbox file permissions not removed: {}", failed.join("; ")), &coverage.secrets, Some(&coverage), &coverage.name);
        }
    }
    if let Some(p) = &_proxy {
        let n = p.denied_count();
        if n > 0 {
            info(&format!("Egress proxy blocked {n} off-allowlist connection(s) during this sandbox."));
        }
    }
    drop(_proxy); // stop the proxy (removes its UNIX socket) before clearing the shim dir
    drop(shell_ssh); // stop the sandbox's SSH agent (and remove its socket)
    if let Some(d) = &net_shim_dir {
        let _ = std::fs::remove_dir_all(d);
    }
    let _ = std::fs::remove_file(&cfg_path);
    let _ = std::fs::remove_dir_all(&shield_dir);
    if let Some(t) = &private_tmp {
        let _ = std::fs::remove_dir_all(t);
    }
    // Revoking needs no approval (it only takes access away): revocations.json, applied on every load.
    if c.config.revoke_key(&key_id).is_ok() {
        info("Sandbox closed; its ephemeral key is revoked.");
    } else {
        info(&format!("Sandbox closed. Couldn't auto-revoke its key; remove it with: keylo keys revoke 'keylo shell {}'.", std::process::id()));
    }
    result
}

/// `keylo shell --events FILE`: a JSON-lines log of the sandbox's life — a `start` event describing
/// its boundary, a `blocked` event per refused connection, an `end` event — for the app's Sandboxes
/// view, which runs the shell in a terminal and follows this file. Each line gets a `time`. Writing is
/// best-effort: a sandbox never fails because its log can't be written.
#[derive(Clone)]
struct ShellEvents(Option<std::sync::Arc<std::sync::Mutex<std::fs::File>>>);

impl ShellEvents {
    fn open(path: Option<String>) -> Self {
        let file = path.and_then(|p| std::fs::OpenOptions::new().create(true).append(true).open(p).ok());
        ShellEvents(file.map(|f| std::sync::Arc::new(std::sync::Mutex::new(f))))
    }

    fn is_on(&self) -> bool {
        self.0.is_some()
    }

    fn emit(&self, mut event: serde_json::Value) {
        use std::io::Write;
        let Some(file) = &self.0 else { return };
        if let Some(o) = event.as_object_mut() {
            o.insert("time".into(), serde_json::Value::String(chrono::Utc::now().to_rfc3339()));
        }
        if let Ok(mut f) = file.lock() {
            let _ = writeln!(f, "{event}");
            let _ = f.flush();
        }
    }
}

/// For the events log: the credential folders file isolation hides, and the paths write protection
/// makes read-only, written with `~` for the home folder.
fn isolation_summary(shares: &[String], isolate_fs: bool, guard: Option<&keylo_core::sandbox::WriteGuard>) -> (Vec<String>, Vec<String>) {
    let home = std::env::var("HOME").or_else(|_| std::env::var("USERPROFILE")).unwrap_or_default();
    let tilde = |p: &str| -> String {
        match p.strip_prefix(&home) {
            Some(rest) if !home.is_empty() => format!("~{rest}"),
            _ => p.to_string(),
        }
    };
    let hidden = if isolate_fs {
        keylo_core::sandbox::SECRET_HOME_DIRS
            .iter()
            .filter(|d| !shares.iter().any(|s| s.trim_end_matches('/').ends_with(*d)))
            .map(|d| format!("~/{d}"))
            .collect()
    } else {
        Vec::new()
    };
    let read_only = match guard {
        Some(g) => g.data_dir.iter().chain(g.protect.iter()).filter(|p| keylo_core::sandbox::probe_path(p).is_some()).map(|p| tilde(p)).collect(),
        None => Vec::new(),
    };
    (hidden, read_only)
}

/// Starts the egress proxy on a UNIX socket (Linux kernel-enforced path). Cfg-dispatched so the call
/// type-checks on Windows, where the branch is unreachable (it's gated on `target_os = "linux"`).
#[cfg(any(unix, windows))]
fn start_unix_proxy(rules: Vec<String>, sock: std::path::PathBuf) -> std::io::Result<proxy::EgressProxy> {
    proxy::EgressProxy::start_unix(rules, sock)
}
#[cfg(not(any(unix, windows)))]
#[allow(dead_code)]
fn start_unix_proxy(_rules: Vec<String>, _sock: std::path::PathBuf) -> std::io::Result<proxy::EgressProxy> {
    Err(std::io::Error::new(std::io::ErrorKind::Unsupported, "UNIX-socket proxy is Linux-only"))
}

/// Internal `keylo __net-bridge <127.0.0.1:PORT> <unix-socket> -- <cmd…>`: runs inside the sandbox's
/// network namespace. It starts a loopback forwarder (TCP → the proxy's bound-in UNIX socket), points
/// the child at it via `HTTP(S)_PROXY`, and runs the command. The child has no other route out, so the
/// egress allowlist the proxy enforces is a kernel boundary.
#[cfg(unix)]
fn net_bridge_cmd(args: &Args) -> CliResult<i32> {
    let listen = args.optional_positional(0).unwrap_or_else(|| "127.0.0.1:3128".to_string());
    let Some(sock) = args.optional_positional(1) else {
        usage!("__net-bridge needs <listen-addr> <unix-socket> -- <command>.");
    };
    if args.rest.is_empty() {
        usage!("__net-bridge needs a command after '--'.");
    }
    // Bind the forwarder first so a failure (e.g. loopback down in the namespace) is a clear error, not
    // a silently network-less agent.
    let listener = std::net::TcpListener::bind(&listen)
        .map_err(|e| crate::args::CliError::Usage(format!("Sandbox network bridge couldn't bind {listen}: {e}.")))?;
    let sock_c = sock.clone();
    std::thread::spawn(move || {
        let _ = proxy::serve_bridge(listener, &sock_c);
    });
    let token = std::env::var(proxy::TOKEN_VAR).unwrap_or_default();
    let ep = keylo_core::egress::proxy_url(&listen, &token);
    let mut env: Vec<(&str, &str)> = Vec::new();
    for v in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"] {
        env.push((v, ep.as_str()));
    }
    for v in ["NO_PROXY", "no_proxy"] {
        env.push((v, "localhost,127.0.0.1,::1"));
    }
    env.push(("NODE_USE_ENV_PROXY", "1"));
    runner::run_with_env_pre(&args.rest, &env, &[proxy::TOKEN_VAR.to_string()], None)
}

/// Internal `keylo __net-bridge <127.0.0.1:PORT> <unix-socket> -- <cmd…>` on Windows: runs inside the
/// AppContainer, which has no network. It listens on loopback inside the container (port 0 picks a
/// free one), forwards each connection to the egress proxy's UNIX socket, points the child at it via
/// `HTTP(S)_PROXY`, and runs the command.
#[cfg(windows)]
fn net_bridge_cmd(args: &Args) -> CliResult<i32> {
    let listen = args.optional_positional(0).unwrap_or_else(|| "127.0.0.1:0".to_string());
    let Some(sock) = args.optional_positional(1) else {
        usage!("__net-bridge needs <listen-addr> <unix-socket> -- <command>.");
    };
    if args.rest.is_empty() {
        usage!("__net-bridge needs a command after '--'.");
    }
    let listener = std::net::TcpListener::bind(&listen).map_err(|e| crate::args::CliError::Usage(format!("Sandbox network bridge couldn't bind {listen}: {e}.")))?;
    let addr = listener.local_addr().map_err(|e| crate::args::CliError::Usage(format!("Sandbox network bridge: {e}.")))?;
    std::thread::spawn(move || {
        let _ = proxy::serve_bridge(listener, &sock);
    });
    let token = std::env::var(proxy::TOKEN_VAR).unwrap_or_default();
    let ep = keylo_core::egress::proxy_url(&addr.to_string(), &token);
    let mut env: Vec<(&str, &str)> = Vec::new();
    for v in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"] {
        env.push((v, ep.as_str()));
    }
    for v in ["NO_PROXY", "no_proxy"] {
        env.push((v, "localhost,127.0.0.1,::1"));
    }
    runner::run_with_env_pre(&args.rest, &env, &[proxy::TOKEN_VAR.to_string()], None)
}

#[cfg(not(any(unix, windows)))]
fn net_bridge_cmd(_args: &Args) -> CliResult<i32> {
    usage!("__net-bridge is an internal sandbox helper.");
}

/// Whether this machine has the kernel sandbox `keylo shell` uses (bubblewrap on Linux, sandbox-exec on
/// macOS; none on Windows yet).
fn kernel_sandbox_available() -> bool {
    (cfg!(target_os = "linux") && keylo_core::links::process::which("bwrap").is_some())
        || (cfg!(target_os = "macos") && keylo_core::links::process::which("sandbox-exec").is_some())
}

/// On Linux without bubblewrap: the kernel's Landlock ABI, when Landlock is enabled (the fallback
/// engine). `None` elsewhere, or when bubblewrap is installed (it's preferred).
fn landlock_engine_abi() -> Option<i32> {
    #[cfg(target_os = "linux")]
    {
        use keylo_core::sandbox_landlock::{choose_engine, sys, Engine};
        match choose_engine(keylo_core::links::process::which("bwrap").is_some(), sys::abi()) {
            Engine::Landlock { abi } => Some(abi),
            _ => None,
        }
    }
    #[cfg(not(target_os = "linux"))]
    None
}

/// Builds the Landlock ruleset for this sandbox (files with `isolate_fs`; TCP to `connect_port` only,
/// when set) and returns the `pre_exec` hook that enforces it in the child, plus the grants left out as
/// too broad. Creates the private temp folder `tmp`. The ruleset is built here, before `fork`; the hook
/// only makes two async-signal-safe syscalls.
#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
fn landlock_isolation(
    abi: i32,
    command: &[String],
    shares: &[String],
    isolate_fs: bool,
    connect_port: Option<u16>,
    lock: &keylo_core::sandbox_lock::Registration,
    tmp: &std::path::Path,
    read_files: &[String],
    rw_dirs: &[String],
) -> Result<(runner::PreExec, Vec<String>, Vec<String>), String> {
    use keylo_core::sandbox_landlock as ll;
    let mut policy = ll::Policy::default();
    if isolate_fs {
        use std::os::unix::fs::DirBuilderExt;
        let home = std::env::var("HOME").map_err(|_| "Can't isolate: HOME isn't set.".to_string())?;
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(tmp).map_err(|e| format!("couldn't create the sandbox's temp folder: {e}"))?;
        let data_dir = keylo_core::paths::data_dir();
        ll::prepare_data_dir(&data_dir);
        let cwd = std::env::current_dir().map(|p| p.to_string_lossy().into_owned()).unwrap_or_default();
        let mut exec_paths: Vec<String> = Vec::new();
        if let Some(p) = command.first().and_then(|c| runner::resolve(c)) {
            exec_paths.push(p.to_string_lossy().into_owned());
        }
        exec_paths.push(self_path());
        let path_dirs: Vec<String> = std::env::var("PATH").unwrap_or_default().split(':').filter(|d| !d.is_empty()).map(str::to_string).collect();
        let (data_s, tmp_s) = (data_dir.to_string_lossy().into_owned(), tmp.to_string_lossy().into_owned());
        let (lock_s, probe_s) = (lock.dir().to_string_lossy().into_owned(), lock.probe_path().to_string_lossy().into_owned());
        let inputs = ll::Inputs {
            home: &home,
            data_dir: &data_s,
            cwd: &cwd,
            tmp_dir: &tmp_s,
            program: command.first().map(String::as_str).unwrap_or(""),
            exec_paths: &exec_paths,
            path_dirs: &path_dirs,
            read_files,
            rw_dirs,
            shares,
            lock_dir: &lock_s,
            own_probe: &probe_s,
        };
        let list = |dir: &str| -> Vec<String> {
            std::fs::read_dir(dir).map(|it| it.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect()).unwrap_or_default()
        };
        policy = ll::policy(&inputs, &keylo_core::sandbox::probe_path, &list);
    }
    // Without --isolate-fs only the network is restricted; the key lock then falls back to the
    // process tree (Landlock can't hide the probe without restricting file reads).
    policy.restrict_fs = isolate_fs;
    policy.connect_port = connect_port;
    let prepared = ll::sys::prepare(&policy, abi)?;
    let skipped = policy.skipped.clone();
    // The folders granted read-write as a whole (for the integrity sweep).
    let writable = policy.grants.iter().filter(|g| policy.restrict_fs && g.access == ll::Access::ReadWrite).map(|g| g.path.clone()).collect();
    Ok((Box::new(move || prepared.restrict_self()), skipped, writable))
}

#[cfg(not(target_os = "linux"))]
#[allow(clippy::too_many_arguments)]
fn landlock_isolation(
    _abi: i32,
    _command: &[String],
    _shares: &[String],
    _isolate_fs: bool,
    _connect_port: Option<u16>,
    _lock: &keylo_core::sandbox_lock::Registration,
    _tmp: &std::path::Path,
    _read_files: &[String],
    _rw_dirs: &[String],
) -> Result<(runner::PreExec, Vec<String>, Vec<String>), String> {
    Err("Landlock is Linux-only.".to_string())
}

/// The sandbox's egress allowlist: the union of the covered secrets' effective egress rules (own rules
/// + folder floor) plus `allow_host`, and the covered secrets that have *no* allowlist. Those add no
/// hosts: the sandbox fails closed for them rather than opening the network.
fn sandbox_egress_union(c: &mut Context, coverage: &AccessKey, allow_host: &[String]) -> (Vec<String>, Vec<String>) {
    let cats = keylo_core::categories::CategoryCatalog::default();
    let covered: Vec<SecretInfo> =
        c.visibility().reachable(c.store.list().unwrap_or_default().into_iter().filter(|s| coverage.covers(s)).collect());
    let mut rules: Vec<String> = Vec::new();
    let mut unlisted: Vec<String> = Vec::new();
    // An SSH key's rules are the servers it signs in to, not websites: they open nothing here.
    for s in covered.iter().filter(|s| s.type_id.as_deref() != Some(keylo_core::ssh_agent::TYPE_ID)) {
        let mut eff = s.egress.clone();
        if let Some(cat) = &s.category {
            for r in cats.effective_egress(cat) {
                if !eff.iter().any(|e| eq_ic(e, &r)) {
                    eff.push(r);
                }
            }
        }
        if eff.is_empty() {
            unlisted.push(s.name.clone());
            continue;
        }
        for r in eff {
            if !rules.iter().any(|x| eq_ic(x, &r)) {
                rules.push(r);
            }
        }
    }
    for h in allow_host {
        if !rules.iter().any(|x| eq_ic(x, h)) {
            rules.push(h.clone());
        }
    }
    (rules, unlisted)
}

/// Wraps `command` under this platform's **kernel sandbox**: file isolation (hide credential dirs),
/// write protection (`guard`), and/or the Linux kernel-net path (`net` = the proxy UNIX socket +
/// in-netns bridge address). Returns the wrapped argv, or explains why it can't — never a silent
/// no-op. `shares` un-hide a path.
#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)] // each a part of the sandbox
fn apply_isolation(
    command: &[String],
    shares: &[String],
    isolate_fs: bool,
    net: Option<&(String, String)>,
    _proxy_port: Option<u16>,
    lock: &keylo_core::sandbox_lock::Registration,
    guard: Option<&keylo_core::sandbox::WriteGuard>,
    agent_socket: Option<&str>,
) -> Result<Vec<String>, String> {
    let bwrap = keylo_core::links::process::which("bwrap").ok_or_else(|| {
        "Isolation needs 'bwrap' (bubblewrap) on PATH — install it (e.g. 'apt install bubblewrap'), or drop --isolate-fs/--isolate-net.".to_string()
    })?;
    let home = std::env::var("HOME").map_err(|_| "Can't isolate: HOME isn't set.".to_string())?;
    // For the kernel-net path the child is network-less; the only way out is a loopback forwarder
    // (`keylo __net-bridge`) to the proxy's bound-in UNIX socket. Wrap the agent in that shim.
    let (inner, mut bind_sockets): (Vec<String>, Vec<&str>) = match net {
        Some((sock, bridge)) => {
            let mut v = vec![self_path(), "__net-bridge".to_string(), bridge.clone(), sock.clone(), "--".to_string()];
            v.extend(command.iter().cloned());
            (v, vec![sock.as_str()])
        }
        None => (command.to_vec(), Vec::new()),
    };
    // The sandbox's SSH agent (shell_agent): its socket is bound in where it is.
    bind_sockets.extend(agent_socket);
    let mut guard = guard.cloned().unwrap_or_else(|| keylo_core::sandbox::WriteGuard { data_dir: Some(keylo_core::paths::data_dir().to_string_lossy().into_owned()), ..Default::default() });
    // The sandbox key lock: its records read-only, and this sandbox's own probe masked.
    guard.protect.push(lock.dir().to_string_lossy().into_owned());
    Ok(keylo_core::sandbox::bwrap_command_guarded(
        &bwrap.to_string_lossy(),
        &home,
        &inner,
        shares,
        isolate_fs,    // hide_secrets
        net.is_some(), // unshare_net
        &bind_sockets,
        &keylo_core::sandbox::probe_path,
        &guard,
        &[lock.probe_path().to_string_lossy().into_owned()],
    ))
}

/// Keylo's binaries: this program at the path it was started from and resolved, its siblings
/// (`keylo`, `keylow`) and, for an AppImage, the image itself.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn keylo_binaries() -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        out.push(exe.to_string_lossy().into_owned());
        if let Some(dir) = exe.parent() {
            for name in ["keylo", "keylow"] {
                let p = dir.join(name);
                if p.exists() {
                    out.push(p.to_string_lossy().into_owned());
                }
            }
        }
    }
    // The command as typed (a PATH link to the binary, e.g. /usr/local/bin/keylo).
    if let Some(p) = std::env::args().next().filter(|a| a.contains('/')).or_else(|| keylo_core::links::process::which("keylo").map(|p| p.to_string_lossy().into_owned())) {
        out.push(p);
    }
    if let Ok(img) = std::env::var("APPIMAGE") {
        out.push(img);
    }
    out
}

/// What write protection covers for this sandbox ([`keylo_core::sandbox::protected_paths`]), the
/// folders pinned above it, and Keylo's data folder (read-only but for the files the sandboxed
/// `keylo` writes). Everything is computed from absolute, resolved paths before the child starts.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn write_guard(shares: &[String], program: &str) -> Option<keylo_core::sandbox::WriteGuard> {
    use keylo_core::sandbox as sb;
    let home = std::env::var("HOME").ok()?;
    let home_real = sb::probe_path(&home).map(|(r, _)| r).unwrap_or_else(|| home.clone());
    let data_dir = keylo_core::paths::data_dir();
    let _ = std::fs::create_dir_all(&data_dir);
    keylo_core::sandbox_landlock::prepare_data_dir(&data_dir);
    let data_s = data_dir.to_string_lossy().into_owned();
    let cwd = std::env::current_dir().ok().and_then(|p| std::fs::canonicalize(p).ok()).map(|p| p.to_string_lossy().into_owned()).unwrap_or_else(|| home_real.clone());
    let path_dirs: Vec<String> = std::env::var("PATH").unwrap_or_default().split(':').filter(|d| !d.is_empty()).map(str::to_string).collect();
    let mut binaries = keylo_binaries();
    if cfg!(target_os = "linux") {
        if let Some(b) = keylo_core::links::process::which("bwrap") {
            binaries.push(b.to_string_lossy().into_owned());
        }
    }
    let program_path = runner::resolve(program).map(|p| p.to_string_lossy().into_owned()).unwrap_or_else(|| program.to_string());
    let repos = sb::find_repos(&home_real, &sb::list_dir, 4, 128);
    let view = sb::FsView { probe: &sb::probe_path, read: &sb::read_small, list: &sb::list_dir };
    let protect = sb::protected_paths(
        &sb::ProtectInputs {
            home: &home_real,
            cwd: &cwd,
            shares,
            path_dirs: &path_dirs,
            binaries: &binaries,
            program: &program_path,
            repos: &repos,
            macos: cfg!(target_os = "macos"),
        },
        &view,
    );
    let mut pin_targets = protect.clone();
    pin_targets.push(data_s.clone());
    let pins = sb::ancestor_pins(&home, &pin_targets, &sb::probe_path);
    let ll = keylo_core::sandbox_landlock::WRITABLE_DATA_FILES.iter().chain(keylo_core::sandbox_landlock::WRITABLE_DATA_DIRS);
    let data_writable = ll.map(|f| data_dir.join(f).to_string_lossy().into_owned()).collect();
    Some(sb::WriteGuard { protect, pins, data_dir: Some(data_s), data_writable })
}

/// Windows: what write protection covers (the same planner as Linux and macOS, run on `/C:/…` forms
/// of the paths, plus Windows' own startup spots: PowerShell profiles, the Startup folder, Windows
/// Terminal's and the editors' settings), as Windows paths. Enforced by the AppContainer: everything
/// outside the sandbox's writable folders is read-only (or unreadable) inside; what's inside one is
/// held read-only, or, if missing, swept.
#[cfg(windows)]
fn write_guard(shares: &[String], program: &str) -> Option<keylo_core::sandbox::WriteGuard> {
    use keylo_core::sandbox as sb;
    use keylo_core::sandbox_appcontainer::{from_slash, normalize, to_slash, windows_protected};
    let home = std::env::var("USERPROFILE").ok()?;
    let probe = |p: &str| -> Option<(String, bool)> {
        let w = from_slash(p);
        let meta = std::fs::metadata(&w).ok()?;
        let real = std::fs::canonicalize(&w).map(|r| r.to_string_lossy().into_owned()).unwrap_or(w);
        Some((to_slash(&real), meta.is_dir()))
    };
    let read = |p: &str| sb::read_small(&from_slash(p));
    let list = |p: &str| sb::list_dir(&from_slash(p));
    let data_dir = keylo_core::paths::data_dir();
    let _ = std::fs::create_dir_all(&data_dir);
    keylo_core::sandbox_landlock::prepare_data_dir(&data_dir);
    let cwd = std::env::current_dir().ok().and_then(|p| std::fs::canonicalize(p).ok()).map(|p| p.to_string_lossy().into_owned()).unwrap_or_else(|| home.clone());
    let path_dirs: Vec<String> = std::env::var("PATH")
        .unwrap_or_default()
        .split(';')
        .map(|d| d.trim().trim_matches('"'))
        .filter(|d| d.len() > 2 && d.as_bytes()[1] == b':')
        .map(to_slash)
        .collect();
    let mut binaries: Vec<String> = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        binaries.push(to_slash(&exe.to_string_lossy()));
        if let Some(dir) = exe.parent() {
            for name in ["keylo.exe", "keylow.exe"] {
                let p = dir.join(name);
                if p.exists() {
                    binaries.push(to_slash(&p.to_string_lossy()));
                }
            }
        }
    }
    let program_path = runner::resolve(program).map(|p| p.to_string_lossy().into_owned()).unwrap_or_else(|| program.to_string());
    let home_s = to_slash(&home);
    let repos = sb::find_repos(&home_s, &list, 4, 128);
    let shares_s: Vec<String> = shares.iter().map(|s| to_slash(&keylo_core::sandbox_appcontainer::share_path(&home, s))).collect();
    let view = sb::FsView { probe: &probe, read: &read, list: &list };
    let mut protect: Vec<String> = sb::protected_paths(
        &sb::ProtectInputs {
            home: &home_s,
            cwd: &to_slash(&cwd),
            shares: &shares_s,
            path_dirs: &path_dirs,
            binaries: &binaries,
            program: &program_path,
            repos: &repos,
            macos: false,
        },
        &view,
    )
    .into_iter()
    .map(|p| from_slash(&p))
    .filter(|p| p.len() > 3)
    .collect();
    for p in windows_protected(&home) {
        let shared = shares.iter().any(|s| keylo_core::sandbox_appcontainer::covers(&keylo_core::sandbox_appcontainer::share_path(&home, s), &p));
        if !shared && !protect.iter().any(|x| x.eq_ignore_ascii_case(&p)) {
            protect.push(p);
        }
    }
    let data_s = normalize(&data_dir.to_string_lossy());
    let ll = keylo_core::sandbox_landlock::WRITABLE_DATA_FILES.iter().chain(keylo_core::sandbox_landlock::WRITABLE_DATA_DIRS);
    let data_writable = ll.map(|f| data_dir.join(f).to_string_lossy().into_owned()).collect();
    Some(sb::WriteGuard { protect, pins: Vec::new(), data_dir: Some(data_s), data_writable })
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn write_guard(_shares: &[String], _program: &str) -> Option<keylo_core::sandbox::WriteGuard> {
    None
}

/// Set (to the scrubbed names) on the `keylo shell` that [`reexec_without`] started.
const CLEAN_ENV_MARKER: &str = "KEYLO_SHELL_CLEAN_ENV";

/// Starts this `keylo shell` again with the same arguments but without the `scrub` variables, so
/// they're not in its startup environment, which other processes of yours can read on macOS. Returns
/// only when there's nothing to do or the restart failed (the shell then goes on as it is).
#[cfg(target_os = "macos")]
fn reexec_without(scrub: &[String]) {
    use std::os::unix::process::CommandExt;
    if scrub.is_empty() || std::env::var_os(CLEAN_ENV_MARKER).is_some() {
        return;
    }
    let Ok(exe) = std::env::current_exe() else { return };
    let keep: Vec<(std::ffi::OsString, std::ffi::OsString)> =
        std::env::vars_os().filter(|(k, _)| !scrub.iter().any(|s| std::ffi::OsStr::new(s) == k.as_os_str())).collect();
    let err = std::process::Command::new(exe).args(std::env::args_os().skip(1)).env_clear().envs(keep).env(CLEAN_ENV_MARKER, scrub.join(",")).exec();
    info(&color::yellow(&format!("⚠ Couldn't restart the shell without your credential variables ({err}); a program in the sandbox may read them from this one.")));
}

/// For Claude Code (and unless you shared it): `~/.claude.json` and its contents now, so the fields
/// that grant something can be put back when the sandbox ends.
fn claude_json_watch(program: &str, shares: &[String]) -> Option<(std::path::PathBuf, serde_json::Value)> {
    if !keylo_core::sandbox::is_claude(program) {
        return None;
    }
    let home = std::env::var("HOME").or_else(|_| std::env::var("USERPROFILE")).ok()?;
    let path = std::path::Path::new(&home).join(keylo_core::sandbox::CLAUDE_STATE_FILE);
    let shown = path.to_string_lossy().into_owned();
    if shares.iter().any(|s| keylo_core::sandbox::covers(&keylo_core::sandbox::share_path(&home, s), &keylo_core::sandbox::normalize(&shown))) {
        return None;
    }
    let before = std::fs::read_to_string(&path).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_else(|| serde_json::json!({}));
    Some((path, before))
}

/// Puts back the security fields of `~/.claude.json` the sandbox changed (keeping a copy of its
/// version in `quarantine`), and says what it did.
fn claude_json_restore(path: &std::path::Path, before: &serde_json::Value, quarantine: &std::path::Path) -> Option<String> {
    let text = std::fs::read_to_string(path).ok()?;
    let after: serde_json::Value = serde_json::from_str(&text).ok()?;
    let (fixed, changed) = keylo_core::sandbox_sweep::claude_json_guard(before, &after)?;
    let _ = std::fs::create_dir_all(quarantine);
    let _ = std::fs::write(quarantine.join("claude.json"), &text);
    let tmp = path.with_extension("json.keylo-tmp");
    let ok = std::fs::write(&tmp, serde_json::to_string_pretty(&fixed).ok()?).is_ok() && std::fs::rename(&tmp, path).is_ok();
    Some(format!(
        "{} ({}): {}",
        path.display(),
        changed.join(", "),
        if ok { format!("put back; the sandbox's version is in {}", quarantine.join("claude.json").display()) } else { "couldn't put it back: check it".to_string() }
    ))
}

#[cfg(target_os = "macos")]
#[allow(clippy::too_many_arguments)] // each a part of the sandbox
fn apply_isolation(
    command: &[String],
    shares: &[String],
    isolate_fs: bool,
    _net: Option<&(String, String)>,
    proxy_port: Option<u16>,
    lock: &keylo_core::sandbox_lock::Registration,
    guard: Option<&keylo_core::sandbox::WriteGuard>,
    agent_socket: Option<&str>,
) -> Result<Vec<String>, String> {
    use keylo_core::sandbox as sb;
    // The sandbox's SSH agent socket is in a temp folder, which the profile lets it connect to.
    let _ = agent_socket;
    // macOS: one sandbox-exec profile carries everything. File isolation denies reading the
    // credential dirs; write protection denies writing the protected paths (and, by pattern, every
    // repository's hooks and agent settings); kernel-net (`proxy_port`) denies every outbound
    // connection but the loopback egress proxy. `_net` (Linux's UNIX-socket bridge) is always None here.
    if !isolate_fs && proxy_port.is_none() && guard.is_none() {
        return Ok(command.to_vec());
    }
    if keylo_core::links::process::which("sandbox-exec").is_none() {
        return Err("Isolation needs 'sandbox-exec' (part of macOS); it wasn't found on PATH.".to_string());
    }
    let home = std::env::var("HOME").map_err(|_| "Can't isolate: HOME isn't set.".to_string())?;
    let mut profile = sb::macos_sandbox_profile(&home, shares, isolate_fs, proxy_port, &sb::probe_path);
    let mut guard = guard.cloned().unwrap_or_default();
    if guard.data_dir.is_none() {
        guard.data_dir = Some(keylo_core::paths::data_dir().to_string_lossy().into_owned());
    }
    // The sandbox key lock: its records read-only, and this sandbox's own probe unreadable.
    guard.protect.push(lock.dir().to_string_lossy().into_owned());
    if !guard.protect.is_empty() {
        // Every repository's hooks and agent settings, by pattern, except where an agent may clone
        // (the working folder, which has explicit rules, and the temp folders) and what you shared.
        let cwd = std::env::current_dir().ok().and_then(|p| std::fs::canonicalize(p).ok()).map(|p| p.to_string_lossy().into_owned()).unwrap_or_default();
        let mut exempt: Vec<String> = vec!["/private/tmp".to_string(), "/private/var/folders".to_string()];
        if !cwd.is_empty() && !sb::covers(&cwd, &home) {
            exempt.push(cwd);
        }
        for s in shares {
            let p = sb::share_path(&home, s);
            if let Some((real, _)) = sb::probe_path(&p) {
                exempt.push(real);
            }
            exempt.push(p);
        }
        profile.push_str(&sb::macos_pattern_rules(&exempt));
    }
    profile.push_str(&sb::macos_write_protection(&guard, &sb::probe_path));
    let probe = lock.probe_path().to_string_lossy().replace('\\', "\\\\").replace('"', "\\\"");
    profile.push_str(&format!("(deny file-read* (literal \"{probe}\"))\n"));
    Ok(sb::sandbox_exec_command(&profile, command))
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
#[allow(clippy::too_many_arguments)] // each a part of the sandbox
fn apply_isolation(
    _command: &[String],
    _shares: &[String],
    _isolate_fs: bool,
    _net: Option<&(String, String)>,
    _proxy_port: Option<u16>,
    _lock: &keylo_core::sandbox_lock::Registration,
    _guard: Option<&keylo_core::sandbox::WriteGuard>,
    _agent_socket: Option<&str>,
) -> Result<Vec<String>, String> {
    // Windows has no clean user-space per-process file-hiding: AppContainer is deny-by-default (it
    // breaks general agents and can't reach a loopback proxy without an admin loopback exemption), and
    // a restricted token can't name paths. Kernel isolation on Windows is a separate initiative; until
    // then the credential-store shield + env scrub are the active layers (and --isolate-net stays the
    // cooperative proxy, which never reaches here).
    Err("Filesystem isolation (--isolate-fs) uses a kernel sandbox (Linux bubblewrap, macOS sandbox-exec) and isn't available on Windows yet. The credential-store shield (on by default) and env scrub still apply; for a hard boundary run the agent in WSL2 (with --isolate-fs), a container, or a separate Windows account.".to_string())
}

fn keys(c: &mut Context, args: &Args) -> CliResult<i32> {
    let action = args.optional_positional(0).map(|a| a.to_lowercase()).unwrap_or_else(|| "list".into());
    match action.as_str() {
        "list" | "ls" => {
            args.throw_on_unknown(Some(1))?;
            if c.config.access_keys.is_empty() {
                println!("No access keys. Create one with 'keylo keys create NAME' or in the app (Settings → Access keys).");
                return Ok(0);
            }
            let now = chrono::Local::now().fixed_offset();
            let rows: Vec<Vec<String>> = c
                .config
                .access_keys
                .iter()
                .map(|k| {
                    let covers = if k.scope == KeyScope::All {
                        "everything".to_string()
                    } else {
                        let list: Vec<String> = k.categories.iter().map(|c| format!("cat:{c}")).chain(k.secrets.iter().cloned()).collect();
                        if list.is_empty() { "nothing (asks each time)".into() } else { list.join(", ") }
                    };
                    let expires = match k.expires {
                        Some(e) if k.is_expired(now) => { let _ = e; "expired".to_string() }
                        Some(e) => e.with_timezone(&chrono::Local).format("%Y-%m-%d").to_string(),
                        None => "never".into(),
                    };
                    vec![k.name.clone(), k.id.clone(), covers, k.changes.as_str().into(), expires]
                })
                .collect();
            terminal::print_table(&["NAME", "ID", "COVERS", "CHANGES", "EXPIRES"], &rows);
            println!();
            let var = access::ENVIRONMENT_VARIABLE;
            match c.key() {
                Some(k) => println!("This process has the key '{}' ({var}).", k.name),
                None if access::is_present_in_environment() => println!("{var} is set but isn't a valid, unexpired key."),
                None => println!("This process has no access key ({var} isn't set)."),
            }
            Ok(0)
        }
        "create" | "new" | "add" => {
            let name = args.positional(1, "key name")?.trim().to_string();
            let cats = args.options("category");
            let secrets = args.options("secret");
            let all = args.flag("all");
            let expires = args.option("expires-days");
            let changes = match args.option("changes") {
                None => access::ChangePolicy::Allow,
                Some(v) => match access::ChangePolicy::parse(&v) {
                    Some(p) => p,
                    None => usage!("--changes must be allow, ask or block."),
                },
            };
            let add_to_claude = args.flag("add-to-claude");
            args.throw_on_unknown(Some(2))?;
            if name.is_empty() {
                usage!("Give the key a name, e.g. 'Claude Code'.");
            }
            if c.config.access_keys.iter().any(|k| eq_ic(&k.name, &name)) {
                usage!("There's already a key called '{name}'. Revoke it first, or pick another name.");
            }
            let days = match expires {
                None => None,
                Some(d) => match d.parse::<i64>() {
                    Ok(n) if n > 0 => Some(n),
                    _ => usage!("--expires-days must be a positive number."),
                },
            };
            c.gate.confirm(0, &format!("Keylo: create access key '{name}'"))?;
            let (mut key, token) = access::create(&name, days);
            key.categories = dedup_ic(cats);
            key.secrets = dedup_ic(secrets);
            key.scope = if all { KeyScope::All } else { KeyScope::Selected };
            key.changes = changes;
            c.config.access_keys.push(key);
            c.config.save()?;
            if add_to_claude {
                keylo_core::claude_code::register(&self_path(), &token)?;
                info(&format!(
                    "Created '{name}' and added Keylo to Claude Code (user scope), sealed — the agent can use its secrets but never reveal or change anything. Restart Claude Code, or run /mcp, to load it."
                ));
                if all {
                    info("Note: this key covers EVERY secret. The agent can't read or change them, but least privilege is better — scope it with --category/--secret, or run agents per-task with 'keylo shell'.");
                }
                return Ok(0);
            }
            info(&format!("Created '{name}'. This is the only time the key is shown:"));
            println!("{token}");
            // The command carries a reference to the key, not the key, so ~/.claude.json never holds it.
            let reference = access::store_reference(&token).unwrap_or_else(|_| token.clone());
            info("Register it with Claude Code (user scope; never put it in a project's .mcp.json):");
            info(&format!("  {}", keylo_core::claude_code::add_command(&self_path(), &reference)));
            Ok(0)
        }
        "changes" => {
            let which = args.positional(1, "key name or id")?;
            let word = args.positional(2, "allow, ask or block")?;
            args.throw_on_unknown(Some(3))?;
            let Some(policy) = access::ChangePolicy::parse(&word) else { usage!("Use allow, ask or block.") };
            let Some(pos) = c.config.access_keys.iter().position(|k| k.id == which || eq_ic(&k.name, &which)) else {
                fail!("No access key '{which}'. See 'keylo keys'.")
            };
            let key_name = c.config.access_keys[pos].name.clone();
            c.gate.confirm(0, &format!("Keylo: change what '{key_name}' can change"))?;
            c.config.access_keys[pos].changes = policy;
            c.config.save()?;
            info(&match policy {
                access::ChangePolicy::Allow => format!("'{key_name}' can now call APIs with any method, like reads."),
                access::ChangePolicy::Ask => format!("'{key_name}' now asks you before each API call that changes something (any method but GET or HEAD)."),
                access::ChangePolicy::Block => format!("'{key_name}' is now read-only: API calls that change something are refused."),
            });
            Ok(0)
        }
        "revoke" | "rm" | "delete" => {
            let which = args.positional(1, "key name or id")?;
            args.throw_on_unknown(Some(2))?;
            let Some(pos) = c.config.access_keys.iter().position(|k| k.id == which || eq_ic(&k.name, &which)) else {
                fail!("No access key '{which}'. See 'keylo keys'.")
            };
            let key_name = c.config.access_keys[pos].name.clone();
            c.gate.confirm(0, &format!("Keylo: revoke access key '{key_name}'"))?;
            c.config.access_keys.remove(pos);
            c.config.save()?;
            info(&format!(
                "Revoked '{key_name}'. Anything still using it now gets {} prompts or approval requests.",
                platform::current().verifier_name()
            ));
            Ok(0)
        }
        _ => usage!("Usage: keylo keys [list | create NAME ... | changes NAME allow|ask|block | revoke NAME]"),
    }
}

fn dedup_ic(items: Vec<String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for i in items {
        if !out.iter().any(|o| eq_ic(o, &i)) {
            out.push(i);
        }
    }
    out
}

pub fn self_path() -> String {
    std::env::current_exe().map(|p| p.display().to_string()).unwrap_or_else(|_| "keylo".into())
}

fn unlock(c: &mut Context, args: &Args) -> CliResult<i32> {
    let from_stdin = args.flag("password-stdin");
    let emergency = args.flag("emergency-code");
    args.throw_on_unknown(None)?;
    if emergency {
        unlock_with_emergency_code(from_stdin)?;
    }
    // A store with its own passphrase (Linux's vault file) first.
    if let Some(message) = keylo_platform::unlock_store()? {
        info(&message);
    }
    // A master passphrase (the Windows vault): ask for it when the vault isn't already unlocked.
    if keylo_platform::vault_has_passphrase()? && !keylo_platform::unlock_vault(None)? {
        let pass = terminal::read_password("Master passphrase: ", false, from_stdin)?;
        keylo_platform::unlock_vault(Some(&pass))?;
        info("Vault unlocked.");
    }
    if c.gate.mode() == HelloMode::Never {
        info(&format!("{} is off (hello = never); nothing to unlock.", verifier_name()));
        return Ok(0);
    }
    c.gate.lock();
    c.gate.unlock(0, "Unlock Keylo")?;
    info(&match c.gate.session_expires_at() {
        Some(until) => format!("Unlocked until {}.", until.with_timezone(&chrono::Local).format("%H:%M")),
        None => "Verified.".into(),
    });
    Ok(0)
}

/// `keylo unlock --emergency-code`: opens a master-passphrase vault with its printed emergency code
/// (read like a password, never from the command line), which is then cancelled.
fn unlock_with_emergency_code(from_stdin: bool) -> CliResult<()> {
    if !keylo_platform::emergency_code_supported() || !keylo_platform::vault_has_passphrase()? {
        usage!("An emergency code opens a vault with a master passphrase, on Windows and macOS. This vault doesn't have one.");
    }
    if keylo_platform::unlock_vault(None)? {
        info("The vault is already unlocked. Your emergency code wasn't used.");
        return Ok(());
    }
    if !keylo_platform::vault_has_emergency_code()? {
        return Err(keylo_core::Error::msg("This vault has no emergency code. A code stops working once it's used, when the master passphrase is set, changed or removed, and when you make a new one.").into());
    }
    let code = terminal::read_password("Emergency code: ", false, from_stdin)?;
    keylo_platform::unlock_vault_emergency(&code)?;
    info("Vault unlocked with your emergency code.");
    info(&color::yellow("That code no longer works. Make a new one now in the Keylo app (Settings → Passphrase & unlock → Emergency code) and print it, or you'll have none."));
    Ok(())
}

fn status(c: &Context, args: &Args) -> CliResult<i32> {
    args.throw_on_unknown(None)?;
    let v = platform::current().verifier_name();
    let state = match c.gate.mode() {
        HelloMode::Never => format!("no {v} prompt (hello = never)"),
        HelloMode::Always => format!("{v} on every value access (hello = always)"),
        HelloMode::Session => match (c.gate.session_expires_at(), c.gate.change_window_expires_at()) {
            (Some(until), Some(changes)) => format!(
                "unlocked until {}; changes to secrets go through until {}",
                until.with_timezone(&chrono::Local).format("%H:%M"),
                changes.with_timezone(&chrono::Local).format("%H:%M")
            ),
            (Some(until), None) => format!("unlocked until {}", until.with_timezone(&chrono::Local).format("%H:%M")),
            (None, _) => "locked".into(),
        },
    };
    logo::print_banner(2);
    println!();
    println!("{} {}: {state}", color::brand_bold("Keylo"), color::dim(&keylo_core::build_version!()));
    println!("{}  {}", color::dim("Data: "), paths::data_dir().display());
    if let Some(store) = keylo_platform::store_status() {
        println!("{} {store}", color::dim("Store:"));
    }
    if let Some((_, problem)) = keylo_platform::vault_health() {
        println!("{} {problem}", color::red("Vault:"));
        println!("{}  Run 'keylo recover' to see the ways back.", color::dim("      "));
    }
    Ok(0)
}

/// `keylo recover`: what's wrong with the vault (missing, damaged, changed outside Keylo, its key
/// gone) and the ways back. `--new-vault` starts a new, empty vault in its place, keeping the old
/// file aside (never deleting it); a syncing device then restores its secrets on the next sync
/// instead of deleting them anywhere. Keylo never does that by itself.
fn recover_cmd(c: &mut Context, args: &Args) -> CliResult<i32> {
    let new_vault = args.flag("new-vault");
    let yes = args.flag("yes");
    args.throw_on_unknown(None)?;
    let Some((kind, message)) = keylo_platform::vault_health() else {
        info("Keylo's vault opens fine: there's nothing to recover.");
        return Ok(0);
    };
    let syncs = keylo_core::sync::can_restore(&keylo_core::sync::Device::local());
    if !new_vault {
        info(&message);
        info("");
        info("Ways back:");
        if syncs {
            info("  - Restore from sync: 'keylo recover --new-vault', then 'keylo sync'. The new vault gets everything back from your other devices, and nothing is deleted anywhere.");
        }
        info("  - Restore from a backup: 'keylo recover --new-vault', then 'keylo restore FILE'.");
        info("  - Start over: 'keylo recover --new-vault'. The old file is kept aside under a new name ending in .damaged-<time>, never deleted.");
        info("  - Or open the Keylo app, which walks you through these.");
        info(&format!("More help: {}", keylo_core::vault_marker::HELP_URL));
        return Ok(match kind {
            keylo_core::vault_marker::Problem::Missing => 3,
            _ => 4,
        });
    }
    if !yes && !terminal::confirm("Start a new, empty vault? The old file is kept aside, not deleted.") {
        info("Nothing was changed.");
        return Ok(1);
    }
    c.mutate_guard("start a new vault (the old one is kept aside)")?;
    let kept = keylo_platform::start_new_vault()?;
    match kept {
        Some(p) => info(&format!("The old vault was kept as {}.", p.display())),
        None => info("There was no old vault file to keep."),
    }
    if syncs {
        info("Run 'keylo sync' to bring your secrets back from your other devices.");
    } else {
        info("Run 'keylo restore FILE' to bring back a backup.");
    }
    Ok(0)
}

/// `keylo audit --log`: the latest audit log entries, uses and changes, newest last. With
/// `devices`, your other synced devices' entries too (as the last sync read them), each marked with
/// its device.
fn audit_log(json: bool, only_changes: bool, only_uses: bool, limit: usize, devices: bool) -> CliResult<i32> {
    let dir = paths::data_dir();
    let text = std::fs::read_to_string(access::audit_path_in(&dir)).unwrap_or_default();
    let keep = |v: &serde_json::Value| {
        let change = keylo_core::changes::is_change(v);
        (!only_changes || change) && (!only_uses || !change)
    };
    let time_of = |v: &serde_json::Value| v.get("time").and_then(|t| t.as_str()).and_then(|t| chrono::DateTime::parse_from_rfc3339(t).ok());
    // (entry, device name: None for this device), newest first.
    let mut lines: Vec<(serde_json::Value, Option<String>)> =
        text.lines().rev().filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok()).filter(|v| keep(v)).take(limit.max(1)).map(|v| (v, None)).collect();
    if devices {
        let shared = keylo_core::sync::activity::shared_entries(&dir, limit.max(1) * 4);
        lines.extend(shared.into_iter().filter(|e| keep(&e.entry)).map(|e| {
            let name = if e.removed { format!("{} (removed)", e.device_name) } else { e.device_name };
            (e.entry, Some(name))
        }));
        lines.sort_by_key(|(v, _)| std::cmp::Reverse(time_of(v)));
        lines.truncate(limit.max(1));
    }
    lines.reverse();
    if lines.is_empty() {
        info("The audit log has no entries yet.");
        return Ok(0);
    }
    for (v, device) in &lines {
        if json {
            let mut v = v.clone();
            if let (Some(d), Some(o)) = (device, v.as_object_mut()) {
                o.insert("device".into(), serde_json::Value::String(d.clone()));
            }
            println!("{v}");
        } else {
            let when = time_of(v).map(|t| t.with_timezone(&chrono::Local).format("%Y-%m-%d %H:%M:%S").to_string()).unwrap_or_else(|| "?".into());
            match device {
                Some(d) => println!("{when}  [{d}] {}", keylo_core::changes::describe(v)),
                None => println!("{when}  {}", keylo_core::changes::describe(v)),
            }
        }
    }
    Ok(0)
}

/// `keylo audit --readers`: which of your devices read secrets (or `secret`) in the last `days` days.
fn audit_readers(json: bool, secret: Option<&str>, days: i64) -> CliResult<i32> {
    let dev = keylo_core::sync::Device::local();
    let who = keylo_core::sync::activity::readers(&dev, secret, days, chrono::Utc::now());
    if json {
        println!("{}", serde_json::to_string_pretty(&who).unwrap());
        return Ok(0);
    }
    let what = secret.map(|s| format!("'{s}'")).unwrap_or_else(|| "any secret".into());
    if who.is_empty() {
        info(&format!("No device read {what} in the last {days} days."));
        return Ok(0);
    }
    println!("Devices that read {what} in the last {days} days:");
    for r in &who {
        let name = if r.this_device { format!("{} (this device)", r.device_name) } else if r.removed { format!("{} (removed)", r.device_name) } else { r.device_name.clone() };
        let last = r.last.map(|t| t.with_timezone(&chrono::Local).format("%Y-%m-%d %H:%M").to_string()).unwrap_or_default();
        let secrets = if secret.is_some() { String::new() } else { format!(", {} secret{}", r.secrets, if r.secrets == 1 { "" } else { "s" }) };
        println!("  {name:<28} {} read{}{secrets}, last {last}", r.reads, if r.reads == 1 { "" } else { "s" });
    }
    println!();
    println!("Other devices' reads come from the activity they shared. A device that keeps its activity to itself, or was taken over, can leave reads out.");
    Ok(0)
}

/// `keylo audit --alerts`: bursts of reads, and reads at unusual hours, on your other devices this week.
fn audit_alerts(json: bool) -> CliResult<i32> {
    let alerts = keylo_core::sync::activity::alerts(&paths::data_dir(), chrono::Utc::now());
    if json {
        println!("{}", serde_json::to_string_pretty(&alerts).unwrap());
        return Ok(0);
    }
    if alerts.is_empty() {
        info("Nothing unusual on your other devices this week.");
        return Ok(0);
    }
    for a in &alerts {
        println!("{}  {}", a.at.with_timezone(&chrono::Local).format("%Y-%m-%d %H:%M"), a.message);
    }
    Ok(0)
}

fn audit(c: &mut Context, args: &Args) -> CliResult<i32> {
    let json = args.flag("json");
    let verbose = args.flag("verbose");
    let explain = args.option("explain").map(|s| s.to_string());
    let log = args.flag("log");
    let only_changes = args.flag("changes");
    let only_uses = args.flag("uses");
    let devices = args.flag("devices");
    let readers = args.flag("readers");
    let alerts = args.flag("alerts");
    let secret = args.option("secret");
    let days = args.option("days");
    let limit = args.option("limit");
    let verify = args.flag("verify");
    args.throw_on_unknown(Some(0))?;
    if verify {
        return log_cmd::verify(json);
    }
    if readers {
        let days = match days {
            Some(n) => n.parse::<i64>().ok().filter(|d| (1..=366).contains(d)).ok_or_else(|| CliError::Usage(format!("--days needs a number from 1 to 366, not '{n}'.")))?,
            None => 30,
        };
        c.browse()?;
        return audit_readers(json, secret.as_deref(), days);
    }
    if alerts {
        c.browse()?;
        return audit_alerts(json);
    }
    if log || only_changes || only_uses || devices {
        if only_changes && only_uses {
            usage!("Choose --changes or --uses, not both.");
        }
        let limit = match limit {
            Some(n) => n.parse::<usize>().map_err(|_| CliError::Usage(format!("--limit needs a number, not '{n}'.")))?,
            None => 50,
        };
        c.browse()?;
        return audit_log(json, only_changes, only_uses, limit, devices);
    }

    let mut env = posture::PostureEnv::detect(
        &paths::data_dir(),
        keylo_platform::vault_has_passphrase().unwrap_or(false),
        keylo_platform::vault_has_hello().unwrap_or(false),
        keylo_platform::store_status(),
    );
    env.biometric_unlock_chip_bound = keylo_platform::vault_hello_chip_bound();
    env.emergency_code = keylo_platform::vault_has_emergency_code().unwrap_or(false);

    if let Some(topic) = explain {
        return match posture::render_help(&topic, &env) {
            Some(text) => {
                println!("{text}");
                Ok(0)
            }
            None => usage!("Unknown help topic '{topic}'. Topics: {}.", posture::HELP_TOPICS.join(", ")),
        };
    }

    let report = posture::evaluate(&c.config, &env);
    if json {
        println!("{}", serde_json::to_string_pretty(&report).unwrap());
        return Ok(0);
    }

    println!("Keylo security score: {}/100 ({})", report.score, report.band);
    println!("Store: {}   Presence: {}", env.store_detail.as_deref().unwrap_or(&env.store_name), env.verifier_name);
    println!();
    for ch in &report.checks {
        let mark = match ch.level {
            PostureLevel::Strong => "✓",
            PostureLevel::Reasonable => "~",
            PostureLevel::Consider => "!",
        };
        println!("  {mark}  {:<22} {}", ch.title, ch.finding);
        if verbose {
            println!("         {}", ch.tradeoff);
        }
        if let Some(fix) = &ch.suggestion {
            println!("         → {fix}");
        }
    }
    println!();
    if verbose {
        println!("Advisory: Keylo's choices (OS-key vs passphrase, the presence gate vs always-ask) are legitimate; a lower score reflects a wider attack surface, not a mistake.");
    } else {
        println!("Run 'keylo audit --verbose' for the tradeoff behind each item, or 'keylo audit --explain <topic>'.");
    }
    Ok(0)
}

fn passphrase_cmd(c: &mut Context, args: &Args) -> CliResult<i32> {
    let action = args.positional(0, "set, change or remove")?.to_lowercase();
    let from_stdin = args.flag("password-stdin");
    args.throw_on_unknown(Some(1))?;
    // Changing how the vault is protected always verifies your identity first.
    c.gate.confirm(0, "Keylo: change the master passphrase")?;
    let has = keylo_platform::vault_has_passphrase()?;
    // Setting or changing the passphrase replaces the vault key, which turns off Windows Hello /
    // Touch ID unlock (it was tied to the old key).
    let had_hello = keylo_platform::vault_has_hello().unwrap_or(false);
    let biometric = if cfg!(target_os = "macos") { "Touch ID" } else { "Windows Hello" };
    // So does the emergency code (it wrapped the old key, or sat on the passphrase being removed).
    let had_code = keylo_platform::vault_has_emergency_code().unwrap_or(false);
    let hello_note = || {
        if had_hello {
            info(&format!("{biometric} unlock was turned off. Set it up again to use it."));
        }
        if had_code {
            info("Your emergency code no longer works. Make a new one in the Keylo app (Settings → Passphrase & unlock → Emergency code) and print it.");
        }
    };
    match action.as_str() {
        "set" => {
            if has {
                usage!("A master passphrase is already set. Use 'keylo passphrase change'.");
            }
            let new = terminal::read_password("New master passphrase: ", true, from_stdin)?;
            keylo_platform::set_vault_passphrase(None, Some(&new))?;
            info(&format!("Master passphrase set, and the vault key replaced. The vault now needs the passphrase, plus your {} account, to open.", platform::current().name()));
            hello_note();
            info("Keep it somewhere safe: without it the vault can't be opened on another machine.");
        }
        "change" => {
            if !has {
                usage!("No master passphrase is set. Use 'keylo passphrase set'.");
            }
            let current = terminal::read_password("Current master passphrase: ", false, from_stdin)?;
            let new = terminal::read_password("New master passphrase: ", true, from_stdin)?;
            keylo_platform::set_vault_passphrase(Some(&current), Some(&new))?;
            info("Master passphrase changed, and the vault key replaced. Old copies of the vault can't open anything saved from now on.");
            hello_note();
        }
        "remove" => {
            if !has {
                usage!("No master passphrase is set.");
            }
            let current = terminal::read_password("Current master passphrase: ", false, from_stdin)?;
            keylo_platform::set_vault_passphrase(Some(&current), None)?;
            info(&format!("Master passphrase removed. The vault now opens with your {} account alone.", platform::current().name()));
            hello_note();
        }
        _ => usage!("passphrase set | change | remove"),
    }
    Ok(0)
}

/// What a looser setting opens you up to, when it's chosen. The settings page and
/// docs/fewer-prompts.md say the same.
fn warn_risk(text: &str) {
    info(&color::yellow(&format!("What this opens you up to: {text}")));
}

fn config_cmd(c: &mut Context, args: &Args) -> CliResult<i32> {
    let key = args.optional_positional(0).map(|k| k.to_lowercase());
    let value = args.optional_positional(1);
    args.throw_on_unknown(Some(2))?;
    let Some(key) = key else {
        let cfg = &c.config;
        println!("hello                 {}", format!("{:?}", cfg.hello).to_lowercase());
        println!("session-minutes       {}", cfg.session_minutes);
        println!("change-window-minutes {}", cfg.change_window_minutes);
        println!("clipboard-seconds     {}", cfg.clipboard_seconds);
        let days = if cfg.audit_retention_days == 0 { "forever".to_string() } else { cfg.audit_retention_days.to_string() };
        println!("audit-days            {days}");
        println!("shortcut-start        {}", if keylo_core::desktop_run::shortcuts_start_without_asking(cfg) { "no-ask" } else { "ask" });
        println!("app-read-minutes      {}", keylo_core::app_reads::minutes(cfg));
        println!("program-read-minutes  {}", keylo_core::program_reads::minutes(cfg));
        println!("keep-codes-separate   {}", if keylo_core::two_factor::keep_separate(cfg) { "on" } else { "off" });
        return Ok(0);
    };
    let Some(value) = value else { usage!("Missing value for {key}.") };

    // These settings decide when verification happens, so changing them always verifies. Changing
    // when to ask verifies even while it's set to never ask: otherwise anything running as you could
    // turn the check back off, or on, unseen.
    c.gate.confirm(0, "Keylo: change settings")?;
    if key == "hello" && c.config.hello == HelloMode::Never {
        keylo_core::policy::authorize(0, "Keylo: change when to ask for your identity check", false)?;
    }
    let number = |what: &str| value.parse::<i64>().map_err(|_| CliError::Usage(format!("Expected a number of {what}.")));
    match key.as_str() {
        "hello" => {
            c.config.hello = match value.to_lowercase().as_str() {
                "session" => HelloMode::Session,
                "always" => HelloMode::Always,
                "never" => HelloMode::Never,
                _ => usage!("hello must be session, always or never."),
            };
            if c.config.hello == HelloMode::Never {
                warn_risk("Any program running as you, AI agents included, can now use or read your secrets without asking. Only your computer sign-in protects them.");
            }
        }
        "session-minutes" => {
            c.config.session_minutes = number("minutes")?;
            if c.config.session_minutes > 60 {
                warn_risk("The longer Keylo stays unlocked, the longer someone at your computer, or a program running as you, can use your secrets without asking.");
            }
        }
        "change-window-minutes" => {
            let m = number("minutes")?;
            if !(0..=keylo_core::gate::MAX_CHANGE_WINDOW_MINUTES).contains(&m) {
                usage!("change-window-minutes must be 0 (always ask) to {}.", keylo_core::gate::MAX_CHANGE_WINDOW_MINUTES);
            }
            c.config.change_window_minutes = m;
        }
        "app-read-minutes" => {
            let m = number("minutes")?;
            if !(0..=keylo_core::app_reads::MAX_MINUTES).contains(&m) {
                usage!("app-read-minutes must be 0 (always ask) to {}.", keylo_core::app_reads::MAX_MINUTES);
            }
            keylo_core::app_reads::set_minutes(&mut c.config, m);
        }
        "program-read-minutes" => {
            let m = number("minutes")?;
            if !(0..=keylo_core::program_reads::MAX_MINUTES).contains(&m) {
                usage!("program-read-minutes must be 0 (always ask, the default) to {}.", keylo_core::program_reads::MAX_MINUTES);
            }
            if m > 0 {
                warn_risk("After you approve a program, another program running as you could pose as it and use those same secrets without asking, until the time is up. Starting the app from Keylo is safer: keylo apps add.");
            }
            keylo_core::program_reads::set_minutes(&mut c.config, m);
        }
        "clipboard-seconds" => c.config.clipboard_seconds = number("seconds")?,
        "audit-days" => {
            c.config.audit_retention_days = if value.eq_ignore_ascii_case("forever") {
                0
            } else {
                match value.parse::<i64>() {
                    Ok(d) if d >= 0 => d,
                    _ => usage!("Expected a number of days, or forever."),
                }
            }
        }
        "shortcut-start" => {
            let on = match value.to_lowercase().as_str() {
                "no-ask" => true,
                "ask" => false,
                _ => usage!("shortcut-start must be ask (the default) or no-ask."),
            };
            if on {
                warn_risk("While Keylo is unlocked, any program on this computer can now start an app you added without asking. The app gets only its own secrets, and only if its program hasn't changed.");
            }
            keylo_core::desktop_run::set_shortcuts_start_without_asking(&mut c.config, on);
        }
        "keep-codes-separate" => {
            let on = match value.to_lowercase().as_str() {
                "on" | "true" | "yes" => true,
                "off" | "false" | "no" => false,
                _ => usage!("keep-codes-separate must be on or off (the default)."),
            };
            keylo_core::two_factor::set_keep_separate(&mut c.config, on);
            if on {
                info("Keylo won't save a 2FA code in a login that has a password. Codes you already saved stay: Doctor in the Keylo app lists them.");
            }
        }
        _ => usage!("Settings: hello, session-minutes, change-window-minutes, app-read-minutes, program-read-minutes, clipboard-seconds, audit-days, shortcut-start, keep-codes-separate."),
    }
    c.config.save()?;
    c.gate.lock();
    info(&format!("Saved. {key} = {value}"));
    Ok(0)
}

/// keylo browser [status | connect | disconnect] [BROWSER…]: registers keylo as the browser
/// extension's native messaging host, and lists the linked browsers.
fn browser_cmd(args: &Args) -> CliResult<i32> {
    use keylo_core::browser::{self, Browser};
    let action = args.optional_positional(0).map(|a| a.to_lowercase()).unwrap_or_else(|| "status".into());
    let names = args.positionals_from(1);
    args.throw_on_unknown(None)?;
    let keylo = std::env::current_exe()?;
    let chosen = |installed_only: bool| -> CliResult<Vec<Browser>> {
        if names.is_empty() {
            let status = browser::status(&keylo);
            return Ok(Browser::ALL.into_iter().filter(|b| !installed_only || status.iter().any(|s| s.id == b.id() && (s.detected || s.connected))).collect());
        }
        names.iter().map(|n| Browser::parse(n).ok_or_else(|| CliError::Usage(format!("No browser '{n}': chrome, edge, brave, chromium or firefox.")))).collect()
    };
    match action.as_str() {
        "status" => {
            let rows: Vec<Vec<String>> = browser::status(&keylo)
                .into_iter()
                .map(|s| {
                    let state = if s.connected {
                        "registered".to_string()
                    } else if let Some(p) = &s.elsewhere {
                        format!("registered for another keylo ({p})")
                    } else {
                        "not registered".to_string()
                    };
                    vec![s.name, if s.detected { "installed".into() } else { "not found".into() }, state]
                })
                .collect();
            terminal::print_table(&["BROWSER", "", "EXTENSION HOST"], &rows);
            let links = browser::links(&KeyloConfig::load()?);
            if links.is_empty() {
                info("No browser is linked yet: click the Keylo button in your browser to link it.");
            } else {
                let used = browser::last_used_in(&paths::data_dir());
                let rows: Vec<Vec<String>> = links
                    .iter()
                    .map(|l| vec![l.browser.clone(), l.created.chars().take(10).collect(), used.get(&l.id).map(|u| u.chars().take(10).collect()).unwrap_or_else(|| "never".into())])
                    .collect();
                println!();
                terminal::print_table(&["LINKED", "SINCE", "LAST USED"], &rows);
                info("Unlink a browser in the Keylo app: Settings > Browser.");
            }
            info(&format!("Extension ids: {} (Chrome, Edge, Brave and other Chromium browsers), {} (Firefox).", browser::chromium_extension_ids().join(", "), browser::FIREFOX_EXTENSION_ID));
            Ok(0)
        }
        "connect" => {
            let list = chosen(true)?;
            if list.is_empty() {
                fail!("No supported browser was found. Name one: keylo browser connect chrome");
            }
            for b in list {
                browser::connect(b, &keylo)?;
                info(&format!("Registered with {}.", b.name()));
            }
            info("Restart the browser if the Keylo extension says it can't reach Keylo.");
            Ok(0)
        }
        "disconnect" => {
            for b in chosen(false)? {
                browser::disconnect(b)?;
                info(&format!("Removed from {}.", b.name()));
            }
            Ok(0)
        }
        _ => usage!("keylo browser [status | connect [BROWSER…] | disconnect [BROWSER…]]"),
    }
}

fn copy_with_timeout(c: &Context, text: &str, what: &str) -> CliResult<i32> {
    let token = platform::current().clipboard().set_text(text)?;
    let seconds = c.config.clipboard_seconds;
    // A separate hidden process clears the clipboard, so this command can return immediately.
    let mut cmd = std::process::Command::new(std::env::current_exe()?);
    cmd.args(["__clip-clear", &token.to_string(), &seconds.to_string()]);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd.stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null());
    cmd.spawn()?;
    info(&format!("{what} copied. The clipboard clears in {seconds}s."));
    Ok(0)
}

fn clip_clear(args: &Args) -> CliResult<i32> {
    let token: u32 = args.positional(0, "token")?.parse().map_err(|_| CliError::Usage("Bad token.".into()))?;
    let seconds: u64 = args.positional(1, "seconds")?.parse().map_err(|_| CliError::Usage("Bad seconds.".into()))?;
    std::thread::sleep(std::time::Duration::from_secs(seconds));
    platform::current().clipboard().clear_if_unchanged(token);
    Ok(0)
}

#[cfg(test)]
mod custom_field_tests {
    use super::*;

    #[test]
    fn a_field_name_reaches_a_custom_field_after_the_types_own() {
        let t = types::built_in().into_iter().find(|t| t.id == "login").unwrap();
        let value = keylo_core::custom_fields::set(
            br#"{"password":"sample-pw"}"#,
            &[keylo_core::custom_fields::CustomField::new("Member number", "sample-1", false)],
        )
        .unwrap();
        assert_eq!(custom_field(&t, &value, Some("member number")).as_deref().map(String::as_str), Some("sample-1"));
        assert!(custom_field(&t, &value, Some("password")).is_none(), "the type's own field wins");
        assert!(custom_field(&t, &value, None).is_none() && custom_field(&t, &value, Some("value")).is_none());
        assert!(pick_field(&t, "x", Some("nope"), &value).is_err());
    }
}

#[cfg(test)]
mod agent_ask_tests {
    use super::*;

    #[test]
    fn the_window_shows_the_command_as_it_would_be_typed() {
        let argv: Vec<String> = ["node", "deploy.js", "--env", "prod east", "say \"hi\"", ""].map(String::from).to_vec();
        assert_eq!(shown_command(&argv), r#"node deploy.js --env "prod east" "say \"hi\"" """#);
    }

    #[test]
    fn a_reason_in_the_prompt_is_one_short_line() {
        assert_eq!(clip_reason("  deploy\n the   app "), "deploy the app");
        let long = "x".repeat(300);
        assert_eq!(clip_reason(&long).chars().count(), 201);
    }
}
