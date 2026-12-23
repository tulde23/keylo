//! Keylo's SSH agent, from the Keylo app's side (keylo_core::ssh_agent speaks the protocol;
//! keylo_platform::ssh_agent listens).
//!
//! The agent runs in this window's process, only while it's turned on in Settings → SSH agent:
//! - it lists the SSH keys you offer, read from their public key (no decrypting, no prompt);
//! - the first signature by a program with a key asks you, naming both, with the identity check
//!   (Windows Hello, Touch ID). Your answer is remembered as the security profile says: until Keylo
//!   locks (Relaxed), for the session (Balanced, Careful), or never (Paranoid asks every time);
//! - a locked Keylo asks you to unlock it, and that unlock is the approval. Nobody answers in 60
//!   seconds: the signature fails and `ssh` goes on to its other keys;
//! - each signature, and each refusal, is in Activity, as the program that asked (by its process
//!   id, as the OS names it: never what it says about itself).
//!
//! Settings → SSH agent also sets things up: on Windows, the OpenSSH Authentication Agent service
//! (it holds the pipe `ssh.exe` uses), Git for Windows' own ssh, and WSL; on macOS and Linux, the
//! `IdentityAgent` line in `~/.ssh/config`.

use std::path::PathBuf;
use std::sync::{Arc, LazyLock, Mutex, OnceLock};
use std::time::{Duration, Instant};

use keylo_core::config::KeyloConfig;
use keylo_core::ssh_agent::hosts::KnownHosts;
use keylo_core::ssh_agent::{self as agent, Address, Approvals, Backend, Identity, KeyStatus, Offer, Purpose, Remember, Session, SignRequest};
use keylo_core::store::SecretStore;
use keylo_core::{access, paths, profile};
use keylo_platform::ssh_agent::{Handler, Listener};
use serde::Serialize;
use tauri::{AppHandle, Manager, WebviewWindow};

use crate::commands::{confirm, err, Res};
use crate::AppState;

static APP: OnceLock<AppHandle> = OnceLock::new();
static LISTENER: Mutex<Option<Listener>> = Mutex::new(None);
/// Why the agent isn't listening, when it's on but couldn't start.
static PROBLEM: Mutex<Option<String>> = Mutex::new(None);
static APPROVALS: LazyLock<Mutex<Approvals>> = LazyLock::new(|| Mutex::new(Approvals::default()));

/// A program's signatures with one key bump the recent uses list at most this often.
const RECENT_EVERY: Duration = Duration::from_secs(60);
static RECENT_GATE: LazyLock<Mutex<RecentGate>> = LazyLock::new(|| Mutex::new(RecentGate::default()));

/// When a signature also goes in the recent uses list: once per [`RECENT_EVERY`] for each program
/// and key.
#[derive(Default)]
struct RecentGate {
    last: std::collections::HashMap<(String, String), Instant>,
}

impl RecentGate {
    fn admit(&mut self, program: &str, key: &str, now: Instant) -> bool {
        let slot = (program.to_string(), key.to_string());
        if self.last.get(&slot).is_some_and(|t| now.duration_since(*t) < RECENT_EVERY) {
            return false;
        }
        self.last.insert(slot, now);
        true
    }
}

/// How long a signature waits for your answer.
const ANSWER_WITHIN: Duration = Duration::from_secs(60);

/// Starts the agent if it's turned on. Called once at startup.
pub fn start(app: AppHandle) {
    let _ = APP.set(app);
    apply();
}

/// Keylo locked: every SSH approval ends.
pub fn on_lock() {
    APPROVALS.lock().unwrap().clear();
    DECLINED.lock().unwrap().at.clear();
}

/// Starts or stops the listener to match the setting.
pub fn apply() {
    let config = KeyloConfig::load().unwrap_or_default();
    let mut listener = LISTENER.lock().unwrap();
    if !config.ssh_agent.enabled {
        if let Some(l) = listener.take() {
            l.stop();
        }
        *PROBLEM.lock().unwrap() = None;
        return;
    }
    if listener.is_some() {
        return;
    }
    let handler: Handler = Arc::new(serve_connection);
    let started = match agent::address() {
        Address::Pipe(name) => listen_pipe(&name, handler),
        Address::Socket(path) => listen_socket(&path, handler),
    };
    match started {
        Ok(l) => {
            *listener = Some(l);
            *PROBLEM.lock().unwrap() = None;
        }
        Err(problem) => {
            keylo_core::diag::warn("ssh-agent", problem.clone());
            *PROBLEM.lock().unwrap() = Some(problem);
        }
    }
}

#[cfg(windows)]
fn listen_pipe(name: &str, handler: Handler) -> Result<Listener, String> {
    use keylo_platform::ssh_agent::{openssh_service, ServiceState, OPENSSH_PIPE};
    if name == OPENSSH_PIPE && openssh_service() == ServiceState::Running {
        return Err("Windows' OpenSSH Authentication Agent is running and has the pipe ssh uses. Choose Set up to stop it.".into());
    }
    keylo_platform::ssh_agent::listen_pipe(name, handler)
        .map_err(|e| format!("Keylo couldn't open the SSH agent's pipe ({e}). Another SSH agent may have it."))
}

#[cfg(not(windows))]
fn listen_pipe(_name: &str, _handler: Handler) -> Result<Listener, String> {
    Err("Named pipes are Windows only.".into())
}

#[cfg(unix)]
fn listen_socket(path: &std::path::Path, handler: Handler) -> Result<Listener, String> {
    keylo_platform::ssh_agent::listen_socket(path, handler).map_err(|e| format!("Keylo couldn't open the SSH agent's socket ({e})."))
}

#[cfg(not(unix))]
fn listen_socket(_path: &std::path::Path, _handler: Handler) -> Result<Listener, String> {
    Err("Unix sockets aren't used for the SSH agent on Windows.".into())
}

/// One connection from `ssh`, `git` or another program: its requests until it closes.
fn serve_connection(stream: Box<dyn keylo_platform::ssh_agent::Stream>, pid: u32) {
    let chain = access::requester_processes(pid);
    let label = agent::program_label(&chain);
    // Activity names the program on the other end, as the OS has it, for this whole connection.
    let _who = access::on_behalf_of(chain.clone());
    // "How will you use Keylo?" set to passwords only: no SSH agent (the refusal is logged).
    if profile::check(&paths::data_dir(), profile::Integration::SshAgent, &[], &label).is_err() {
        return;
    }
    // An approval is remembered for the program behind ssh (Fluxon, your terminal), not ssh itself.
    let program = agent::approval_id(&chain).unwrap_or_else(|| label.clone());
    let backend = AppBackend { label, program, wsl_known_hosts: Mutex::new(None) };
    let _ = agent::serve(stream, &backend);
}

struct AppBackend {
    /// "VS Code (git)", for the prompt and Activity.
    label: String,
    /// The program's path: what an approval is remembered for.
    program: String,
    /// A WSL distribution's known_hosts, when the connection is WSL's relay (it says where).
    wsl_known_hosts: Mutex<Option<PathBuf>>,
}

impl AppBackend {
    /// The servers ssh knows: yours, the computer's, and the WSL distribution's for WSL's ssh.
    fn known_hosts(&self) -> KnownHosts {
        let extra: Vec<PathBuf> = self.wsl_known_hosts.lock().unwrap().clone().into_iter().collect();
        agent::hosts::load_known_hosts(&extra)
    }
}

/// The SSH keys offered to SSH (before a connection's host picks among them).
fn offered() -> Vec<Identity> {
    let config = KeyloConfig::load().unwrap_or_default();
    let secrets = SecretStore::default().list().unwrap_or_default();
    let folders = keylo_core::categories::CategoryCatalog::default();
    agent::offered(&config.ssh_agent, &secrets, &|cat| folders.effective_egress(cat))
}

/// The relay's extension naming its distribution's known_hosts (`keylo ssh-agent relay`).
pub const KNOWN_HOSTS_EXTENSION: &[u8] = b"known-hosts@keylo.dev";

/// Whether `path` is a WSL distribution's known_hosts as Windows reaches it
/// (`\\wsl.localhost\Ubuntu\home\me\.ssh\known_hosts`): the only file the relay may name.
fn is_wsl_known_hosts(path: &str) -> bool {
    let p = path.to_ascii_lowercase().replace('/', "\\");
    (p.starts_with(r"\\wsl.localhost\") || p.starts_with(r"\\wsl$\")) && p.ends_with(r"\.ssh\known_hosts") && !p.contains(r"\..\")
}

impl Backend for AppBackend {
    fn identities(&self, session: &Session) -> Vec<Identity> {
        agent::listed(offered(), session, &self.known_hosts(), &agent::hosts::resolve)
    }

    fn extension(&self, name: &[u8], body: &[u8]) -> bool {
        if name != KNOWN_HOSTS_EXTENSION {
            return false;
        }
        let path = String::from_utf8_lossy(keylo_core::ssh_agent::wire::Reader::new(body).string().unwrap_or_default()).into_owned();
        if !is_wsl_known_hosts(&path) {
            return false;
        }
        *self.wsl_known_hosts.lock().unwrap() = Some(PathBuf::from(path));
        true
    }

    fn sign(&self, r: &SignRequest) -> Result<Vec<u8>, String> {
        let Some(id) = offered().into_iter().find(|i| i.blob == r.key) else {
            return Err("That key isn't offered to SSH.".into());
        };
        // Which server, and whether this key may sign in to it: before anyone is asked.
        let checked = agent::hosts::check(&id.hosts, &r.purpose, &r.destination, &self.known_hosts(), &agent::hosts::resolve);
        let target = match (&r.purpose, &checked) {
            (Purpose::Sshsig { namespace }, _) => Some(match namespace.as_str() {
                "git" => "to sign a Git commit".to_string(),
                "file" => "to sign a file".to_string(),
                other => format!("to sign for {other}"),
            }),
            (_, Ok(Some(host))) => Some(format!("to sign in to {host}")),
            _ => None,
        };
        let via = match &target {
            Some(t) => format!("approved (ssh: {}, {})", self.label, t.trim_start_matches("to ")),
            None => format!("approved (ssh: {})", self.label),
        };
        let result = checked.and_then(|_| approve(self, &id.name, target.as_deref())).and_then(|()| {
            let secret = SecretStore::default().get(&id.name).map_err(err)?;
            agent::sign_with(&secret, r.key, r.data, r.flags)
        });
        match &result {
            Ok(_) => {
                // Every signature is in the log (Activity shows a run of them as one row). The recent
                // uses list, which keeps only so many, gets one per minute: a build signs dozens of
                // times a minute and would push everything else off it.
                let _ = access::audit("ssh", std::slice::from_ref(&id.name), None, &via);
                if RECENT_GATE.lock().unwrap().admit(&self.label, &id.name, Instant::now()) {
                    let _ = keylo_core::activity::Activity::default().record_use(&id.name, &format!("signed for {} over SSH", self.label));
                }
            }
            Err(e) => {
                let _ = access::audit("refused ssh", std::slice::from_ref(&id.name), None, &format!("{via}: {e}"));
            }
        }
        result
    }
}

/// Whether this program may sign with `key` now: remembered from earlier, or you approve it.
fn approve(b: &AppBackend, key: &str, target: Option<&str>) -> Result<(), String> {
    let app = APP.get().ok_or("Keylo isn't ready.")?;
    // A build opens several connections at once. They take turns here, per program and key, so
    // the first asks you and the rest use that answer instead of each asking again.
    let turn = TURNS.lock().unwrap().entry((b.program.clone(), key.to_string())).or_default().clone();
    let _turn = turn.lock().unwrap_or_else(|p| p.into_inner());
    if DECLINED.lock().unwrap().declined(&b.program, key, Instant::now()) {
        return Err("You declined this a moment ago.".into());
    }
    let state = app.state::<AppState>();
    let unlocked = state.gate.lock().unwrap().is_unlocked();
    if !unlocked {
        on_lock();
    }
    let config = KeyloConfig::load().unwrap_or_default();
    let level = profile::level_of(&config).unwrap_or_else(|| profile::nearest(&config));
    let remember = Remember::for_level(level, config.session_minutes, config.ssh_agent.remember_until_lock);
    // A sign-in to a server the agent verified: an approval for it covers any program.
    let server = target.and_then(|t| t.strip_prefix("to sign in to "));
    if unlocked && APPROVALS.lock().unwrap().allowed(&b.program, key, server, remember, Instant::now()) {
        return Ok(());
    }
    if keylo_platform::vault_has_passphrase().unwrap_or(false) && !keylo_platform::unlock_vault(None).unwrap_or(true) {
        show_window(app);
        return Err("Keylo is locked: enter your passphrase in its window, then try again.".into());
    }
    // Windows Hello's prompt opens over Keylo's window, so a request from another app brings that
    // window forward first: otherwise the prompt can open behind that app (or not at all, with Keylo
    // minimized) and nothing says it's waiting. Keylo's window then says what's asking, too.
    let window = show_window(app).ok_or("Keylo's window isn't open.")?;
    // Read as an action, after "Keylo:" on Windows and after "Keylo is trying to" in Touch ID's prompt.
    let message = match target {
        Some(t) => format!("Keylo: allow {} to use your SSH key \"{}\" {}", b.label, key, t),
        None => format!("Keylo: allow {} to use your SSH key \"{}\"", b.label, key),
    };
    // The prompt runs on its own thread, so nobody answering doesn't hold this connection forever.
    let (tx, rx) = std::sync::mpsc::channel();
    let app2 = app.clone();
    std::thread::spawn(move || {
        let state = app2.state::<AppState>();
        let answer = tauri::async_runtime::block_on(async {
            if unlocked {
                confirm(&window, &message).await
            } else {
                crate::commands::ensure(&window, &state, &message, true).await
            }
        });
        let _ = tx.send(answer);
    });
    match rx.recv_timeout(ANSWER_WITHIN) {
        Ok(Ok(())) => {
            APPROVALS.lock().unwrap().approve(&b.program, key, server, Instant::now());
            Ok(())
        }
        Ok(Err(e)) => {
            DECLINED.lock().unwrap().note(&b.program, key, Instant::now());
            Err(if e == "locked" { "Keylo is locked.".into() } else { e })
        }
        Err(_) => {
            DECLINED.lock().unwrap().note(&b.program, key, Instant::now());
            Err("Nobody answered within a minute.".into())
        }
    }
}

/// One prompt at a time for each (program path, key).
type Turns = std::collections::HashMap<(String, String), Arc<Mutex<()>>>;
static TURNS: LazyLock<Mutex<Turns>> = LazyLock::new(Default::default);
static DECLINED: LazyLock<Mutex<Declined>> = LazyLock::new(Default::default);

/// How long a "no" (or no answer) stands for the requests right behind it.
const DECLINE_HOLDS: Duration = Duration::from_secs(30);

/// Answers of "no", so the rest of a burst fails at once instead of asking again.
#[derive(Default)]
struct Declined {
    at: std::collections::HashMap<(String, String), Instant>,
}

impl Declined {
    fn note(&mut self, program: &str, key: &str, now: Instant) {
        self.at.insert((program.to_string(), key.to_string()), now);
    }

    fn declined(&self, program: &str, key: &str, now: Instant) -> bool {
        self.at.get(&(program.to_string(), key.to_string())).is_some_and(|t| now.duration_since(*t) < DECLINE_HOLDS)
    }
}

fn show_window(app: &AppHandle) -> Option<WebviewWindow> {
    crate::commands::bring_forward(app)
}

// ------------------------------------------------------------------------------------- Settings

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SshAgentStatus {
    enabled: bool,
    /// Approvals last until Keylo locks (the setting), instead of for the session.
    remember_until_lock: bool,
    listening: bool,
    /// The pipe or socket.
    address: String,
    /// Why it isn't listening.
    problem: Option<String>,
    keys: Vec<KeyStatus>,
    /// Windows: the OpenSSH Authentication Agent service ("missing", "disabled", "stopped", "running").
    service: Option<String>,
    /// Windows: what Git uses to connect ("" = Git's own ssh, which doesn't use the agent).
    git_ssh: Option<String>,
    /// macOS and Linux: whether `~/.ssh/config` points at Keylo's agent ("set", "missing", "other":
    /// another IdentityAgent comes first).
    ssh_config: Option<String>,
    /// The lines Set up adds to `~/.ssh/config`.
    ssh_config_lines: Option<String>,
    /// Windows: the WSL distributions, and whether each is set up.
    wsl: Vec<WslDistro>,
    /// Windows: how the OpenSSH Authentication Agent was before Keylo changed it ("Automatic,
    /// running"), when Restore can put it back.
    service_before: Option<String>,
    /// Windows: Git's core.sshCommand before Keylo set it ("" = it wasn't set), when Restore can put
    /// it back.
    git_ssh_before: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WslDistro {
    name: String,
    /// The relay lines are in its shell profile.
    set_up: bool,
    /// `socat` is installed (the relay needs it).
    has_socat: bool,
}

/// The agent's status, without WSL: starting each distribution to look takes seconds, so the page
/// asks for that on its own ([`ssh_agent_wsl`]), and only the WSL actions include it.
fn status() -> SshAgentStatus {
    let config = KeyloConfig::load().unwrap_or_default();
    let secrets = SecretStore::default().list().unwrap_or_default();
    let address = agent::address();
    let lines = ssh_config_lines(&address);
    SshAgentStatus {
        enabled: config.ssh_agent.enabled,
        remember_until_lock: config.ssh_agent.remember_until_lock,
        listening: LISTENER.lock().unwrap().is_some(),
        address: address.display(),
        problem: PROBLEM.lock().unwrap().clone(),
        keys: agent::statuses(&config.ssh_agent, &secrets, &|cat| keylo_core::categories::CategoryCatalog::default().effective_egress(cat)),
        service: service_state(),
        git_ssh: git_ssh(),
        service_before: Before::load().service.as_ref().map(ServiceBefore::describe),
        git_ssh_before: Before::load().git_ssh,
        ssh_config: lines.as_ref().map(|_| ssh_config_state(&address).into()),
        ssh_config_lines: lines,
        wsl: vec![],
    }
}

/// [`status`], with each WSL distribution checked: for the WSL actions, which change those rows.
fn status_with_wsl() -> SshAgentStatus {
    SshAgentStatus { wsl: wsl_distros(), ..status() }
}

/// The WSL distributions and whether each is set up (slow on a cold start: each one is started).
#[tauri::command]
pub async fn ssh_agent_wsl() -> Res<Vec<WslDistro>> {
    tauri::async_runtime::spawn_blocking(wsl_distros).await.map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn ssh_agent_status() -> Res<SshAgentStatus> {
    tauri::async_runtime::spawn_blocking(status).await.map_err(|e| e.to_string())
}

/// Turns the agent on or off (a setting: it asks for the identity check, like every setting).
#[tauri::command]
pub async fn ssh_agent_set_enabled(window: WebviewWindow, enabled: bool) -> Res<SshAgentStatus> {
    confirm(&window, if enabled { "Keylo: turn on the SSH agent" } else { "Keylo: turn off the SSH agent" }).await?;
    let mut config = KeyloConfig::load().map_err(err)?;
    config.ssh_agent.enabled = enabled;
    config.save().map_err(err)?;
    if !enabled {
        on_lock();
    }
    tauri::async_runtime::spawn_blocking(|| {
        apply();
        status()
    })
    .await
    .map_err(|e| e.to_string())
}

/// Whether SSH approvals last until Keylo locks, instead of for the session's length.
#[tauri::command]
pub async fn ssh_agent_set_remember_until_lock(window: WebviewWindow, on: bool) -> Res<SshAgentStatus> {
    confirm(&window, if on { "Keylo: remember SSH approvals until Keylo locks" } else { "Keylo: remember SSH approvals for the session only" }).await?;
    let mut config = KeyloConfig::load().map_err(err)?;
    config.ssh_agent.remember_until_lock = on;
    config.save().map_err(err)?;
    tauri::async_runtime::spawn_blocking(status).await.map_err(|e| e.to_string())
}

/// Whether the agent offers one key to SSH.
#[tauri::command]
pub async fn ssh_agent_set_offer(window: WebviewWindow, name: String, offer: Offer) -> Res<SshAgentStatus> {
    let what = match offer {
        Offer::Always => format!("Keylo: offer \"{name}\" to SSH"),
        Offer::Never => format!("Keylo: stop offering \"{name}\" to SSH"),
        Offer::OnlyForHosts => format!("Keylo: offer \"{name}\" to SSH only for its allowed hosts"),
    };
    confirm(&window, &what).await?;
    let mut config = KeyloConfig::load().map_err(err)?;
    config.ssh_agent.offer.insert(name, offer);
    config.save().map_err(err)?;
    tauri::async_runtime::spawn_blocking(status).await.map_err(|e| e.to_string())
}

/// Fills in the public key of each SSH key that has none, from its private key (reads the keys, so
/// it needs Keylo unlocked). Returns the status, and the keys it couldn't read with why.
#[tauri::command]
pub async fn ssh_agent_fill_public_keys(window: WebviewWindow, state: tauri::State<'_, AppState>) -> Res<(SshAgentStatus, Vec<(String, String)>)> {
    crate::commands::ensure(&window, &state, "Keylo: read your SSH keys to fill in their public keys", true).await?;
    tauri::async_runtime::spawn_blocking(|| {
        let store = SecretStore::default();
        let config = KeyloConfig::load().unwrap_or_default();
        let secrets = store.list().unwrap_or_default();
        let mut problems = vec![];
        for k in agent::statuses(&config.ssh_agent, &secrets, &|cat| keylo_core::categories::CategoryCatalog::default().effective_egress(cat)).into_iter().filter(|k| k.state != "ready") {
            if let Err(e) = agent::fill_public_key(&store, &k.name) {
                problems.push((k.name, e.to_string()));
            }
        }
        (status(), problems)
    })
    .await
    .map_err(|e| e.to_string())
}

// ---- macOS and Linux: ~/.ssh/config

fn home() -> Option<PathBuf> {
    std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" }).map(PathBuf::from)
}

const MARK: &str = "# Added by Keylo: use Keylo's SSH agent (Keylo → Settings → SSH agent).";

/// The lines that point ssh at the socket, or None on Windows (ssh.exe finds the pipe by itself).
fn ssh_config_lines(address: &Address) -> Option<String> {
    let Address::Socket(path) = address else { return None };
    Some(format!("{MARK}\nHost *\n  IdentityAgent \"{}\"\n", path.display()))
}

fn ssh_config_state(address: &Address) -> &'static str {
    let Address::Socket(path) = address else { return "set" };
    let text = home().and_then(|h| std::fs::read_to_string(h.join(".ssh").join("config")).ok()).unwrap_or_default();
    // ssh takes the first IdentityAgent that applies: Keylo's must come before any other.
    let first = text.lines().map(str::trim).find(|l| l.to_ascii_lowercase().starts_with("identityagent"));
    match first {
        Some(l) if l.contains(&path.display().to_string()) => "set",
        Some(_) => "other",
        None => "missing",
    }
}

/// Adds the lines at the top of `~/.ssh/config` (a copy of the old file is kept beside it).
#[tauri::command]
pub async fn ssh_agent_setup_ssh_config() -> Res<SshAgentStatus> {
    tauri::async_runtime::spawn_blocking(|| -> Res<SshAgentStatus> {
        let address = agent::address();
        let lines = ssh_config_lines(&address).ok_or("Windows' ssh finds Keylo's agent without a setting.")?;
        let dir = home().ok_or("Keylo couldn't find your home folder.")?.join(".ssh");
        std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let path = dir.join("config");
        let old = std::fs::read_to_string(&path).unwrap_or_default();
        if ssh_config_state(&address) != "set" {
            if !old.is_empty() {
                let stamp = chrono::Local::now().format("%Y%m%d-%H%M%S");
                std::fs::write(dir.join(format!("config.before-keylo-{stamp}")), &old).map_err(|e| e.to_string())?;
            }
            // An older Keylo block, pointing elsewhere, is replaced.
            let kept: String = strip_block(&old);
            std::fs::write(&path, format!("{lines}\n{kept}")).map_err(|e| e.to_string())?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
            }
        }
        Ok(status())
    })
    .await
    .map_err(|e| e.to_string())?
}

/// `text` without a block Keylo added before.
fn strip_block(text: &str) -> String {
    let mut out = Vec::new();
    let mut lines = text.lines().peekable();
    while let Some(l) = lines.next() {
        if l.trim() == MARK {
            // Its Host line and IdentityAgent line.
            for _ in 0..2 {
                if lines.peek().is_some_and(|n| n.trim_start().starts_with("Host ") || n.trim_start().starts_with("IdentityAgent ")) {
                    lines.next();
                }
            }
            if lines.peek().is_some_and(|n| n.trim().is_empty()) {
                lines.next();
            }
            continue;
        }
        out.push(l);
    }
    let mut s = out.join("\n");
    if text.ends_with('\n') && !s.is_empty() {
        s.push('\n');
    }
    s
}

// ---- Windows: the OpenSSH service, Git for Windows, WSL

#[cfg(windows)]
fn service_state() -> Option<String> {
    use keylo_platform::ssh_agent::ServiceState::*;
    Some(
        match keylo_platform::ssh_agent::openssh_service() {
            Missing => "missing",
            Disabled => "disabled",
            Stopped => "stopped",
            Running => "running",
        }
        .into(),
    )
}

#[cfg(not(windows))]
fn service_state() -> Option<String> {
    None
}

/// A program run without a console window flashing up (Windows).
#[cfg(windows)]
fn hidden(program: &str) -> std::process::Command {
    use std::os::windows::process::CommandExt;
    let mut c = std::process::Command::new(program);
    c.creation_flags(0x0800_0000);
    c
}

#[cfg(not(windows))]
fn hidden(program: &str) -> std::process::Command {
    std::process::Command::new(program)
}

// ---- What Keylo changed, so Restore can put it back

/// How Windows' agent service and Git were before Settings → SSH agent changed them. A file of
/// this computer's own (ssh-agent-restore.json in the data folder), never synced: it describes
/// this computer. The first value seen is kept, so setting up twice doesn't forget the original.
#[derive(Default, Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct Before {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    service: Option<ServiceBefore>,
    /// Git's global core.sshCommand; "" = it wasn't set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    git_ssh: Option<String>,
    /// Git's global commit-signing settings before Keylo set them (setting → value; "" = unset).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    git_signing: Option<std::collections::BTreeMap<String, String>>,
}

#[derive(Clone, Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct ServiceBefore {
    /// sc.exe's start type: "auto", "delayed-auto", "demand" or "disabled".
    start: String,
    running: bool,
}

impl ServiceBefore {
    fn describe(&self) -> String {
        let start = match self.start.as_str() {
            "auto" => "Automatic",
            "delayed-auto" => "Automatic (delayed start)",
            "demand" => "Manual",
            _ => "Disabled",
        };
        format!("{start}, {}", if self.running { "running" } else { "stopped" })
    }
}

impl Before {
    fn path() -> PathBuf {
        paths::data_dir().join("ssh-agent-restore.json")
    }

    fn load() -> Self {
        std::fs::read_to_string(Self::path()).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default()
    }

    fn save(&self) -> Res<()> {
        if self.service.is_none() && self.git_ssh.is_none() && self.git_signing.is_none() {
            let _ = std::fs::remove_file(Self::path());
            return Ok(());
        }
        let text = serde_json::to_string_pretty(self).map_err(|e| e.to_string())?;
        std::fs::write(Self::path(), text).map_err(|e| e.to_string())
    }
}

/// The service's start type and whether it runs, now.
#[cfg(windows)]
fn service_now() -> Option<ServiceBefore> {
    let query = String::from_utf8_lossy(&hidden("sc.exe").args(["query", "ssh-agent"]).output().ok()?.stdout).into_owned();
    if !query.contains("SERVICE_NAME") {
        return None;
    }
    let config = String::from_utf8_lossy(&hidden("sc.exe").args(["qc", "ssh-agent"]).output().ok()?.stdout).into_owned();
    let line = config.lines().find(|l| l.contains("START_TYPE"))?.to_string();
    let start = if line.contains("DELAYED") {
        "delayed-auto"
    } else if line.contains("AUTO_START") {
        "auto"
    } else if line.contains("DEMAND_START") {
        "demand"
    } else {
        "disabled"
    };
    Some(ServiceBefore { start: start.into(), running: query.contains("RUNNING") || query.contains("START_PENDING") })
}

/// Runs commands as an administrator: Windows shows its approval prompt. Fails when it's declined.
#[cfg(windows)]
fn elevated(commands: &str, declined: &str) -> Res<()> {
    // Start-Process -Verb RunAs shows the UAC prompt; -Wait holds until it's done.
    let outer = format!("Start-Process powershell -Verb RunAs -Wait -WindowStyle Hidden -ArgumentList '-NoProfile','-Command','{commands}'");
    let out = hidden("powershell").args(["-NoProfile", "-Command", &outer]).output().map_err(|e| e.to_string())?;
    if out.status.success() { Ok(()) } else { Err(declined.into()) }
}

/// Puts Windows' agent service back as it was before Keylo turned it off (Windows asks for an
/// administrator), and turns Keylo's agent off: both can't hold the pipe ssh uses.
#[tauri::command]
pub async fn ssh_agent_restore_service(window: WebviewWindow) -> Res<SshAgentStatus> {
    #[cfg(windows)]
    {
        confirm(&window, "Keylo: turn off its SSH agent and put back Windows' own").await?;
        tauri::async_runtime::spawn_blocking(|| -> Res<SshAgentStatus> {
            let mut before = Before::load();
            let was = before.service.clone().ok_or("Keylo didn't change Windows' SSH agent, so there's nothing to put back.")?;
            let mut config = KeyloConfig::load().map_err(err)?;
            if config.ssh_agent.enabled {
                config.ssh_agent.enabled = false;
                config.save().map_err(err)?;
                on_lock();
            }
            apply();
            let start = if matches!(was.start.as_str(), "auto" | "delayed-auto" | "demand" | "disabled") { was.start.as_str() } else { "demand" };
            let mut commands = format!("sc.exe config ssh-agent start= {start}");
            if was.running {
                commands.push_str("; sc.exe start ssh-agent");
            }
            elevated(&commands, "Windows didn't change the OpenSSH Authentication Agent (the approval was declined?).")?;
            before.service = None;
            before.save()?;
            Ok(status())
        })
        .await
        .map_err(|e| e.to_string())?
    }
    #[cfg(not(windows))]
    {
        let _ = window;
        Err("This is for Windows.".into())
    }
}

/// Puts Git's core.sshCommand back as it was before Keylo set it (removes it if it wasn't set).
#[tauri::command]
pub async fn ssh_agent_restore_git() -> Res<SshAgentStatus> {
    #[cfg(windows)]
    {
        tauri::async_runtime::spawn_blocking(|| -> Res<SshAgentStatus> {
            let mut before = Before::load();
            let was = before.git_ssh.clone().ok_or("Keylo didn't change Git's settings, so there's nothing to put back.")?;
            let out = if was.is_empty() {
                hidden("git").args(["config", "--global", "--unset", "core.sshCommand"]).output()
            } else {
                hidden("git").args(["config", "--global", "core.sshCommand", &was]).output()
            }
            .map_err(|_| "Keylo couldn't run git.".to_string())?;
            // Exit 5 from --unset: it was already gone.
            let gone_already = was.is_empty() && out.status.code() == Some(5);
            if !out.status.success() && !gone_already {
                return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
            }
            before.git_ssh = None;
            before.save()?;
            Ok(status())
        })
        .await
        .map_err(|e| e.to_string())?
    }
    #[cfg(not(windows))]
    Err("This is for Windows.".into())
}

/// Stops Windows' OpenSSH Authentication Agent and sets it to Disabled (Windows asks for an
/// administrator's approval), then starts Keylo's agent.
#[tauri::command]
pub async fn ssh_agent_fix_service() -> Res<SshAgentStatus> {
    #[cfg(windows)]
    {
        tauri::async_runtime::spawn_blocking(|| -> Res<SshAgentStatus> {
            // Remember how it was first, so Restore can put it back.
            let mut before = Before::load();
            if before.service.is_none() {
                before.service = service_now();
                before.save()?;
            }
            elevated(
                "sc.exe stop ssh-agent; sc.exe config ssh-agent start= disabled",
                "Windows didn't stop the OpenSSH Authentication Agent (the approval was declined?).",
            )?;
            if service_now().is_some_and(|s| s.running || s.start != "disabled") {
                return Err("Windows' OpenSSH Authentication Agent is still set to run.".into());
            }
            apply();
            Ok(status())
        })
        .await
        .map_err(|e| e.to_string())?
    }
    #[cfg(not(windows))]
    Err("This is for Windows.".into())
}

/// Git for Windows' `core.sshCommand`, or "" when it uses its own ssh (which doesn't use the
/// Windows agent). None elsewhere, or without git.
fn git_ssh() -> Option<String> {
    #[cfg(windows)]
    {
        let out = hidden("git").args(["config", "--global", "--get", "core.sshCommand"]).output().ok()?;
        Some(String::from_utf8_lossy(&out.stdout).trim().to_string())
    }
    #[cfg(not(windows))]
    None
}

/// Windows' own ssh, which uses the agent's pipe.
#[cfg(windows)]
const WINDOWS_SSH: &str = "C:/Windows/System32/OpenSSH/ssh.exe";

/// Points Git at Windows' own ssh, so `git` uses Keylo's agent.
#[tauri::command]
pub async fn ssh_agent_setup_git() -> Res<SshAgentStatus> {
    #[cfg(windows)]
    {
        tauri::async_runtime::spawn_blocking(|| -> Res<SshAgentStatus> {
            // Remember how it was first, so Restore can put it back.
            let mut before = Before::load();
            if before.git_ssh.is_none() {
                before.git_ssh = Some(git_ssh().unwrap_or_default());
                before.save()?;
            }
            let out = hidden("git").args(["config", "--global", "core.sshCommand", WINDOWS_SSH]).output().map_err(|_| "Keylo couldn't run git. Is Git for Windows installed?".to_string())?;
            if !out.status.success() {
                return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
            }
            Ok(status())
        })
        .await
        .map_err(|e| e.to_string())?
    }
    #[cfg(not(windows))]
    Err("This is for Windows.".into())
}

#[cfg(windows)]
const WSL_MARK: &str = "# Added by Keylo: ssh in WSL uses Keylo's SSH agent on Windows.";

#[cfg(windows)]
fn wsl(args: &[&str], input: Option<&str>) -> Option<String> {
    use std::io::Write;
    let mut c = hidden("wsl.exe");
    c.args(args).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::null());
    if input.is_some() {
        c.stdin(std::process::Stdio::piped());
    }
    let mut child = c.spawn().ok()?;
    if let Some(text) = input {
        child.stdin.take()?.write_all(text.as_bytes()).ok()?;
    }
    let out = child.wait_with_output().ok()?;
    // wsl.exe's own messages (the list of distributions) are UTF-16.
    let bytes = out.stdout;
    let text = if bytes.len() > 1 && bytes[1] == 0 {
        String::from_utf16_lossy(&bytes.chunks(2).map(|c| u16::from_le_bytes([c[0], *c.get(1).unwrap_or(&0)])).collect::<Vec<_>>())
    } else {
        String::from_utf8_lossy(&bytes).into_owned()
    };
    out.status.success().then_some(text)
}

fn wsl_distros() -> Vec<WslDistro> {
    #[cfg(windows)]
    {
        let Some(list) = wsl(&["-l", "-q"], None) else { return vec![] };
        list.lines()
            .map(|l| l.trim().trim_matches('\0').to_string())
            // The VMs container engines run (Docker, Podman, Rancher) aren't for your shell.
            .filter(|n| !n.is_empty() && !["docker-desktop", "podman-machine", "rancher-desktop"].iter().any(|p| n.starts_with(p)))
            .map(|name| {
                // The profiles are read here and searched in Rust: no text of Keylo's goes through
                // the shell's quoting.
                let check = "cat ~/.bashrc ~/.zshrc 2>/dev/null; echo; command -v socat >/dev/null 2>&1 && echo __keylo_has_socat__; true";
                let out = wsl(&["-d", &name, "-e", "sh", "-c", check], None).unwrap_or_default();
                WslDistro { set_up: out.contains(WSL_MARK), has_socat: out.lines().any(|l| l == "__keylo_has_socat__"), name }
            })
            .collect()
    }
    #[cfg(not(windows))]
    vec![]
}

/// Adds the relay to a WSL distribution's shell profiles (~/.bashrc, and ~/.zshrc when there is
/// one): `socat` listens on a socket in WSL and hands each connection to `keylo.exe ssh-agent
/// relay`, which passes it to the agent's pipe on Windows.
#[tauri::command]
pub async fn ssh_agent_setup_wsl(distro: String) -> Res<SshAgentStatus> {
    #[cfg(windows)]
    {
        tauri::async_runtime::spawn_blocking(move || -> Res<SshAgentStatus> {
            let keylo = crate::commands::keylo_path();
            let unix = wsl(&["-d", &distro, "-e", "wslpath", "-u", &keylo], None).map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).ok_or("Keylo couldn't reach that WSL distribution.")?;
            let block = wsl_block(&unix);
            // ~/.bashrc always (made if there's none); ~/.zshrc when you have one. Each is read, checked
            // here, and appended to through stdin, so nothing of Keylo's is quoted for the shell.
            for (file, always) in [("~/.bashrc", true), ("~/.zshrc", false)] {
                let exists = wsl(&["-d", &distro, "-e", "sh", "-c", &format!("[ -f {file} ] && echo yes; true")], None).is_some_and(|o| o.trim() == "yes");
                if !exists && !always {
                    continue;
                }
                let text = wsl(&["-d", &distro, "-e", "sh", "-c", &format!("cat {file} 2>/dev/null; true")], None).unwrap_or_default();
                if text.contains(WSL_MARK) {
                    continue;
                }
                wsl(&["-d", &distro, "-e", "sh", "-c", &format!("cat >> {file}")], Some(&block)).ok_or("Keylo couldn't change that distribution's shell profile.")?;
            }
            Ok(status_with_wsl())
        })
        .await
        .map_err(|e| e.to_string())?
    }
    #[cfg(not(windows))]
    {
        let _ = distro;
        Err("This is for Windows.".into())
    }
}

/// Opens a new terminal in a WSL distribution, in your home folder: Windows Terminal when it's
/// installed, else a console window. Only for a distribution WSL lists.
#[tauri::command]
pub async fn ssh_agent_open_wsl(distro: String) -> Res<()> {
    #[cfg(windows)]
    {
        tauri::async_runtime::spawn_blocking(move || -> Res<()> {
            if !wsl_distros().iter().any(|d| d.name == distro) {
                return Err(format!("There's no WSL distribution called {distro}."));
            }
            let wt = std::process::Command::new("wt.exe").args(["-w", "new", "wsl.exe", "-d", &distro, "--cd", "~"]).spawn();
            if wt.is_err() {
                use std::os::windows::process::CommandExt;
                // CREATE_NEW_CONSOLE: a window of its own.
                std::process::Command::new("wsl.exe").args(["-d", &distro, "--cd", "~"]).creation_flags(0x10).spawn().map_err(|e| format!("Keylo couldn't open a terminal ({e})."))?;
            }
            Ok(())
        })
        .await
        .map_err(|e| e.to_string())?
    }
    #[cfg(not(windows))]
    {
        let _ = distro;
        Err("This is for Windows.".into())
    }
}

/// Installs socat in a WSL distribution, as root through wsl.exe (no password asked), with the
/// distribution's own package manager.
#[tauri::command]
pub async fn ssh_agent_wsl_install_socat(distro: String) -> Res<SshAgentStatus> {
    #[cfg(windows)]
    {
        tauri::async_runtime::spawn_blocking(move || -> Res<SshAgentStatus> {
            let install = "if command -v apt-get >/dev/null 2>&1; then apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq socat; \
                elif command -v dnf >/dev/null 2>&1; then dnf install -y -q socat; \
                elif command -v zypper >/dev/null 2>&1; then zypper -n -q install socat; \
                elif command -v pacman >/dev/null 2>&1; then pacman -S --noconfirm --needed socat; \
                elif command -v apk >/dev/null 2>&1; then apk add -q socat; \
                else exit 3; fi";
            wsl(&["-d", &distro, "-u", "root", "-e", "sh", "-c", install], None)
                .ok_or_else(|| format!("Keylo couldn't install socat in {distro}. Install it there yourself, for example: sudo apt install socat"))?;
            Ok(status_with_wsl())
        })
        .await
        .map_err(|e| e.to_string())?
    }
    #[cfg(not(windows))]
    {
        let _ = distro;
        Err("This is for Windows.".into())
    }
}

/// Takes Keylo's lines back out of a WSL distribution's shell profiles (only those: the rest of each
/// file stays as it is), and stops the relay that's running.
#[tauri::command]
pub async fn ssh_agent_restore_wsl(distro: String) -> Res<SshAgentStatus> {
    #[cfg(windows)]
    {
        tauri::async_runtime::spawn_blocking(move || -> Res<SshAgentStatus> {
            for file in ["~/.bashrc", "~/.zshrc"] {
                let Some(text) = wsl(&["-d", &distro, "-e", "sh", "-c", &format!("cat {file} 2>/dev/null")], None) else { continue };
                let kept = strip_wsl_block(&text);
                if kept != text {
                    // `cat >` rewrites the file in place: its owner and permissions stay.
                    wsl(&["-d", &distro, "-e", "sh", "-c", &format!("cat > {file}")], Some(&kept)).ok_or("Keylo couldn't change that distribution's shell profile.")?;
                }
            }
            // The relay that's running, and its socket: new terminals don't use them anymore.
            let _ = wsl(&["-d", &distro, "-e", "sh", "-c", "pkill -f \"$HOME/.keylo/relay\" 2>/dev/null; pkill -f 'ssh-agent relay' 2>/dev/null; rm -f \"$HOME/.keylo/ssh-agent.sock\" \"$HOME/.keylo/relay\"; true"], None);
            Ok(status_with_wsl())
        })
        .await
        .map_err(|e| e.to_string())?
    }
    #[cfg(not(windows))]
    {
        let _ = distro;
        Err("This is for Windows.".into())
    }
}

/// `text` (a shell profile) without the lines [`wsl_block`] added: from Keylo's mark to the block's
/// closing `fi`, and the blank line before the mark.
#[cfg_attr(not(windows), allow(dead_code))]
fn strip_wsl_block(text: &str) -> String {
    let lines: Vec<&str> = text.split('\n').collect();
    let mut out: Vec<&str> = Vec::with_capacity(lines.len());
    let mut i = 0;
    while i < lines.len() {
        if lines[i].starts_with("# Added by Keylo") {
            if out.last() == Some(&"") {
                out.pop();
            }
            while i < lines.len() && lines[i] != "fi" {
                i += 1;
            }
            i += 1;
            continue;
        }
        out.push(lines[i]);
        i += 1;
    }
    out.join("\n")
}

/// The lines a WSL shell profile gets: start the relay once, and point ssh at it.
#[cfg_attr(not(windows), allow(dead_code))]
fn wsl_block(keylo_in_wsl: &str) -> String {
    #[cfg(windows)]
    let mark = WSL_MARK;
    #[cfg(not(windows))]
    let mark = "# Added by Keylo";
    // keylo.exe's path usually has a space ("/mnt/c/Users/Jane Doe/…"): socat runs a small script
    // instead, which runs keylo.exe. The path is single-quoted for sh (a ' in it becomes '\'').
    // The script also tells the agent where this distribution's known_hosts is, as Windows reaches
    // it, so allowed hosts are checked against the servers WSL's ssh knows.
    let quoted = keylo_in_wsl.replace('\'', r"'\''");
    format!(
        "\n{mark}\n\
export SSH_AUTH_SOCK=\"$HOME/.keylo/ssh-agent.sock\"\n\
if command -v socat >/dev/null 2>&1 && ! socat -u OPEN:/dev/null UNIX-CONNECT:\"$SSH_AUTH_SOCK\" 2>/dev/null; then\n\
  rm -f \"$SSH_AUTH_SOCK\"; mkdir -p \"$HOME/.keylo\"; chmod 700 \"$HOME/.keylo\"\n\
  printf '#!/bin/sh\\nk=$(wslpath -w \"$HOME/.ssh/known_hosts\" 2>/dev/null)\\nexec %s ssh-agent relay ${{k:+--known-hosts \"$k\"}}\\n' \"'{quoted}'\" > \"$HOME/.keylo/relay\"; chmod 700 \"$HOME/.keylo/relay\"\n\
  (setsid socat UNIX-LISTEN:\"$SSH_AUTH_SOCK\",fork,umask=077 EXEC:\"$HOME/.keylo/relay\",nofork >/dev/null 2>&1 &)\n\
fi\n"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Windows' OpenSSH against the real listener and protocol, with a key made for the test:
    /// `ssh-add -L` lists it and `ssh-keygen -Y sign` signs with it through the agent, and the
    /// signature checks out. Ignored by default (it runs ssh-keygen): `cargo test -- --ignored
    /// windows_openssh`.
    #[cfg(windows)]
    #[test]
    #[ignore]
    fn windows_openssh_lists_and_signs_through_the_agent() {
        for kind in ["ed25519", "ecdsa", "rsa"] {
            openssh_round_trip(kind);
        }
    }

    #[cfg(windows)]
    fn openssh_round_trip(kind: &str) {
        use keylo_core::ssh_agent::keys::AgentKey;
        use std::process::Command;
        const OPENSSH: &str = r"C:\Windows\System32\OpenSSH";
        let dir = std::env::temp_dir().join(format!("keylo-agent-interop-{kind}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let key_path = dir.join("id_test");
        let made = Command::new(format!(r"{OPENSSH}\ssh-keygen.exe"))
            .args(["-q", "-t", kind, "-N", "", "-C", "keylo-test", "-f"])
            .arg(&key_path)
            .status()
            .unwrap();
        assert!(made.success());
        let key = AgentKey::parse(&std::fs::read_to_string(&key_path).unwrap(), None).unwrap();
        // The private key file goes: from here on only the agent can sign.
        std::fs::remove_file(&key_path).unwrap();

        struct One(AgentKey);
        impl Backend for One {
            fn identities(&self, _session: &Session) -> Vec<Identity> {
                vec![Identity { name: "test/key".into(), offer: Offer::Always, hosts: vec![], blob: self.0.public_blob().to_vec(), comment: "test/key".into() }]
            }
            fn sign(&self, r: &SignRequest) -> Result<Vec<u8>, String> {
                assert_eq!(r.key, self.0.public_blob());
                self.0.sign(r.data, r.flags).map_err(|e| e.0)
            }
        }
        let backend = Arc::new(One(key));
        let pipe = format!(r"\\.\pipe\keylo-ssh-agent-interop-{kind}-{}", std::process::id());
        let b = backend.clone();
        let handler: Handler = Arc::new(move |stream, _pid| {
            let _ = agent::serve(stream, &*b);
        });
        let listener = keylo_platform::ssh_agent::listen_pipe(&pipe, handler).unwrap();

        let listed = Command::new(format!(r"{OPENSSH}\ssh-add.exe")).arg("-L").env("SSH_AUTH_SOCK", &pipe).output().unwrap();
        let listed = String::from_utf8_lossy(&listed.stdout).into_owned();
        assert!(listed.starts_with(key_prefix(kind)) && listed.trim_end().ends_with("test/key"), "{kind}: {listed}");

        // ssh-add refuses to change the keys: they live in Keylo.
        let removed = Command::new(format!(r"{OPENSSH}\ssh-add.exe")).arg("-D").env("SSH_AUTH_SOCK", &pipe).output().unwrap();
        assert!(!removed.status.success());

        let public = dir.join("id_test.pub");
        let data = dir.join("message.txt");
        std::fs::write(&data, b"signed by Keylo's agent").unwrap();
        let signed = Command::new(format!(r"{OPENSSH}\ssh-keygen.exe"))
            .args(["-Y", "sign", "-n", "file", "-f"])
            .arg(&public)
            .arg(&data)
            .env("SSH_AUTH_SOCK", &pipe)
            .output()
            .unwrap();
        assert!(signed.status.success(), "{kind}: {}", String::from_utf8_lossy(&signed.stderr));
        let checked = Command::new(format!(r"{OPENSSH}\ssh-keygen.exe"))
            .args(["-Y", "check-novalidate", "-n", "file", "-f"])
            .arg(&public)
            .arg("-s")
            .arg(dir.join("message.txt.sig"))
            .stdin(std::fs::File::open(&data).unwrap())
            .output()
            .unwrap();
        assert!(checked.status.success(), "{kind}: {}", String::from_utf8_lossy(&checked.stderr));
        listener.stop();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    fn key_prefix(kind: &str) -> &'static str {
        match kind {
            "ed25519" => "ssh-ed25519 ",
            "ecdsa" => "ecdsa-sha2-nistp256 ",
            _ => "ssh-rsa ",
        }
    }

    #[test]
    fn an_old_keylo_block_is_replaced_and_the_rest_kept() {
        let old = format!("{MARK}\nHost *\n  IdentityAgent \"/old/path\"\n\nHost github.com\n  User git\n");
        assert_eq!(strip_block(&old), "Host github.com\n  User git\n");
        assert_eq!(strip_block("Host a\n  User b\n"), "Host a\n  User b\n");
    }

    /// Real ssh against a real server, with a throwaway key the server doesn't know: ssh binds the
    /// connection to the server (verified) before it lists keys, and the host key is the one
    /// known_hosts has for that server, found through your ssh config's alias. Ignored by default (it
    /// connects to a server): `KEYLO_TEST_SSH_HOST=mac cargo test -- --ignored ssh_binds_before`.
    #[cfg(windows)]
    #[test]
    #[ignore]
    fn ssh_binds_before_listing_keys() {
        use agent::keys::AgentKey;
        let host = std::env::var("KEYLO_TEST_SSH_HOST").unwrap_or_else(|_| "mac".into());
        let dir = std::env::temp_dir().join(format!("keylo-agent-bind-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let key_path = dir.join("id_test");
        let made = std::process::Command::new(r"C:\Windows\System32\OpenSSH\ssh-keygen.exe").args(["-q", "-t", "ed25519", "-N", "", "-f"]).arg(&key_path).status().unwrap();
        assert!(made.success());
        let pem = std::fs::read_to_string(&key_path).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        struct Recorder(AgentKey, Mutex<Vec<Session>>);
        impl Backend for Recorder {
            fn identities(&self, session: &Session) -> Vec<Identity> {
                self.1.lock().unwrap().push(session.clone());
                vec![Identity { name: "test/key".into(), offer: Offer::Always, hosts: vec![], blob: self.0.public_blob().to_vec(), comment: "test".into() }]
            }
            fn sign(&self, _r: &SignRequest) -> Result<Vec<u8>, String> {
                Err("not in this test".into())
            }
        }
        let backend = Arc::new(Recorder(AgentKey::parse(&pem, None).unwrap(), Mutex::new(vec![])));
        let pipe = format!(r"\\.\pipe\keylo-ssh-agent-bind-{}", std::process::id());
        let b = backend.clone();
        let handler: Handler = Arc::new(move |stream, _pid| {
            let _ = agent::serve(stream, &*b);
        });
        let _listener = keylo_platform::ssh_agent::listen_pipe(&pipe, handler).unwrap();
        let out = std::process::Command::new(r"C:\Windows\System32\OpenSSH\ssh.exe")
            // ssh reads backslashes in -o values as escapes: the pipe goes in SSH_AUTH_SOCK instead.
            .env("SSH_AUTH_SOCK", &pipe)
            .args(["-o", "IdentityAgent=SSH_AUTH_SOCK", "-o", "IdentitiesOnly=no", "-o", "IdentityFile=none", "-o", "BatchMode=yes", "-o", "PreferredAuthentications=publickey", "-o", "ConnectTimeout=10", &host, "true"])
            .output()
            .unwrap();
        let sessions = backend.1.lock().unwrap().clone();
        assert!(!sessions.is_empty(), "ssh didn't ask the agent: {}", String::from_utf8_lossy(&out.stderr));
        let bind = sessions[0].binds.first().expect("ssh listed keys before binding");
        assert!(!bind.forwarded);
        let known = AppBackend { label: String::new(), program: String::new(), wsl_known_hosts: Mutex::new(None) }.known_hosts();
        let rule = agent::AllowedHost::parse(&host).unwrap();
        assert!(rule.allows(&bind.host_key, &known, &agent::hosts::resolve), "the bound host key isn't known_hosts' key for {host}");
        let other = agent::AllowedHost::parse("github.com").unwrap();
        assert!(!other.allows(&bind.host_key, &known, &agent::hosts::resolve));
    }

    #[test]
    fn the_relay_may_name_only_a_wsl_known_hosts() {
        assert!(is_wsl_known_hosts(r"\\wsl.localhost\Ubuntu\home\me\.ssh\known_hosts"));
        assert!(is_wsl_known_hosts(r"\\wsl$\Ubuntu-24.04\home\me\.ssh\known_hosts"));
        assert!(!is_wsl_known_hosts(r"C:\Users\me\fake\.ssh\known_hosts"));
        assert!(!is_wsl_known_hosts(r"\\evil.example\share\.ssh\known_hosts"));
        assert!(!is_wsl_known_hosts(r"\\wsl.localhost\Ubuntu\tmp\..\x\.ssh\known_hosts"));
        assert!(!is_wsl_known_hosts(r"\\wsl.localhost\Ubuntu\home\me\.ssh\authorized_keys"));
    }

    #[test]
    fn a_no_holds_for_the_rest_of_the_burst() {
        let mut d = Declined::default();
        let t = Instant::now();
        assert!(!d.declined("ssh.exe", "ssh/mac", t));
        d.note("ssh.exe", "ssh/mac", t);
        assert!(d.declined("ssh.exe", "ssh/mac", t + Duration::from_secs(5)));
        assert!(!d.declined("ssh.exe", "ssh/other", t + Duration::from_secs(5)), "another key still asks");
        assert!(!d.declined("ssh.exe", "ssh/mac", t + DECLINE_HOLDS + Duration::from_secs(1)), "later, it asks again");
    }

    #[test]
    fn a_build_bumps_recent_uses_once_a_minute() {
        let mut gate = RecentGate::default();
        let t = Instant::now();
        assert!(gate.admit("Fluxon", "ssh/mac", t));
        assert!(!gate.admit("Fluxon", "ssh/mac", t + Duration::from_secs(10)));
        assert!(gate.admit("PowerShell", "ssh/mac", t + Duration::from_secs(10)), "another program counts at once");
        assert!(gate.admit("Fluxon", "ssh/mac", t + RECENT_EVERY + Duration::from_secs(1)));
    }

    #[test]
    fn restore_takes_out_only_keylos_wsl_lines() {
        let before = "alias ll='ls -l'\nexport EDITOR=vim\n";
        let after = format!("{before}{}", wsl_block("/mnt/c/Keylo/keylo.exe"));
        assert_ne!(after, before);
        assert_eq!(strip_wsl_block(&after), before);
        // Lines added after Keylo's stay.
        let later = format!("{after}export PATH=$PATH:~/bin\n");
        assert_eq!(strip_wsl_block(&later), format!("{before}export PATH=$PATH:~/bin\n"));
        assert_eq!(strip_wsl_block(before), before);
    }

    /// The profile lines in real bash (WSL): they parse, and the relay script they write runs
    /// keylo.exe by its full path, spaces and all. Ignored by default (it needs WSL): `cargo test --
    /// --ignored wsl_block_runs`.
    #[cfg(windows)]
    #[test]
    #[ignore]
    fn wsl_block_runs_in_bash() {
        let block = wsl_block("/mnt/c/Users/Jane O'Neil/Keylo/keylo.exe");
        assert!(wsl(&["-e", "bash", "-n"], Some(&block)).is_some(), "the lines don't parse");
        // Just the line that writes the relay script, with a throwaway HOME.
        let line = block.lines().find(|l| l.trim_start().starts_with("printf")).unwrap().trim();
        let script = format!("export HOME=$(mktemp -d); mkdir -p \"$HOME/.keylo\"; {line}; cat \"$HOME/.keylo/relay\"; rm -rf \"$HOME\"");
        let out = wsl(&["-e", "bash", "-c", &script], None).unwrap();
        assert_eq!(
            out,
            "#!/bin/sh\nk=$(wslpath -w \"$HOME/.ssh/known_hosts\" 2>/dev/null)\nexec '/mnt/c/Users/Jane O'\\''Neil/Keylo/keylo.exe' ssh-agent relay ${k:+--known-hosts \"$k\"}\n"
        );
        // And in WSL, the script's line gives keylo.exe a Windows path to known_hosts.
        let path = wsl(&["-e", "sh", "-c", "k=$(wslpath -w \"$HOME/.ssh/known_hosts\" 2>/dev/null); printf %s \"$k\""], None).unwrap();
        assert!(is_wsl_known_hosts(&path), "{path}");
    }

    #[test]
    fn the_wsl_block_points_ssh_at_the_relay() {
        let b = wsl_block("/mnt/c/Program Files/Keylo/keylo.exe");
        assert!(b.contains("export SSH_AUTH_SOCK=\"$HOME/.keylo/ssh-agent.sock\""));
        assert!(b.contains("exec %s ssh-agent relay ${k:+--known-hosts \"$k\"}\\n' \"'/mnt/c/Program Files/Keylo/keylo.exe'\""), "{b}");
        assert!(b.contains("EXEC:\"$HOME/.keylo/relay\""));
        assert!(b.contains("umask=077"));
    }
}

// ---- New SSH keys

/// A key [`ssh_agent_new_key`] made.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NewSshKey {
    /// Its public key line, to add on the server, GitHub or GitLab.
    public_key: String,
    status: SshAgentStatus,
}

/// What to make: see [`ssh_agent_new_key`].
#[derive(serde::Deserialize)]
pub struct NewKeyInput {
    name: String,
    /// "ed25519", or "rsa" (4096 bits).
    kind: String,
    host: Option<String>,
    username: Option<String>,
    /// Whether the agent offers it (a key with a host is offered either way, as any key with a host).
    offer: bool,
}

/// Makes a new SSH key in the vault.
#[tauri::command]
pub async fn ssh_agent_new_key(app: AppHandle, window: WebviewWindow, state: tauri::State<'_, AppState>, input: NewKeyInput) -> Res<NewSshKey> {
    let NewKeyInput { name, kind, host, username, offer } = input;
    let name = name.trim().trim_matches('/').to_string();
    if name.is_empty() {
        return Err("Give the key a name.".into());
    }
    let kind = match kind.as_str() {
        "rsa" => agent::keys::NewKind::Rsa4096,
        _ => agent::keys::NewKind::Ed25519,
    };
    crate::commands::ensure(&window, &state, "Unlock Keylo", false).await?;
    let has_host = host.as_deref().is_some_and(|h| !h.trim().is_empty());
    let n = name.clone();
    let public_key = tauri::async_runtime::spawn_blocking(move || agent::new_key(&SecretStore::default(), &n, kind, host.as_deref(), username.as_deref()))
        .await
        .map_err(|e| e.to_string())?
        .map_err(err)?;
    if offer && !has_host {
        let mut config = KeyloConfig::load().map_err(err)?;
        config.ssh_agent.offer.insert(name.clone(), Offer::Always);
        config.save().map_err(err)?;
    } else if !offer {
        let mut config = KeyloConfig::load().map_err(err)?;
        config.ssh_agent.offer.insert(name.clone(), Offer::Never);
        config.save().map_err(err)?;
    }
    use tauri::Emitter;
    let _ = app.emit("keylo://data-changed", ());
    let status = tauri::async_runtime::spawn_blocking(status).await.map_err(|e| e.to_string())?;
    Ok(NewSshKey { public_key, status })
}

/// Opens where you add an SSH key on GitHub or GitLab (fixed addresses: `site` only picks one).
#[tauri::command]
pub async fn ssh_agent_open_key_page(site: String) -> Res<()> {
    let url = match site.as_str() {
        "github" => "https://github.com/settings/ssh/new",
        "gitlab" => "https://gitlab.com/-/user_settings/ssh_keys",
        _ => return Err("Unknown site.".into()),
    };
    crate::updates::open_with_shell(url)
}

// ---- Git commit signing

/// The settings that make Git sign commits with an SSH key.
const GIT_SIGNING: [&str; 4] = ["gpg.format", "user.signingkey", "commit.gpgsign", "gpg.ssh.program"];

/// Whether Git signs commits with an SSH key, and with which.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GitSigning {
    /// Git signs commits with this key.
    on: bool,
    /// Git signs with another SSH key (its public key line).
    #[serde(skip_serializing_if = "Option::is_none")]
    other_key: Option<String>,
    /// Keylo changed the settings and can put them back.
    can_restore: bool,
    /// Git isn't installed (or Keylo can't run it).
    no_git: bool,
}

fn git_get(setting: &str) -> Option<String> {
    let out = hidden("git").args(["config", "--global", "--get", setting]).output().ok()?;
    Some(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn git_set(setting: &str, value: &str) -> Res<()> {
    let out = if value.is_empty() {
        hidden("git").args(["config", "--global", "--unset", setting]).output()
    } else {
        hidden("git").args(["config", "--global", setting, value]).output()
    }
    .map_err(|_| "Keylo couldn't run git. Is Git installed?".to_string())?;
    // Exit 5 from --unset: it wasn't set.
    if out.status.success() || (value.is_empty() && out.status.code() == Some(5)) {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

/// A public key line without its comment: what two lines for one key share.
fn key_only(line: &str) -> String {
    line.trim().trim_start_matches("key::").split_whitespace().take(2).collect::<Vec<_>>().join(" ")
}

/// The ssh-keygen Git should sign with. Windows: Windows' own, which uses the agent's pipe (Git's
/// bundled one can't reach it). Elsewhere: a two-line script that points ssh-keygen at Keylo's
/// socket, as ssh-keygen doesn't read ~/.ssh/config.
fn signing_program() -> Res<String> {
    if cfg!(windows) {
        return Ok("C:/Windows/System32/OpenSSH/ssh-keygen.exe".into());
    }
    let Address::Socket(socket) = agent::address() else { return Err("Keylo's agent has no socket here.".into()) };
    let path = paths::data_dir().join("ssh-keygen");
    let quoted = socket.display().to_string().replace('\'', r"'\''");
    std::fs::write(&path, format!("#!/bin/sh\n# Added by Keylo: Git signs commits through Keylo's SSH agent.\nSSH_AUTH_SOCK='{quoted}' exec ssh-keygen \"$@\"\n")).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).map_err(|e| e.to_string())?;
    }
    Ok(path.display().to_string())
}

fn git_signing(name: &str) -> GitSigning {
    let Some(format) = git_get("gpg.format") else {
        return GitSigning { on: false, other_key: None, can_restore: false, no_git: true };
    };
    let public = SecretStore::default().find(name).ok().flatten().and_then(|i| i.fields.get("public_key").cloned()).unwrap_or_default();
    let signing = git_get("user.signingkey").unwrap_or_default();
    let ssh_key = format == "ssh" && signing.starts_with("key::");
    let on = ssh_key && !public.is_empty() && key_only(&signing) == key_only(&public);
    GitSigning {
        on: on && git_get("commit.gpgsign").as_deref() == Some("true"),
        other_key: (ssh_key && !on).then(|| signing.trim_start_matches("key::").to_string()),
        can_restore: Before::load().git_signing.is_some(),
        no_git: false,
    }
}

/// Whether Git signs commits with this SSH key.
#[tauri::command]
pub async fn ssh_agent_git_signing(name: String) -> Res<GitSigning> {
    tauri::async_runtime::spawn_blocking(move || git_signing(&name)).await.map_err(|e| e.to_string())
}

/// Sets Git (for you, all repositories) to sign commits with this SSH key, through Keylo's agent.
#[tauri::command]
pub async fn ssh_agent_setup_git_signing(window: WebviewWindow, name: String) -> Res<GitSigning> {
    confirm(&window, &format!("Keylo: sign your Git commits with \"{name}\"")).await?;
    tauri::async_runtime::spawn_blocking(move || -> Res<GitSigning> {
        let info = SecretStore::default().find(&name).map_err(err)?.ok_or("That key is gone.")?;
        let public = info.fields.get("public_key").filter(|p| !p.trim().is_empty()).ok_or("This key has no public key yet. Fill it in on Settings → SSH agent first.")?;
        let program = signing_program()?;
        let mut before = Before::load();
        if before.git_signing.is_none() {
            before.git_signing = Some(GIT_SIGNING.iter().map(|s| (s.to_string(), git_get(s).unwrap_or_default())).collect());
            before.save()?;
        }
        git_set("gpg.format", "ssh")?;
        git_set("user.signingkey", &format!("key::{}", key_only(public)))?;
        git_set("commit.gpgsign", "true")?;
        git_set("gpg.ssh.program", &program)?;
        Ok(git_signing(&name))
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Puts Git's signing settings back as they were before Keylo set them.
#[tauri::command]
pub async fn ssh_agent_restore_git_signing(name: String) -> Res<GitSigning> {
    tauri::async_runtime::spawn_blocking(move || -> Res<GitSigning> {
        let mut before = Before::load();
        let was = before.git_signing.clone().ok_or("Keylo didn't change Git's signing settings, so there's nothing to put back.")?;
        for (setting, value) in &was {
            git_set(setting, value)?;
        }
        before.git_signing = None;
        before.save()?;
        if !cfg!(windows) {
            let _ = std::fs::remove_file(paths::data_dir().join("ssh-keygen"));
        }
        Ok(git_signing(&name))
    })
    .await
    .map_err(|e| e.to_string())?
}
