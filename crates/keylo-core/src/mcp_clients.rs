//! Connects Keylo's MCP server to the AI apps that run local (stdio) MCP servers, by writing a
//! `keylo` server with an access key of its own into each app's **user-level** config file. Like the
//! Claude Code registration, the server runs **sealed** (`KEYLO_NO_AMBIENT=1`): the app is a
//! use-only, scoped principal that can never reveal or change a secret and can't ride your unlock.
//!
//! Every other setting in a file is kept as it is; only Keylo's own entry is written or removed. A
//! file Keylo can't parse faithfully (broken, or JSON with comments) is refused, never overwritten.
//!
//! Locations and entry shapes follow each app's documentation (checked 2026-12):
//! - Claude Desktop: `claude_desktop_config.json`, `mcpServers` (Store installs read a redirected copy).
//! - ChatGPT desktop, Codex CLI and the Codex IDE extension share `$CODEX_HOME/config.toml`
//!   (default `~/.codex`): a `[mcp_servers.keylo]` table.
//! - Gemini CLI `~/.gemini/settings.json`; Google Antigravity `~/.gemini/config/mcp_config.json`;
//!   Cursor `~/.cursor/mcp.json`; Windsurf / Devin `mcp_config.json`; Kiro
//!   `~/.kiro/settings/mcp.json`; Junie `~/.junie/mcp/mcp.json`; LM Studio `~/.lmstudio/mcp.json`:
//!   all `mcpServers`.
//! - VS Code (GitHub Copilot): the user profile's `mcp.json`, `servers`, with `"type": "stdio"`.
//! - GitHub Copilot CLI: `$COPILOT_HOME/mcp-config.json` (default `~/.copilot`), `mcpServers`, with
//!   `"type": "local"` and `"tools": ["*"]`.
//!
//! Claude Code isn't here: it's registered through its own CLI (`claude mcp add`, see `claude_code`).

use std::fs;
use std::path::{Path, PathBuf};

use serde::Serialize;
use serde_json::{json, Map, Value};

use crate::access;
use crate::claude_code::{self, Registration, SERVER_NAME};
use crate::config::KeyloConfig;
use crate::{Error, Result};

/// How an app stores its MCP servers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Format {
    /// A JSON object whose `key` maps server names to entries.
    Json { key: &'static str, style: Style },
    /// Codex's TOML: `[mcp_servers.<name>]`.
    CodexToml,
}

/// The fields an app wants in a JSON server entry, beyond `command` / `args` / `env`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Style {
    Plain,
    /// `"type": "stdio"` (VS Code requires it; Cursor documents it).
    Stdio,
    /// `"type": "local"` and `"tools": ["*"]` (GitHub Copilot CLI).
    CopilotLocal,
}

struct Client {
    id: &'static str,
    name: &'static str,
    /// "chat", "editor" or "cli": how the app is grouped in the UI.
    group: &'static str,
    /// What to do after connecting, for the app to load Keylo's tools.
    reload: &'static str,
    format: Format,
    file: &'static str,
    /// The folder the config file lives in (created when connecting, if the app is installed).
    dir: fn() -> Option<PathBuf>,
    /// Whether the app looks installed on this machine.
    installed: fn() -> bool,
}

fn home() -> Option<PathBuf> {
    dirs::home_dir()
}
fn home_dir(rel: &[&str]) -> Option<PathBuf> {
    home().map(|h| rel.iter().fold(h, |p, r| p.join(r)))
}
fn env_dir(var: &str, default: &[&str]) -> Option<PathBuf> {
    std::env::var_os(var).filter(|v| !v.is_empty()).map(PathBuf::from).or_else(|| home_dir(default))
}
fn exists(p: Option<PathBuf>) -> bool {
    p.is_some_and(|p| p.exists())
}
fn on_path(program: &str) -> bool {
    crate::links::process::which(program).is_some()
}

fn claude_desktop_candidates() -> Vec<PathBuf> {
    let mut out = Vec::new();
    if cfg!(windows) {
        // A Store (MSIX) install's AppData is redirected; that's the copy the app reads, so it wins.
        if let Some(local) = std::env::var_os("LOCALAPPDATA").map(PathBuf::from) {
            if let Ok(entries) = fs::read_dir(local.join("Packages")) {
                let mut pkgs: Vec<PathBuf> = entries
                    .flatten()
                    .map(|e| e.path())
                    .filter(|p| p.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with("Claude_")))
                    .collect();
                pkgs.sort();
                out.extend(pkgs.into_iter().map(|p| p.join("LocalCache").join("Roaming").join("Claude")));
            }
        }
        if let Some(roaming) = std::env::var_os("APPDATA").map(PathBuf::from) {
            out.push(roaming.join("Claude"));
        }
    } else if cfg!(target_os = "macos") {
        out.extend(home_dir(&["Library", "Application Support", "Claude"]));
    } else if let Some(cfg) = dirs::config_dir() {
        out.push(cfg.join("Claude"));
    }
    out
}
fn claude_desktop_dir() -> Option<PathBuf> {
    claude_desktop_candidates().into_iter().find(|d| d.is_dir())
}

/// Windsurf became Devin Desktop; its newer builds read `devin/mcp_config.json`, older ones
/// `~/.codeium/windsurf/`. Whichever exists is the one in use (the newer first).
fn windsurf_candidates() -> Vec<PathBuf> {
    let devin = if cfg!(windows) {
        std::env::var_os("APPDATA").map(|a| PathBuf::from(a).join("devin"))
    } else {
        std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from).or_else(|| home_dir(&[".config"])).map(|c| c.join("devin"))
    };
    devin.into_iter().chain(home_dir(&[".codeium", "windsurf"])).collect()
}

fn vscode_user_dir() -> Option<PathBuf> {
    if cfg!(windows) {
        std::env::var_os("APPDATA").map(|a| PathBuf::from(a).join("Code").join("User"))
    } else if cfg!(target_os = "macos") {
        home_dir(&["Library", "Application Support", "Code", "User"])
    } else {
        dirs::config_dir().map(|c| c.join("Code").join("User"))
    }
}

const CLIENTS: &[Client] = &[
    Client {
        id: "claude-desktop",
        name: "Claude Desktop",
        group: "chat",
        reload: "Quit and reopen Claude Desktop to load Keylo's tools.",
        format: Format::Json { key: "mcpServers", style: Style::Plain },
        file: "claude_desktop_config.json",
        dir: claude_desktop_dir,
        installed: || claude_desktop_dir().is_some(),
    },
    Client {
        id: "codex",
        name: "ChatGPT & Codex",
        group: "chat",
        reload: "Restart the ChatGPT app (or Codex) to load Keylo's tools.",
        format: Format::CodexToml,
        file: "config.toml",
        dir: || env_dir("CODEX_HOME", &[".codex"]),
        installed: || exists(env_dir("CODEX_HOME", &[".codex"])) || on_path("codex"),
    },
    Client {
        id: "vscode",
        name: "VS Code (GitHub Copilot)",
        group: "editor",
        reload: "VS Code starts Keylo's server with your next chat message.",
        format: Format::Json { key: "servers", style: Style::Stdio },
        file: "mcp.json",
        dir: vscode_user_dir,
        installed: || exists(vscode_user_dir()),
    },
    Client {
        id: "cursor",
        name: "Cursor",
        group: "editor",
        reload: "Restart Cursor to load Keylo's tools.",
        format: Format::Json { key: "mcpServers", style: Style::Stdio },
        file: "mcp.json",
        dir: || home_dir(&[".cursor"]),
        installed: || exists(home_dir(&[".cursor"])),
    },
    Client {
        id: "windsurf",
        name: "Windsurf",
        group: "editor",
        reload: "Press refresh in Windsurf's MCP panel to load Keylo's tools.",
        format: Format::Json { key: "mcpServers", style: Style::Plain },
        file: "mcp_config.json",
        dir: || windsurf_candidates().into_iter().find(|d| d.is_dir()),
        installed: || windsurf_candidates().iter().any(|d| d.is_dir()),
    },
    Client {
        id: "antigravity",
        name: "Google Antigravity",
        group: "editor",
        reload: "Restart Antigravity (or reload its MCP servers) to load Keylo's tools.",
        format: Format::Json { key: "mcpServers", style: Style::Plain },
        file: "mcp_config.json",
        dir: || home_dir(&[".gemini", "config"]),
        installed: || exists(home_dir(&[".gemini", "config"])),
    },
    Client {
        id: "kiro",
        name: "Kiro",
        group: "editor",
        reload: "Kiro loads Keylo's tools as soon as the file is saved.",
        format: Format::Json { key: "mcpServers", style: Style::Plain },
        file: "mcp.json",
        dir: || home_dir(&[".kiro", "settings"]),
        installed: || exists(home_dir(&[".kiro"])) || on_path("kiro-cli"),
    },
    Client {
        id: "junie",
        name: "JetBrains Junie",
        group: "editor",
        reload: "Reconnect Junie's MCP servers (/mcp) or restart it to load Keylo's tools.",
        format: Format::Json { key: "mcpServers", style: Style::Plain },
        file: "mcp.json",
        dir: || home_dir(&[".junie", "mcp"]),
        installed: || exists(home_dir(&[".junie"])),
    },
    Client {
        id: "lmstudio",
        name: "LM Studio",
        group: "chat",
        reload: "LM Studio loads Keylo's tools as soon as the file is saved.",
        format: Format::Json { key: "mcpServers", style: Style::Plain },
        file: "mcp.json",
        dir: || home_dir(&[".lmstudio"]),
        installed: || exists(home_dir(&[".lmstudio"])),
    },
    Client {
        id: "gemini",
        name: "Gemini CLI",
        group: "cli",
        reload: "Restart Gemini CLI to load Keylo's tools.",
        format: Format::Json { key: "mcpServers", style: Style::Plain },
        file: "settings.json",
        dir: || home_dir(&[".gemini"]),
        // ~/.gemini is shared with Antigravity, so the folder alone doesn't mean Gemini CLI.
        installed: || exists(home_dir(&[".gemini", "settings.json"])) || on_path("gemini"),
    },
    Client {
        id: "copilot-cli",
        name: "GitHub Copilot CLI",
        group: "cli",
        reload: "Restart Copilot CLI to load Keylo's tools.",
        format: Format::Json { key: "mcpServers", style: Style::CopilotLocal },
        file: "mcp-config.json",
        dir: || env_dir("COPILOT_HOME", &[".copilot"]),
        installed: || exists(env_dir("COPILOT_HOME", &[".copilot"])) || on_path("copilot"),
    },
];

/// An app Keylo can connect, and whether (and with which key) it is.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ClientStatus {
    pub id: &'static str,
    pub name: &'static str,
    pub group: &'static str,
    pub reload: &'static str,
    pub installed: bool,
    pub config_path: Option<String>,
    #[serde(flatten)]
    pub registration: Registration,
}

fn client(id: &str) -> Result<&'static Client> {
    CLIENTS.iter().find(|c| c.id == id).ok_or_else(|| Error::msg(format!("Keylo can't connect '{id}' by itself.")))
}

fn config_path(c: &Client) -> Option<PathBuf> {
    (c.dir)().map(|d| d.join(c.file))
}

/// Every app Keylo knows how to connect, installed or not.
pub fn statuses(config: &KeyloConfig, keylo_exe: &str) -> Vec<ClientStatus> {
    CLIENTS
        .iter()
        .map(|c| {
            let path = config_path(c);
            let text = path.as_ref().and_then(|p| fs::read_to_string(p).ok()).unwrap_or_default();
            ClientStatus {
                id: c.id,
                name: c.name,
                group: c.group,
                reload: c.reload,
                installed: (c.installed)(),
                config_path: path.map(|p| p.display().to_string()),
                registration: inspect_text(c.format, config, keylo_exe, &text),
            }
        })
        .collect()
}

/// The app's display name and what to do after connecting it.
pub fn describe(id: &str) -> Result<(&'static str, &'static str)> {
    client(id).map(|c| (c.name, c.reload))
}

/// Writes Keylo's server into the app's config with `token` as its access key (as a reference).
pub fn register(id: &str, keylo_exe: &str, token: &str) -> Result<()> {
    let c = client(id)?;
    if !(c.installed)() {
        return Err(Error::msg(format!("{} doesn't look installed on this computer. Open it once, then try again.", c.name)));
    }
    let dir = (c.dir)().ok_or_else(|| Error::msg(format!("Couldn't find {}'s settings folder.", c.name)))?;
    fs::create_dir_all(&dir)?;
    let path = dir.join(c.file);
    let text = fs::read_to_string(&path).unwrap_or_default();
    // The settings get a reference to the key, not the key (see access::store_reference); if the
    // key can't be sealed here, the key itself, as before.
    let reference = access::store_reference(token).map(zeroize::Zeroizing::new).unwrap_or_else(|_| zeroize::Zeroizing::new(token.to_string()));
    write(&path, &with_server(c.format, c.name, &text, keylo_exe, &reference)?)
}

/// Removes Keylo's server from the app's config (if it's there).
pub fn unregister(id: &str) -> Result<()> {
    let c = client(id)?;
    let Some(path) = config_path(c) else { return Ok(()) };
    let Ok(text) = fs::read_to_string(&path) else { return Ok(()) };
    match without_server(c.format, c.name, &text)? {
        Some(next) => write(&path, &next),
        None => Ok(()),
    }
}

fn inspect_text(format: Format, config: &KeyloConfig, keylo_exe: &str, text: &str) -> Registration {
    let server = match format {
        Format::Json { key, .. } => parse_json(text).ok().and_then(|d| d.get(key).and_then(|s| s.get(SERVER_NAME)).cloned()),
        Format::CodexToml => text.parse::<toml_edit::DocumentMut>().ok().and_then(|d| {
            let t = d.get("mcp_servers")?.get(SERVER_NAME)?;
            let command = t.get("command").and_then(|v| v.as_str());
            let token = t.get("env").and_then(|e| e.get(access::ENVIRONMENT_VARIABLE)).and_then(|v| v.as_str());
            Some(json!({ "command": command, "env": { access::ENVIRONMENT_VARIABLE: token } }))
        }),
    };
    claude_code::inspect_server(config, keylo_exe, server.as_ref())
}

fn with_server(format: Format, app: &str, text: &str, keylo_exe: &str, token: &str) -> Result<String> {
    match format {
        Format::Json { key, style } => {
            let mut doc = parse_json(text).map_err(|_| unreadable(app))?;
            let servers = doc.as_object_mut().expect("parse_json returns an object").entry(key).or_insert_with(|| Value::Object(Map::new()));
            let Some(servers) = servers.as_object_mut() else {
                return Err(Error::msg(format!("{app}'s settings have a '{key}' that isn't an object; fix it by hand first.")));
            };
            let env = json!({ access::ENVIRONMENT_VARIABLE: token, crate::gate::SEALED_ENV: "1" });
            let entry = match style {
                Style::Plain => json!({ "command": keylo_exe, "args": ["mcp"], "env": env }),
                Style::Stdio => json!({ "type": "stdio", "command": keylo_exe, "args": ["mcp"], "env": env }),
                Style::CopilotLocal => json!({ "type": "local", "command": keylo_exe, "args": ["mcp"], "env": env, "tools": ["*"] }),
            };
            servers.insert(SERVER_NAME.to_string(), entry);
            Ok(serde_json::to_string_pretty(&doc).unwrap() + "\n")
        }
        Format::CodexToml => {
            use toml_edit::{value, Array, DocumentMut, Item, Table};
            let mut doc: DocumentMut = text.parse().map_err(|_| unreadable(app))?;
            if !doc.contains_key("mcp_servers") {
                let mut t = Table::new();
                t.set_implicit(true); // no empty [mcp_servers] header, just [mcp_servers.keylo]
                doc.insert("mcp_servers", Item::Table(t));
            }
            let Some(servers) = doc["mcp_servers"].as_table_mut() else {
                return Err(Error::msg(format!("{app}'s config has an 'mcp_servers' that isn't a table; fix it by hand first.")));
            };
            let mut env = Table::new();
            env.insert(access::ENVIRONMENT_VARIABLE, value(token));
            env.insert(crate::gate::SEALED_ENV, value("1"));
            let mut entry = Table::new();
            entry.insert("command", value(keylo_exe));
            entry.insert("args", value(Array::from_iter(["mcp"])));
            entry.insert("env", Item::Table(env));
            servers.insert(SERVER_NAME, Item::Table(entry));
            Ok(doc.to_string())
        }
    }
}

/// Removes Keylo's server, keeping everything else. `None` if there was none.
fn without_server(format: Format, app: &str, text: &str) -> Result<Option<String>> {
    match format {
        Format::Json { key, .. } => {
            let mut doc = parse_json(text).map_err(|_| unreadable(app))?;
            let removed = doc.get_mut(key).and_then(Value::as_object_mut).and_then(|s| s.remove(SERVER_NAME)).is_some();
            Ok(removed.then(|| serde_json::to_string_pretty(&doc).unwrap() + "\n"))
        }
        Format::CodexToml => {
            let mut doc: toml_edit::DocumentMut = text.parse().map_err(|_| unreadable(app))?;
            let removed = doc.get_mut("mcp_servers").and_then(|s| s.as_table_mut()).and_then(|s| s.remove(SERVER_NAME)).is_some();
            Ok(removed.then(|| doc.to_string()))
        }
    }
}

/// An empty or missing file is an empty object. Anything that isn't a plain JSON object (broken, or
/// with comments that rewriting would lose) is an error.
fn parse_json(text: &str) -> std::result::Result<Value, ()> {
    let t = text.trim_start_matches('\u{feff}').trim();
    if t.is_empty() {
        return Ok(Value::Object(Map::new()));
    }
    match serde_json::from_str::<Value>(t) {
        Ok(v) if v.is_object() => Ok(v),
        _ => Err(()),
    }
}

fn unreadable(app: &str) -> Error {
    Error::msg(format!(
        "{app}'s settings file isn't plain JSON or TOML Keylo can safely edit (it may be broken, or have comments). Add Keylo by hand with 'Another app' instead."
    ))
}

/// Replaces the file through a temporary one, so the app never reads half a file.
fn write(path: &Path, text: &str) -> Result<()> {
    let tmp = path.with_extension("keylo-tmp");
    fs::write(&tmp, text)?;
    fs::rename(&tmp, path)?;
    Ok(())
}

// ------------------------------------------------------------------------------ programs

/// Where an AI app's program usually lives, so the Agents page can show the app's own icon.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProgramHints {
    /// Its command, looked up on PATH (a CLI, or an editor's launcher on Linux).
    pub commands: &'static [&'static str],
    /// Windows install paths, with `%VAR%` for environment variables.
    pub windows: &'static [&'static str],
    /// macOS app bundles, in /Applications or ~/Applications.
    pub mac: &'static [&'static str],
    /// Its name in the system's list of installed apps (compared ignoring case).
    pub names: &'static [&'static str],
}

/// The hints for a client by its id, or `claude-code` for Claude Code.
pub fn program_hints(id: &str) -> Option<ProgramHints> {
    let h = |commands, windows, mac, names| Some(ProgramHints { commands, windows, mac, names });
    match id {
        "claude-code" => h(&["claude"], &[r"%USERPROFILE%\.local\bin\claude.exe"], &[], &[]),
        "claude-desktop" => h(&[], &[r"%LOCALAPPDATA%\AnthropicClaude\claude.exe"], &["Claude.app"], &["Claude"]),
        "codex" => h(&["codex"], &[], &["ChatGPT.app", "Codex.app"], &["ChatGPT", "Codex"]),
        "vscode" => h(
            &["code"],
            &[r"%LOCALAPPDATA%\Programs\Microsoft VS Code\Code.exe", r"%ProgramFiles%\Microsoft VS Code\Code.exe"],
            &["Visual Studio Code.app"],
            &["Microsoft Visual Studio Code", "Microsoft Visual Studio Code (User)", "Visual Studio Code"],
        ),
        "cursor" => h(&["cursor"], &[r"%LOCALAPPDATA%\Programs\cursor\Cursor.exe", r"%ProgramFiles%\Cursor\Cursor.exe"], &["Cursor.app"], &["Cursor"]),
        "windsurf" => h(
            &["windsurf"],
            &[r"%LOCALAPPDATA%\Programs\Windsurf\Windsurf.exe", r"%LOCALAPPDATA%\Programs\Devin\Devin.exe"],
            &["Windsurf.app", "Devin.app"],
            &["Windsurf", "Devin"],
        ),
        "antigravity" => h(&["antigravity"], &[r"%LOCALAPPDATA%\Programs\Antigravity\Antigravity.exe"], &["Antigravity.app"], &["Antigravity", "Google Antigravity"]),
        "kiro" => h(&["kiro"], &[r"%LOCALAPPDATA%\Programs\Kiro\Kiro.exe"], &["Kiro.app"], &["Kiro"]),
        "lmstudio" => h(&[], &[r"%LOCALAPPDATA%\Programs\LM Studio\LM Studio.exe"], &["LM Studio.app"], &["LM Studio"]),
        "gemini" => h(&["gemini"], &[], &[], &[]),
        "copilot-cli" => h(&["copilot"], &[], &[], &[]),
        _ => None,
    }
}

/// `%VAR%` in a path, expanded; None when a variable isn't set.
fn expand(path: &str) -> Option<PathBuf> {
    let mut out = String::new();
    let mut rest = path;
    while let Some(start) = rest.find('%') {
        let end = rest[start + 1..].find('%')? + start + 1;
        out.push_str(&rest[..start]);
        out.push_str(&std::env::var(&rest[start + 1..end]).ok().filter(|v| !v.is_empty())?);
        rest = &rest[end + 1..];
    }
    out.push_str(rest);
    Some(PathBuf::from(out))
}

/// A program an icon can be read from: on Windows an .exe (not an npm .cmd shim), elsewhere any file.
fn is_program(p: &Path) -> bool {
    p.is_file() && (!cfg!(windows) || p.extension().is_some_and(|e| e.eq_ignore_ascii_case("exe")))
}

/// The program inside a macOS bundle (the first file in Contents/MacOS), which the icon reader
/// takes back to its bundle.
fn bundle_program(bundle: &Path) -> Option<PathBuf> {
    let mut files: Vec<PathBuf> = fs::read_dir(bundle.join("Contents").join("MacOS")).ok()?.flatten().map(|e| e.path()).filter(|p| p.is_file()).collect();
    files.sort();
    files.into_iter().next()
}

/// The program of an AI app (a client id, or `claude-code`) on this computer, from its command on
/// PATH or its usual install folder. None when it isn't found that way (the caller can still look
/// in the installed-apps list, by [`ProgramHints::names`]).
pub fn find_program(id: &str) -> Option<PathBuf> {
    let hints = program_hints(id)?;
    if cfg!(windows) {
        if let Some(p) = hints.windows.iter().filter_map(|w| expand(w)).find(|p| is_program(p)) {
            return Some(p);
        }
    }
    if cfg!(target_os = "macos") {
        let roots = [Some(PathBuf::from("/Applications")), home_dir(&["Applications"])];
        for bundle in hints.mac {
            if let Some(p) = roots.iter().flatten().map(|r| r.join(bundle)).filter(|b| b.is_dir()).find_map(|b| bundle_program(&b)) {
                return Some(p);
            }
        }
    }
    hints
        .commands
        .iter()
        .filter_map(|c| crate::links::process::which(c))
        .map(|p| fs::canonicalize(&p).map(|c| strip_verbatim(&c)).unwrap_or(p))
        .find(|p| is_program(p))
}

/// `\\?\C:\…` (what canonicalize gives on Windows) as a plain path.
fn strip_verbatim(p: &Path) -> PathBuf {
    let s = p.to_string_lossy();
    PathBuf::from(s.strip_prefix(r"\\?\").unwrap_or(&s))
}

#[cfg(test)]
mod tests {
    #[test]
    fn every_client_and_claude_code_have_program_hints() {
        assert!(super::program_hints("claude-code").is_some());
        for c in super::CLIENTS {
            if c.id != "junie" {
                assert!(super::program_hints(c.id).is_some(), "{} has no program hints", c.id);
            }
        }
        assert_eq!(super::program_hints("nope"), None);
    }

    #[test]
    fn expands_environment_variables_in_hint_paths() {
        std::env::set_var("KEYLO_TEST_HINT_DIR", "C:\\Apps");
        assert_eq!(super::expand(r"%KEYLO_TEST_HINT_DIR%\x\y.exe"), Some(std::path::PathBuf::from(r"C:\Apps\x\y.exe")));
        assert_eq!(super::expand(r"%KEYLO_TEST_HINT_UNSET%\y.exe"), None);
        assert_eq!(super::expand("plain"), Some(std::path::PathBuf::from("plain")));
    }

    use super::*;

    const DESKTOP: Format = Format::Json { key: "mcpServers", style: Style::Plain };
    const VSCODE: Format = Format::Json { key: "servers", style: Style::Stdio };
    const COPILOT: Format = Format::Json { key: "mcpServers", style: Style::CopilotLocal };

    fn json_of(s: &str) -> Value {
        serde_json::from_str(s).unwrap()
    }

    #[test]
    fn adds_the_server_sealed_and_keeps_other_settings() {
        let before = r#"{ "globalShortcut": "Ctrl+Space", "mcpServers": { "files": { "command": "npx", "args": ["fs"] } } }"#;
        let after = json_of(&with_server(DESKTOP, "Claude Desktop", before, "C:\\Keylo\\keylo.exe", "kyl_abc").unwrap());
        assert_eq!(after["globalShortcut"], "Ctrl+Space");
        assert_eq!(after["mcpServers"]["files"]["command"], "npx");
        let k = &after["mcpServers"]["keylo"];
        assert_eq!(k["command"], "C:\\Keylo\\keylo.exe");
        assert_eq!(k["args"], json!(["mcp"]));
        assert_eq!(k["env"]["KEYLO_ACCESS_KEY"], "kyl_abc");
        assert_eq!(k["env"]["KEYLO_NO_AMBIENT"], "1");
        assert!(k.get("type").is_none());
    }

    #[test]
    fn each_style_writes_the_fields_its_app_wants() {
        let v = json_of(&with_server(VSCODE, "VS Code", "", "/opt/keylo", "kyl_x").unwrap());
        assert_eq!(v["servers"]["keylo"]["type"], "stdio");
        assert!(v.get("mcpServers").is_none());
        let c = json_of(&with_server(COPILOT, "Copilot CLI", "", "/opt/keylo", "kyl_x").unwrap());
        assert_eq!(c["mcpServers"]["keylo"]["type"], "local");
        assert_eq!(c["mcpServers"]["keylo"]["tools"], json!(["*"]));
    }

    #[test]
    fn refuses_broken_or_commented_files() {
        for bad in ["{ not json", "[1,2]", "{ // a comment\n \"a\": 1 }"] {
            assert!(with_server(DESKTOP, "X", bad, "/opt/keylo", "kyl_x").is_err(), "{bad}");
        }
        assert!(with_server(DESKTOP, "X", r#"{"mcpServers": 3}"#, "/opt/keylo", "kyl_x").is_err());
        assert!(with_server(DESKTOP, "X", "\u{feff}{}", "/opt/keylo", "kyl_x").is_ok());
    }

    #[test]
    fn removes_only_keylo() {
        let text = with_server(DESKTOP, "X", r#"{"mcpServers":{"files":{"command":"npx"}}}"#, "/opt/keylo", "kyl_x").unwrap();
        let after = json_of(&without_server(DESKTOP, "X", &text).unwrap().unwrap());
        assert!(after["mcpServers"].get("keylo").is_none());
        assert_eq!(after["mcpServers"]["files"]["command"], "npx");
        assert!(without_server(DESKTOP, "X", r#"{"mcpServers":{}}"#).unwrap().is_none());
    }

    #[test]
    fn codex_toml_keeps_comments_and_other_servers() {
        let before = "# my settings\nmodel = \"gpt-5\"\n\n[mcp_servers.docs]\ncommand = \"docs-mcp\" # local docs\n";
        let after = with_server(Format::CodexToml, "Codex", before, "C:\\Keylo\\keylo.exe", "kyl_abc").unwrap();
        assert!(after.contains("# my settings") && after.contains("# local docs"));
        assert!(after.contains("[mcp_servers.keylo]"));
        assert!(after.contains("[mcp_servers.keylo.env]"));
        let doc: toml_edit::DocumentMut = after.parse().unwrap();
        assert_eq!(doc["mcp_servers"]["keylo"]["command"].as_str(), Some("C:\\Keylo\\keylo.exe"));
        assert_eq!(doc["mcp_servers"]["keylo"]["env"]["KEYLO_NO_AMBIENT"].as_str(), Some("1"));
        assert_eq!(doc["mcp_servers"]["docs"]["command"].as_str(), Some("docs-mcp"));

        let removed = without_server(Format::CodexToml, "Codex", &after).unwrap().unwrap();
        assert!(!removed.contains("keylo") && removed.contains("[mcp_servers.docs]") && removed.contains("# my settings"));
    }

    #[test]
    fn codex_toml_starts_an_empty_file_without_a_bare_header() {
        let after = with_server(Format::CodexToml, "Codex", "", "/opt/keylo", "kyl_x").unwrap();
        assert!(!after.contains("[mcp_servers]\n"), "{after}");
        assert!(after.contains("[mcp_servers.keylo]"));
        assert!(with_server(Format::CodexToml, "Codex", "mcp_servers = 3", "/opt/keylo", "kyl_x").is_err());
        assert!(with_server(Format::CodexToml, "Codex", "this is = = not toml", "/opt/keylo", "kyl_x").is_err());
    }

    #[test]
    fn inspect_finds_the_key_in_every_format() {
        let mut config = KeyloConfig::default();
        let (key, token) = access::create("Codex", None);
        config.access_keys.push(key);
        for format in [DESKTOP, VSCODE, COPILOT, Format::CodexToml] {
            let text = with_server(format, "X", "", "/opt/keylo", &token).unwrap();
            let r = inspect_text(format, &config, "/opt/keylo", &text);
            assert!(r.registered && r.points_at && r.has_token, "{format:?}");
            assert_eq!(r.key_name.as_deref(), Some("Codex"));
        }
        assert!(!inspect_text(Format::CodexToml, &config, "/opt/keylo", "model = \"x\"").registered);
    }

    #[test]
    fn ids_are_unique() {
        let mut ids: Vec<_> = CLIENTS.iter().map(|c| c.id).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), CLIENTS.len());
    }
}
