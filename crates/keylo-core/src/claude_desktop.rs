//! Connects Keylo's MCP server to **Claude Desktop** (the chat app), by adding a `keylo` server to its
//! `claude_desktop_config.json` with an access key of its own. Like the Claude Code registration, the
//! server runs **sealed** (`KEYLO_NO_AMBIENT=1`): Claude Desktop is a use-only, scoped principal that
//! can never reveal or change a secret and can't ride your unlock.
//!
//! Where the file lives:
//! - Windows, Microsoft Store (MSIX) install: `%LOCALAPPDATA%\Packages\Claude_*\LocalCache\Roaming\Claude\`
//!   (a packaged app's AppData is redirected there, so that's the copy it reads).
//! - Windows, regular install: `%APPDATA%\Claude\`.
//! - macOS: `~/Library/Application Support/Claude/`.
//! - Linux (unofficial builds): `~/.config/Claude/`.
//!
//! Every other setting in the file is kept as it is; only `mcpServers.keylo` is written or removed.

use std::fs;
use std::path::{Path, PathBuf};

use serde_json::{json, Map, Value};

use crate::access;
use crate::claude_code::{self, Registration};
use crate::config::KeyloConfig;
use crate::{Error, Result};

pub const FILE_NAME: &str = "claude_desktop_config.json";

/// Claude Desktop's config folder, if Claude Desktop looks installed (its folder exists).
pub fn config_dir() -> Option<PathBuf> {
    candidates().into_iter().find(|d| d.is_dir())
}

fn candidates() -> Vec<PathBuf> {
    let mut out = Vec::new();
    if cfg!(windows) {
        // A Store install's redirected AppData comes first: it's the copy the app reads.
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
        if let Some(home) = dirs::home_dir() {
            out.push(home.join("Library").join("Application Support").join("Claude"));
        }
    } else if let Some(cfg) = dirs::config_dir() {
        out.push(cfg.join("Claude"));
    }
    out
}

pub fn config_path() -> Option<PathBuf> {
    config_dir().map(|d| d.join(FILE_NAME))
}

/// Whether Claude Desktop has Keylo's server, with which key (by hash), and whether it runs this keylo.
pub fn inspect(config: &KeyloConfig, keylo_exe: &str) -> Registration {
    let text = config_path().and_then(|p| fs::read_to_string(p).ok()).unwrap_or_default();
    claude_code::inspect_text(config, keylo_exe, &text)
}

/// Adds (or replaces) the `keylo` server in `text` (the config file's contents; empty if it has none
/// yet), keeping everything else. Fails on a file that isn't a JSON object, rather than overwrite it.
pub fn with_server(text: &str, keylo_exe: &str, token: &str) -> Result<String> {
    let mut doc = parse(text)?;
    let servers = doc
        .as_object_mut()
        .expect("parse returns an object")
        .entry("mcpServers")
        .or_insert_with(|| Value::Object(Map::new()));
    let Some(servers) = servers.as_object_mut() else {
        return Err(Error::msg("Claude Desktop's config has an 'mcpServers' that isn't an object; fix it by hand first."));
    };
    servers.insert(
        claude_code::SERVER_NAME.to_string(),
        json!({
            "command": keylo_exe,
            "args": ["mcp"],
            "env": { access::ENVIRONMENT_VARIABLE: token, crate::gate::SEALED_ENV: "1" }
        }),
    );
    Ok(serde_json::to_string_pretty(&doc).unwrap())
}

/// Removes the `keylo` server from `text`, keeping everything else. `None` if there was none.
pub fn without_server(text: &str) -> Result<Option<String>> {
    let mut doc = parse(text)?;
    let removed = doc
        .get_mut("mcpServers")
        .and_then(Value::as_object_mut)
        .and_then(|s| s.remove(claude_code::SERVER_NAME))
        .is_some();
    Ok(removed.then(|| serde_json::to_string_pretty(&doc).unwrap()))
}

fn parse(text: &str) -> Result<Value> {
    let t = text.trim_start_matches('\u{feff}').trim();
    if t.is_empty() {
        return Ok(Value::Object(Map::new()));
    }
    match serde_json::from_str::<Value>(t) {
        Ok(v) if v.is_object() => Ok(v),
        _ => Err(Error::msg("Claude Desktop's config file isn't valid JSON; fix it (Claude Desktop → Settings → Developer → Edit Config) and try again.")),
    }
}

/// Writes Keylo's server into Claude Desktop's config with `token` as its access key.
pub fn register(keylo_exe: &str, token: &str) -> Result<()> {
    let dir = config_dir().ok_or_else(|| Error::msg("Claude Desktop doesn't look installed (its settings folder wasn't found). Open it once, then try again."))?;
    let path = dir.join(FILE_NAME);
    let text = fs::read_to_string(&path).unwrap_or_default();
    write(&path, &with_server(&text, keylo_exe, token)?)
}

/// Removes Keylo's server from Claude Desktop's config (if it's there).
pub fn unregister() -> Result<()> {
    let Some(path) = config_path() else { return Ok(()) };
    let text = fs::read_to_string(&path).unwrap_or_default();
    match without_server(&text)? {
        Some(next) => write(&path, &next),
        None => Ok(()),
    }
}

/// Replaces the file through a temporary one, so Claude Desktop never reads half a file.
fn write(path: &Path, text: &str) -> Result<()> {
    let tmp = path.with_extension("json.keylo-tmp");
    fs::write(&tmp, text)?;
    fs::rename(&tmp, path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adds_the_server_sealed_and_keeps_other_settings() {
        let before = r#"{ "globalShortcut": "Ctrl+Space", "mcpServers": { "files": { "command": "npx", "args": ["fs"] } } }"#;
        let after: Value = serde_json::from_str(&with_server(before, "C:\\Keylo\\keylo.exe", "kyl_abc").unwrap()).unwrap();
        assert_eq!(after["globalShortcut"], "Ctrl+Space");
        assert_eq!(after["mcpServers"]["files"]["command"], "npx");
        let k = &after["mcpServers"]["keylo"];
        assert_eq!(k["command"], "C:\\Keylo\\keylo.exe");
        assert_eq!(k["args"], json!(["mcp"]));
        assert_eq!(k["env"]["KEYLO_ACCESS_KEY"], "kyl_abc");
        assert_eq!(k["env"]["KEYLO_NO_AMBIENT"], "1");
    }

    #[test]
    fn starts_a_missing_or_empty_file() {
        let after: Value = serde_json::from_str(&with_server("", "/opt/keylo", "kyl_x").unwrap()).unwrap();
        assert_eq!(after["mcpServers"]["keylo"]["env"]["KEYLO_ACCESS_KEY"], "kyl_x");
        assert!(with_server("\u{feff}{}", "/opt/keylo", "kyl_x").is_ok());
    }

    #[test]
    fn refuses_to_overwrite_a_broken_file() {
        assert!(with_server("{ not json", "/opt/keylo", "kyl_x").is_err());
        assert!(with_server("[1,2]", "/opt/keylo", "kyl_x").is_err());
        assert!(with_server(r#"{"mcpServers": 3}"#, "/opt/keylo", "kyl_x").is_err());
    }

    #[test]
    fn removes_only_keylo() {
        let text = with_server(r#"{"mcpServers":{"files":{"command":"npx"}}}"#, "/opt/keylo", "kyl_x").unwrap();
        let after: Value = serde_json::from_str(&without_server(&text).unwrap().unwrap()).unwrap();
        assert!(after["mcpServers"].get("keylo").is_none());
        assert_eq!(after["mcpServers"]["files"]["command"], "npx");
        assert!(without_server(r#"{"mcpServers":{}}"#).unwrap().is_none());
    }

    #[test]
    fn inspect_finds_the_key() {
        let mut config = KeyloConfig::default();
        let (key, token) = access::create("Claude Desktop", None);
        config.access_keys.push(key);
        let text = with_server("", "/opt/keylo", &token).unwrap();
        let r = claude_code::inspect_text(&config, "/opt/keylo", &text);
        assert!(r.registered && r.points_at);
        assert_eq!(r.key_name.as_deref(), Some("Claude Desktop"));
    }
}
