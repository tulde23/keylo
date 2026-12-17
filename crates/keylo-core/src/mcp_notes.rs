//! What each running MCP server (`keylo mcp`) says about itself, for the app's Agents page: the
//! project folder it was started in, the agent that connected, its access key's name, and how many
//! requests it has handled. One small file per server in the data folder, removed when it ends.
//!
//! For showing only, never for trust: the agent names itself, and anything running as you could
//! write these files. No request, secret name or value is kept here.

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;

const FOLDER: &str = "mcp";
const MAX_FILE: u64 = 16 * 1024;

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Note {
    /// The folder the agent started it in: usually the project it works in.
    pub folder: Option<String>,
    /// What the agent calls itself when it connects, and its version.
    pub client: Option<String>,
    pub client_version: Option<String>,
    /// The name of the access key it was given.
    pub key: Option<String>,
    /// The Keylo version it runs.
    pub keylo_version: String,
    /// How many times the agent used one of Keylo's tools, and when it last did.
    pub requests: u64,
    pub last_request_ms: Option<i64>,
    /// When this was first written: a leftover from before its process started is another server's.
    pub since_ms: i64,
}

/// This process's note, kept up to date on disk. Failing to write it never stops the server: a
/// sandbox may not be allowed to.
pub struct Keeper {
    path: PathBuf,
    note: Note,
}

impl Keeper {
    pub fn start(dir: &Path, key: Option<&str>) -> Self {
        let folder = std::env::current_dir().ok().map(|d| clean(&d.to_string_lossy(), 1024));
        let note = Note { folder, key: key.map(|k| clean(k, 120)), keylo_version: crate::version::VERSION.to_string(), since_ms: now(), ..Default::default() };
        let keeper = Keeper { path: path(dir, std::process::id()), note };
        keeper.save();
        keeper
    }

    /// The agent connected: `params` is its `initialize` request.
    pub fn connected(&mut self, params: &Value) {
        let info = |k: &str| params.pointer(&format!("/clientInfo/{k}")).and_then(Value::as_str).map(|s| clean(s, 80)).filter(|s| !s.is_empty());
        self.note.client = info("title").or_else(|| info("name"));
        self.note.client_version = info("version");
        self.save();
    }

    /// The agent used one of Keylo's tools.
    pub fn request(&mut self) {
        self.note.requests += 1;
        self.note.last_request_ms = Some(now());
        self.save();
    }

    fn save(&self) {
        let Some(dir) = self.path.parent() else { return };
        let _ = fs::create_dir_all(dir).and_then(|()| {
            // In one step, so the app never reads half of it.
            let temp = self.path.with_extension("tmp");
            fs::write(&temp, serde_json::to_vec(&self.note)?)?;
            fs::rename(&temp, &self.path)
        });
    }
}

impl Drop for Keeper {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

/// The note of the server with process id `pid` that started at `started_ms`.
pub fn read(dir: &Path, pid: u32, started_ms: i64) -> Option<Note> {
    let path = path(dir, pid);
    if fs::metadata(&path).ok()?.len() > MAX_FILE {
        return None;
    }
    let note: Note = serde_json::from_slice(&fs::read(&path).ok()?).ok()?;
    // Clocks round differently; process ids aren't reused within seconds.
    (note.since_ms >= started_ms - 2000).then_some(note)
}

/// Deletes the notes of servers that were stopped before they could: every one not in `running`.
pub fn tidy(dir: &Path, running: &[u32]) {
    let Ok(files) = fs::read_dir(dir.join(FOLDER)) else { return };
    for f in files.flatten().map(|f| f.path()) {
        let pid = f.file_stem().and_then(|s| s.to_str()).and_then(|s| s.parse::<u32>().ok());
        // One just written may belong to a server that started after the list was made.
        let fresh = fs::metadata(&f).and_then(|m| m.modified()).ok().and_then(|m| m.elapsed().ok()).is_none_or(|age| age.as_secs() < 60);
        if pid.is_some_and(|p| !running.contains(&p)) && !fresh {
            let _ = fs::remove_file(f);
        }
    }
}

fn path(dir: &Path, pid: u32) -> PathBuf {
    dir.join(FOLDER).join(format!("{pid}.json"))
}

fn now() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

/// One line of at most `max` characters, with nothing that could change how the text around it reads.
fn clean(text: &str, max: usize) -> String {
    let odd = |c: char| c.is_control() || matches!(c, '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}');
    text.chars().filter(|c| !odd(*c)).take(max).collect::<String>().trim().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_server_describes_itself_until_it_ends() {
        let dir = crate::testing::setup();
        let me = std::process::id();
        let mut k = Keeper::start(&dir, Some("Claude Code"));
        k.connected(&json!({ "clientInfo": { "name": "claude-code", "version": "2.1.345" } }));
        k.request();
        k.request();
        let n = read(&dir, me, now() - 1000).unwrap();
        assert_eq!((n.client.as_deref(), n.client_version.as_deref(), n.key.as_deref(), n.requests), (Some("claude-code"), Some("2.1.345"), Some("Claude Code"), 2));
        assert_eq!(n.folder.as_deref(), std::env::current_dir().unwrap().to_str());
        assert!(n.last_request_ms.is_some() && n.keylo_version == crate::version::VERSION);
        // A process that started later with the same id isn't this one.
        assert!(read(&dir, me, now() + 60_000).is_none());
        drop(k);
        assert!(read(&dir, me, 0).is_none());
    }

    #[test]
    fn what_the_agent_says_is_cut_and_cleaned() {
        let dir = crate::testing::setup();
        let mut k = Keeper::start(&dir, None);
        k.connected(&json!({ "clientInfo": { "name": format!("a\u{202e}b\n{}", "x".repeat(500)), "version": 7 } }));
        let n = read(&dir, std::process::id(), 0).unwrap();
        let name = n.client.unwrap();
        assert!(name.starts_with("abx") && name.chars().count() == 80);
        assert_eq!(n.client_version, None);
    }

    #[test]
    fn leftovers_are_tidied_and_damaged_ones_ignored() {
        let dir = crate::testing::setup();
        fs::create_dir_all(dir.join(FOLDER)).unwrap();
        let old = std::time::SystemTime::now() - std::time::Duration::from_secs(600);
        for pid in [11, 12] {
            let f = fs::File::create(path(&dir, pid)).unwrap();
            f.set_modified(old).unwrap();
        }
        fs::write(path(&dir, 13), b"not json").unwrap();
        tidy(&dir, &[11]);
        assert!(path(&dir, 11).exists() && !path(&dir, 12).exists(), "only the one that isn't running goes");
        assert!(path(&dir, 13).exists(), "one just written is left for now");
        assert!(read(&dir, 13, 0).is_none() && read(&dir, 11, 0).is_none());
    }
}
