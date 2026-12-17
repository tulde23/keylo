//! "Remember an approval for a program": after you approve a program's request, the same running
//! program can use the same secrets again without asking for a few minutes. Off by default
//! (`programReadMinutes`, 0 to [`MAX_MINUTES`]).
//!
//! It's for a program that wasn't started from Keylo, so it has no key and every use asks. Starting
//! it from Keylo is the better way: a key proves which program is asking, and this doesn't.
//!
//! - **Only that running program.** An approval is bound to the process that called `keylo`: its id,
//!   its start time, its path and the fingerprint of its file. Closing it ends the approval.
//! - **Only those secrets**, by name and environment. Another one asks.
//! - **Never** for a program Keylo recognizes as an AI agent, for a shell, for one-time codes, for an
//!   "always ask" environment, or in "every time" mode (the caller checks these).
//! - **Can't be made up.** Each approval is signed like an app's remembered read
//!   ([`crate::policy::app_read_token`]), and it ends with the unlock session. Locking removes it.
//!
//! **What it gives up.** Keylo knows the program by asking the system who started `keylo`. Another
//! program running as you can make itself look like the approved one (on Windows a program chooses its
//! child's parent), or run code inside it. So for those minutes, a program running as you could use
//! those secrets without a prompt. That's why it's short, narrow and off until you turn it on.

use std::fs;
use std::path::Path;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};

use crate::config::KeyloConfig;
use crate::{platform, Result};

/// The file in the data folder.
pub const FILE: &str = "program-reads.bin";
const ENTROPY: &[u8] = b"keylo:program-reads:v1";
/// The setting, in the config's `other`: minutes an approval is remembered for a program.
pub const SETTING: &str = "programReadMinutes";
/// The longest the setting allows.
pub const MAX_MINUTES: i64 = 15;
/// The most approvals the file keeps (one per program and secret).
const MAX_ENTRIES: usize = 256;

/// How long an approval is remembered for a program (0: every use asks).
pub fn minutes(config: &KeyloConfig) -> i64 {
    config.other.get(SETTING).and_then(serde_json::Value::as_i64).unwrap_or(0).clamp(0, MAX_MINUTES)
}

pub fn set_minutes(config: &mut KeyloConfig, minutes: i64) {
    match minutes.clamp(0, MAX_MINUTES) {
        0 => drop(config.other.remove(SETTING)),
        m => drop(config.other.insert(SETTING.into(), serde_json::Value::from(m))),
    }
}

/// The running program that called `keylo`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Program {
    pub pid: u32,
    /// When it started, in milliseconds since 1970: a process id used again later doesn't match.
    pub started_ms: i64,
    pub path: String,
    /// The fingerprint of its file ([`crate::apps::fingerprint`]).
    pub fingerprint: String,
}

impl Program {
    /// Its name for people ("Fluxon").
    pub fn name(&self) -> String {
        crate::apps::program_stem(&self.path)
    }

    /// What an approval is signed for: this process and one secret. The prefix keeps it apart from a
    /// launched app's (which starts with its run token's hash).
    fn subject(&self, secret: &str) -> String {
        format!("program\0{}\0{}\0{}\0{}\0{}", self.pid, self.started_ms, self.path, self.fingerprint, secret.to_lowercase())
    }
}

/// A shell runs whatever it's told, so an approval for one would cover anything run in it.
pub fn is_shell(path: &str) -> bool {
    const SHELLS: &[&str] = &["cmd", "powershell", "pwsh", "bash", "sh", "zsh", "fish", "dash", "ksh", "tcsh", "csh", "nu", "wsl", "busybox", "wscript", "cscript"];
    let name = path.rsplit(['/', '\\']).next().unwrap_or(path).to_ascii_lowercase();
    SHELLS.contains(&name.strip_suffix(".exe").unwrap_or(&name))
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Entry {
    /// What it's for ([`Program::subject`]). Compared as well as signed: where there's no presence
    /// key (Linux), the token says only when it ends.
    subject: String,
    /// When it ends (Unix seconds), to drop old entries. The signed token is what counts.
    ends: i64,
    /// The signed token, base64.
    token: String,
}

fn read_entries(dir: &Path) -> Vec<Entry> {
    let Ok(data) = fs::read(dir.join(FILE)) else { return Vec::new() };
    let Ok(raw) = platform::current().data_protector().unprotect(&data, ENTROPY) else { return Vec::new() };
    serde_json::from_slice(&raw).unwrap_or_default()
}

/// Whether an approval holds now for this program and every one of `secrets`: signed for them, not
/// past `minutes` from now nor past the unlock session (`session_ends`; none, none holds).
pub fn remembered_in(dir: &Path, program: &Program, secrets: &[String], minutes: i64, session_ends: Option<DateTime<Utc>>) -> bool {
    let Some(session_ends) = session_ends else { return false };
    if minutes <= 0 || secrets.is_empty() {
        return false;
    }
    let now = Utc::now();
    let latest = (now + Duration::minutes(minutes)).min(session_ends);
    let entries = read_entries(dir);
    secrets.iter().all(|s| {
        let subject = program.subject(s);
        entries
            .iter()
            .filter(|e| e.subject == subject)
            .filter_map(|e| B64.decode(&e.token).ok())
            .filter_map(|t| crate::policy::app_read_token_expires(subject.as_bytes(), &t))
            .any(|ends| ends > now && ends <= latest)
    })
}

/// Remembers the approval just given in this process (it signs it) for this program and `secrets`.
/// False when nothing was remembered (off, no session, or no approval here to sign with).
pub fn remember_in(dir: &Path, program: &Program, secrets: &[String], minutes: i64, session_ends: Option<DateTime<Utc>>) -> Result<bool> {
    let Some(session_ends) = session_ends else { return Ok(false) };
    if minutes <= 0 || secrets.is_empty() {
        return Ok(false);
    }
    let now = Utc::now();
    let ends = (now + Duration::minutes(minutes)).min(session_ends);
    let mut entries: Vec<Entry> = read_entries(dir).into_iter().filter(|e| e.ends > now.timestamp()).collect();
    for s in secrets {
        let subject = program.subject(s);
        let Some(token) = crate::policy::app_read_token(subject.as_bytes(), ends) else { return Ok(false) };
        entries.retain(|e| e.subject != subject);
        entries.push(Entry { subject, ends: ends.timestamp(), token: B64.encode(token) });
    }
    let extra = entries.len().saturating_sub(MAX_ENTRIES);
    entries.drain(..extra);
    let json = serde_json::to_vec(&entries).map_err(|e| crate::Error::msg(e.to_string()))?;
    let data = platform::current().data_protector().protect(&json, ENTROPY)?;
    fs::create_dir_all(dir)?;
    fs::write(dir.join(FILE), data)?;
    Ok(true)
}

/// Forgets every remembered approval (Keylo locked).
pub fn forget_in(dir: &Path) {
    let _ = fs::remove_file(dir.join(FILE));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn program() -> Program {
        Program { pid: 4242, started_ms: 1_700_000_000_000, path: "C:/apps/Fluxon.exe".into(), fingerprint: "fp-1".into() }
    }

    fn names(n: &[&str]) -> Vec<String> {
        n.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn its_off_until_turned_on_and_stays_in_range() {
        let mut c = KeyloConfig::default();
        assert_eq!(minutes(&c), 0);
        set_minutes(&mut c, 10);
        assert_eq!(minutes(&c), 10);
        set_minutes(&mut c, 600);
        assert_eq!(minutes(&c), MAX_MINUTES);
        set_minutes(&mut c, 0);
        assert!(!c.other.contains_key(SETTING));
    }

    #[test]
    fn it_holds_only_for_that_running_program_and_those_secrets() {
        let dir = crate::testing::setup();
        let session = Some(Utc::now() + Duration::minutes(15));
        let p = program();
        let two = names(&["Work/db", "Work/key@dev"]);
        assert!(!remembered_in(&dir, &p, &two, 10, session));
        assert!(remember_in(&dir, &p, &two, 10, session).unwrap());
        assert!(remembered_in(&dir, &p, &two, 10, session));
        assert!(remembered_in(&dir, &p, &names(&["work/DB"]), 10, session), "one of them, in any case");
        // A secret it didn't have, alone or among others, or the same one in another environment.
        assert!(!remembered_in(&dir, &p, &names(&["Work/db", "Home/bank"]), 10, session));
        assert!(!remembered_in(&dir, &p, &names(&["Work/key@prod"]), 10, session));
        assert!(!remembered_in(&dir, &p, &[], 10, session));
        // Restarted (a new id, or the same id used again), another program, or a changed file.
        for other in [
            Program { pid: 4243, ..p.clone() },
            Program { started_ms: p.started_ms + 1, ..p.clone() },
            Program { path: "C:/apps/other.exe".into(), ..p.clone() },
            Program { fingerprint: "fp-2".into(), ..p.clone() },
        ] {
            assert!(!remembered_in(&dir, &other, &two, 10, session), "{other:?}");
        }
        // A second approval adds to the first.
        assert!(remember_in(&dir, &p, &names(&["Home/bank"]), 10, session).unwrap());
        assert!(remembered_in(&dir, &p, &names(&["Work/db", "Home/bank"]), 10, session));
    }

    #[test]
    fn it_ends_with_the_session_the_setting_and_a_lock() {
        let dir = crate::testing::setup();
        let p = program();
        let one = names(&["Work/db"]);
        let session = Some(Utc::now() + Duration::minutes(15));
        assert!(!remember_in(&dir, &p, &one, 0, session).unwrap());
        assert!(!remember_in(&dir, &p, &one, 10, None).unwrap());
        assert!(!dir.join(FILE).exists());
        assert!(remember_in(&dir, &p, &one, 10, session).unwrap());
        assert!(!remembered_in(&dir, &p, &one, 10, None), "locked");
        assert!(!remembered_in(&dir, &p, &one, 0, session), "turned off since");
        assert!(!remembered_in(&dir, &p, &one, 5, session), "shortened since");
        assert!(!remembered_in(&dir, &p, &one, 10, Some(Utc::now() + Duration::minutes(2))), "past the session");
        forget_in(&dir);
        assert!(!remembered_in(&dir, &p, &one, 10, session), "forgotten");
    }

    #[test]
    fn a_made_up_file_doesnt_count() {
        let dir = crate::testing::setup();
        let p = program();
        let one = names(&["Work/db"]);
        let session = Some(Utc::now() + Duration::minutes(15));
        remember_in(&dir, &p, &one, 10, session).unwrap();
        let entries = read_entries(&dir);
        fs::write(dir.join(FILE), serde_json::to_vec(&entries).unwrap()).unwrap();
        assert!(!remembered_in(&dir, &p, &one, 10, session));
    }

    #[test]
    fn shells_are_never_remembered() {
        for s in ["C:\\Windows\\System32\\cmd.exe", "/usr/bin/bash", "pwsh", "/bin/zsh"] {
            assert!(is_shell(s), "{s}");
        }
        for s in ["C:\\apps\\Fluxon.exe", "/usr/bin/node", "/opt/bashful/bin/app"] {
            assert!(!is_shell(s), "{s}");
        }
        assert_eq!(program().name(), "Fluxon");
    }
}
