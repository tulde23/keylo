//! **Sandbox key lock**: inside a `keylo shell` sandbox, only that sandbox's access key works.
//!
//! A sandbox's key bounds what its agent may use, but other keys can be within reach: the apps Keylo
//! connects keep their own key in their settings (`~/.codex/config.toml`, `~/.gemini/settings.json`,
//! `~/.claude.json`…), and an agent started in the sandbox loads those settings. Without this lock,
//! `keylo shell --secret X -- codex` would hand Codex its standing key's whole scope, not just X; and
//! a process that cleared `KEYLO_ACCESS_KEY` and `KEYLO_NO_AMBIENT` could ride your unlock.
//!
//! `keylo shell` registers each sandbox in `sandbox-locks/` in Keylo's data folder: a record naming its
//! key, and a **probe** file holding a random nonce (the record keeps only its hash). Inside the
//! sandbox the folder is read-only and the sandbox's own probe is masked (`/dev/null` under bubblewrap;
//! a read deny under `sandbox-exec`; under Landlock, every file in the folder is granted but the
//! probe, see [`crate::sandbox_landlock`]), so a process is inside sandbox S exactly when it can't read S's
//! probe back. That view is inherited by every descendant, detached or not, so it can't be escaped by
//! daemonizing. Where there's no kernel sandbox (Windows, or no `--isolate-fs`/kernel network), the
//! fallback is the process tree: a process descended from the shell is inside.
//!
//! **On Windows** the shell also puts the sandbox in a named **job object** (see
//! `keylo_platform::enter_sandbox_job`) that a process inside can neither leave nor loosen, so a
//! process started from the sandbox stays inside even after it clears its environment and its parent
//! exits. The shell holds its record and probe open without delete or write sharing, so a process
//! inside can't remove them while the sandbox runs. What a job can't hold: a program started for the
//! sandbox by a Windows service (Task Scheduler, WMI, a COM server), which then runs as you, outside.
//!
//! A record whose shell is gone without removing it (the shell crashed, or was killed — possibly by
//! the sandbox itself, to drop its job) is **reaped** by the next Keylo process: the record goes, the
//! sandbox's key is revoked, and the unlock session ends, so whatever escaped can't ride your unlock.
//!
//! Inside a sandbox, [`crate::access::from_environment`] accepts only the sandbox's key, and the gate
//! is sealed (no ambient unlock), whatever the environment says.

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{paths, Result};

pub const DIR_NAME: &str = "sandbox-locks";

/// One live sandbox, as `keylo shell` registered it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Record {
    pub id: String,
    pub key_id: String,
    /// The `keylo shell` process, for the process-tree fallback.
    pub shell_pid: u32,
    /// SHA-256 (hex) of the probe's nonce.
    pub probe_hash: String,
    /// When the record may be pruned if the shell never removed it (its key's expiry, plus a day).
    pub stale_after: String,
    /// Windows: the job object the sandbox runs in (`Local\KeyloSandbox-…`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job: Option<String>,
}

pub fn dir_in(data_dir: &Path) -> PathBuf {
    data_dir.join(DIR_NAME)
}

pub fn probe_path_in(data_dir: &Path, id: &str) -> PathBuf {
    dir_in(data_dir).join(format!("{id}.probe"))
}

fn record_path_in(data_dir: &Path, id: &str) -> PathBuf {
    dir_in(data_dir).join(format!("{id}.json"))
}

fn hash(nonce: &str) -> String {
    hex::encode(Sha256::digest(nonce.as_bytes()))
}

/// A registered sandbox. Dropping it removes the record and the probe.
pub struct Registration {
    data_dir: PathBuf,
    pub id: String,
    /// The record and probe, held open (on Windows without delete or write sharing, so a process
    /// inside the sandbox can't remove or rewrite them while it runs).
    held: Vec<fs::File>,
}

impl Registration {
    /// The probe the sandbox must hide from its own processes.
    pub fn probe_path(&self) -> PathBuf {
        probe_path_in(&self.data_dir, &self.id)
    }
    /// The folder the sandbox must make read-only.
    pub fn dir(&self) -> PathBuf {
        dir_in(&self.data_dir)
    }
}

impl Drop for Registration {
    fn drop(&mut self) {
        self.held.clear(); // close them first, or Windows won't delete them
        let _ = fs::remove_file(record_path_in(&self.data_dir, &self.id));
        let _ = fs::remove_file(probe_path_in(&self.data_dir, &self.id));
    }
}

/// Registers a sandbox running as `key_id`, started by `shell_pid`, whose key lapses at `expires`;
/// `job` names the Windows job object it runs in. Also prunes records their shells never removed
/// (crashed) once they're stale.
pub fn register(key_id: &str, shell_pid: u32, expires: chrono::DateTime<chrono::Utc>, job: Option<String>) -> Result<Registration> {
    register_in(&paths::data_dir(), key_id, shell_pid, expires, job)
}

/// A fresh id for a sandbox (also used to name its job object before it registers).
pub fn new_id() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}

pub fn register_in(data_dir: &Path, key_id: &str, shell_pid: u32, expires: chrono::DateTime<chrono::Utc>, job: Option<String>) -> Result<Registration> {
    register_as(data_dir, &new_id(), key_id, shell_pid, expires, job)
}

pub fn register_as(data_dir: &Path, id: &str, key_id: &str, shell_pid: u32, expires: chrono::DateTime<chrono::Utc>, job: Option<String>) -> Result<Registration> {
    let dir = dir_in(data_dir);
    fs::create_dir_all(&dir)?;
    prune(data_dir);
    let nonce = hex::encode(rand::random::<[u8; 32]>());
    let mut reg = Registration { data_dir: data_dir.to_path_buf(), id: id.to_string(), held: Vec::new() };
    // The probe first: a record without its probe would read as "inside" to everyone.
    reg.held.push(write_held(&probe_path_in(data_dir, id), nonce.as_bytes())?);
    let record = Record {
        id: id.to_string(),
        key_id: key_id.to_string(),
        shell_pid,
        probe_hash: hash(&nonce),
        stale_after: (expires + chrono::Duration::days(1)).to_rfc3339(),
        job,
    };
    reg.held.push(write_held(&record_path_in(data_dir, id), &serde_json::to_vec_pretty(&record).unwrap())?);
    Ok(reg)
}

/// Writes a new file and keeps it open. On Windows others may only read it while it's open: they
/// can't delete, rename or rewrite it.
fn write_held(path: &Path, bytes: &[u8]) -> Result<fs::File> {
    use std::io::Write;
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.share_mode(0x1); // FILE_SHARE_READ only
    }
    let mut f = options.open(path)?;
    f.write_all(bytes)?;
    f.flush()?;
    Ok(f)
}

fn records_in(data_dir: &Path) -> Vec<Record> {
    let Ok(entries) = fs::read_dir(dir_in(data_dir)) else { return Vec::new() };
    entries
        .flatten()
        .filter(|e| e.path().extension().is_some_and(|x| x == "json"))
        .filter_map(|e| fs::read(e.path()).ok())
        .filter_map(|b| serde_json::from_slice::<Record>(&b).ok())
        .collect()
}

fn prune(data_dir: &Path) {
    let now = chrono::Utc::now();
    for r in records_in(data_dir) {
        let stale = chrono::DateTime::parse_from_rfc3339(&r.stale_after).is_ok_and(|t| t < now);
        if stale {
            let _ = fs::remove_file(record_path_in(data_dir, &r.id));
            let _ = fs::remove_file(probe_path_in(data_dir, &r.id));
        }
    }
}

/// The key this process is locked to, if it runs inside a sandbox: `read_probe` returns a probe's
/// contents (None if it can't be read); `ancestors` are this process's ancestor pids; `in_job` says
/// whether this process is in a named job object (Windows).
pub fn detect(records: &[Record], read_probe: &dyn Fn(&str) -> Option<String>, ancestors: &[u32], in_job: &dyn Fn(&str) -> bool) -> Option<String> {
    records
        .iter()
        .find(|r| {
            let hidden = read_probe(&r.id).is_none_or(|n| hash(n.trim()) != r.probe_hash);
            hidden || ancestors.contains(&r.shell_pid) || r.job.as_deref().is_some_and(in_job)
        })
        .map(|r| r.key_id.clone())
}

/// Reaps the records whose shell is gone (`running` says it isn't) without removing them: each one's
/// record and probe are deleted and its key revoked. Returns the reaped records; when there are any,
/// the caller ends the unlock session too (see [`detect_now`]).
pub fn reap_in(data_dir: &Path, running: &dyn Fn(u32) -> Option<bool>) -> Vec<Record> {
    let mut reaped = Vec::new();
    for r in records_in(data_dir) {
        if running(r.shell_pid) != Some(false) {
            continue;
        }
        // A record we can't delete is still held open by a live shell (Windows): not an orphan.
        if fs::remove_file(record_path_in(data_dir, &r.id)).is_err() {
            continue;
        }
        let _ = fs::remove_file(probe_path_in(data_dir, &r.id));
        let _ = crate::policy::revoke_in(data_dir, &r.key_id);
        reaped.push(r);
    }
    reaped
}

/// The files that hold an unlock: the presence session, the change window, and the master-passphrase
/// vault's shared session.
pub const SESSION_FILES: &[&str] = &["session.bin", "change-window.bin", "keylo-session.bin"];

fn detect_now(data_dir: &Path) -> Option<String> {
    if !dir_in(data_dir).is_dir() {
        return None;
    }
    let installed = crate::platform::is_installed();
    if installed {
        let processes = crate::platform::current().processes();
        if !reap_in(data_dir, &|pid| processes.is_running(pid)).is_empty() {
            // A sandbox ended without closing (crashed, or was killed from inside to drop its job):
            // what it started may be running outside it now. End the unlock so it can't ride it.
            for f in SESSION_FILES {
                let _ = fs::remove_file(data_dir.join(f));
            }
            crate::diag::warn("sandbox", "A sandbox ended without closing: its key is revoked and Keylo is locked.");
        }
    }
    let records = records_in(data_dir);
    if records.is_empty() {
        return None;
    }
    let (ancestors, in_job): (Vec<u32>, Box<dyn Fn(&str) -> bool>) = if installed {
        let p = crate::platform::current().processes();
        (p.current(32).into_iter().map(|a| a.process_id).collect(), Box::new(move |name: &str| p.in_job(name)))
    } else {
        (Vec::new(), Box::new(|_: &str| false))
    };
    detect(&records, &|id| fs::read_to_string(probe_path_in(data_dir, id)).ok(), &ancestors, &*in_job)
}

/// The sandbox key this process is locked to, if it runs inside a sandbox. Worked out once per
/// process (a process doesn't move into or out of a sandbox).
pub fn current() -> Option<String> {
    #[cfg(test)]
    {
        detect_now(&paths::data_dir())
    }
    #[cfg(not(test))]
    {
        static LOCK: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
        LOCK.get_or_init(|| detect_now(&paths::data_dir())).clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(id: &str, key: &str, pid: u32, nonce: &str) -> Record {
        Record { id: id.into(), key_id: key.into(), shell_pid: pid, probe_hash: hash(nonce), stale_after: String::new(), job: None }
    }

    #[test]
    fn outside_every_probe_reads_back() {
        let records = [rec("a", "k1", 100, "n1"), rec("b", "k2", 200, "n2")];
        let read = |id: &str| Some(if id == "a" { "n1".to_string() } else { "n2".to_string() });
        assert_eq!(detect(&records, &read, &[1, 50], &|_| false), None);
    }

    #[test]
    fn a_masked_or_unreadable_probe_means_inside_that_sandbox() {
        let records = [rec("a", "k1", 100, "n1"), rec("b", "k2", 200, "n2")];
        // bubblewrap: the probe is /dev/null (empty)
        let masked = |id: &str| Some(if id == "a" { "n1".to_string() } else { String::new() });
        assert_eq!(detect(&records, &masked, &[], &|_| false), Some("k2".into()));
        // sandbox-exec: reading it is denied
        let denied = |id: &str| (id == "b").then(|| "n2".to_string());
        assert_eq!(detect(&records, &denied, &[], &|_| false), Some("k1".into()));
    }

    #[test]
    fn without_a_kernel_sandbox_the_process_tree_decides() {
        let records = [rec("a", "k1", 100, "n1")];
        let read = |_: &str| Some("n1".to_string());
        assert_eq!(detect(&records, &read, &[7, 100, 1], &|_| false), Some("k1".into()));
        assert_eq!(detect(&records, &read, &[7, 1], &|_| false), None);
    }

    #[test]
    fn registration_writes_and_removes_its_files() {
        let data = crate::testing::setup();
        let expires = chrono::Utc::now() + chrono::Duration::days(1);
        let reg = register_in(&data, "key1", 4242, expires, None).unwrap();
        let probe = reg.probe_path();
        assert!(probe.is_file());
        let records = records_in(&data);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].key_id, "key1");
        // Read from outside: not locked.
        assert_eq!(detect_now(&data), None);
        // Masked (as inside the sandbox): locked to its key. (The shell holds it open; let go first.)
        let mut reg = reg;
        reg.held.clear();
        fs::write(&probe, "").unwrap();
        assert_eq!(detect_now(&data), Some("key1".into()));
        drop(reg);
        assert!(records_in(&data).is_empty() && !probe.exists());
    }

    #[test]
    fn stale_records_are_pruned_on_the_next_registration() {
        let data = crate::testing::setup();
        let old = register_in(&data, "old", 1, chrono::Utc::now() - chrono::Duration::days(3), None).unwrap();
        let mut old = old;
        old.held.clear(); // as if its shell crashed: the handles close, the files stay
        std::mem::forget(old);
        let _new = register_in(&data, "new", 2, chrono::Utc::now() + chrono::Duration::days(1), None).unwrap();
        let keys: Vec<_> = records_in(&data).into_iter().map(|r| r.key_id).collect();
        assert_eq!(keys, vec!["new".to_string()]);
    }

    // The finding (Windows): a process in the sandbox cleared KEYLO_ACCESS_KEY and KEYLO_NO_AMBIENT and
    // started a program whose parent then exited, so neither the environment nor the process tree
    // placed it inside. Job membership still does.
    #[test]
    fn a_process_in_the_sandboxs_job_is_inside_whatever_its_ancestry() {
        let mut r = rec("a", "k1", 100, "n1");
        r.job = Some(r"Local\KeyloSandbox-a".into());
        let read = |_: &str| Some("n1".to_string());
        assert_eq!(detect(std::slice::from_ref(&r), &read, &[7, 1], &|j| j == r"Local\KeyloSandbox-a"), Some("k1".into()));
        assert_eq!(detect(&[r], &read, &[7, 1], &|_| false), None);
    }

    // And deleting the lock records to look outside: refused while the shell runs (Windows), and a
    // record left behind by a shell that's gone is reaped, its key revoked.
    #[test]
    fn records_are_held_while_the_shell_runs_and_orphans_are_reaped() {
        let data = crate::testing::setup();
        let expires = chrono::Utc::now() + chrono::Duration::days(1);
        let reg = register_in(&data, "key1", 4242, expires, None).unwrap();
        let record = record_path_in(&data, &reg.id);
        #[cfg(windows)]
        {
            assert!(fs::remove_file(&record).is_err(), "a live sandbox's record can't be deleted");
            assert!(fs::write(&record, "{}").is_err(), "nor rewritten");
            assert!(fs::remove_file(reg.probe_path()).is_err(), "nor its probe");
        }
        // The shell is running: nothing is reaped.
        assert!(reap_in(&data, &|_| Some(true)).is_empty());
        assert!(reap_in(&data, &|_| None).is_empty(), "can't tell: leave it");
        // Its shell died without cleaning up (simulated: the handles closed, the files stay).
        let id = reg.id.clone();
        let mut reg = reg;
        reg.held.clear();
        std::mem::forget(reg);
        let reaped = reap_in(&data, &|pid| Some(pid != 4242));
        assert_eq!(reaped.len(), 1);
        assert!(!record_path_in(&data, &id).exists() && !probe_path_in(&data, &id).exists());
        assert!(crate::policy::revoked_in(&data).contains(&"key1".to_string()));
        let _ = record;
    }
}
