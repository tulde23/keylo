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
        let _ = fs::remove_file(record_path_in(&self.data_dir, &self.id));
        let _ = fs::remove_file(probe_path_in(&self.data_dir, &self.id));
    }
}

/// Registers a sandbox running as `key_id`, started by `shell_pid`, whose key lapses at `expires`.
/// Also prunes records their shells never removed (crashed) once they're stale.
pub fn register(key_id: &str, shell_pid: u32, expires: chrono::DateTime<chrono::Utc>) -> Result<Registration> {
    register_in(&paths::data_dir(), key_id, shell_pid, expires)
}

pub fn register_in(data_dir: &Path, key_id: &str, shell_pid: u32, expires: chrono::DateTime<chrono::Utc>) -> Result<Registration> {
    let dir = dir_in(data_dir);
    fs::create_dir_all(&dir)?;
    prune(data_dir);
    let id = uuid::Uuid::new_v4().simple().to_string();
    let nonce = hex::encode(rand::random::<[u8; 32]>());
    // The probe first: a record without its probe would read as "inside" to everyone.
    fs::write(probe_path_in(data_dir, &id), &nonce)?;
    let record = Record {
        id: id.clone(),
        key_id: key_id.to_string(),
        shell_pid,
        probe_hash: hash(&nonce),
        stale_after: (expires + chrono::Duration::days(1)).to_rfc3339(),
    };
    fs::write(record_path_in(data_dir, &id), serde_json::to_vec_pretty(&record).unwrap())?;
    Ok(Registration { data_dir: data_dir.to_path_buf(), id })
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
/// contents (None if it can't be read); `ancestors` are this process's ancestor pids.
pub fn detect(records: &[Record], read_probe: &dyn Fn(&str) -> Option<String>, ancestors: &[u32]) -> Option<String> {
    records
        .iter()
        .find(|r| {
            let hidden = read_probe(&r.id).is_none_or(|n| hash(n.trim()) != r.probe_hash);
            hidden || ancestors.contains(&r.shell_pid)
        })
        .map(|r| r.key_id.clone())
}

fn detect_now(data_dir: &Path) -> Option<String> {
    let records = records_in(data_dir);
    if records.is_empty() {
        return None;
    }
    let ancestors: Vec<u32> = if crate::platform::is_installed() {
        crate::platform::current().processes().current(32).into_iter().map(|p| p.process_id).collect()
    } else {
        Vec::new()
    };
    detect(&records, &|id| fs::read_to_string(probe_path_in(data_dir, id)).ok(), &ancestors)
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
        Record { id: id.into(), key_id: key.into(), shell_pid: pid, probe_hash: hash(nonce), stale_after: String::new() }
    }

    #[test]
    fn outside_every_probe_reads_back() {
        let records = [rec("a", "k1", 100, "n1"), rec("b", "k2", 200, "n2")];
        let read = |id: &str| Some(if id == "a" { "n1".to_string() } else { "n2".to_string() });
        assert_eq!(detect(&records, &read, &[1, 50]), None);
    }

    #[test]
    fn a_masked_or_unreadable_probe_means_inside_that_sandbox() {
        let records = [rec("a", "k1", 100, "n1"), rec("b", "k2", 200, "n2")];
        // bubblewrap: the probe is /dev/null (empty)
        let masked = |id: &str| Some(if id == "a" { "n1".to_string() } else { String::new() });
        assert_eq!(detect(&records, &masked, &[]), Some("k2".into()));
        // sandbox-exec: reading it is denied
        let denied = |id: &str| (id == "b").then(|| "n2".to_string());
        assert_eq!(detect(&records, &denied, &[]), Some("k1".into()));
    }

    #[test]
    fn without_a_kernel_sandbox_the_process_tree_decides() {
        let records = [rec("a", "k1", 100, "n1")];
        let read = |_: &str| Some("n1".to_string());
        assert_eq!(detect(&records, &read, &[7, 100, 1]), Some("k1".into()));
        assert_eq!(detect(&records, &read, &[7, 1]), None);
    }

    #[test]
    fn registration_writes_and_removes_its_files() {
        let data = crate::testing::setup();
        let expires = chrono::Utc::now() + chrono::Duration::days(1);
        let reg = register_in(&data, "key1", 4242, expires).unwrap();
        let probe = reg.probe_path();
        assert!(probe.is_file());
        let records = records_in(&data);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].key_id, "key1");
        // Read from outside: not locked.
        assert_eq!(detect_now(&data), None);
        // Masked (as inside the sandbox): locked to its key.
        fs::write(&probe, "").unwrap();
        assert_eq!(detect_now(&data), Some("key1".into()));
        drop(reg);
        assert!(records_in(&data).is_empty() && !probe.exists());
    }

    #[test]
    fn stale_records_are_pruned_on_the_next_registration() {
        let data = crate::testing::setup();
        let old = register_in(&data, "old", 1, chrono::Utc::now() - chrono::Duration::days(3)).unwrap();
        std::mem::forget(old); // as if its shell crashed
        let _new = register_in(&data, "new", 2, chrono::Utc::now() + chrono::Duration::days(1)).unwrap();
        let keys: Vec<_> = records_in(&data).into_iter().map(|r| r.key_id).collect();
        assert_eq!(keys, vec!["new".to_string()]);
    }
}
