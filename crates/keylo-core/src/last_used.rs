//! When each secret was last used: its value shown, copied, filled, run or read by an agent, here or
//! (with sync) on another device. `last-used.json` in the data folder, `{ "work/db": "2026-12-10T…" }`
//! by lowercase name. Names and times only, never values.
//!
//! Every read goes through the audit log ([`crate::access::audit_in`]), which notes it here. With
//! sync, other devices' reads arrive in the shared activity ([`crate::sync::activity`]), which notes
//! them here too. So each device keeps its own file (it isn't synced), and they agree.
//!
//! The audit log keeps a year at most; this keeps one time per secret for as long as the secret
//! exists. A rename moves its time; a delete drops it.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::path::Path;

use chrono::{DateTime, Utc};

use crate::Result;

pub const FILE: &str = "last-used.json";
const LOCK: &str = "last-used.lock";

/// Every secret's last use, by lowercase name.
pub fn all(dir: &Path) -> BTreeMap<String, DateTime<Utc>> {
    fs::read_to_string(dir.join(FILE))
        .ok()
        .and_then(|s| serde_json::from_str(s.trim_start_matches('\u{feff}')).ok())
        .unwrap_or_default()
}

/// The last use of `name`, if Keylo has seen one.
pub fn of(dir: &Path, name: &str) -> Option<DateTime<Utc>> {
    all(dir).get(&name.to_lowercase()).copied()
}

/// Notes uses: each name at its time, kept only when it's later than what's there. A name may carry
/// an environment ("orders-db@prod"); the use counts for the secret.
pub fn note<'a>(dir: &Path, uses: impl IntoIterator<Item = (&'a str, DateTime<Utc>)>) -> Result<()> {
    let uses: Vec<(String, DateTime<Utc>)> = uses.into_iter().map(|(n, t)| (key(n), t)).filter(|(n, _)| !n.is_empty()).collect();
    if uses.is_empty() {
        return Ok(());
    }
    edit(dir, |map| {
        let mut changed = false;
        for (name, time) in uses {
            if map.get(&name).is_none_or(|t| *t < time) {
                map.insert(name, time);
                changed = true;
            }
        }
        changed
    })
}

/// A secret moved from `from` to `to`: its time goes with it.
pub fn rename(dir: &Path, from: &str, to: &str) -> Result<()> {
    let (from, to) = (from.to_lowercase(), to.to_lowercase());
    if from == to {
        return Ok(());
    }
    edit(dir, |map| match map.remove(&from) {
        Some(t) => {
            let keep = map.get(&to).map_or(t, |u| (*u).max(t));
            map.insert(to, keep);
            true
        }
        None => false,
    })
}

/// A secret was deleted: its time goes too.
pub fn forget(dir: &Path, name: &str) -> Result<()> {
    let name = name.to_lowercase();
    edit(dir, |map| map.remove(&name).is_some())
}

/// The secret a logged name is for: "orders-db@prod" is "orders-db". Lowercase.
fn key(logged: &str) -> String {
    let name = logged.trim();
    let name = match name.rsplit_once('@') {
        Some((n, env)) if !n.is_empty() && !env.contains('/') => n,
        _ => name,
    };
    name.to_lowercase()
}

/// Reads, changes and writes the file under a lock (the app, the CLI and MCP servers can all note a
/// use at once). Android has no file locks in Rust's std; there the app is the only writer.
fn edit(dir: &Path, change: impl FnOnce(&mut BTreeMap<String, DateTime<Utc>>) -> bool) -> Result<()> {
    // Tests that don't set KEYLO_HOME must never reach the real data folder.
    #[cfg(test)]
    if std::env::var_os("KEYLO_HOME").is_none() && dir == crate::paths::data_dir() {
        return Ok(());
    }
    fs::create_dir_all(dir)?;
    let lock = OpenOptions::new().create(true).truncate(false).write(true).open(dir.join(LOCK))?;
    match lock.lock() {
        Err(e) if e.kind() == std::io::ErrorKind::Unsupported => {}
        other => other?,
    }
    let mut map = all(dir);
    if change(&mut map) {
        crate::account_kind::write_atomic(&dir.join(FILE), serde_json::to_string(&map).unwrap_or_default().as_bytes())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

    #[test]
    fn keeps_the_latest_use_and_follows_renames_and_deletes() {
        let dir = crate::testing::setup();
        let now = Utc::now();
        note(&dir, [("Work/DB", now - Duration::days(3))]).unwrap();
        note(&dir, [("work/db", now - Duration::days(5))]).unwrap();
        assert_eq!(of(&dir, "work/db"), Some(now - Duration::days(3)), "an older use doesn't replace a newer one");
        note(&dir, [("work/db@prod", now)]).unwrap();
        assert_eq!(of(&dir, "WORK/db"), Some(now), "a use in an environment counts for the secret");

        rename(&dir, "work/db", "home/db").unwrap();
        assert_eq!(of(&dir, "work/db"), None);
        assert_eq!(of(&dir, "home/db"), Some(now));
        forget(&dir, "home/db").unwrap();
        assert!(all(&dir).is_empty());
    }
}
