//! Keylo's diagnostic log: errors, warnings and notable events from the app, the keylo command and
//! its MCP servers, for troubleshooting. Separate from the audit log (security events).
//!
//! `<data folder>/logs/keylo.log`, one line per entry:
//! `2026-12-04T11:20:31.123-05:00 WARN  app[1234] command: message`. When it would grow past
//! [`MAX_FILE_BYTES`] it moves to keylo.1.log (older ones shift up, keeping [`ROTATED_FILES`]), so
//! the log stays under ~5 MiB.
//!
//! Several processes append at once (the app, the keylo command, an MCP server per agent): each
//! entry is one append of a whole line, and rotation takes a short lock file so two processes
//! don't both rotate. Logging never fails or panics its caller; errors are swallowed.
//!
//! Messages go through [`crate::redactor::mask_credentials`] before they're written, and secret
//! values must never be passed in the first place. Nothing is written until [`init`] names the
//! process, so tests and library users that don't call it never touch the real log.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Duration, SystemTime};

use serde::Serialize;

use crate::paths;

/// The current file's size limit.
pub const MAX_FILE_BYTES: u64 = 1024 * 1024;
/// How many rotated files to keep (keylo.1.log … keylo.4.log).
pub const ROTATED_FILES: usize = 4;
/// A single message's limit, in bytes.
pub const MAX_MESSAGE_BYTES: usize = 4096;
const FILE_NAME: &str = "keylo.log";
const ROTATE_LOCK: &str = "keylo.log.rotating";
/// A rotation lock older than this was left by a process that died mid-rotation.
const STALE_LOCK: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    Error,
    Warn,
    Info,
}

impl Level {
    pub fn as_str(self) -> &'static str {
        match self {
            Level::Error => "ERROR",
            Level::Warn => "WARN",
            Level::Info => "INFO",
        }
    }

    /// "error", "warn"/"warning" or "info", any case.
    pub fn parse(s: &str) -> Option<Level> {
        match s.trim().to_ascii_lowercase().as_str() {
            "error" | "err" => Some(Level::Error),
            "warn" | "warning" => Some(Level::Warn),
            "info" => Some(Level::Info),
            _ => None,
        }
    }
}

/// One parsed line.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Entry {
    pub time: String,
    pub level: Level,
    pub component: String,
    pub pid: u32,
    pub target: String,
    pub message: String,
}

impl Entry {
    /// The entry as its log line (without the newline).
    pub fn line(&self) -> String {
        format!("{} {:<5} {}[{}] {}: {}", self.time, self.level.as_str(), self.component, self.pid, self.target, self.message)
    }
}

static COMPONENT: OnceLock<String> = OnceLock::new();

/// Names this process ("app", "cli", "mcp") and turns logging on. Call once at startup.
pub fn init(component: &str) {
    let _ = COMPONENT.set(component.to_string());
}

/// The log folder (`<data folder>/logs`).
pub fn dir() -> PathBuf {
    paths::data_dir().join("logs")
}

/// The current log file.
pub fn path() -> PathBuf {
    dir().join(FILE_NAME)
}

pub fn error(target: &str, message: impl AsRef<str>) {
    log(Level::Error, target, message.as_ref());
}

pub fn warn(target: &str, message: impl AsRef<str>) {
    log(Level::Warn, target, message.as_ref());
}

pub fn info(target: &str, message: impl AsRef<str>) {
    log(Level::Info, target, message.as_ref());
}

/// Logs an error handed back to a person or agent: refusals, cancellations and "locked" are part of
/// normal use (INFO); anything else is a WARN.
pub fn log_error(target: &str, e: &crate::Error) {
    let text = e.to_string();
    let normal = matches!(e, crate::Error::AccessDenied(_))
        || crate::contains_ic(&text, "locked")
        || crate::contains_ic(&text, "canceled");
    log(if normal { Level::Info } else { Level::Warn }, target, &text);
}

pub fn log(level: Level, target: &str, message: &str) {
    let Some(component) = COMPONENT.get() else { return };
    write_in(&dir(), MAX_FILE_BYTES, level, component, target, message);
}

/// Logs panics (message and location) at ERROR, then runs the previous hook.
pub fn install_panic_hook() {
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let what = info
            .payload()
            .downcast_ref::<&str>()
            .map(|s| s.to_string())
            .or_else(|| info.payload().downcast_ref::<String>().cloned())
            .unwrap_or_else(|| "panic".to_string());
        let at = info.location().map(|l| format!(" at {}:{}", l.file(), l.line())).unwrap_or_default();
        error("panic", format!("{what}{at}"));
        previous(info);
    }));
}

/// The newest entries first, across the current and rotated files, at `min_level` or more severe.
pub fn read(max_lines: usize, min_level: Level) -> Vec<Entry> {
    read_in(&dir(), max_lines, min_level)
}

/// Deletes every log file; returns the ones removed.
pub fn clear() -> Vec<PathBuf> {
    clear_in(&dir())
}

/// The current file and the rotated ones, newest first (whether or not they exist).
pub fn files_in(dir: &Path) -> Vec<PathBuf> {
    std::iter::once(dir.join(FILE_NAME)).chain((1..=ROTATED_FILES).map(|i| rotated(dir, i))).collect()
}

fn rotated(dir: &Path, i: usize) -> PathBuf {
    dir.join(format!("keylo.{i}.log"))
}

/// What a message becomes in the log: credentials masked, one line, at most [`MAX_MESSAGE_BYTES`].
pub fn sanitize(message: &str) -> String {
    let masked = crate::redactor::mask_credentials(message);
    let mut one_line = masked.replace("\r\n", " ⏎ ").replace(['\n', '\r'], " ⏎ ");
    if one_line.len() > MAX_MESSAGE_BYTES {
        let mut end = MAX_MESSAGE_BYTES;
        while !one_line.is_char_boundary(end) {
            end -= 1;
        }
        one_line.truncate(end);
        one_line.push('…');
    }
    one_line
}

pub(crate) fn write_in(dir: &Path, max_bytes: u64, level: Level, component: &str, target: &str, message: &str) {
    let entry = Entry {
        time: chrono::Local::now().format("%Y-%m-%dT%H:%M:%S%.3f%:z").to_string(),
        level,
        component: component.to_string(),
        pid: std::process::id(),
        target: target.replace(['\n', '\r', ':', ' '], "_"),
        message: sanitize(message),
    };
    let mut line = entry.line();
    line.push('\n');
    if fs::create_dir_all(dir).is_err() {
        return;
    }
    let current = dir.join(FILE_NAME);
    if fs::metadata(&current).is_ok_and(|m| m.len() + line.len() as u64 > max_bytes) {
        rotate(dir, max_bytes, line.len() as u64);
    }
    // One write of the whole line in append mode: the OS places it at the end, so lines from
    // several processes don't interleave.
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&current) {
        let _ = f.write_all(line.as_bytes());
    }
}

/// Shifts keylo.log → keylo.1.log → … dropping the oldest. Under a lock file, so only one process
/// rotates; one that finds the lock taken just appends (the file runs a little over for a moment).
fn rotate(dir: &Path, max_bytes: u64, incoming: u64) {
    let lock = dir.join(ROTATE_LOCK);
    if OpenOptions::new().write(true).create_new(true).open(&lock).is_err() {
        let stale = fs::metadata(&lock)
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| SystemTime::now().duration_since(t).ok())
            .is_some_and(|age| age > STALE_LOCK);
        if !stale {
            return;
        }
        let _ = fs::remove_file(&lock);
        if OpenOptions::new().write(true).create_new(true).open(&lock).is_err() {
            return;
        }
    }
    let current = dir.join(FILE_NAME);
    // Another process may have rotated between our size check and taking the lock.
    if fs::metadata(&current).is_ok_and(|m| m.len() + incoming > max_bytes) {
        let _ = fs::remove_file(rotated(dir, ROTATED_FILES));
        for i in (1..ROTATED_FILES).rev() {
            let _ = fs::rename(rotated(dir, i), rotated(dir, i + 1));
        }
        let _ = fs::rename(&current, rotated(dir, 1));
    }
    let _ = fs::remove_file(&lock);
}

pub(crate) fn read_in(dir: &Path, max_lines: usize, min_level: Level) -> Vec<Entry> {
    let mut out = Vec::new();
    for file in files_in(dir) {
        let Ok(bytes) = fs::read(&file) else { continue };
        let text = String::from_utf8_lossy(&bytes);
        for line in text.lines().rev() {
            if out.len() >= max_lines {
                return out;
            }
            if let Some(e) = parse(line).filter(|e| e.level <= min_level) {
                out.push(e);
            }
        }
    }
    out
}

pub(crate) fn clear_in(dir: &Path) -> Vec<PathBuf> {
    files_in(dir).into_iter().filter(|f| fs::remove_file(f).is_ok()).collect()
}

/// Parses one log line; None for anything else.
pub fn parse(line: &str) -> Option<Entry> {
    let (time, rest) = line.split_once(' ')?;
    let rest = rest.trim_start();
    let (level, rest) = rest.split_once(' ')?;
    let level = Level::parse(level)?;
    let (who, rest) = rest.trim_start().split_once(' ')?;
    let (component, pid) = who.strip_suffix(']')?.split_once('[')?;
    let (target, message) = rest.split_once(": ").or_else(|| rest.strip_suffix(':').map(|t| (t, "")))?;
    Some(Entry {
        time: time.to_string(),
        level,
        component: component.to_string(),
        pid: pid.parse().ok()?,
        target: target.to_string(),
        message: message.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(dir: &Path, max: u64, level: Level, msg: &str) {
        write_in(dir, max, level, "test", "unit", msg);
    }

    #[test]
    fn writes_and_parses_a_line() {
        let dir = crate::testing::setup();
        write(&dir, MAX_FILE_BYTES, Level::Warn, "something failed");
        let text = fs::read_to_string(dir.join(FILE_NAME)).unwrap();
        assert!(text.contains(" WARN  test["), "{text}");
        let e = read_in(&dir, 10, Level::Info);
        assert_eq!(e.len(), 1);
        assert_eq!((e[0].level, e[0].component.as_str(), e[0].target.as_str(), e[0].message.as_str()), (Level::Warn, "test", "unit", "something failed"));
        assert_eq!(e[0].pid, std::process::id());
        assert_eq!(parse(&e[0].line()), Some(e[0].clone()));
    }

    #[test]
    fn rotation_keeps_n_files_and_reads_newest_first() {
        let dir = crate::testing::setup();
        // Each line is ~70 bytes; a 300-byte limit rotates every few lines.
        for i in 0..60 {
            write(&dir, 300, Level::Info, &format!("message number {i:03}"));
        }
        assert!(fs::metadata(dir.join(FILE_NAME)).unwrap().len() <= 300);
        for i in 1..=ROTATED_FILES {
            assert!(rotated(&dir, i).exists(), "keylo.{i}.log");
        }
        assert!(!rotated(&dir, ROTATED_FILES + 1).exists());
        let all = read_in(&dir, 1000, Level::Info);
        assert!(all.len() < 60, "the oldest were dropped");
        assert_eq!(all[0].message, "message number 059");
        let numbers: Vec<u32> = all.iter().map(|e| e.message[15..].parse().unwrap()).collect();
        assert!(numbers.windows(2).all(|w| w[0] == w[1] + 1), "newest first, contiguous: {numbers:?}");
        assert_eq!(read_in(&dir, 5, Level::Info).len(), 5);
        assert_eq!(clear_in(&dir).len(), 1 + ROTATED_FILES);
        assert!(read_in(&dir, 10, Level::Info).is_empty());
    }

    #[test]
    fn filters_by_level() {
        let dir = crate::testing::setup();
        write(&dir, MAX_FILE_BYTES, Level::Info, "i");
        write(&dir, MAX_FILE_BYTES, Level::Warn, "w");
        write(&dir, MAX_FILE_BYTES, Level::Error, "e");
        let msgs = |l| read_in(&dir, 10, l).into_iter().map(|e| e.message).collect::<Vec<_>>();
        assert_eq!(msgs(Level::Info), ["e", "w", "i"]);
        assert_eq!(msgs(Level::Warn), ["e", "w"]);
        assert_eq!(msgs(Level::Error), ["e"]);
    }

    #[test]
    fn scrubs_collapses_and_caps() {
        let dir = crate::testing::setup();
        write(&dir, MAX_FILE_BYTES, Level::Error, "call failed with ghp_0123456789abcdefghijklmnopqrstuvwxyz\nsecond line\r\nthird");
        let text = fs::read_to_string(dir.join(FILE_NAME)).unwrap();
        assert!(!text.contains("ghp_0123"), "{text}");
        assert_eq!(text.lines().count(), 1);
        let e = &read_in(&dir, 1, Level::Info)[0];
        assert_eq!(e.message, "call failed with [redacted] ⏎ second line ⏎ third");

        let long = sanitize(&"é".repeat(MAX_MESSAGE_BYTES));
        assert!(long.len() <= MAX_MESSAGE_BYTES + '…'.len_utf8() && long.ends_with('…'));
    }

    #[test]
    fn ignores_garbage_lines() {
        let dir = crate::testing::setup();
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join(FILE_NAME), "not a log line\n\n").unwrap();
        write(&dir, MAX_FILE_BYTES, Level::Info, "real");
        assert_eq!(read_in(&dir, 10, Level::Info).len(), 1);
    }

    #[test]
    fn concurrent_appends_keep_lines_whole() {
        let dir = crate::testing::setup();
        let threads: Vec<_> = (0..8)
            .map(|t| {
                let dir = dir.clone();
                std::thread::spawn(move || {
                    for i in 0..100 {
                        write(&dir, MAX_FILE_BYTES, Level::Info, &format!("thread {t} line {i} {}", "x".repeat(200)));
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        let text = fs::read_to_string(dir.join(FILE_NAME)).unwrap();
        assert_eq!(text.lines().count(), 800);
        assert!(text.lines().all(|l| parse(l).is_some_and(|e| e.message.ends_with(&"x".repeat(200)))));
    }

    #[test]
    fn nothing_is_written_before_init() {
        // The test binary never calls init(), so the public functions are no-ops here.
        assert!(COMPONENT.get().is_none());
    }
}
