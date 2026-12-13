//! The audit log's record of **changes**: secrets added, edited, deleted, imported or restored;
//! folders; allowlists and other policy; access keys; settings; and what a sync applied here. Each
//! is a line in `audit.log` beside the use entries ([`crate::access::audit`]), in the same shape
//! (time, operation, secrets, via, chain) plus `"kind": "change"`. Names only: which secret, which
//! fields, who, and from which process. Never a value, a digest of one, or anything a value could
//! be worked out from.
//!
//! Changes are recorded where writes are funnelled (the secret store, the folder catalog, the
//! config, policy documents, sync), so no front end can skip them.
//!
//! **Who.** Each front end names itself once at start ([`set_actor`]: "you (app)", "you (cli)",
//! "phone"); [`acting_as`] overrides that on one thread for a while.
//!
//! **Bulk.** A [`Batch`] gathers the changes made on its thread (an import, a restore, a folder
//! delete, a sync) into one summary entry: the operation, how many, the top-level folders, and the
//! paths (at most [`MAX_PATHS`]; `truncated` says how many more). So a bulk operation is one line of
//! bounded size, and the log is still pruned by age as before.
//!
//! **Failures.** An audit write that fails never fails or undoes the change. It goes to the
//! diagnostic log and is kept in memory; the next change recorded in that data folder appends it
//! first.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, RwLock};

use chrono::Local;
use serde::Serialize;

/// The `kind` of a change entry (use entries have none).
pub const KIND: &str = "change";
/// The most paths one entry lists; a bulk entry with more says how many it left out.
pub const MAX_PATHS: usize = 500;
/// Entries kept in memory after a failed write, to retry.
const MAX_PENDING: usize = 1000;

static ACTOR: RwLock<Option<String>> = RwLock::new(None);
static PENDING: Mutex<Vec<(PathBuf, String)>> = Mutex::new(Vec::new());
static NEXT_BATCH: AtomicU64 = AtomicU64::new(1);

thread_local! {
    static ACTING: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
    static BATCHES: RefCell<Vec<Open>> = const { RefCell::new(Vec::new()) };
}

// ---------------------------------------------------------------------------- who

/// Names who makes this process's changes: "you (app)", "you (cli)", "phone", "access key <name>".
pub fn set_actor(who: &str) {
    *ACTOR.write().unwrap_or_else(|e| e.into_inner()) = Some(who.to_string());
}

/// Who is making changes on this thread now ("keylo" if no front end said).
pub fn actor() -> String {
    ACTING
        .with(|a| a.borrow().last().cloned())
        .or_else(|| ACTOR.read().unwrap_or_else(|e| e.into_inner()).clone())
        .unwrap_or_else(|| "keylo".into())
}

/// While alive, changes on this thread are made by `who`.
#[must_use]
pub struct ActingAs(());

pub fn acting_as(who: &str) -> ActingAs {
    ACTING.with(|a| a.borrow_mut().push(who.to_string()));
    ActingAs(())
}

impl Drop for ActingAs {
    fn drop(&mut self) {
        ACTING.with(|a| drop(a.borrow_mut().pop()));
    }
}

// ---------------------------------------------------------------------------- what

/// One change: what was done to which secrets, folders or other things, and which fields changed.
#[derive(Debug, Clone, Default)]
pub struct Change {
    /// add, update, delete, move, policy-update, folder-create, key-create, settings…
    pub operation: String,
    /// Secret paths.
    pub secrets: Vec<String>,
    /// Folder paths.
    pub folders: Vec<String>,
    /// Anything else changed: an access key ("name (id)"), a policy document, a type.
    pub targets: Vec<String>,
    /// The names of the fields that changed (never their values).
    pub fields: Vec<String>,
    /// Secrets moved, `(old, new)`.
    pub moves: Vec<(String, String)>,
}

impl Change {
    pub fn new(operation: &str) -> Self {
        Change { operation: operation.to_string(), ..Default::default() }
    }
    pub fn secret(mut self, path: &str) -> Self {
        self.secrets.push(path.to_string());
        self
    }
    pub fn secrets(mut self, paths: &[String]) -> Self {
        self.secrets.extend(paths.iter().cloned());
        self
    }
    pub fn folder(mut self, path: &str) -> Self {
        self.folders.push(path.to_string());
        self
    }
    pub fn target(mut self, what: &str) -> Self {
        self.targets.push(what.to_string());
        self
    }
    pub fn fields<S: AsRef<str>>(mut self, names: &[S]) -> Self {
        self.fields.extend(names.iter().map(|s| s.as_ref().to_string()));
        self
    }
    pub fn moved(mut self, old: &str, new: &str) -> Self {
        self.moves.push((old.to_string(), new.to_string()));
        self
    }
}

/// Records `change` in the audit log in `dir`, by [`actor`]; or, inside a [`Batch`] for `dir` on this
/// thread, adds it to the batch's summary. Never fails (see the module docs).
pub fn record(dir: &Path, change: Change) {
    let change = match BATCHES.with(|b| {
        let mut batches = b.borrow_mut();
        match batches.iter_mut().rev().find(|o| o.dir == dir) {
            Some(open) => {
                open.add(change);
                None
            }
            None => Some(change),
        }
    }) {
        Some(c) => c,
        None => return,
    };
    let mut entry = Entry::now(&change.operation, actor());
    entry.secrets = change.secrets;
    entry.folders = change.folders;
    entry.target = (!change.targets.is_empty()).then(|| change.targets.join(", "));
    entry.fields = sorted_unique(change.fields);
    entry.moves = change.moves.into_iter().map(|(a, b)| [a, b]).collect();
    write(dir, &entry);
}

/// One bulk operation's changes, summarized into a single entry when it ends (dropped or
/// [`Batch::finish`]ed). While it's open, changes recorded on this thread for its data folder join it.
/// A batch with no changes writes nothing.
#[must_use]
pub struct Batch {
    id: u64,
}

struct Open {
    id: u64,
    dir: PathBuf,
    operation: String,
    actor: Option<String>,
    sources: Vec<String>,
    /// Lowercased path → (path, operation).
    secrets: BTreeMap<String, (String, String)>,
    folders: BTreeMap<String, (String, String)>,
    targets: BTreeSet<String>,
    fields: BTreeSet<String>,
    moves: Vec<(String, String)>,
}

impl Open {
    fn add(&mut self, c: Change) {
        for s in c.secrets {
            merge(&mut self.secrets, s, &c.operation);
        }
        for f in c.folders {
            merge(&mut self.folders, f, &c.operation);
        }
        self.targets.extend(c.targets);
        self.fields.extend(c.fields);
        for m in c.moves {
            self.add_move(m.0, m.1);
        }
    }

    fn add_move(&mut self, old: String, new: String) {
        // A move applied as "delete old, add new" (a sync) is one move.
        if self.secrets.get(&old.to_lowercase()).is_some_and(|(_, op)| op == "delete") {
            self.secrets.remove(&old.to_lowercase());
        }
        if self.secrets.get(&new.to_lowercase()).is_some_and(|(_, op)| op == "add") {
            self.secrets.remove(&new.to_lowercase());
        }
        if !self.moves.iter().any(|(a, b)| a == &old && b == &new) {
            self.moves.push((old, new));
        }
    }

    fn summary(self) -> Option<Entry> {
        if self.secrets.is_empty() && self.folders.is_empty() && self.targets.is_empty() && self.moves.is_empty() {
            return None;
        }
        let via = self.actor.unwrap_or_else(|| match self.sources.is_empty() {
            true => actor(),
            false => format!("sync from {}", self.sources.join(", ")),
        });
        let mut e = Entry::now(&self.operation, via);
        let mut counts: BTreeMap<String, usize> = BTreeMap::new();
        for (_, op) in self.secrets.values().chain(self.folders.values()) {
            *counts.entry(op.clone()).or_default() += 1;
        }
        if !self.moves.is_empty() {
            counts.insert("move".into(), self.moves.len());
        }
        let count = self.secrets.len() + self.folders.len() + self.moves.len();
        let mut top: BTreeSet<String> = BTreeSet::new();
        for p in self.secrets.values().map(|(p, _)| p).chain(self.moves.iter().map(|(_, n)| n)) {
            if crate::category::parent(p).is_some() {
                top.insert(crate::category::segments(p)[0].to_string());
            }
        }
        for (f, _) in self.folders.values() {
            if let Some(first) = crate::category::segments(f).first() {
                top.insert(first.to_string());
            }
        }
        top.remove("");
        let mut left = 0;
        let mut room = MAX_PATHS;
        let secrets = capped(self.secrets.into_values().map(|(p, _)| p).collect(), &mut room, &mut left);
        let folders = capped(self.folders.into_values().map(|(p, _)| p).collect(), &mut room, &mut left);
        let moves = capped(self.moves.into_iter().map(|(a, b)| [a, b]).collect(), &mut room, &mut left);
        e.secrets = secrets;
        e.folders = folders;
        e.moves = moves;
        e.target = (!self.targets.is_empty()).then(|| self.targets.into_iter().collect::<Vec<_>>().join(", "));
        e.fields = self.fields.into_iter().collect();
        e.count = Some(count);
        e.counts = counts;
        e.top_folders = top.into_iter().collect();
        e.truncated = (left > 0).then_some(left);
        Some(e)
    }
}

/// At most `room` of `all`; what's left out is added to `left`.
fn capped<T>(all: Vec<T>, room: &mut usize, left: &mut usize) -> Vec<T> {
    let n = all.len().min(*room);
    *room -= n;
    *left += all.len() - n;
    all.into_iter().take(n).collect()
}

/// Keeps one operation per path: a deletion wins, an addition edited afterwards stays an addition,
/// and an edit beats a policy-only edit.
fn merge(map: &mut BTreeMap<String, (String, String)>, path: String, op: &str) {
    let Some((_, existing)) = map.get_mut(&path.to_lowercase()) else {
        map.insert(path.to_lowercase(), (path, op.to_string()));
        return;
    };
    let merged = match (existing.as_str(), op) {
        (_, "delete") => "delete",
        ("add", _) => "add",
        ("delete", "add") => "update",
        ("update", _) | (_, "update") => "update",
        (e, _) => e,
    }
    .to_string();
    *existing = merged;
}

impl Batch {
    /// Opens a batch for `operation` ("import", "restore", "folder-delete", "sync-apply", …) on this
    /// thread, for the audit log in `dir`.
    pub fn begin(dir: &Path, operation: &str) -> Batch {
        let id = NEXT_BATCH.fetch_add(1, Ordering::Relaxed);
        BATCHES.with(|b| {
            b.borrow_mut().push(Open {
                id,
                dir: dir.to_path_buf(),
                operation: operation.to_string(),
                actor: None,
                sources: Vec::new(),
                secrets: BTreeMap::new(),
                folders: BTreeMap::new(),
                targets: BTreeSet::new(),
                fields: BTreeSet::new(),
                moves: Vec::new(),
            })
        });
        Batch { id }
    }

    fn with<R>(&self, f: impl FnOnce(&mut Open) -> R) -> Option<R> {
        BATCHES.with(|b| b.borrow_mut().iter_mut().find(|o| o.id == self.id).map(f))
    }

    /// Names who made these changes (else: the sources, else [`actor`] when it ends).
    pub fn by(&self, who: &str) {
        self.with(|o| o.actor = Some(who.to_string()));
    }

    /// Adds a source the changes came from (a sync's other device): the summary is "sync from …".
    pub fn source(&self, device: &str) {
        self.with(|o| {
            if !o.sources.iter().any(|s| s == device) {
                o.sources.push(device.to_string());
            }
        });
    }

    /// Adds a change made without the store (a synced file).
    pub fn note(&self, change: Change) {
        self.with(|o| o.add(change));
    }

    /// Notes that `old` moved to `new`: a deletion of `old` and an addition of `new` in this batch
    /// become one move.
    pub fn moved(&self, old: &str, new: &str) {
        self.with(|o| o.add_move(old.to_string(), new.to_string()));
    }

    /// Ends the batch, writing its summary (if anything changed).
    pub fn finish(self) {}
}

impl Drop for Batch {
    fn drop(&mut self) {
        let open = BATCHES.with(|b| {
            let mut b = b.borrow_mut();
            b.iter().position(|o| o.id == self.id).map(|i| b.remove(i))
        });
        if let Some(open) = open {
            let dir = open.dir.clone();
            if let Some(entry) = open.summary() {
                write(&dir, &entry);
            }
        }
    }
}

// ---------------------------------------------------------------------------- the entry

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Entry {
    time: String,
    operation: String,
    secrets: Vec<String>,
    via: String,
    #[serde(flatten)]
    caller: crate::access::Caller,
    kind: &'static str,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    folders: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    target: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    fields: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    moves: Vec<[String; 2]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    count: Option<usize>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    counts: BTreeMap<String, usize>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    top_folders: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    truncated: Option<usize>,
}

impl Entry {
    fn now(operation: &str, via: String) -> Entry {
        Entry {
            time: Local::now().fixed_offset().to_rfc3339(),
            operation: operation.to_string(),
            secrets: Vec::new(),
            via,
            caller: crate::access::Caller::now(),
            kind: KIND,
            folders: Vec::new(),
            target: None,
            fields: Vec::new(),
            moves: Vec::new(),
            count: None,
            counts: BTreeMap::new(),
            top_folders: Vec::new(),
            truncated: None,
        }
    }
}

fn sorted_unique(v: Vec<String>) -> Vec<String> {
    v.into_iter().collect::<BTreeSet<_>>().into_iter().collect()
}

/// Appends `entry` (after any earlier entries for `dir` that failed to write). On failure: the
/// diagnostic log says so, and the entries wait in memory for the next write.
fn write(dir: &Path, entry: &Entry) {
    let line = serde_json::to_string(entry).unwrap();
    let mut lines: Vec<String> = {
        let mut pending = PENDING.lock().unwrap_or_else(|e| e.into_inner());
        let (mine, rest): (Vec<_>, Vec<_>) = pending.drain(..).partition(|(d, _)| d == dir);
        *pending = rest;
        mine.into_iter().map(|(_, l)| l).collect()
    };
    lines.push(line);
    if let Err(e) = crate::access::append_lines(dir, &lines) {
        crate::diag::warn("audit", format!("couldn't record {} change(s) in the audit log ({e}); kept to retry: {}", lines.len(), lines.last().unwrap()));
        let mut pending = PENDING.lock().unwrap_or_else(|e| e.into_inner());
        pending.extend(lines.into_iter().map(|l| (dir.to_path_buf(), l)));
        let skip = pending.len().saturating_sub(MAX_PENDING);
        if skip > 0 {
            crate::diag::error("audit", format!("{skip} unrecorded change(s) dropped from the retry queue"));
            pending.drain(..skip);
        }
    }
}

/// Changes waiting to be written to the log in `dir` after a failed write (for tests and status).
pub fn pending_in(dir: &Path) -> usize {
    PENDING.lock().unwrap_or_else(|e| e.into_inner()).iter().filter(|(d, _)| d == dir).count()
}

/// Whether an audit log line (parsed) is a change, not a use.
pub fn is_change(v: &serde_json::Value) -> bool {
    v.get("kind").and_then(|k| k.as_str()) == Some(KIND) || v.get("operation").and_then(|o| o.as_str()) == Some(crate::relocate::AUDIT_OPERATION)
}

// ---------------------------------------------------------------------------- reading

/// A short description of an audit log line, change or use, for `keylo audit --log`.
pub fn describe(v: &serde_json::Value) -> String {
    let s = |k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string();
    let list = |k: &str| -> Vec<String> {
        v.get(k).and_then(|x| x.as_array()).map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect()).unwrap_or_default()
    };
    let op = s("operation");
    let mut out = format!("{} {}", if is_change(v) { "change" } else { "use   " }, if op.is_empty() { "?" } else { &op });
    if let Some(n) = v.get("count").and_then(|c| c.as_u64()) {
        out.push_str(&format!(" ({n})"));
    }
    let moves: Vec<String> = v
        .get("moves")
        .and_then(|m| m.as_array())
        .map(|a| a.iter().filter_map(|p| Some(format!("{} → {}", p.get(0)?.as_str()?, p.get(1)?.as_str()?))).collect())
        .unwrap_or_default();
    let moved: Vec<String> = v
        .get("moves")
        .and_then(|m| m.as_array())
        .map(|a| a.iter().filter_map(|p| p.as_array()).flatten().filter_map(|x| x.as_str().map(str::to_string)).collect())
        .unwrap_or_default();
    let mut what: Vec<String> = list("secrets").into_iter().filter(|s| !moved.contains(s)).collect();
    what.extend(list("folders").into_iter().map(|f| format!("folder {f}")));
    what.extend(moves);
    if !s("target").is_empty() {
        what.push(s("target"));
    }
    if !what.is_empty() {
        let shown: Vec<String> = what.iter().take(5).cloned().collect();
        out.push_str(&format!(": {}", shown.join(", ")));
        if what.len() > 5 {
            out.push_str(&format!(" +{} more", what.len() - 5));
        }
    }
    let fields = list("fields");
    if !fields.is_empty() {
        out.push_str(&format!(" [{}]", fields.join(", ")));
    }
    let via = s("via");
    let key = s("key");
    out.push_str(&format!(" — {}", if key.is_empty() { via } else { format!("{via} ({key})") }));
    // The agent among the programs that asked ("· Claude Code"), unless the key already says it.
    if let Some(agent) = crate::caller::agent_of_entry(v).filter(|a| !key.to_lowercase().contains(&a.to_lowercase())) {
        out.push_str(&format!(" · {agent}"));
    }
    // One line, shown in a terminal: a name with a line break or an escape sequence (from another
    // device's shared activity, say) can't forge another line or restyle the screen.
    out.chars().map(|c| if c.is_control() { '\u{fffd}' } else { c }).collect()
}

#[cfg(test)]
mod tests;
