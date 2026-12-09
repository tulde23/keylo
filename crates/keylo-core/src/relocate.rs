//! **Moving secrets and folders** — one path for every rename and move (a single secret, several
//! into a folder, a whole folder), from the CLI (`keylo mv`) and the app.
//!
//! A secret's identity is its full folder path, and other things refer to it by that path. A move
//! re-keys the secret in the store (its signed policy moves with it) and then rewrites, for each
//! `(old, new)`:
//!   - access keys' per-secret grants, and their folder grants for a folder move (`config.json`);
//!   - the headless keep-in-sync set (`headless.json`);
//!   - pins and your recent uses (`pins.json`, `recent.json`);
//!   - sandbox profiles' secrets and folders (`sandboxes.json`);
//!   - for a folder move, the folder's style, pin and allowlists, and those of every folder under it
//!     (`categories.json`);
//!   - the sync move journal, so other devices see a move rather than a mass deletion
//!     ([`crate::sync::note_moves`]).
//!
//! It also writes one audit line per moved secret. What it can't reach — references outside Keylo,
//! such as a project's `keylo:` refs or a Fluxon `fluxon.yaml` — keep the old path and stop
//! resolving; `keylo mv --dry-run` lists the moves so they can be updated.
//!
//! Planning ([`Relocator::plan`]) validates everything first (sources exist, targets are free or
//! `overwrite` is given, no folder moves into itself, no path is moved twice) and counts what will
//! change, so a caller can show it and ask for one approval. Applying ([`Relocator::apply`]) moves
//! the secrets one by one and stops at the first failure: what moved stays moved (and its references
//! follow), nothing is lost, and there's never a live copy under both names.

use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::activity::Activity;
use crate::categories::CategoryCatalog;
use crate::config::KeyloConfig;
use crate::headless::HeadlessPlan;
use crate::secrets::SecretInfo;
use crate::store::{compose_path, SecretStore, MAX_CATEGORY_LENGTH};
use crate::{bail, eq_ic, policy, sandbox_profiles, Error, Result};

/// The audit log's operation for a move: `secrets` is `[old, new]`.
pub const AUDIT_OPERATION: &str = "move";

/// What to move. Build one with [`Request::secret`], [`Request::into_folder`] or [`Request::folder`]
/// (or fill the lists directly to move several things at once).
#[derive(Debug, Clone, Default)]
pub struct Request {
    /// Secrets, `(current path, new full path)`.
    pub secrets: Vec<(String, String)>,
    /// Folders, `(current folder, new folder)`: every secret at or under it keeps its path below it.
    pub folders: Vec<(String, String)>,
    /// Replace a secret that already has the new path (otherwise that's an error).
    pub overwrite: bool,
}

impl Request {
    /// One secret to a new full path.
    pub fn secret(from: &str, to: &str) -> Self {
        Request { secrets: vec![(from.to_string(), to.to_string())], ..Default::default() }
    }

    /// Secrets into `folder`, keeping their own names (`""`: the top level).
    pub fn into_folder(names: &[String], folder: &str) -> Self {
        let folder = folder.trim().trim_matches(crate::category::SEPARATOR).trim();
        let secrets = names
            .iter()
            .map(|n| {
                let leaf = crate::category::leaf(n.trim()).to_string();
                let to = if folder.is_empty() { leaf } else { format!("{folder}{}{leaf}", crate::category::SEPARATOR) };
                (n.clone(), to)
            })
            .collect();
        Request { secrets, ..Default::default() }
    }

    /// A folder (and everything under it) to a new folder path.
    pub fn folder(from: &str, to: &str) -> Self {
        Request { folders: vec![(from.to_string(), to.to_string())], ..Default::default() }
    }

    pub fn overwrite(mut self, overwrite: bool) -> Self {
        self.overwrite = overwrite;
        self
    }
}

/// One secret's move.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Rename {
    pub from: String,
    pub to: String,
    /// The new path names another secret, which this move replaces (only with `overwrite`).
    pub replaces: bool,
}

/// How many references a move rewrites, by kind.
#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct References {
    /// Access keys' per-secret grant entries.
    pub grants: usize,
    /// Access keys' folder grant entries (folder moves).
    pub folder_grants: usize,
    /// Entries in the headless keep-in-sync set.
    pub headless: usize,
    /// Pinned secrets.
    pub pins: usize,
    /// Sandbox profiles' secret and folder entries.
    pub sandbox_entries: usize,
    /// Folder settings (style, pin, allowlists) that move with a folder.
    pub folder_entries: usize,
    /// Of those, folders with egress or command allowlists (signed).
    pub folder_rules: usize,
    /// Moved secrets with their own signed egress/command allowlist.
    pub secret_rules: usize,
    /// Moved secrets whose folder allowlists (the "floor") differ at the new path.
    pub floor_changes: usize,
}

impl References {
    /// The references other tools rely on (shown before a move): grants and headless entries.
    pub fn total(&self) -> usize {
        self.grants + self.folder_grants + self.headless + self.pins + self.sandbox_entries
    }

    fn signed(&self) -> bool {
        self.grants + self.folder_grants + self.sandbox_entries + self.folder_rules + self.secret_rules + self.floor_changes > 0
    }
}

/// A validated move, ready to show and apply.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Plan {
    pub renames: Vec<Rename>,
    /// Folder moves, `(from, to)` with the target spelled as it will be.
    pub folders: Vec<(String, String)>,
    pub references: References,
    /// The move changes signed policy (grants, profiles, allowlists, a folder floor): approve it once
    /// with the presence check (the app's `confirm`), not just an unlock.
    pub needs_approval: bool,
    pub overwrite: bool,
}

impl Plan {
    pub fn is_empty(&self) -> bool {
        self.renames.is_empty() && self.folders.iter().all(|(f, t)| f == t)
    }

    fn pairs(&self) -> Vec<(String, String)> {
        self.renames.iter().map(|r| (r.from.clone(), r.to.clone())).collect()
    }
}

/// Where a move stopped.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Failure {
    pub from: String,
    pub to: String,
    pub error: String,
}

/// What a move did.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Outcome {
    /// The secrets that moved, `(old, new)`, in order.
    pub moved: Vec<(String, String)>,
    /// The move that failed (nothing after it was attempted).
    pub failed: Option<Failure>,
    /// The moves not attempted because of the failure.
    pub skipped: Vec<(String, String)>,
    /// The references rewritten.
    pub references: References,
    /// References that couldn't be rewritten (the secrets moved regardless).
    pub warnings: Vec<String>,
}

impl Outcome {
    /// Ok if every planned secret moved; otherwise an error saying exactly what did and didn't.
    pub fn into_result(self) -> Result<Outcome> {
        let Some(f) = &self.failed else { return Ok(self) };
        let moved = match self.moved.len() {
            0 => "Nothing was moved.".to_string(),
            1 => format!("'{}' moved to '{}'.", self.moved[0].0, self.moved[0].1),
            n => format!("{n} secrets moved ({}).", self.moved.iter().map(|(_, t)| format!("'{t}'")).collect::<Vec<_>>().join(", ")),
        };
        let left = if self.skipped.is_empty() { String::new() } else { format!(" {} more weren't attempted.", self.skipped.len()) };
        Err(Error::msg(format!("Moving '{}' to '{}' failed: {} {moved}{left} No secret was lost.", f.from, f.to, f.error)))
    }
}

/// Plans and applies moves for one store and data folder.
pub struct Relocator<'a> {
    store: &'a SecretStore,
    dir: PathBuf,
    via: Option<String>,
    /// Whether moves are audited (all but references rewritten after an edit, which the store
    /// already recorded).
    audit: bool,
    /// Whether moves go in the sync move journal (not for a merge: the merged secrets are deleted,
    /// and other devices see that).
    journal: bool,
}

impl<'a> Relocator<'a> {
    pub fn new(store: &'a SecretStore, dir: &Path) -> Self {
        Relocator { store, dir: dir.to_path_buf(), via: None, audit: true, journal: true }
    }

    /// Records each move in the audit log as done by `via` ("you (cli)", "you (app)"); without it,
    /// by whoever is acting ([`crate::changes::actor`]).
    pub fn audited(mut self, via: &str) -> Self {
        self.via = Some(via.to_string());
        self
    }

    /// Validates `request` and works out what it will change. Errors (changing nothing) if a source
    /// doesn't exist, a path is invalid, a folder would move into itself, a path is moved twice, or a
    /// target is taken (without `overwrite`) or is itself being moved away.
    pub fn plan(&self, request: &Request) -> Result<Plan> {
        let secrets = self.store.list()?;
        let catalog = CategoryCatalog::in_dir(&self.dir);
        let mut renames: Vec<Rename> = Vec::new();
        let mut folders: Vec<(String, String)> = Vec::new();

        for (from, to) in &request.folders {
            let from = crate::category::normalize(from.trim().trim_end_matches(crate::category::SEPARATOR))?;
            let Some(from) = folder_spelling(&from, &secrets, &catalog) else { bail!("There's no folder '{from}'.") };
            let to = crate::categories::validate(to.trim().trim_end_matches(crate::category::SEPARATOR))?;
            if crate::category::is_under(&to, &from) && !eq_ic(&to, &from) {
                bail!("Can't move folder '{from}' into itself ('{to}').");
            }
            if folders.iter().any(|(f, _)| crate::category::is_under(&from, f) || crate::category::is_under(f, &from)) {
                bail!("'{from}' is in the move twice (it's inside another folder being moved, or contains one).");
            }
            // Merging into an existing folder keeps its spelling ("Production" onto "production"),
            // except a case-only rename of the folder itself.
            let to = if eq_ic(&to, &from) { to } else { existing_spelling(&to, &secrets, &catalog, Some(&from)) };
            for s in secrets.iter().filter(|s| crate::category::is_under(&s.name, &from) && !eq_ic(&s.name, &from)) {
                if let Some(new) = crate::category::rename_path(&s.name, &from, &to) {
                    renames.push(Rename { from: s.name.clone(), to: new, replaces: false });
                }
            }
            folders.push((from, to));
        }

        for (from, to) in &request.secrets {
            let found = self.store.find(from)?.ok_or_else(|| Error::NotFound(from.trim().to_string()))?;
            let to = compose_path(None, to)?;
            if let Some(parent) = crate::category::parent(&to) {
                if parent.encode_utf16().count() > MAX_CATEGORY_LENGTH {
                    bail!("The folder '{parent}' is longer than {MAX_CATEGORY_LENGTH} characters.");
                }
            }
            // Into another folder: adopt that folder's spelling. Within its own folder (a rename or a
            // case-only change) the path is taken as typed.
            let same_folder = match (crate::category::parent(&found.name), crate::category::parent(&to)) {
                (Some(a), Some(b)) => eq_ic(a, b),
                (None, None) => true,
                _ => false,
            };
            let to = match crate::category::parent(&to) {
                Some(parent) if !same_folder => {
                    let parent = existing_spelling(parent, &secrets, &catalog, None);
                    format!("{parent}{}{}", crate::category::SEPARATOR, crate::category::leaf(&to))
                }
                _ => to,
            };
            if let Some(r) = renames.iter_mut().find(|r| eq_ic(&r.from, &found.name)) {
                bail!("'{}' is in the move twice (to '{}' and to '{to}').", r.from, r.to);
            }
            renames.push(Rename { from: found.name.clone(), to, replaces: false });
        }

        // A path that doesn't change isn't a move.
        renames.retain(|r| r.from != r.to);

        let mut conflicts: Vec<String> = Vec::new();
        for i in 0..renames.len() {
            let to = renames[i].to.clone();
            if let Some(other) = renames.iter().enumerate().find(|(j, r)| *j != i && eq_ic(&r.to, &to)) {
                bail!("'{}' and '{}' would both move to '{to}'.", renames[i].from, other.1.from);
            }
            if eq_ic(&renames[i].from, &to) {
                continue; // case-only
            }
            if !secrets.iter().any(|s| eq_ic(&s.name, &to)) {
                continue;
            }
            if renames.iter().any(|r| eq_ic(&r.from, &to)) {
                bail!("'{to}' is being moved too; move it out of the way first, then move '{}'.", renames[i].from);
            }
            if request.overwrite {
                renames[i].replaces = true;
            } else {
                conflicts.push(to);
            }
        }
        match conflicts.len() {
            0 => {}
            1 => return Err(Error::Exists(conflicts.remove(0))),
            _ => {
                let list = conflicts.iter().map(|c| format!("'{c}'")).collect::<Vec<_>>().join(", ");
                bail!("Secrets named {list} already exist. Move them out of the way, or overwrite them.");
            }
        }

        let pairs: Vec<(String, String)> = renames.iter().map(|r| (r.from.clone(), r.to.clone())).collect();
        let mut references = self.references(&pairs, &folders, &catalog)?;
        references.secret_rules = {
            let (map, _) = policy::secret_policies_in(&self.dir);
            renames
                .iter()
                .filter(|r| !eq_ic(&r.from, &r.to) && (map.contains_key(&r.from.to_lowercase()) || (r.replaces && map.contains_key(&r.to.to_lowercase()))))
                .count()
        };
        references.floor_changes = renames
            .iter()
            .filter(|r| !folders.iter().any(|(f, _)| crate::category::is_under(&r.from, f)))
            .filter(|r| floor(&catalog, &r.from) != floor(&catalog, &r.to))
            .count();
        let needs_approval = references.signed();
        Ok(Plan { renames, folders, references, needs_approval, overwrite: request.overwrite })
    }

    /// Counts the references `renames` and `folders` would rewrite.
    fn references(&self, renames: &[(String, String)], folders: &[(String, String)], catalog: &CategoryCatalog) -> Result<References> {
        let mut r = References::default();
        let config = KeyloConfig::load_from(&self.dir)?;
        let moved = |name: &str| renames.iter().any(|(o, n)| eq_ic(o, name) && o != n);
        let under_folder = |path: &str| folders.iter().any(|(f, t)| f != t && crate::category::is_under(path, f));
        for key in &config.access_keys {
            r.grants += key.secrets.iter().filter(|s| moved(s)).count();
            r.folder_grants += key.categories.iter().filter(|c| under_folder(c)).count();
        }
        for app in &config.apps {
            r.grants += app.secrets.iter().filter(|s| moved(s)).count();
            r.folder_grants += app.categories.iter().filter(|c| under_folder(c)).count();
        }
        r.headless = HeadlessPlan::in_dir(&self.dir).entries().iter().filter(|e| moved(&e.name)).count();
        r.pins = Activity::in_dir(&self.dir).pins().iter().filter(|p| moved(p)).count();
        for p in sandbox_profiles::load_from(&self.dir) {
            r.sandbox_entries += p.secrets.iter().filter(|s| moved(s)).count();
            r.sandbox_entries += p.categories.iter().filter(|c| under_folder(c)).count();
        }
        for (from, _) in folders.iter().filter(|(f, t)| f != t) {
            for (_, rules) in catalog.entries_under(from) {
                r.folder_entries += 1;
                if rules {
                    r.folder_rules += 1;
                }
            }
        }
        Ok(r)
    }

    /// Moves the secrets in `plan` (validated by [`Self::plan`]) and rewrites their references. Asks
    /// once, up front, for the approval signed changes need (none when it's live already, as after
    /// the app's `confirm` or the CLI's fresh check). Stops at the first secret that fails; the
    /// [`Outcome`] says what moved. Errors only if nothing could start (the approval was refused).
    pub fn apply(&self, plan: &Plan) -> Result<Outcome> {
        if plan.needs_approval && policy::enabled_in(&self.dir) {
            let n = plan.renames.len();
            policy::ensure_approved(&format!("moving {n} secret{}", if n == 1 { "" } else { "s" }))?;
        }
        let mut outcome = Outcome::default();
        let pairs = plan.pairs();
        for (i, (from, to)) in pairs.iter().enumerate() {
            match self.move_one(from, to, plan.overwrite) {
                Ok(()) => outcome.moved.push((from.clone(), to.clone())),
                Err(e) => {
                    outcome.failed = Some(Failure { from: from.clone(), to: to.clone(), error: e.to_string() });
                    outcome.skipped = pairs[i + 1..].to_vec();
                    break;
                }
            }
        }
        // A folder moved completely moves its settings and grants; one only partly moved copies
        // them, so the secrets on both sides keep their rules and access.
        let complete: Vec<bool> = plan
            .folders
            .iter()
            .map(|(f, _)| !pairs.iter().any(|(o, _)| crate::category::is_under(o, f) && !outcome.moved.iter().any(|(m, _)| m == o)))
            .collect();
        let keep_old: Vec<bool> = complete.iter().map(|c| !c).collect();
        let folders: Vec<(String, String)> = plan.folders.clone();
        outcome.references = self.rewrite(&outcome.moved, &folders, &keep_old, &mut outcome.warnings);
        Ok(outcome)
    }

    fn move_one(&self, from: &str, to: &str, overwrite: bool) -> Result<()> {
        #[cfg(test)]
        if FAIL_ON.with(|f| f.borrow().as_deref().is_some_and(|n| eq_ic(n, from))) {
            bail!("simulated failure");
        }
        self.store.rekey(from, to, overwrite)
    }

    /// Rewrites every reference to the moved secrets and folders. Each kind is independent: one that
    /// fails is reported in `warnings` and the rest still happen.
    fn rewrite(&self, moved: &[(String, String)], folders: &[(String, String)], keep_old: &[bool], warnings: &mut Vec<String>) -> References {
        let mut r = References::default();
        let folders: Vec<(String, String)> = folders.iter().filter(|(f, t)| f != t).cloned().collect();
        let keep_old: Vec<bool> = keep_old.to_vec();
        let mut warn = |what: &str, e: Error| warnings.push(format!("Couldn't update {what}: {e}"));

        // Folder settings first, so moved secrets land under their folder's rules.
        if !folders.is_empty() {
            let mut catalog = CategoryCatalog::in_dir(&self.dir);
            for (i, (from, to)) in folders.iter().enumerate() {
                match catalog.move_entries(from, to, keep_old.get(i).copied().unwrap_or(false)) {
                    Ok(n) => r.folder_entries += n,
                    Err(e) => warn(&format!("the settings of folder '{from}'"), e),
                }
            }
        }
        if moved.is_empty() && folders.is_empty() {
            return r;
        }

        match KeyloConfig::load_from(&self.dir) {
            Ok(mut config) => {
                r.grants = crate::migrate::rewrite_grants(&mut config, moved);
                r.folder_grants = crate::migrate::rewrite_folder_grants(&mut config, &folders, &keep_old);
                if r.grants + r.folder_grants > 0 {
                    if let Err(e) = config.save_to(&self.dir) {
                        warn("access keys' grants", e);
                        r.grants = 0;
                        r.folder_grants = 0;
                    }
                }
            }
            Err(e) => warn("access keys' grants", e),
        }

        let mut plan = HeadlessPlan::in_dir(&self.dir);
        match plan.rename_many(moved).and_then(|n| Ok(n + plan.rename_folders(&folders)?)) {
            Ok(n) => r.headless = n,
            Err(e) => warn("the headless set", e),
        }

        let mut profiles = sandbox_profiles::load_from(&self.dir);
        let mut changed = 0;
        for p in &mut profiles {
            for s in &mut p.secrets {
                if let Some((_, new)) = moved.iter().find(|(old, _)| eq_ic(old, s)) {
                    *s = new.clone();
                    changed += 1;
                }
            }
            changed += crate::migrate::rewrite_paths(&mut p.categories, &folders, &keep_old);
        }
        if changed > 0 {
            match sandbox_profiles::save_to(&self.dir, &profiles) {
                Ok(()) => r.sandbox_entries = changed,
                Err(e) => warn("sandbox profiles", e),
            }
        }

        let activity = Activity::in_dir(&self.dir);
        let pinned = activity.pins();
        r.pins = moved.iter().filter(|(old, _)| pinned.iter().any(|p| eq_ic(p, old))).count();
        for (old, new) in moved {
            if let Err(e) = activity.renamed(old, new) {
                warn("pins and recent uses", e);
                break;
            }
        }

        // Account kinds and reset links, and a panic plan's done flags (best effort). A merge (no
        // journal) keeps the choice already on the secret combined into.
        if let Err(e) = crate::account_kind::AccountSettings::load(&self.dir).rename_secrets(moved, !self.journal) {
            warn("account kinds", e);
        }
        if let Err(e) = crate::panic_plan::rename_secrets(&self.dir, moved) {
            warn("the panic plan", e);
        }

        if self.journal {
            if let Err(e) = crate::sync::note_moves(&self.dir, moved) {
                warn("the sync journal", e);
            }
        }

        // One audit line per moved secret (a change entry), by `via` or whoever is acting now.
        if self.audit {
            let _acting = self.via.as_deref().map(crate::changes::acting_as);
            for (old, new) in moved {
                let change = crate::changes::Change::new(AUDIT_OPERATION).secrets(&[old.clone(), new.clone()]).moved(old, new);
                crate::changes::record(&self.dir, change);
            }
        }
        r
    }
}

/// After a secret was renamed some other way (saved under a new name by an edit): rewrites its
/// references, as a move does. The rename itself is already in the audit log (the store records
/// the edit). Returns what changed and any warnings.
pub fn after_rename(dir: &Path, old: &str, new: &str) -> (References, Vec<String>) {
    if old == new {
        return (References::default(), Vec::new());
    }
    let store = SecretStore::default();
    let mut relocator = Relocator::new(&store, dir);
    relocator.audit = false;
    let mut warnings = Vec::new();
    let refs = relocator.rewrite(&[(old.to_string(), new.to_string())], &[], &[], &mut warnings);
    (refs, warnings)
}

/// Points every reference to the secrets in `pairs` `(old, new)` at the new one, where `new` is a
/// secret that already exists (Doctor combining duplicates into one): access-key and app grants, the
/// headless set, sandbox profiles, pins and recent uses. A reference that already named `new` stays
/// one entry. Not a move: nothing goes in the sync move journal or the audit log (the caller records
/// the merge). The caller has the approval signed changes need. Returns what changed and warnings.
pub(crate) fn repoint(dir: &Path, pairs: &[(String, String)]) -> (References, Vec<String>) {
    let store = SecretStore::default();
    let mut relocator = Relocator::new(&store, dir);
    relocator.audit = false;
    relocator.journal = false;
    let mut warnings = Vec::new();
    let refs = relocator.rewrite(pairs, &[], &[], &mut warnings);
    (refs, warnings)
}

/// Makes this device's references follow secrets another device moved (applied by a sync): pins,
/// recent uses and the headless set always; access-key grants and sandbox profiles (signed) only
/// when a signature needs no prompt now — a background sync never asks. Returns warnings.
pub(crate) fn follow_synced_moves(dir: &Path, moves: &[(String, String)]) -> Vec<String> {
    let mut warnings = Vec::new();
    let activity = Activity::in_dir(dir);
    for (old, new) in moves {
        if let Err(e) = activity.renamed(old, new) {
            warnings.push(format!("pins and recent uses of '{old}': {e}"));
        }
    }
    if let Err(e) = HeadlessPlan::in_dir(dir).rename_many(moves) {
        warnings.push(format!("the headless set: {e}"));
    }
    if let Err(e) = crate::account_kind::AccountSettings::load(dir).rename_secrets(moves, false) {
        warnings.push(format!("account kinds: {e}"));
    }
    if let Err(e) = crate::panic_plan::rename_secrets(dir, moves) {
        warnings.push(format!("the panic plan: {e}"));
    }
    if !policy::can_sign() {
        return warnings;
    }
    if let Ok(mut config) = KeyloConfig::load_from(dir) {
        if crate::migrate::rewrite_grants(&mut config, moves) > 0 {
            if let Err(e) = config.save_to(dir) {
                warnings.push(format!("access keys' grants: {e}"));
            }
        }
    }
    let mut profiles = sandbox_profiles::load_from(dir);
    let mut changed = false;
    for p in &mut profiles {
        for s in &mut p.secrets {
            if let Some((_, new)) = moves.iter().find(|(old, _)| eq_ic(old, s)) {
                *s = new.clone();
                changed = true;
            }
        }
    }
    if changed {
        if let Err(e) = sandbox_profiles::save_to(dir, &profiles) {
            warnings.push(format!("sandbox profiles: {e}"));
        }
    }
    warnings
}

/// Whether rewriting the references of a rename `old` → `new` changes signed policy (grants or
/// sandbox profiles), so an edit that renames can ask for the approval first.
pub fn rename_needs_approval(dir: &Path, old: &str, new: &str) -> bool {
    if eq_ic(old, new) && old == new {
        return false;
    }
    let store = SecretStore::default();
    let relocator = Relocator::new(&store, dir);
    let catalog = CategoryCatalog::in_dir(dir);
    relocator
        .references(&[(old.to_string(), new.to_string())], &[], &catalog)
        .map(|r| r.grants + r.sandbox_entries > 0 || floor(&catalog, old) != floor(&catalog, new))
        .unwrap_or(true)
}

/// A secret's folder floor (its folder's and ancestors' egress and command rules, and whether one of
/// them is app-only), comparable.
fn floor(catalog: &CategoryCatalog, path: &str) -> (Vec<String>, Vec<String>, bool) {
    let Some(parent) = crate::category::parent(path) else { return (Vec::new(), Vec::new(), false) };
    let norm = |mut v: Vec<String>| {
        v = v.into_iter().map(|r| r.trim().to_lowercase()).collect();
        v.sort();
        v.dedup();
        v
    };
    (norm(catalog.effective_egress(parent)), norm(catalog.effective_commands(parent)), catalog.app_only_folder(parent).is_some())
}

/// The folder `name` as it's spelled in the vault, if it exists.
fn folder_spelling(name: &str, secrets: &[SecretInfo], catalog: &CategoryCatalog) -> Option<String> {
    if !catalog.exists(name, secrets) {
        return None;
    }
    Some(existing_spelling(name, secrets, catalog, None))
}

/// `path` with each leading segment spelled as an existing folder spells it (`orbit/new` with a
/// folder `Orbit` → `Orbit/new`), ignoring folders under `except` (the folder being renamed).
fn existing_spelling(path: &str, secrets: &[SecretInfo], catalog: &CategoryCatalog, except: Option<&str>) -> String {
    let mut known: Vec<String> = secrets.iter().filter_map(|s| s.category.clone()).collect();
    known.extend(catalog_keys(catalog));
    known.retain(|k| except.is_none_or(|e| !crate::category::is_under(k, e)));
    let mut out = String::new();
    for seg in crate::category::segments(path) {
        let candidate = if out.is_empty() { seg.to_string() } else { format!("{out}{}{seg}", crate::category::SEPARATOR) };
        // Any known folder at or under the candidate tells how its prefix is spelled.
        let depth = crate::category::depth(&candidate);
        let spelled = known.iter().find_map(|k| {
            let segs = crate::category::segments(k);
            (segs.len() >= depth).then(|| segs[..depth].join(&crate::category::SEPARATOR.to_string())).filter(|p| eq_ic(p, &candidate))
        });
        out = spelled.unwrap_or(candidate);
    }
    out
}

fn catalog_keys(catalog: &CategoryCatalog) -> Vec<String> {
    catalog.all(&[]).into_iter().map(|c| c.name).collect()
}

#[cfg(test)]
thread_local! {
    /// Makes the move of this secret fail (tests of a move that stops part-way).
    static FAIL_ON: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
mod tests;
