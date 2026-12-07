//! The "headless access" plan: which secrets the user chose to publish into the headless vault file
//! (`headless-vault.db`) for use over SSH, and whether to keep each one in sync. This is intent
//! metadata — a plain file (`headless.json`) — not a store: the secret values themselves are only
//! ever written into the headless vault by a publish, never kept here. The file records just a name,
//! a content hash from the last publish (so drift can be shown without the value), and the
//! keep-in-sync choice.
//!
//! An entry is a secret (`github-token`) or a folder (`work/dev/`, with the trailing `/`). A folder
//! is live: a publish takes every secret under it at that moment, subfolders included, and drops any
//! that left it. [`HeadlessPlan::members`] expands the plan into those secrets.

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use std::collections::BTreeMap;

use crate::headless_ssh::SshTarget;
use crate::platform::RawCredential;
use crate::{eq_ic, paths, Result};

/// The headless vault a publish writes: a self-contained, passphrase-protected SQLite vault.
pub const HEADLESS_VAULT_FILE: &str = "headless-vault.db";
/// The sealed JSON file earlier versions published instead. It's moved into the SQLite file the
/// first time it's unlocked (a publish, or a session on the server).
pub const LEGACY_HEADLESS_VAULT_FILE: &str = "headless-vault.json";

/// Whether `dir` holds a published headless vault, in either format.
pub fn headless_vault_exists(dir: &Path) -> bool {
    dir.join(HEADLESS_VAULT_FILE).is_file() || dir.join(LEGACY_HEADLESS_VAULT_FILE).is_file()
}

/// One secret chosen for headless access.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HeadlessEntry {
    /// The secret's display name (its store target without the prefix).
    pub name: String,
    /// The [`content_hash`] recorded at the last publish; empty when never published yet.
    #[serde(default)]
    pub published_hash: String,
    /// Re-publish this secret automatically when the main vault's copy changes.
    #[serde(default)]
    pub keep_in_sync: bool,
}

/// How a chosen secret stands relative to what was last published into the headless vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum HeadlessState {
    /// Chosen but never published yet.
    Pending,
    /// Published, and unchanged in the main vault since.
    InSync,
    /// The main vault's copy changed since it was last published — a re-publish is due.
    Drifted,
    /// Chosen, but the secret no longer exists in the main vault.
    Missing,
}

/// A stable hash of everything a publish writes for one secret, so drift (a changed value or
/// published detail) can be detected without keeping the value here. Deliberately excludes
/// `last_written`, which changes on every save even when nothing else did, and is length-prefixed so
/// no concatenation of fields can collide with a different split.
pub fn content_hash(c: &RawCredential) -> String {
    let mut h = Sha256::new();
    let field = |h: &mut Sha256, b: &[u8]| {
        h.update((b.len() as u64).to_le_bytes());
        h.update(b);
    };
    field(&mut h, &c.blob);
    field(&mut h, c.user_name.as_deref().unwrap_or("").as_bytes());
    field(&mut h, c.comment.as_deref().unwrap_or("").as_bytes());
    // attributes is a BTreeMap, so iteration order is already canonical.
    h.update((c.attributes.len() as u64).to_le_bytes());
    for (k, v) in &c.attributes {
        field(&mut h, k.as_bytes());
        field(&mut h, v.as_bytes());
    }
    hex::encode(h.finalize())
}

/// Classifies a chosen entry against the main vault's current copy (`None` if it's gone).
pub fn classify(entry: &HeadlessEntry, current: Option<&RawCredential>) -> HeadlessState {
    match current {
        None => HeadlessState::Missing,
        Some(_) if entry.published_hash.is_empty() => HeadlessState::Pending,
        Some(c) if content_hash(c) == entry.published_hash => HeadlessState::InSync,
        Some(_) => HeadlessState::Drifted,
    }
}

/// The chosen set, persisted to `headless.json`.
pub struct HeadlessPlan {
    path: PathBuf,
    entries: Vec<HeadlessEntry>,
    target: Option<PathBuf>,
    ssh: Option<SshTarget>,
    /// The publish hashes of secrets chosen through a folder (lower-cased name → hash).
    folder_published: BTreeMap<String, String>,
}

/// One secret the plan publishes: chosen by name, or through a folder entry.
#[derive(Debug, Clone)]
pub struct HeadlessMember {
    /// The secret's name, its publish hash and keep-in-sync choice (from its folder when it came
    /// through one; kept in sync when either its own entry or its folder says so).
    pub entry: HeadlessEntry,
    /// The folder entry it came through, when it wasn't chosen by name.
    pub folder: Option<String>,
}

/// What a headless vault may hold: every secret in the main vault except the app-only ones, which
/// never leave the Keylo app (see [`crate::visibility`]).
#[derive(Debug, Clone, Default)]
pub struct VaultScope {
    /// Every secret name that may be published.
    pub names: Vec<String>,
    /// App-only secret names, lowercased: never published, even when chosen by name.
    pub app_only: std::collections::BTreeSet<String>,
}

impl VaultScope {
    pub fn load(store: &crate::store::SecretStore, config: &crate::config::KeyloConfig) -> Result<Self> {
        Ok(Self::from_secrets(store.list()?, &crate::visibility::Visibility::load(config)))
    }

    pub fn from_secrets(secrets: Vec<crate::secrets::SecretInfo>, visibility: &crate::visibility::Visibility) -> Self {
        let mut scope = VaultScope::default();
        for s in secrets {
            if visibility.is_app_only(&s) {
                scope.app_only.insert(s.name.to_lowercase());
            } else {
                scope.names.push(s.name);
            }
        }
        scope
    }

    pub fn is_app_only(&self, name: &str) -> bool {
        self.app_only.contains(&name.trim().to_lowercase())
    }
}

/// Whether an entry name is a folder (`work/dev/`).
pub fn is_folder(name: &str) -> bool {
    name.ends_with('/')
}

/// The canonical spelling of an entry: a folder as `path/` (trimmed parts, one trailing `/`).
fn canonical(name: &str) -> Result<String> {
    let name = name.trim();
    if is_folder(name) {
        Ok(format!("{}/", crate::category::normalize(name.trim_end_matches('/'))?))
    } else {
        Ok(name.to_string())
    }
}

#[derive(Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct PlanFile {
    #[serde(default)]
    secrets: Vec<HeadlessEntry>,
    /// The folder publishing writes `headless-vault.db` into, when it isn't this machine's own
    /// data folder: WSL's data folder, a folder a container mounts, a share a server reads.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    target: Option<PathBuf>,
    /// A machine publishing sends `headless-vault.db` to over SSH (instead of `target`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ssh: Option<SshTarget>,
    /// Publish hashes of the secrets chosen through folder entries (lower-cased name → hash).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    folder_published: BTreeMap<String, String>,
}

impl Default for HeadlessPlan {
    fn default() -> Self {
        Self::in_dir(&paths::data_dir())
    }
}

impl HeadlessPlan {
    pub fn in_dir(dir: &Path) -> Self {
        let path = dir.join("headless.json");
        // A damaged file only loses the chosen set, never a secret.
        let file: PlanFile = fs::read_to_string(&path)
            .ok()
            .and_then(|t| serde_json::from_str(t.trim_start_matches('\u{feff}')).ok())
            .unwrap_or_default();
        HeadlessPlan {
            path,
            entries: file.secrets,
            target: file.target.filter(|t| !t.as_os_str().is_empty()),
            ssh: file.ssh,
            folder_published: file.folder_published,
        }
    }

    fn save(&self) -> Result<()> {
        if let Some(dir) = self.path.parent() {
            fs::create_dir_all(dir)?;
        }
        let file = PlanFile { secrets: self.entries.clone(), target: self.target.clone(), ssh: self.ssh.clone(), folder_published: self.folder_published.clone() };
        fs::write(&self.path, serde_json::to_string_pretty(&file).unwrap())?;
        Ok(())
    }

    /// Records a change to the set (what the headless vault may hold) in the audit log.
    fn audit(&self, operation: &str, name: &str) {
        if let Some(dir) = self.path.parent() {
            crate::changes::record(dir, crate::changes::Change::new(operation).secret(name));
        }
    }

    fn index(&self, name: &str) -> Option<usize> {
        let name = canonical(name).unwrap_or_else(|_| name.to_string());
        self.entries.iter().position(|e| eq_ic(&e.name, &name))
    }

    /// The secrets a publish writes, given every secret name in the vault: the ones chosen by name
    /// (even if gone, so they show as missing), then every secret under a chosen folder.
    pub fn members(&self, vault_names: &[String]) -> Vec<HeadlessMember> {
        let mut out: Vec<HeadlessMember> = self
            .entries
            .iter()
            .filter(|e| !is_folder(&e.name))
            .map(|e| HeadlessMember { entry: e.clone(), folder: None })
            .collect();
        for folder in self.entries.iter().filter(|e| is_folder(&e.name)) {
            let prefix = folder.name.to_lowercase();
            for name in vault_names.iter().filter(|n| n.to_lowercase().starts_with(&prefix)) {
                if let Some(m) = out.iter_mut().find(|m| eq_ic(&m.entry.name, name)) {
                    m.entry.keep_in_sync |= folder.keep_in_sync;
                    continue;
                }
                let published_hash = self.folder_published.get(&name.to_lowercase()).cloned().unwrap_or_default();
                out.push(HeadlessMember {
                    entry: HeadlessEntry { name: name.clone(), published_hash, keep_in_sync: folder.keep_in_sync },
                    folder: Some(folder.name.clone()),
                });
            }
        }
        out
    }

    /// The members a publish may write: [`members`](Self::members) without any app-only secret.
    pub fn publishable(&self, scope: &VaultScope) -> Vec<HeadlessMember> {
        self.members(&scope.names).into_iter().filter(|m| !scope.is_app_only(&m.entry.name)).collect()
    }

    /// Records a full publish: each written secret's hash. Secrets chosen through a folder that weren't
    /// written (they left it) are forgotten.
    pub fn record_publish(&mut self, hashes: &[(String, String)]) -> Result<()> {
        self.folder_published.clear();
        for (name, hash) in hashes {
            match self.entries.iter().position(|e| !is_folder(&e.name) && eq_ic(&e.name, name)) {
                Some(i) => self.entries[i].published_hash = hash.clone(),
                None => {
                    self.folder_published.insert(name.to_lowercase(), hash.clone());
                }
            }
        }
        self.save()
    }

    pub fn contains(&self, name: &str) -> bool {
        self.index(name).is_some()
    }

    pub fn entries(&self) -> &[HeadlessEntry] {
        &self.entries
    }

    pub fn names(&self) -> Vec<String> {
        self.entries.iter().map(|e| e.name.clone()).collect()
    }

    pub fn entry(&self, name: &str) -> Option<&HeadlessEntry> {
        self.index(name).map(|i| &self.entries[i])
    }

    /// Adds a secret to the set (keeping the given name's spelling). Idempotent: an existing entry is
    /// left as it is, so its publish history and keep-in-sync choice survive. Returns whether it was
    /// newly added.
    pub fn add(&mut self, name: &str, keep_in_sync: bool) -> Result<bool> {
        let name = canonical(name)?;
        if self.contains(&name) {
            return Ok(false);
        }
        self.entries.push(HeadlessEntry { name: name.clone(), published_hash: String::new(), keep_in_sync });
        self.save()?;
        self.audit("headless-add", &name);
        Ok(true)
    }

    /// Removes a secret from the set. Returns whether it was present. Note: this does not remove the
    /// value already written into the headless vault — a publish does that.
    pub fn remove(&mut self, name: &str) -> Result<bool> {
        match self.index(name) {
            Some(i) => {
                let gone = self.entries.remove(i);
                self.save()?;
                self.audit("headless-remove", &gone.name);
                Ok(true)
            }
            None => Ok(false),
        }
    }

    pub fn set_keep_in_sync(&mut self, name: &str, keep: bool) -> Result<bool> {
        match self.index(name) {
            Some(i) => {
                self.entries[i].keep_in_sync = keep;
                self.save()?;
                Ok(true)
            }
            None => Ok(false),
        }
    }

    /// Re-keys chosen secrets whose identity changed (the path-identity migration), keeping each
    /// entry's publish history and keep-in-sync choice. `renames` is `(old, new)` pairs. Returns how
    /// many entries were renamed; saves once if any were.
    pub fn rename_many(&mut self, renames: &[(String, String)]) -> Result<usize> {
        let mut changed = 0;
        for (old, new) in renames {
            if let Some(i) = self.index(old) {
                // Moved onto a name that's already chosen (it replaced that secret): one entry stays.
                if let Some(j) = self.index(new).filter(|j| *j != i) {
                    self.entries.remove(j);
                }
                let i = self.index(old).unwrap_or(i);
                self.entries[i].name = new.clone();
                changed += 1;
            }
            // A secret chosen through a folder keeps its publish history under its new name.
            if let Some(hash) = self.folder_published.remove(&old.to_lowercase()) {
                self.folder_published.insert(new.to_lowercase(), hash);
                changed += 1;
            }
        }
        if changed > 0 {
            self.save()?;
        }
        Ok(changed)
    }

    /// The folder set with [`set_target`](Self::set_target), if any.
    pub fn target(&self) -> Option<&Path> {
        self.target.as_deref()
    }

    /// Where a publish writes `headless-vault.db`: the chosen target, else this machine's own data
    /// folder (where an SSH session here reads it).
    /// For an SSH target, it's the local staging folder the file is built in before it's sent.
    pub fn destination(&self) -> PathBuf {
        let data = self.path.parent().map(Path::to_path_buf).unwrap_or_default();
        match (&self.ssh, &self.target) {
            (Some(ssh), _) => ssh.staging_dir(&data),
            (None, Some(t)) => t.clone(),
            (None, None) => data,
        }
    }

    /// The machine set with [`set_ssh`](Self::set_ssh), if any.
    pub fn ssh(&self) -> Option<&SshTarget> {
        self.ssh.as_ref()
    }

    /// Publishes to `ssh` from now on (None: back to this machine's data folder). Like
    /// [`set_target`](Self::set_target), a new place counts as holding nothing yet.
    pub fn set_ssh(&mut self, ssh: Option<SshTarget>) -> Result<bool> {
        if ssh == self.ssh && (ssh.is_none() || self.target.is_none()) {
            return Ok(false);
        }
        self.ssh = ssh;
        self.target = None;
        self.moved_to(self.ssh.as_ref().map(|s| format!("ssh {}", s.display())))
    }

    /// After the destination changed: nothing is published there yet. Saves and audits.
    fn moved_to(&mut self, shown: Option<String>) -> Result<bool> {
        for e in &mut self.entries {
            e.published_hash.clear();
        }
        self.folder_published.clear();
        self.save()?;
        let shown = shown.unwrap_or_else(|| "this machine".into());
        if let Some(dir) = self.path.parent() {
            crate::changes::record(dir, crate::changes::Change::new("headless-target").target(&shown));
        }
        Ok(true)
    }

    /// Publishes to `target` from now on (None: back to this machine's data folder). A new place
    /// holds none of the secrets yet, so every entry counts as unpublished until the next publish.
    /// Returns whether it changed.
    pub fn set_target(&mut self, target: Option<PathBuf>) -> Result<bool> {
        let target = target.filter(|t| !t.as_os_str().is_empty());
        if target == self.target && self.ssh.is_none() {
            return Ok(false);
        }
        self.target = target;
        self.ssh = None;
        self.moved_to(self.target.as_ref().map(|t| t.display().to_string()))
    }

    /// Records the content hash a secret was published with, so later drift is measured from here.
    pub fn mark_published(&mut self, name: &str, hash: &str) -> Result<()> {
        match self.entries.iter().position(|e| !is_folder(&e.name) && eq_ic(&e.name, name)) {
            Some(i) => self.entries[i].published_hash = hash.to_string(),
            None => {
                self.folder_published.insert(name.to_lowercase(), hash.to_string());
            }
        }
        self.save()
    }

    /// Follows folder moves (`(from, to)` folder paths): a chosen folder, or one inside a moved folder,
    /// takes its new path. Returns how many entries changed; saves once if any did.
    pub fn rename_folders(&mut self, folders: &[(String, String)]) -> Result<usize> {
        let mut changed = 0;
        for e in self.entries.iter_mut().filter(|e| is_folder(&e.name)) {
            let path = e.name.trim_end_matches('/').to_string();
            if let Some(new) = folders.iter().find_map(|(from, to)| crate::category::rename_path(&path, from, to)) {
                if new != path {
                    e.name = format!("{new}/");
                    changed += 1;
                }
            }
        }
        if changed > 0 {
            self.save()?;
        }
        Ok(changed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing;
    use chrono::Utc;
    use std::collections::BTreeMap;
    use zeroize::Zeroizing;

    fn cred(value: &str, user: Option<&str>) -> RawCredential {
        RawCredential {
            target: "Keylo:demo".into(),
            user_name: user.map(str::to_string),
            comment: None,
            last_written: Utc::now(),
            blob: Zeroizing::new(value.as_bytes().to_vec()),
            attributes: BTreeMap::new(),
        }
    }

    #[test]
    fn content_hash_ignores_last_written_but_tracks_value_and_details() {
        let a = cred("s3cret", Some("alice"));
        let mut b = a.clone();
        b.last_written = a.last_written + chrono::Duration::days(1);
        assert_eq!(content_hash(&a), content_hash(&b), "last_written must not affect the hash");

        let changed_value = cred("rotated", Some("alice"));
        assert_ne!(content_hash(&a), content_hash(&changed_value), "a changed value must change the hash");

        let changed_user = cred("s3cret", Some("bob"));
        assert_ne!(content_hash(&a), content_hash(&changed_user), "a changed detail must change the hash");
    }

    #[test]
    fn content_hash_is_unambiguous_across_field_boundaries() {
        // Without length-prefixing, ("ab", "c") and ("a", "bc") could collide.
        let mut x = cred("ab", None);
        x.comment = Some("c".into());
        let mut y = cred("a", None);
        y.comment = Some("bc".into());
        assert_ne!(content_hash(&x), content_hash(&y));
    }

    #[test]
    fn classify_covers_every_state() {
        let now = cred("v", None);
        let published = HeadlessEntry { name: "demo".into(), published_hash: content_hash(&now), keep_in_sync: false };
        let pending = HeadlessEntry { name: "demo".into(), published_hash: String::new(), keep_in_sync: false };

        assert_eq!(classify(&pending, Some(&now)), HeadlessState::Pending);
        assert_eq!(classify(&published, Some(&now)), HeadlessState::InSync);
        assert_eq!(classify(&published, Some(&cred("rotated", None))), HeadlessState::Drifted);
        assert_eq!(classify(&published, None), HeadlessState::Missing);
    }

    #[test]
    fn plan_round_trips_and_is_case_insensitive() {
        let dir = testing::setup();
        let mut plan = HeadlessPlan::in_dir(&dir);
        assert!(plan.add("GitHub-Token", true).unwrap());
        assert!(!plan.add("github-token", true).unwrap(), "same name, different case, is not a new entry");
        plan.mark_published("github-token", "deadbeef").unwrap();

        let reloaded = HeadlessPlan::in_dir(&dir);
        assert!(reloaded.contains("GITHUB-TOKEN"));
        assert_eq!(reloaded.entry("github-token").unwrap().published_hash, "deadbeef");
        assert!(reloaded.entry("github-token").unwrap().keep_in_sync);
    }

    #[test]
    fn remove_reports_presence() {
        let dir = testing::setup();
        let mut plan = HeadlessPlan::in_dir(&dir);
        plan.add("a", false).unwrap();
        assert!(plan.remove("A").unwrap());
        assert!(!plan.remove("a").unwrap());
        assert!(HeadlessPlan::in_dir(&dir).names().is_empty());
    }

    #[test]
    fn target_round_trips_and_resets_what_was_published() {
        let dir = testing::setup();
        let mut plan = HeadlessPlan::in_dir(&dir);
        plan.add("a", true).unwrap();
        plan.mark_published("a", "hash-1").unwrap();
        assert_eq!(plan.destination(), dir);

        let wsl = dir.join("wsl-keylo");
        assert!(plan.set_target(Some(wsl.clone())).unwrap());
        assert!(!plan.set_target(Some(wsl.clone())).unwrap());
        let again = HeadlessPlan::in_dir(&dir);
        assert_eq!(again.target(), Some(wsl.as_path()));
        assert_eq!(again.destination(), wsl);
        // A new place holds none of the secrets yet; keep-in-sync stays as chosen.
        assert!(again.entry("a").unwrap().published_hash.is_empty());
        assert!(again.entry("a").unwrap().keep_in_sync);

        let mut again = again;
        assert!(again.set_target(None).unwrap());
        assert_eq!(HeadlessPlan::in_dir(&dir).target(), None);
        assert_eq!(HeadlessPlan::in_dir(&dir).destination(), dir);
    }

    #[test]
    fn an_ssh_target_replaces_a_folder_and_stages_locally() {
        let dir = testing::setup();
        let mut plan = HeadlessPlan::in_dir(&dir);
        plan.add("a", false).unwrap();
        plan.set_target(Some(dir.join("wsl"))).unwrap();
        plan.mark_published("a", "hash-1").unwrap();

        let box_ = SshTarget::new("you@box", None, "").unwrap();
        assert!(plan.set_ssh(Some(box_.clone())).unwrap());
        assert!(!plan.set_ssh(Some(box_.clone())).unwrap());
        let again = HeadlessPlan::in_dir(&dir);
        assert_eq!(again.ssh(), Some(&box_));
        assert_eq!(again.target(), None);
        assert_eq!(again.destination(), box_.staging_dir(&dir));
        assert!(again.entry("a").unwrap().published_hash.is_empty());

        // Choosing a folder again drops the server.
        let mut again = again;
        assert!(again.set_target(Some(dir.join("wsl"))).unwrap());
        assert_eq!(HeadlessPlan::in_dir(&dir).ssh(), None);
    }

    #[test]
    fn folders_expand_to_their_secrets_now_and_later() {
        let dir = testing::setup();
        let mut plan = HeadlessPlan::in_dir(&dir);
        assert!(plan.add(" work / dev /", true).unwrap());
        assert!(!plan.add("work/dev/", false).unwrap());
        plan.add("solo", false).unwrap();
        plan.add("work/dev/api", false).unwrap();
        assert_eq!(plan.entry("work/dev/").unwrap().name, "work/dev/");

        let vault = |names: &[&str]| names.iter().map(|n| n.to_string()).collect::<Vec<_>>();
        let members = plan.members(&vault(&["solo", "work/dev/api", "work/dev/db", "work/dev/deep/key", "work/devops/x", "home/wifi"]));
        let names: Vec<_> = members.iter().map(|m| m.entry.name.as_str()).collect();
        assert_eq!(names, ["solo", "work/dev/api", "work/dev/db", "work/dev/deep/key"]);
        // Chosen by name and in a kept-in-sync folder: listed once, by name, and kept in sync.
        assert!(members[1].folder.is_none() && members[1].entry.keep_in_sync);
        assert_eq!(members[2].folder.as_deref(), Some("work/dev/"));

        // A full publish records folder members' hashes; one that left the folder is forgotten.
        plan.record_publish(&[("solo".into(), "h0".into()), ("work/dev/db".into(), "h1".into()), ("work/dev/deep/key".into(), "h2".into())]).unwrap();
        let again = HeadlessPlan::in_dir(&dir);
        let m = again.members(&vault(&["solo", "work/dev/db", "work/dev/new"]));
        assert_eq!(m.iter().find(|m| m.entry.name == "work/dev/db").unwrap().entry.published_hash, "h1");
        assert!(m.iter().find(|m| m.entry.name == "work/dev/new").unwrap().entry.published_hash.is_empty());
        assert_eq!(m.iter().find(|m| m.entry.name == "solo").unwrap().entry.published_hash, "h0");

        // Moving the folder carries the entry; moving a secret carries its folder publish history.
        let mut again = again;
        assert_eq!(again.rename_folders(&[("work".into(), "jobs".into())]).unwrap(), 1);
        assert!(again.contains("jobs/dev/"));
        again.rename_many(&[("work/dev/db".into(), "jobs/dev/db".into())]).unwrap();
        let m = HeadlessPlan::in_dir(&dir).members(&vault(&["jobs/dev/db"]));
        assert_eq!(m.iter().find(|m| m.entry.name == "jobs/dev/db").unwrap().entry.published_hash, "h1");

        assert!(again.remove("jobs/dev/").unwrap());
        assert!(!HeadlessPlan::in_dir(&dir).contains("jobs/dev/"));
    }
}
