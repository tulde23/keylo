//! The phone's tools beyond reading and editing: the password generator, pinned and recent secrets,
//! the password check, encrypted backups, importing another password manager's CSV, and settling sync
//! conflicts. Each is a thin layer over keylo-core, so the phone and the desktop behave the same.

use std::path::{Path, PathBuf};

use keylo_core::categories::CategoryCatalog;
use keylo_core::config::KeyloConfig;
use keylo_core::secrets::SecretDraft;
use keylo_core::types::SecretTypeCatalog;
use keylo_core::visibility::Visibility;
use keylo_core::{backup, category, password, password_health, pm_import};

use crate::{ensure_unlocked, KeyloError, Result, Vault};

// ---------------------------------------------------------------------------------------------
// The generator

/// A random password: `length` characters (clamped to 8–128), with symbols or letters and digits only.
#[uniffi::export]
pub fn generate_password(length: u32, symbols: bool) -> String {
    password::generate(length.clamp(8, 128) as usize, symbols)
}

/// A random passphrase of `words` words (clamped to 3–12), easier to type than a password.
#[uniffi::export]
pub fn generate_passphrase(words: u32) -> String {
    password::generate_passphrase(words.clamp(3, 12) as usize)
}

/// Why a backup password won't do (too short, too common), or none when it's fine.
#[uniffi::export]
pub fn backup_password_problem(password: String) -> Option<String> {
    backup::check_password(&password)
}

// ---------------------------------------------------------------------------------------------
// Records

/// One password the check flagged.
#[derive(Debug, Clone, uniffi::Record)]
pub struct HealthFinding {
    pub name: String,
    /// Which field, by label ("Password").
    pub field: String,
    /// A short note ("8 characters, letters only").
    pub note: String,
}

/// What the password check found. Agent-related findings are left out: no agents run on a phone.
#[derive(Debug, Clone, uniffi::Record)]
pub struct HealthReport {
    pub checked: u32,
    pub weak: Vec<HealthFinding>,
    /// Each group shares one password.
    pub reused: Vec<Vec<HealthFinding>>,
    /// Not changed in over a year.
    pub old: Vec<HealthFinding>,
    /// Not used in over a year: candidates to delete (not a problem as such).
    pub unused: Vec<HealthFinding>,
    /// Tokens that have expired or will within two weeks (not counted as a problem).
    pub expiring: Vec<HealthFinding>,
    /// Logins with no one-time code set up.
    pub no_codes: Vec<String>,
}

/// A secret that could go on a paper copy. No values.
#[derive(Debug, Clone, uniffi::Record)]
pub struct PaperCandidate {
    pub name: String,
    pub type_label: String,
    pub website: Option<String>,
    pub pinned: bool,
    pub important: bool,
    /// Ticked when the paper copy screen opens.
    pub suggested: bool,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct PaperField {
    pub label: String,
    pub value: String,
    /// A password, key or code (printed in a typewriter font).
    pub secret: bool,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct PaperEntry {
    pub name: String,
    pub type_label: String,
    pub fields: Vec<PaperField>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct PaperSkip {
    pub name: String,
    pub reason: String,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct PaperSheet {
    pub entries: Vec<PaperEntry>,
    pub skipped: Vec<PaperSkip>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct BackupResult {
    pub secrets: u32,
    pub folders: u32,
    pub bytes: u64,
}

/// What a backup file holds, before restoring it.
#[derive(Debug, Clone, uniffi::Record)]
pub struct BackupPreview {
    /// When it was made, milliseconds since 1970.
    pub created_ms: i64,
    pub secrets: u32,
    pub folders: u32,
    /// How many of its secrets this phone already has (skipped unless replacing).
    pub existing: u32,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct RestoreReport {
    pub added: u32,
    pub replaced: u32,
    pub skipped: u32,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct ImportItem {
    /// Its full path ("Personal/Email/gmail").
    pub name: String,
    /// The folder it goes in (the export's own, the one chosen for the import, or one for its kind of
    /// site); None: the top level.
    pub folder: Option<String>,
    /// Its type: "login", "note", "passkey", "credit_card"…
    pub type_id: String,
    /// The tags it gets: where it came from ("1password"), then the export's own.
    pub tags: Vec<String>,
    pub username: Option<String>,
    pub url: Option<String>,
    pub has_one_time_code: bool,
    /// You have it already: the same login ("same"), or the same login with another password ("newer").
    pub exists: bool,
    /// How it compares with your secrets: "new"; "same" (you have it: left alone); "newer" (the same
    /// site and username with another password: updates yours when asked, your old password going
    /// to its history); "other" (another account under a name you use: added under a clearer name);
    /// "dup" (another row of this export for the same login: combined into the first).
    pub status: String,
    /// The secret it matches: yours ("same", "newer", "other") or the export's first row ("dup").
    pub matches: Option<String>,
    /// One plain sentence about the match.
    pub note: String,
}

/// One of a secret's earlier values, without the value.
#[derive(Debug, Clone, uniffi::Record)]
pub struct EarlierValue {
    /// Its place in the list, for [`Vault::earlier_value`].
    pub index: u32,
    /// The field it was the value of ("password"), and that field's label ("Password").
    pub field: String,
    pub label: String,
    /// When it stopped being the current value. Milliseconds since 1970.
    pub saved_ms: i64,
    /// Where it came from: "import", or the secret it was combined from.
    pub from: Option<String>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct ImportSkipped {
    pub row: u32,
    pub title: String,
    pub reason: String,
}

/// What importing a CSV would do (or did: `imported`).
#[derive(Debug, Clone, uniffi::Record)]
pub struct ImportPlan {
    /// The app the file came from ("Bitwarden", "Chrome, Edge or Brave"…).
    pub format: String,
    pub items: Vec<ImportItem>,
    pub skipped: Vec<ImportSkipped>,
    /// After an import: how many secrets were written (added or updated).
    pub imported: u32,
    /// Of those, your logins that got the export's newer password.
    pub updated: u32,
}

/// A sync conflict copy: the version that lost when two devices changed the same secret.
#[derive(Debug, Clone, uniffi::Record)]
pub struct ConflictCopy {
    /// The copy's full name, "… (conflict Laptop 2026-12-06 1420)".
    pub copy: String,
    /// The secret it belongs to.
    pub base: String,
    /// The device whose change lost.
    pub device: String,
    /// When, as written in the name ("2026-12-06 1420").
    pub when: String,
    /// Whether the kept version still exists (it may have been deleted since).
    pub base_exists: bool,
}

/// What's pinned and recently opened on this phone (not synced, like the desktop's).
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub(crate) struct Lists {
    pinned: Vec<String>,
    recent: Vec<String>,
    /// When a backup was last made on this phone, milliseconds since 1970.
    last_backup_ms: Option<i64>,
    /// Autofill: the logins the person picked for an app ("app:com.example") or site ("web:example.com"), newest first.
    pub(crate) autofill: std::collections::BTreeMap<String, Vec<String>>,
    /// Passkeys: the apps the person confirmed for a site its asset links don't list them for, by
    /// site ("example.com"), each "<package>#<certificate SHA-256, base64url>".
    pub(crate) passkey_apps: std::collections::BTreeMap<String, Vec<String>>,
}

const RECENT_MAX: usize = 8;

fn finding(f: password_health::Finding) -> HealthFinding {
    HealthFinding { name: f.name, field: f.field, note: f.note }
}

/// The name a conflict copy belongs to, and its device and time: "x (conflict Laptop 2026-12-06 1420)".
pub(crate) fn conflict_of(name: &str) -> Option<(String, String, String)> {
    let rest = name.strip_suffix(')')?;
    let at = rest.rfind(" (conflict ")?;
    let base = &rest[..at];
    let inner = &rest[at + " (conflict ".len()..];
    // The time is the last 15 characters: "YYYY-MM-DD HHMM".
    if inner.len() < 17 || !inner.is_char_boundary(inner.len() - 15) {
        return None;
    }
    let (device, when) = inner.split_at(inner.len() - 15);
    let device = device.strip_suffix(' ')?;
    let b = when.as_bytes();
    let shape = b.len() == 15
        && b[4] == b'-'
        && b[7] == b'-'
        && b[10] == b' '
        && b.iter().enumerate().all(|(i, c)| [4, 7, 10].contains(&i) || c.is_ascii_digit());
    (shape && !base.is_empty() && !device.is_empty()).then(|| (base.to_string(), device.to_string(), when.to_string()))
}

/// A login autofill can't offer because it has no website, with the one Keylo suggests from its
/// name or folder ("Chase" → https://chase.com).
#[derive(Debug, Clone, uniffi::Record)]
pub struct NoWebsiteLogin {
    pub name: String,
    pub title: String,
    pub folder: Option<String>,
    pub username: Option<String>,
    pub suggested_url: Option<String>,
    /// The known site it names ("Chase").
    pub suggested_site: Option<String>,
}

/// An important login (email, money, cloud admin, code hosting…) that keeps its 2FA code next to
/// its password: anyone who gets into the vault has both. See keylo_core::two_factor.
#[derive(Debug, Clone, uniffi::Record)]
pub struct CodeBesidePassword {
    pub name: String,
    pub title: String,
    pub folder: Option<String>,
    /// Its website's host, when it has one.
    pub site: Option<String>,
    /// Why it's important: "Email", "Money", "Cloud admin"…
    pub why: String,
}

/// A website to add to a login.
#[derive(Debug, Clone, uniffi::Record)]
pub struct WebsiteToAdd {
    pub name: String,
    pub url: String,
}

#[uniffi::export]
impl Vault {
    // -- logins with no website -------------------------------------------------------------

    /// Logins and Passwords with no website (autofill never offers them), suggestions first, each
    /// with a suggested website when its name or folder names a known site. No values are read.
    pub fn logins_without_website(&self) -> Result<Vec<NoWebsiteLogin>> {
        ensure_unlocked()?;
        let types = SecretTypeCatalog::in_dir(&self.dir).all()?;
        Ok(keylo_core::doctor::no_website(&self.store.list()?, &types)
            .into_iter()
            .map(|n| NoWebsiteLogin { name: n.name, title: n.leaf, folder: n.folder, username: n.username, suggested_url: n.suggested_url, suggested_site: n.suggested_site })
            .collect())
    }

    /// Adds each website to its login (after any it has), in one pass. Returns how many were added.
    pub fn add_websites(&self, websites: Vec<WebsiteToAdd>) -> Result<u32> {
        ensure_unlocked()?;
        let pairs: Vec<(String, String)> = websites.into_iter().map(|w| (w.name, w.url)).collect();
        let done = keylo_core::doctor::add_websites(&self.store, &SecretTypeCatalog::in_dir(&self.dir), &pairs)?;
        Ok(done.len() as u32)
    }

    // -- 2FA codes next to passwords ---------------------------------------------------------

    /// Important logins that keep their 2FA code next to their password (not ones with a passkey for
    /// their site, or marked "Not important"). Reads each candidate's value, so the app asks the person
    /// to authenticate first.
    pub fn codes_beside_passwords(&self) -> Result<Vec<CodeBesidePassword>> {
        ensure_unlocked()?;
        Ok(keylo_core::two_factor::beside_passwords(&self.store, &SecretTypeCatalog::in_dir(&self.dir), &self.dir)?
            .into_iter()
            .map(|c| CodeBesidePassword { name: c.name, title: c.leaf, folder: c.folder, site: c.site, why: c.why_label })
            .collect())
    }

    /// Removes a login's one-time code, keeping everything else: for after the person moved it to an
    /// authenticator app.
    pub fn remove_code(&self, name: String) -> Result<()> {
        ensure_unlocked()?;
        keylo_core::two_factor::remove_code(&self.store, &SecretTypeCatalog::in_dir(&self.dir), &name)?;
        Ok(())
    }

    // -- password history -------------------------------------------------------------------

    /// A secret's earlier values (its password history), newest first, without the values.
    pub fn earlier_values(&self, name: String) -> Result<Vec<EarlierValue>> {
        ensure_unlocked()?;
        let info = self.store.find(&name)?.ok_or_else(|| KeyloError::NotFound { message: format!("No secret named '{name}'.") })?;
        let t = SecretTypeCatalog::in_dir(&self.dir).find(info.type_id.as_deref())?;
        Ok(keylo_core::history::list(&self.store, &name)?
            .into_iter()
            .enumerate()
            .map(|(i, e)| EarlierValue {
                index: i as u32,
                label: t.as_ref().and_then(|t| t.field(&e.field)).map(|f| f.label.clone()).unwrap_or_else(|| e.field.clone()),
                field: e.field,
                saved_ms: e.saved.timestamp_millis(),
                from: e.from,
            })
            .collect())
    }

    /// One earlier value (`index` as [`Vault::earlier_values`] numbers them): the explicit reveal or copy.
    pub fn earlier_value(&self, name: String, index: u32) -> Result<String> {
        ensure_unlocked()?;
        let v = keylo_core::history::value(&self.store, &name, index as usize)?;
        self.note_read("get", &name);
        Ok(v.to_string())
    }

    // -- pinned and recent ------------------------------------------------------------------

    /// Pinned secrets, in the order they were pinned. Names that no longer exist are left out.
    pub fn pinned(&self) -> Result<Vec<String>> {
        ensure_unlocked()?;
        Ok(self.existing(self.lists().pinned))
    }

    /// Pins or unpins a secret; returns the pinned list.
    pub fn set_pinned(&self, name: String, pinned: bool) -> Result<Vec<String>> {
        ensure_unlocked()?;
        let mut lists = self.lists();
        lists.pinned.retain(|n| !keylo_core::eq_ic(n, &name));
        if pinned {
            lists.pinned.push(name);
        }
        self.save_lists(&lists)?;
        Ok(self.existing(lists.pinned))
    }

    /// Recently opened secrets, newest first.
    pub fn recent(&self) -> Result<Vec<String>> {
        ensure_unlocked()?;
        Ok(self.existing(self.lists().recent))
    }

    /// Notes that a secret was opened, for the recent list.
    pub fn opened(&self, name: String) -> Result<()> {
        ensure_unlocked()?;
        let mut lists = self.lists();
        lists.recent.retain(|n| !keylo_core::eq_ic(n, &name));
        lists.recent.insert(0, name);
        lists.recent.truncate(RECENT_MAX);
        self.save_lists(&lists)
    }

    /// When a backup was last made on this phone (milliseconds since 1970), if ever.
    pub fn last_backup_ms(&self) -> Option<i64> {
        self.lists().last_backup_ms
    }

    // -- the password check -----------------------------------------------------------------

    /// Checks every saved password: weak, reused, old, and logins without one-time codes. Reads every
    /// value, so the app asks the person to authenticate first. Runs on the phone; nothing is sent.
    pub fn password_check(&self) -> Result<HealthReport> {
        ensure_unlocked()?;
        let settings = keylo_core::account_kind::AccountSettings::load(&self.dir);
        let r = password_health::check(&self.store, &SecretTypeCatalog::in_dir(&self.dir), &self.visibility(), &CategoryCatalog::in_dir(&self.dir), &settings)?;
        Ok(HealthReport {
            checked: r.checked as u32,
            weak: r.weak.into_iter().map(finding).collect(),
            reused: r.reused.into_iter().map(|g| g.into_iter().map(finding).collect()).collect(),
            old: r.old.into_iter().map(finding).collect(),
            unused: r.unused.into_iter().map(finding).collect(),
            expiring: r.expiring.into_iter().map(finding).collect(),
            no_codes: r.no_codes,
        })
    }

    // -- paper copy -------------------------------------------------------------------------

    /// What could go on a paper copy: pinned secrets and important accounts first (ticked). No values.
    pub fn paper_candidates(&self) -> Result<Vec<PaperCandidate>> {
        ensure_unlocked()?;
        let settings = keylo_core::account_kind::AccountSettings::load(&self.dir);
        let pins = self.lists().pinned;
        Ok(keylo_core::paper::candidates(&self.store, &self.catalog(), &settings, &pins)?
            .into_iter()
            .map(|c| PaperCandidate { name: c.name, type_label: c.type_label, website: c.website, pinned: c.pinned, important: c.important, suggested: c.suggested })
            .collect())
    }

    /// The chosen secrets' values, to print. Reads every value, so the app asks the person to
    /// authenticate first. Each one printed is recorded in the audit log.
    pub fn paper_sheet(&self, names: Vec<String>) -> Result<PaperSheet> {
        ensure_unlocked()?;
        let sheet = keylo_core::paper::collect(&names, &self.store, &self.catalog())?;
        for e in &sheet.entries {
            self.note_read("printed", &e.name);
        }
        Ok(PaperSheet {
            entries: sheet
                .entries
                .iter()
                .map(|e| PaperEntry {
                    name: e.name.clone(),
                    type_label: e.type_label.clone(),
                    fields: e.fields.iter().map(|f| PaperField { label: f.label.clone(), value: f.value.clone(), secret: f.secret }).collect(),
                })
                .collect(),
            skipped: sheet.skipped.into_iter().map(|s| PaperSkip { name: s.name, reason: s.reason }).collect(),
        })
    }

    // -- backups ----------------------------------------------------------------------------

    /// Writes an encrypted backup of everything to `path`, locked with `password`. The same format as
    /// the desktop's, so it restores on a computer too. The app asks the person to authenticate first.
    pub fn backup_create(&self, path: String, password: String) -> Result<BackupResult> {
        ensure_unlocked()?;
        if let Some(problem) = backup::check_password(&password) {
            return Err(KeyloError::Failed { message: problem });
        }
        let contents = backup::collect(&self.store, &CategoryCatalog::in_dir(&self.dir), &SecretTypeCatalog::in_dir(&self.dir), &self.dir)?;
        let s = backup::write(&contents, Path::new(&path), &password, backup::DEFAULT_ITERATIONS)?;
        let mut lists = self.lists();
        lists.last_backup_ms = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).ok().map(|d| d.as_millis() as i64);
        let _ = self.save_lists(&lists);
        Ok(BackupResult { secrets: s.secrets as u32, folders: s.categories as u32, bytes: s.bytes as u64 })
    }

    /// Opens a backup file to show what's in it. A wrong password fails here.
    pub fn backup_preview(&self, path: String, password: String) -> Result<BackupPreview> {
        ensure_unlocked()?;
        let contents = backup::read(Path::new(&path), &password)?;
        let have = self.store.list()?;
        let existing = contents.secrets.iter().filter(|s| have.iter().any(|h| keylo_core::eq_ic(&h.name, &s.name))).count();
        Ok(BackupPreview {
            created_ms: contents.created_at.timestamp_millis(),
            secrets: contents.secrets.len() as u32,
            folders: contents.categories.len() as u32,
            existing: existing as u32,
        })
    }

    /// Restores a backup. Secrets this phone already has are skipped unless `replace`.
    pub fn backup_restore(&self, path: String, password: String, replace: bool) -> Result<RestoreReport> {
        ensure_unlocked()?;
        let contents = backup::read(Path::new(&path), &password)?;
        let mut catalog = CategoryCatalog::in_dir(&self.dir);
        let r = backup::restore(&self.store, &mut catalog, &SecretTypeCatalog::in_dir(&self.dir), &self.dir, &contents, replace)?;
        Ok(RestoreReport { added: r.added as u32, replaced: r.replaced as u32, skipped: r.skipped as u32, errors: r.errors })
    }

    // -- importing --------------------------------------------------------------------------

    /// What importing a password manager's export (a CSV, Bitwarden's JSON or 1Password's 1PUX) would
    /// do, without changing anything. Items keep the export's folders (1Password's vaults); the rest go
    /// in `folder`, or with none, logins go in a folder for their kind of site ("Banking", "Email"…)
    /// when the export has no folders at all, as the desktop's import does.
    pub fn import_plan(&self, path: String, folder: Option<String>) -> Result<ImportPlan> {
        ensure_unlocked()?;
        Ok(plan_record(pm_import::plan_with(Path::new(&path), clean(folder.as_deref()), &import_choices(false), &self.store)?))
    }

    /// Imports it: adds the new ones and leaves the ones you have alone. With `replace`, a login you
    /// have with another password ("newer") gets the export's; yours goes to its password history.
    pub fn import_run(&self, path: String, folder: Option<String>, replace: bool) -> Result<ImportPlan> {
        ensure_unlocked()?;
        Ok(plan_record(pm_import::import_with(Path::new(&path), clean(folder.as_deref()), &import_choices(replace), &self.store)?))
    }

    /// Whether the file is a KeePass database (`.kdbx` or `.kdb`): it opens only with its master
    /// password or key file, through [`Vault::import_plan_keepass`] and [`Vault::import_run_keepass`].
    pub fn import_needs_key(&self, path: String) -> bool {
        pm_import::needs_key(Path::new(&path))
    }

    /// [`Vault::import_plan`] for a KeePass database, opened with its master password, its key file
    /// (a path), or both. The database itself isn't changed.
    pub fn import_plan_keepass(&self, path: String, folder: Option<String>, password: Option<String>, key_file: Option<String>) -> Result<ImportPlan> {
        ensure_unlocked()?;
        let key = keepass_key(password, key_file);
        Ok(plan_record(pm_import::plan_keepass_with(Path::new(&path), &key, clean(folder.as_deref()), &import_choices(false), &self.store)?))
    }

    /// [`Vault::import_run`] for a KeePass database (see [`Vault::import_plan_keepass`]).
    pub fn import_run_keepass(&self, path: String, folder: Option<String>, replace: bool, password: Option<String>, key_file: Option<String>) -> Result<ImportPlan> {
        ensure_unlocked()?;
        let key = keepass_key(password, key_file);
        Ok(plan_record(pm_import::import_keepass_with(Path::new(&path), &key, clean(folder.as_deref()), &import_choices(replace), &self.store)?))
    }

    // -- credential exchange (CXF) ----------------------------------------------------------

    /// What importing the logins, passkeys and notes another app handed over (CXF JSON, from the
    /// phone's credential transfer) would do, without changing anything.
    pub fn exchange_import_plan(&self, json: String, folder: Option<String>) -> Result<ImportPlan> {
        ensure_unlocked()?;
        Ok(plan_record(pm_import::plan_cxf_with(&json, clean(folder.as_deref()), &import_choices(false), &self.store)?))
    }

    /// Imports them, as [`Vault::import_run`] does (`replace`: update your logins' changed passwords).
    pub fn exchange_import(&self, json: String, folder: Option<String>, replace: bool) -> Result<ImportPlan> {
        ensure_unlocked()?;
        Ok(plan_record(pm_import::import_cxf_with(&json, clean(folder.as_deref()), &import_choices(replace), &self.store)?))
    }

    /// Every login, passkey and secure note, as CXF JSON for the phone to hand another app. Never
    /// written to a file: the phone's credential transfer carries it.
    pub fn exchange_export(&self) -> Result<ExchangeExport> {
        ensure_unlocked()?;
        let e = keylo_core::cxf::export(&self.store)?;
        Ok(ExchangeExport {
            json: e.json.to_string(),
            logins: e.logins as u32,
            passkeys: e.passkeys as u32,
            notes: e.notes as u32,
            left_out: e.left_out as u32,
        })
    }

    // -- sync conflicts ---------------------------------------------------------------------

    /// The sync conflict copies on this phone, by the secret they belong to.
    pub fn conflicts(&self) -> Result<Vec<ConflictCopy>> {
        ensure_unlocked()?;
        let all = self.store.list()?;
        let mut out: Vec<ConflictCopy> = all
            .iter()
            .filter_map(|s| {
                let (base, device, when) = conflict_of(&s.name)?;
                let base_exists = all.iter().any(|o| keylo_core::eq_ic(&o.name, &base));
                Some(ConflictCopy { copy: s.name.clone(), base, device, when, base_exists })
            })
            .collect();
        out.sort_by(|a, b| a.base.to_lowercase().cmp(&b.base.to_lowercase()).then(a.when.cmp(&b.when)));
        Ok(out)
    }

    /// Settles a conflict. `keep_copy` false keeps the current version and deletes the copy; true
    /// gives the secret the copy's value and details (keeping its folder, icon and rules), then deletes
    /// the copy.
    pub fn resolve_conflict(&self, copy: String, keep_copy: bool) -> Result<()> {
        ensure_unlocked()?;
        let (base, _, _) = conflict_of(&copy).ok_or_else(|| KeyloError::Failed { message: format!("'{copy}' isn't a sync conflict copy.") })?;
        if keep_copy {
            let loser = self.store.get(&copy)?;
            let winner = self.store.get(&base).ok();
            let w = winner.as_ref().map(|w| &w.info);
            let draft = SecretDraft {
                name: base.clone(),
                value: loser.value.clone(),
                category: w.map(|w| w.category.clone()).unwrap_or_else(|| loser.info.category.clone()),
                username: loser.info.username.clone(),
                notes: loser.info.notes.clone(),
                icon: w.map(|w| w.icon.clone()).unwrap_or_else(|| loser.info.icon.clone()),
                color: w.map(|w| w.color.clone()).unwrap_or_else(|| loser.info.color.clone()),
                type_id: loser.info.type_id.clone(),
                fields: loser.info.fields.clone(),
                // None keeps the current version's rules and visibility; with no current version the
                // copy's own (signed with it) come along.
                egress: if w.is_some() { None } else { Some(loser.info.egress.clone()) },
                commands: if w.is_some() { None } else { Some(loser.info.commands.clone()) },
                visibility: if w.is_some() { None } else { loser.info.visibility.clone() },
                tags: if w.is_some() { None } else { Some(loser.info.tags.clone()) },
            };
            self.store.save(&draft, w.map(|_| base.as_str()))?;
        }
        self.store.delete(&copy)?;
        Ok(())
    }
}

impl Vault {
    fn lists_path(&self) -> PathBuf {
        self.dir.join("mobile-lists.json")
    }

    pub(crate) fn lists(&self) -> Lists {
        std::fs::read(self.lists_path()).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
    }

    pub(crate) fn save_lists(&self, lists: &Lists) -> Result<()> {
        let bytes = serde_json::to_vec_pretty(lists).map_err(|e| KeyloError::Failed { message: e.to_string() })?;
        std::fs::write(self.lists_path(), bytes).map_err(|e| KeyloError::Failed { message: format!("Couldn't save: {e}") })
    }

    /// `names` that still exist, with their current spelling.
    fn existing(&self, names: Vec<String>) -> Vec<String> {
        let have = self.store.list().unwrap_or_default();
        names.iter().filter_map(|n| have.iter().find(|h| keylo_core::eq_ic(&h.name, n)).map(|h| h.name.clone())).collect()
    }

    /// Which secrets only the Keylo app shows, by this phone's folders and settings.
    pub(crate) fn visibility(&self) -> Visibility {
        let config = KeyloConfig::load_from(&self.dir).unwrap_or_default();
        Visibility::new(CategoryCatalog::in_dir(&self.dir), &config)
    }
}

/// The phone's import choices: each row's default (a newer password updates yours with `replace`),
/// and logins sorted into folders by kind of site when the export has no folders of its own.
fn keepass_key(password: Option<String>, key_file: Option<String>) -> keylo_core::kdbx::KeePassKey {
    keylo_core::kdbx::KeePassKey {
        password: password.map(zeroize::Zeroizing::new),
        key_file: key_file.filter(|k| !k.trim().is_empty()).map(std::path::PathBuf::from),
    }
}

fn import_choices(replace: bool) -> pm_import::Choices {
    pm_import::Choices { update_newer: replace, organize: true, organize_unless_foldered: true, ..Default::default() }
}

fn clean(folder: Option<&str>) -> Option<&str> {
    folder.map(str::trim).filter(|f| !f.is_empty()).map(|f| f.trim_matches('/')).filter(|f| !category::segments(f).is_empty())
}

/// What the phone hands another app: the CXF JSON, and how many of each kind are in it.
#[derive(Debug, Clone, uniffi::Record)]
pub struct ExchangeExport {
    pub json: String,
    pub logins: u32,
    pub passkeys: u32,
    pub notes: u32,
    /// Secrets of other kinds, which aren't sent.
    pub left_out: u32,
}

fn plan_record(p: pm_import::PasswordImport) -> ImportPlan {
    ImportPlan {
        format: p.format,
        items: p
            .items
            .into_iter()
            .map(|i| ImportItem {
                name: keylo_core::store::compose_path(i.category.as_deref(), &i.name).unwrap_or(i.name),
                folder: i.category,
                type_id: i.type_id,
                tags: i.tags,
                username: i.username,
                url: i.url,
                has_one_time_code: i.has_one_time_code,
                exists: i.exists,
                status: match i.status {
                    pm_import::Status::New => "new",
                    pm_import::Status::Same => "same",
                    pm_import::Status::Newer => "newer",
                    pm_import::Status::Other => "other",
                    pm_import::Status::Dup => "dup",
                }
                .into(),
                matches: i.matches,
                note: i.note,
            })
            .collect(),
        skipped: p.skipped.into_iter().map(|s| ImportSkipped { row: s.row as u32, title: s.title, reason: s.reason }).collect(),
        imported: p.imported as u32,
        updated: p.updated as u32,
    }
}
