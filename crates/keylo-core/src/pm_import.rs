//! Imports another password manager's CSV export: Chrome / Edge / Brave, Firefox, Bitwarden,
//! 1Password, LastPass, KeePassXC and Apple Passwords. The format is recognised from the column
//! names, and each row becomes a login (with its one-time code when the export has one) or, for
//! secure notes, a note. Folders and groups become categories (1Password's and Bitwarden's as full
//! paths: "Work/Cloud").
//!
//! Bitwarden's JSON export (not the encrypted one) is read too: it's the only Bitwarden export that
//! carries passkeys, and each becomes a Passkey secret beside its login. So is 1Password's 1PUX
//! export ([`crate::onepux`]), which keeps each vault as a folder and each item's kind (card, bank
//! account, server…). And KeePass's own database ([`crate::kdbx`]), opened with its master password
//! or key file: see [`plan_keepass_with`].
//!
//! Everything imported is tagged with where it came from ("1password", "bitwarden"…), and keeps the
//! export's own tags.
//!
//! Fields Keylo has no place for (Bitwarden's custom fields, KeePass's extra strings, 1Password's
//! leftovers, CXF's custom fields) come in as the secret's own custom fields, hidden ones staying
//! hidden: see [`push_with_custom_fields`] and [`crate::custom_fields`].
//!
//! Exports are plain text with every password in it: the preview never returns passwords, and
//! the CLI and app offer to delete the file afterwards.

use std::collections::{HashMap, HashSet};
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::passkey::{self, Passkey};
use crate::doctor::Matcher;
use crate::store::{compose_path, SecretStore, MAX_CATEGORY_LENGTH, MAX_NAME_LENGTH, MAX_NOTES_LENGTH};
use crate::types::{typed_draft, SecretTypeCatalog};
use crate::{bail, Error, Result};

/// One row, as read.
#[derive(Clone, Default)]
pub(crate) struct Entry {
    pub(crate) title: String,
    pub(crate) url: String,
    pub(crate) username: String,
    pub(crate) password: zeroize::Zeroizing<String>,
    pub(crate) totp: zeroize::Zeroizing<String>,
    pub(crate) notes: zeroize::Zeroizing<String>,
    pub(crate) folder: String,
    /// `folder` is a full folder path ("Work/Cloud"), kept as it is: CXF's collections.
    pub(crate) folder_is_path: bool,
    pub(crate) note_only: bool,
    pub(crate) row: usize,
    /// Passkeys saved with the login (Bitwarden's JSON export).
    pub(crate) passkeys: Vec<Passkey>,
    /// When the export says the item last changed (Bitwarden's JSON export), to pick the newer of two
    /// rows for one login.
    pub(crate) modified: Option<chrono::DateTime<chrono::Utc>>,
    /// The export's own tags for it (kept as the secret's tags, beside the source's).
    pub(crate) tags: Vec<String>,
    /// Another kind than a login or a note (a card, a server…): its type id and fields, by the
    /// type's field ids.
    pub(crate) typed: Option<(String, TypedFields)>,
    /// What the reader couldn't bring along (fields Keylo has no place for).
    pub(crate) warnings: Vec<String>,
    /// Its fields beyond the ones Keylo maps: they become its custom fields.
    pub(crate) custom: Vec<CustomField>,
}

/// A typed item's fields, by field id. Values are wiped when dropped.
#[derive(Clone, Default)]
pub(crate) struct TypedFields(pub(crate) std::collections::BTreeMap<String, String>);

impl Drop for TypedFields {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        for v in self.0.values_mut() {
            v.zeroize();
        }
    }
}

pub(crate) use crate::custom_fields::CustomField;

/// Pushes `e` with `fields`, the fields it has beyond the ones Keylo maps (Bitwarden's custom
/// fields, KeePass's extra strings, 1Password's leftovers, a CXF export's custom fields): they come
/// in as its custom fields ([`crate::custom_fields`]), hidden ones staying hidden. One with nothing
/// to sign in with, only custom fields (and maybe notes), comes in as a secure note.
pub(crate) fn push_with_custom_fields(out: &mut Vec<Entry>, mut e: Entry, fields: Vec<CustomField>) {
    let fields: Vec<CustomField> = fields.into_iter().filter(|f| !f.value.trim().is_empty()).collect();
    if !fields.is_empty()
        && !e.note_only
        && e.typed.is_none()
        && e.password.is_empty()
        && e.totp.trim().is_empty()
        && e.username.is_empty()
        && e.url.trim().is_empty()
        && e.passkeys.is_empty()
    {
        e.note_only = true;
    }
    e.custom.extend(fields);
    out.push(e);
}

/// Its custom fields, named as Keylo allows on type `t` ([`crate::custom_fields::tidy`]), and the
/// line the review shows ("2 custom fields kept, 1 of them hidden.").
fn custom_for(t: &crate::types::SecretTypeDefinition, e: &Entry) -> (Vec<CustomField>, Option<String>) {
    let kept = crate::custom_fields::tidy(Some(t), e.custom.clone());
    let n = kept.len();
    let hidden = kept.iter().filter(|f| f.hidden).count();
    let line = match (n, hidden) {
        (0, _) => None,
        (1, 1) => Some("1 custom field kept (hidden).".to_string()),
        (1, _) => Some("1 custom field kept.".to_string()),
        (n, 0) => Some(format!("{n} custom fields kept.")),
        (n, h) if h == n => Some(format!("{n} custom fields kept (all hidden).")),
        (n, h) => Some(format!("{n} custom fields kept ({h} hidden).")),
    };
    (kept, line)
}

/// The secret you have at `base` in `category`, when it holds exactly these custom fields (how an
/// item with nothing else to compare, a note of custom fields, is matched on a second import).
fn same_custom(store: &SecretStore, category: Option<&str>, base: &str, custom: &[CustomField]) -> Option<String> {
    if custom.is_empty() {
        return None;
    }
    let path = compose_path(category, base).ok()?;
    let mine = store.get(&path).ok()?;
    (crate::custom_fields::read(&mine.value) == custom).then_some(mine.info.name.clone())
}

/// A draft with its custom fields set (none: left as it is).
fn with_custom(mut draft: crate::secrets::SecretDraft, custom: &[CustomField]) -> Result<crate::secrets::SecretDraft> {
    if !custom.is_empty() {
        draft.value = crate::custom_fields::set(&draft.value, custom)?;
    }
    Ok(draft)
}

/// The tag for what an import came from: "1password", "bitwarden", "apple-passwords"… (an app's
/// name, lowercase, with dashes). A browser's CSV can't say which browser: "browser".
pub fn source_tag(format: &str) -> String {
    if format.starts_with("Chrome") {
        return "browser".into();
    }
    if format == "CSV" {
        return "imported".into();
    }
    let mut out = String::new();
    for c in format.chars().flat_map(char::to_lowercase) {
        if c.is_alphanumeric() {
            out.push(c);
        } else if !out.is_empty() && !out.ends_with('-') {
            out.push('-');
        }
    }
    let out = out.trim_end_matches('-').to_string();
    if out.is_empty() { "imported".into() } else { out }
}

/// How a row compares with the vault (Doctor's matching: site and username for logins, the value
/// for the rest; never just the name).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Status {
    /// Nothing like it in the vault.
    New,
    /// You have it already (maybe under another name): nothing new to add.
    Same,
    /// The same login (site and username) with a different password.
    Newer,
    /// A different account with a name you already use: added under a clearer name.
    Other,
    /// Another row of this export for the same login: combined into the first.
    Dup,
}

/// What to do with a row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Choice {
    /// Add it (under its own, clear name).
    Add,
    /// Leave it out.
    Skip,
    /// "Newer": put its password in yours; yours goes to its earlier values.
    Update,
    /// "Newer": keep yours as it is.
    Keep,
    /// "Newer" or "Dup": add it as a separate secret.
    Both,
    /// "Dup": combine it into the first row for the login.
    Merge,
}

/// The choices for an import, by row id ([`ImportedLogin::id`]). A row not listed takes its default:
/// for a newer password that's [`Choice::Update`] when `update_newer`, else [`Choice::Keep`].
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Choices {
    #[serde(default)]
    pub rows: HashMap<usize, Choice>,
    #[serde(default)]
    pub update_newer: bool,
    /// Put logins with no folder of their own into a folder for their kind of site ("Banking",
    /// "Email"…), from the bundled site catalog. Only when no folder for the whole import was chosen.
    /// A site the catalog doesn't know stays at the top level. See [`ProposedFolder`].
    #[serde(default)]
    pub organize: bool,
    /// With `organize`: another name for a proposed folder, by kind id ("bank" → "Money/Banks").
    #[serde(default)]
    pub folder_names: HashMap<String, String>,
    /// With `organize`: kinds whose logins stay at the top level (a proposed folder unticked).
    #[serde(default)]
    pub skip_kinds: Vec<String>,
    /// With `organize`: only when no row has a folder of its own (an export that keeps its folders
    /// is left as it is). The phone's import works this way.
    #[serde(default)]
    pub organize_unless_foldered: bool,
}

/// A folder [`Choices::organize`] proposes: the logins of one kind of site.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProposedFolder {
    /// The kind's id ("bank"), the key for [`Choices::folder_names`] and [`Choices::skip_kinds`].
    pub kind: String,
    /// The name Keylo suggests ("Banking").
    pub suggested: String,
    /// The folder they go in: the suggestion or your name for it, spelled as an existing folder is.
    pub folder: String,
    /// How many rows of the export go in it.
    pub count: usize,
    /// It's a folder you have already.
    pub exists: bool,
    /// Ticked: false when its logins stay at the top level.
    pub included: bool,
    /// The icon a new folder gets ([`kind_icon`]): one you have keeps its own.
    pub icon: String,
}

/// The folder name for logins of a kind of site, or none (for "Other").
pub fn kind_folder(kind: crate::account_kind::AccountKind) -> Option<&'static str> {
    use crate::account_kind::AccountKind as K;
    Some(match kind {
        K::Bank => "Banking",
        K::CreditCard => "Credit cards",
        K::Investing => "Investing",
        K::Email => "Email",
        K::PasswordManager => "Password managers",
        K::Carrier => "Phone carriers",
        K::Government => "Government",
        K::Health => "Health",
        K::Work => "Work",
        K::Shopping => "Shopping",
        K::Social => "Social",
        K::Developer => "Developer",
        K::Other => return None,
    })
}

/// The icon a folder made for logins of a kind of site starts with (a stored icon name both apps
/// draw), so "Banking" and "Shopping" don't all look like plain folders. Change it like any other.
pub fn kind_icon(kind: crate::account_kind::AccountKind) -> &'static str {
    use crate::account_kind::AccountKind as K;
    match kind {
        K::Bank => "BuildingBank24",
        K::CreditCard => "Payment24",
        K::Investing => "ArrowTrending24",
        K::Email => "Mail24",
        K::PasswordManager => "LockClosed24",
        K::Carrier => "Phone24",
        K::Government => "BuildingGovernment24",
        K::Health => "Heart24",
        K::Work => "Briefcase24",
        K::Shopping => "Cart24",
        K::Social => "People24",
        K::Developer => "Code24",
        K::Other => "Globe24",
    }
}

/// What a row becomes (no passwords).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportedLogin {
    /// The row's id, for [`Choices`]: the same in a plan and the import of the same file.
    pub id: usize,
    pub name: String,
    /// Its type: "login", "note", "passkey", or another ("credit_card", "server"…) from an export
    /// that keeps each item's kind.
    #[serde(rename = "type")]
    pub type_id: String,
    pub url: Option<String>,
    pub username: Option<String>,
    pub category: Option<String>,
    pub has_one_time_code: bool,
    /// A secret like it is already in the vault (status "same" or "newer").
    pub exists: bool,
    pub status: Status,
    /// The secret it matches: yours (same, newer, other) or the export's first row (dup).
    pub matches: Option<String>,
    /// One plain sentence about the match.
    pub note: String,
    /// The choices that make sense for it, the default first.
    pub choices: Vec<Choice>,
    /// The choice used: the default in a plan, what was done in an import.
    pub choice: Choice,
    /// Things changed or dropped on the way in.
    pub warnings: Vec<String>,
    /// The tags it gets: where it came from, then the export's own.
    pub tags: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SkippedRow {
    /// 1-based row number in the file, after the header.
    pub row: usize,
    pub title: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PasswordImport {
    /// The app the export came from: "Bitwarden", "Chrome, Edge or Brave"…
    pub format: String,
    pub items: Vec<ImportedLogin>,
    pub skipped: Vec<SkippedRow>,
    /// After an import: how many secrets were written (added or updated).
    pub imported: usize,
    /// Of those, existing secrets updated with a newer password.
    pub updated: usize,
    /// Some rows carry a folder of their own (so organizing by kind is less useful).
    pub has_folders: bool,
    /// With [`Choices::organize`]: the folders proposed for rows without one, ticked or not.
    pub folders: Vec<ProposedFolder>,
}

/// What importing `path` would do, without touching the store: each row checked against the vault.
pub fn plan(path: &Path, category: Option<&str>, store: &SecretStore) -> Result<PasswordImport> {
    plan_with(path, category, &Choices::default(), store)
}

/// [`plan`], with choices that shape it (such as [`Choices::organize`] and its folder names).
pub fn plan_with(path: &Path, category: Option<&str>, choices: &Choices, store: &SecretStore) -> Result<PasswordImport> {
    run_entries(read(path)?, category, choices, store, false)
}

/// Imports `path`, with each row's default choice: what you have already is skipped, another account
/// with a name you use is added under a clearer name, and a newer password updates yours (keeping
/// yours in its earlier values) only with `update_newer`. Nothing is ever written over a different
/// account.
pub fn import(path: &Path, category: Option<&str>, update_newer: bool, store: &SecretStore) -> Result<PasswordImport> {
    import_with(path, category, &Choices { update_newer, ..Default::default() }, store)
}

/// Imports `path` with a choice per row (from the review of a [`plan`]).
pub fn import_with(path: &Path, category: Option<&str>, choices: &Choices, store: &SecretStore) -> Result<PasswordImport> {
    // One audit entry for the whole import.
    let _audit = crate::changes::Batch::begin(store.data_dir(), "import");
    run_entries(read(path)?, category, choices, store, true)
}

/// Whether a file looks like a password manager's CSV export (by its header), and from which app.
pub fn detect(path: &Path) -> Option<String> {
    if crate::kdbx::is_keepass(path) {
        return Some("KeePass".into());
    }
    if crate::onepux::is_zip(path) {
        if crate::onepux::detect(path) {
            return Some("1Password".into());
        }
        return crate::pm_formats::zip_format(path).map(str::to_string);
    }
    if is_json(path) {
        // Bitwarden's, by its "encrypted" flag and items; Proton Pass's and Enpass's by their shape:
        // not just any JSON file.
        let text = zeroize::Zeroizing::new(std::fs::read_to_string(path).ok()?);
        let doc: serde_json::Value = serde_json::from_str(text.trim_start_matches('\u{feff}')).ok()?;
        if let Some(app) = crate::pm_formats::json_format(&doc) {
            return Some(app.into());
        }
        return (doc["items"].is_array() && doc["encrypted"].is_boolean()).then(|| "Bitwarden".into());
    }
    let mut reader = csv::ReaderBuilder::new().flexible(true).from_path(path).ok()?;
    let headers = reader.headers().ok()?.clone();
    if let Some(app) = crate::pm_formats::csv_format(&header_names(&headers)) {
        return Some(app.into());
    }
    let columns = Columns::from(&headers);
    columns.password.map(|_| columns.format)
}

/// What importing a Credential Exchange (CXF) export would do, without touching the store.
pub fn plan_cxf(json: &str, category: Option<&str>, store: &SecretStore) -> Result<PasswordImport> {
    plan_cxf_with(json, category, &Choices::default(), store)
}

/// [`plan_cxf`], with choices that shape it (such as [`Choices::organize`]).
pub fn plan_cxf_with(json: &str, category: Option<&str>, choices: &Choices, store: &SecretStore) -> Result<PasswordImport> {
    run_entries(crate::cxf::read(json)?, category, choices, store, false)
}

/// Imports a Credential Exchange (CXF) export another app handed Keylo (defaults as [`import`]).
pub fn import_cxf(json: &str, category: Option<&str>, update_newer: bool, store: &SecretStore) -> Result<PasswordImport> {
    import_cxf_with(json, category, &Choices { update_newer, ..Default::default() }, store)
}

/// Imports a CXF export with a choice per row.
pub fn import_cxf_with(json: &str, category: Option<&str>, choices: &Choices, store: &SecretStore) -> Result<PasswordImport> {
    let _audit = crate::changes::Batch::begin(store.data_dir(), "import");
    run_entries(crate::cxf::read(json)?, category, choices, store, true)
}

/// Whether `path` is a KeePass database, which opens only with its master password or key file
/// ([`plan_keepass_with`] and [`import_keepass_with`], not [`plan_with`]).
pub fn needs_key(path: &Path) -> bool {
    crate::kdbx::is_keepass(path)
}

/// What importing a KeePass database would do, without touching the store or the database.
pub fn plan_keepass_with(path: &Path, key: &crate::kdbx::KeePassKey, category: Option<&str>, choices: &Choices, store: &SecretStore) -> Result<PasswordImport> {
    run_entries(crate::kdbx::read(path, key)?, category, choices, store, false)
}

/// Imports a KeePass database with a choice per row. The database itself isn't changed.
pub fn import_keepass_with(path: &Path, key: &crate::kdbx::KeePassKey, category: Option<&str>, choices: &Choices, store: &SecretStore) -> Result<PasswordImport> {
    let _audit = crate::changes::Batch::begin(store.data_dir(), "import");
    run_entries(crate::kdbx::read(path, key)?, category, choices, store, true)
}

fn choices_for(status: Status) -> Vec<Choice> {
    match status {
        Status::New | Status::Other => vec![Choice::Add, Choice::Skip],
        Status::Same => vec![Choice::Skip, Choice::Add],
        Status::Newer => vec![Choice::Update, Choice::Keep, Choice::Both],
        Status::Dup => vec![Choice::Merge, Choice::Both],
    }
}

/// The choice for a row: what was asked if it makes sense for the row, else its default.
fn pick(id: usize, status: Status, choices: &Choices, write: bool) -> Choice {
    let allowed = choices_for(status);
    match choices.rows.get(&id) {
        Some(c) if allowed.contains(c) => *c,
        _ if status == Status::Newer && write && !choices.update_newer => Choice::Keep,
        _ => allowed[0],
    }
}

/// A login row's identity in the export: (base domain, username).
fn login_key(e: &Entry) -> Option<(String, String)> {
    if e.note_only || e.password.is_empty() {
        return None;
    }
    Some((crate::doctor::site_key(&e.url)?, crate::doctor::user_key(Some(&e.username))))
}

/// Rows of the same login, combined: the newest password wins (by the export's dates, else the
/// later row); the others' differing passwords go to its earlier values; a one-time code or notes
/// only one has are kept.
fn combine(rows: &[&Entry]) -> (Entry, Vec<String>) {
    let winner = rows.iter().enumerate().max_by(|(ia, a), (ib, b)| a.modified.cmp(&b.modified).then(ia.cmp(ib))).map(|(_, e)| *e).unwrap();
    let mut out = winner.clone();
    out.row = rows[0].row;
    out.title = rows[0].title.clone();
    out.folder = rows[0].folder.clone();
    let mut older = Vec::new();
    for e in rows {
        if *e.password != *out.password && !e.password.is_empty() && !older.contains(&*e.password) {
            older.push(e.password.to_string());
        }
        if out.totp.trim().is_empty() && !e.totp.trim().is_empty() {
            out.totp = e.totp.clone();
        }
        if out.notes.trim().is_empty() && !e.notes.trim().is_empty() {
            out.notes = e.notes.clone();
        }
        if out.url.is_empty() {
            out.url = e.url.clone();
        }
    }
    (out, older)
}

pub(crate) fn run_entries(read: (String, Vec<Entry>, Vec<SkippedRow>), category: Option<&str>, choices: &Choices, store: &SecretStore, write: bool) -> Result<PasswordImport> {
    let (format, entries, mut skipped) = read;
    let source = source_tag(&format);
    let types = SecretTypeCatalog::in_dir(store.data_dir());
    let login = types.find(Some("login"))?.ok_or_else(|| Error::msg("The login type is missing."))?;
    let note = types.find(Some("note"))?.ok_or_else(|| Error::msg("The note type is missing."))?;
    let passkey_type = types.find(Some(passkey::TYPE_ID))?.ok_or_else(|| Error::msg("The passkey type is missing."))?;
    let default_category = category.map(str::trim).filter(|c| !c.is_empty()).map(str::to_string);
    // "Keep 2FA codes separate": a login with a password comes in without its code (and says so).
    let skip_codes = crate::two_factor::skip_code_on_import(store);

    let listed = store.list()?;
    let has_folders = entries.iter().any(|e| !e.folder.trim().is_empty());
    let organize = choices.organize && default_category.is_none() && !(choices.organize_unless_foldered && has_folders);
    let mut organizer = organize.then(|| Organizer::new(choices, &listed, store.data_dir()));
    // Passkeys Keylo already has, by site and id: the same passkey under another name isn't added twice.
    let known_passkeys: HashMap<(String, String), String> = listed
        .iter()
        .filter(|s| s.type_id.as_deref().is_some_and(|t| t.eq_ignore_ascii_case(passkey::TYPE_ID)))
        .filter_map(|s| {
            let rp = s.fields.get("rp_id")?.trim().to_lowercase();
            let id = s.fields.get("credential_id")?.trim().trim_end_matches('=').to_string();
            Some(((rp, id), s.name.clone()))
        })
        .collect();
    let mut vault = Matcher::build(store, &types)?;

    // Ids: each passkey, then its row, in file order (the same in a plan and its import).
    let mut next_id = 0;
    let ids: Vec<(Vec<usize>, usize)> = entries
        .iter()
        .map(|e| {
            let pk: Vec<usize> = e.passkeys.iter().map(|_| { next_id += 1; next_id - 1 }).collect();
            next_id += 1;
            (pk, next_id - 1)
        })
        .collect();

    // Rows of one login inside the export: later ones are "dup" rows of the first.
    let mut first_of: HashMap<(String, String), usize> = HashMap::new();
    let mut dup_of: Vec<Option<usize>> = vec![None; entries.len()];
    for (i, e) in entries.iter().enumerate() {
        if let Some(k) = login_key(e) {
            match first_of.get(&k) {
                Some(&f) => dup_of[i] = Some(f),
                None => drop(first_of.insert(k, i)),
            }
        }
    }
    // Which dup rows are combined into their first row (the default), by first row.
    let mut merged_into: HashMap<usize, Vec<usize>> = HashMap::new();
    for (i, d) in dup_of.iter().enumerate() {
        if let Some(f) = d {
            if pick(ids[i].1, Status::Dup, choices, write) == Choice::Merge {
                merged_into.entry(*f).or_default().push(i);
            }
        }
    }

    let mut used: HashSet<String> = HashSet::new();
    let mut first_names: HashMap<usize, String> = HashMap::new();
    let mut items = Vec::new();
    let mut imported = 0;
    let mut updated = 0;

    for (i, raw_entry) in entries.iter().enumerate() {
        let (pk_ids, id) = (&ids[i].0, ids[i].1);
        let base = name_for(raw_entry);
        let row_folder = if raw_entry.folder_is_path { clean_path(&raw_entry.folder) } else { clean_category(&raw_entry.folder) };
        let (category, base) = match &default_category {
            // A folder you chose holds everything imported: the row's own folder, or a path in its
            // title (how a Keylo export writes a secret's full name), goes inside it.
            Some(chosen) => {
                let (sub, leaf) = match base.rsplit_once('/') {
                    Some((parent, leaf)) => (Some(parent.to_string()), leaf.to_string()),
                    None => (row_folder, base),
                };
                (Some(sub.map_or_else(|| chosen.clone(), |s| format!("{chosen}/{s}"))), leaf)
            }
            // Otherwise a title's path is the secret's full name (so a Keylo export comes back as it
            // was), else the row's folder, else one for its kind of site.
            None => (row_folder.or_else(|| organizer.as_mut().and_then(|o| o.folder_for(&raw_entry.url))), base),
        };
        let tags = crate::store::normalize_tags(&std::iter::once(source.clone()).chain(raw_entry.tags.iter().cloned()).collect::<Vec<_>>());

        // Its passkeys, each a secret of its own beside the login.
        for (p, &pk_id) in raw_entry.passkeys.iter().zip(pk_ids) {
            use base64::Engine;
            let key = (p.rp_id.to_lowercase(), base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&p.credential_id));
            let known = known_passkeys.get(&key).cloned();
            let pk_name = match &known {
                Some(name) => name.clone(),
                None => unique(&format!("{base} passkey"), &p.user_name, category.as_deref(), &mut used, &vault).0,
            };
            let status = if known.is_some() { Status::Same } else { Status::New };
            let choice = if status == Status::Same { Choice::Skip } else { pick(pk_id, status, choices, write) };
            let item = ImportedLogin {
                id: pk_id,
                name: pk_name.clone(),
                type_id: passkey::TYPE_ID.into(),
                url: Some(format!("https://{}", p.rp_id)),
                username: Some(p.user_name.clone()).filter(|u| !u.is_empty()),
                category: category.clone(),
                has_one_time_code: false,
                exists: known.is_some(),
                status,
                matches: known.clone(),
                note: if known.is_some() { "You have this passkey already.".into() } else { String::new() },
                choices: if status == Status::Same { vec![Choice::Skip] } else { choices_for(status) },
                choice,
                warnings: Vec::new(),
                tags: tags.clone(),
            };
            if write && choice == Choice::Add {
                let fields = p.to_fields();
                match typed_draft(&passkey_type, &pk_name, &fields, category.clone(), None, None, None).and_then(|mut d| {
                    d.tags = Some(tags.clone());
                    store.save(&d, None)
                }) {
                    Ok(_) => imported += 1,
                    Err(err) => {
                        skipped.push(SkippedRow { row: raw_entry.row, title: pk_name, reason: err.to_string() });
                        continue;
                    }
                }
            }
            items.push(item);
        }
        // A login that holds only passkeys: they're in, nothing else to add.
        if !raw_entry.note_only && !raw_entry.passkeys.is_empty() && raw_entry.password.is_empty() && raw_entry.totp.trim().is_empty() {
            continue;
        }

        // A row of a login the export already had: combined into that row, or added on its own.
        if let Some(first) = dup_of[i] {
            if merged_into.get(&first).is_some_and(|v| v.contains(&i)) {
                let first_name = first_names.get(&first).cloned();
                items.push(ImportedLogin {
                    id,
                    name: first_name.clone().unwrap_or_else(|| base.clone()),
                    type_id: login.id.clone(),
                    url: fit_url(&raw_entry.url),
                    username: Some(raw_entry.username.clone()).filter(|u| !u.is_empty()),
                    category: category.clone(),
                    has_one_time_code: !raw_entry.totp.trim().is_empty(),
                    exists: false,
                    status: Status::Dup,
                    matches: first_name,
                    note: format!("Another row in this export for the same login (\u{201c}{}\u{201d}). Imported once, with the newer password; the other goes to its earlier values.", entries[first].title),
                    choices: choices_for(Status::Dup),
                    choice: Choice::Merge,
                    warnings: Vec::new(),
                    tags: tags.clone(),
                });
                continue;
            }
        }
        // The first row of a login with rows combined into it: the combined login.
        let (e, older_in_export) = match merged_into.get(&i) {
            Some(rest) => {
                let mut rows: Vec<&Entry> = vec![raw_entry];
                rows.extend(rest.iter().map(|&j| &entries[j]));
                combine(&rows)
            }
            None => (raw_entry.clone(), Vec::new()),
        };

        let mut warnings = e.warnings.clone();
        // A login's notes are stored with the item (255 characters at most); longer ones are cut.
        let short_notes = |warnings: &mut Vec<String>| {
            let n = e.notes.trim();
            if n.encode_utf16().count() > MAX_NOTES_LENGTH {
                warnings.push(format!("Notes were cut to {MAX_NOTES_LENGTH} characters."));
                Some(n.chars().take(MAX_NOTES_LENGTH - 1).collect::<String>() + "…")
            } else {
                Some(n.to_string()).filter(|n| !n.is_empty())
            }
        };

        // Another kind than a login or a note (a card, a server…), from an export that keeps kinds.
        if let Some((type_id, raw_fields)) = &e.typed {
            let Some(t) = types.find(Some(type_id))? else {
                skipped.push(SkippedRow { row: e.row, title: base.clone(), reason: format!("Keylo has no \u{201c}{type_id}\u{201d} type") });
                continue;
            };
            let mut fields = std::collections::BTreeMap::new();
            for (k, v) in &raw_fields.0 {
                let Some(f) = t.field(k).filter(|_| !v.trim().is_empty()) else { continue };
                // A visible field is an item attribute (256 bytes on Windows): a longer one stays out.
                if !f.is_secret() && v.len() > 250 {
                    warnings.push(format!("Left out its {} (too long to store).", f.label.to_lowercase()));
                    continue;
                }
                fields.insert(f.id.clone(), v.clone());
            }
            if skip_codes && t.fields.iter().any(|f| f.kind == crate::types::FieldKind::Password && fields.contains_key(&f.id)) {
                let codes: Vec<String> = t.fields.iter().filter(|f| f.kind == crate::types::FieldKind::Totp && fields.contains_key(&f.id)).map(|f| f.id.clone()).collect();
                if !codes.is_empty() {
                    for c in codes {
                        fields.remove(&c);
                    }
                    warnings.push(crate::two_factor::IMPORT_NOTE.into());
                }
            }
            if fields.is_empty() && e.notes.trim().is_empty() && e.custom.is_empty() {
                skipped.push(SkippedRow { row: e.row, title: base.clone(), reason: "Nothing in it".into() });
                continue;
            }
            let (custom, kept) = custom_for(&t, &e);
            warnings.extend(kept);
            let field_of = |kind: crate::types::FieldKind| t.fields.iter().find(|f| f.kind == kind && fields.contains_key(&f.id)).and_then(|f| fields.get(&f.id));
            let username = field_of(crate::types::FieldKind::Username).cloned().unwrap_or_default();
            // Compared the way Doctor does: its password, else its main secret.
            let main = field_of(crate::types::FieldKind::Password).or_else(|| t.primary().filter(|p| p.is_secret()).and_then(|p| fields.get(&p.id)));
            let notes = short_notes(&mut warnings);
            let (name, name_was_taken) = unique(&base, &username, category.as_deref(), &mut used, &vault);
            // One with a website is matched as Doctor matches logins (site and username), else by value.
            let site = field_of(crate::types::FieldKind::Url).and_then(|u| crate::types::addresses(u).into_iter().next().map(str::to_string));
            let same = main.and_then(|v| {
                let digest = crate::doctor::digest(v.as_bytes());
                let by_site = site.as_deref().map(|u| vault.login(u, &username)).unwrap_or(&[]);
                by_site.iter().find(|k| k.hash == Some(digest)).map(|k| k.name.clone()).or_else(|| vault.value(v.as_bytes(), &username).first().cloned())
            });
            let same = same.or_else(|| main.is_none().then(|| same_custom(store, category.as_deref(), &base, &custom)).flatten());
            let (status, matches, note_text) = match same {
                Some(m) => (Status::Same, Some(m.clone()), format!("Same as your \u{201c}{m}\u{201d}. Nothing new to add.")),
                None if name_was_taken => (Status::Other, None, format!("You have another secret with this name: imports as \u{201c}{name}\u{201d}.")),
                None => (Status::New, None, String::new()),
            };
            let choice = pick(id, status, choices, write);
            let item = ImportedLogin {
                id,
                name: name.clone(),
                type_id: t.id.clone(),
                url: fields.get("url").or_else(|| fields.get("endpoint")).cloned(),
                username: Some(username).filter(|u| !u.is_empty()),
                category: category.clone(),
                has_one_time_code: false,
                exists: status == Status::Same,
                status,
                matches,
                note: note_text,
                choices: choices_for(status),
                choice,
                warnings,
                tags: tags.clone(),
            };
            if write && matches!(choice, Choice::Add | Choice::Both) {
                let saved = typed_draft(&t, &name, &fields, category.clone(), notes, None, None).and_then(|d| with_custom(d, &custom)).and_then(|mut d| {
                    d.tags = Some(tags.clone());
                    store.save(&d, None).map(|_| vault.reserve(&name))
                });
                match saved {
                    Ok(()) => imported += 1,
                    Err(err) => {
                        skipped.push(SkippedRow { row: e.row, title: name, reason: err.to_string() });
                        continue;
                    }
                }
            }
            items.push(item);
            continue;
        }

        let (type_def, fields) = if e.note_only {
            if e.notes.trim().is_empty() && e.custom.is_empty() {
                skipped.push(SkippedRow { row: e.row, title: e.title.clone(), reason: "An empty note".into() });
                continue;
            }
            (&note, if e.notes.trim().is_empty() { HashMap::new() } else { HashMap::from([("note".to_string(), e.notes.to_string())]) })
        } else {
            if e.password.is_empty() && e.totp.trim().is_empty() {
                // A username or address with no password: still a login, missing only its password.
                if e.username.is_empty() && fit_url(&e.url).is_none() {
                    skipped.push(SkippedRow { row: e.row, title: base.clone(), reason: "Nothing to import: no password, username, web address or notes".into() });
                    continue;
                }
                warnings.push("It has no password. Add one in Keylo when you have it.".into());
            }
            let mut f = HashMap::new();
            if !e.username.is_empty() {
                f.insert("username".to_string(), e.username.clone());
            }
            if !e.password.is_empty() {
                f.insert("password".to_string(), e.password.to_string());
            }
            if let Some(u) = fit_url(&e.url) {
                if u != e.url.trim() {
                    warnings.push("The web address was shortened to its site (too long to store).".into());
                }
                f.insert("url".to_string(), u);
            }
            if !e.totp.trim().is_empty() && skip_codes && !e.password.is_empty() {
                warnings.push(crate::two_factor::IMPORT_NOTE.into());
            } else if !e.totp.trim().is_empty() {
                match crate::totp::Totp::parse(&e.totp) {
                    Ok(_) => {
                        f.insert("totp".to_string(), e.totp.trim().to_string());
                    }
                    Err(_) => warnings.push("Its one-time code setup isn't one Keylo can use (it was left out).".into()),
                }
            }
            (&login, f)
        };

        let notes = if e.note_only { None } else { short_notes(&mut warnings) };
        let (custom, kept) = custom_for(type_def, &e);
        warnings.extend(kept);

        // How it compares with the vault.
        let (name, name_was_taken) = unique(&base, &e.username, category.as_deref(), &mut used, &vault);
        first_names.insert(i, name.clone());
        let has_codes = fields.contains_key("totp");
        let (status, matches, note_text) = if e.note_only {
            let same = vault.value(e.notes.as_bytes(), "").first().filter(|_| !e.notes.trim().is_empty()).cloned();
            let same = same.or_else(|| e.notes.trim().is_empty().then(|| same_custom(store, category.as_deref(), &base, &custom)).flatten());
            match same {
                Some(m) => (Status::Same, Some(m.clone()), format!("Same as your \u{201c}{m}\u{201d}. Nothing new to add.")),
                None if name_was_taken => (Status::Other, None, format!("You have another note with this name: imports as \u{201c}{name}\u{201d}.")),
                None => (Status::New, None, String::new()),
            }
        } else {
            let known = if e.password.is_empty() { &[][..] } else { vault.login(&e.url, &e.username) };
            let digest = crate::doctor::digest(e.password.as_bytes());
            // No password to compare: the same site and username is the same login.
            let bare = if e.password.is_empty() && crate::doctor::site_key(&e.url).is_some() { vault.login(&e.url, &e.username).first() } else { None };
            if let Some(k) = bare {
                (Status::Same, Some(k.name.clone()), format!("You have \u{201c}{}\u{201d} for this site and username. Nothing new to add.", k.name))
            } else if let Some(k) = known.iter().find(|k| k.hash == Some(digest)) {
                (Status::Same, Some(k.name.clone()), format!("Same as your \u{201c}{}\u{201d} (same site, username and password). Nothing new to add.", k.name))
            } else if let Some(k) = known.first() {
                let mut text = format!("Matches your \u{201c}{}\u{201d} (same site and username), with a different password. Yours was last changed {}.", k.name, k.changed.format("%b %-d, %Y"));
                if has_codes && !k.has_codes {
                    text.push_str(" This one also has 2FA codes; they'll be added to yours.");
                }
                (Status::Newer, Some(k.name.clone()), text)
            } else if let Some(m) = (crate::doctor::site_key(&e.url).is_none() && !e.password.is_empty())
                .then(|| vault.value(e.password.as_bytes(), &e.username).first().cloned())
                .flatten()
            {
                (Status::Same, Some(m.clone()), format!("Same as your \u{201c}{m}\u{201d}, under another name. Nothing new to add."))
            } else if name_was_taken {
                let mine = compose_path(category.as_deref(), &base).unwrap_or_else(|_| base.clone());
                (
                    Status::Other,
                    Some(mine.clone()),
                    format!("You have \u{201c}{mine}\u{201d} for another account. This one imports as \u{201c}{name}\u{201d}; yours stays as is."),
                )
            } else {
                (Status::New, None, String::new())
            }
        };
        let choice = pick(id, status, choices, write);

        let item = ImportedLogin {
            id,
            name: name.clone(),
            type_id: type_def.id.clone(),
            url: fields.get("url").cloned(),
            username: fields.get("username").cloned(),
            category: category.clone(),
            has_one_time_code: has_codes,
            exists: matches!(status, Status::Same | Status::Newer),
            status,
            matches: matches.clone(),
            note: note_text,
            choices: choices_for(status),
            choice,
            warnings,
            tags: tags.clone(),
        };

        if write {
            let earlier = |from: &str| -> Vec<crate::history::Entry> {
                older_in_export
                    .iter()
                    .map(|v| crate::history::Entry { field: "password".into(), value: v.clone(), saved: chrono::Utc::now(), from: Some(from.into()) })
                    .collect()
            };
            let result = match choice {
                Choice::Add | Choice::Both => {
                    let ordered: std::collections::BTreeMap<String, String> = fields.into_iter().collect();
                    typed_draft(type_def, &name, &ordered, category, notes, None, None).and_then(|d| with_custom(d, &custom)).and_then(|mut draft| {
                        draft.tags = Some(tags.clone());
                        let older = earlier("import");
                        if !older.is_empty() {
                            if let Some(v) = crate::history::push(&draft.value, older) {
                                draft.value = v;
                            }
                        }
                        store.save(&draft, None).map(|_| vault.reserve(&name))
                    })
                }
                Choice::Update => {
                    let target = matches.clone().unwrap_or_default();
                    update_existing(store, &types, &target, &e, has_codes, notes.as_deref(), earlier("import")).map(|_| updated += 1)
                }
                Choice::Skip | Choice::Keep | Choice::Merge => {
                    items.push(item);
                    continue;
                }
            };
            match result {
                Ok(()) => imported += 1,
                Err(err) => {
                    skipped.push(SkippedRow { row: e.row, title: name, reason: err.to_string() });
                    continue;
                }
            }
        }
        items.push(item);
    }
    let folders = organizer.map(Organizer::proposed).unwrap_or_default();
    if write {
        style_new_folders(&folders, store);
    }
    Ok(PasswordImport { format, items, skipped, imported, updated, has_folders, folders })
}

/// Gives each folder the import made (new, ticked, and now holding secrets) its kind's icon, unless
/// it already has a look. Best effort: an icon that can't be saved leaves a plain folder, not a failed import.
fn style_new_folders(folders: &[ProposedFolder], store: &SecretStore) {
    let fresh: Vec<&ProposedFolder> = folders.iter().filter(|f| f.included && !f.exists).collect();
    if fresh.is_empty() {
        return;
    }
    let Ok(listed) = store.list() else { return };
    let mut catalog = crate::categories::CategoryCatalog::in_dir(store.data_dir());
    for f in fresh {
        let used = listed.iter().any(|i| i.category.as_deref().is_some_and(|c| c.eq_ignore_ascii_case(&f.folder)));
        if used && catalog.style_of(&f.folder).is_none_or(|st| st.icon.is_none() && st.color.is_none()) {
            let _ = catalog.set_style(&f.folder, Some(&f.icon), None);
        }
    }
}

/// "Update mine": the import's password goes into the login you have; yours is kept in its earlier
/// values ([`crate::history`]). A one-time code or notes yours doesn't have are added; nothing else
/// of yours (name, folder, username, site, rules) changes.
fn update_existing(
    store: &SecretStore,
    types: &SecretTypeCatalog,
    name: &str,
    e: &Entry,
    has_codes: bool,
    notes: Option<&str>,
    mut older: Vec<crate::history::Entry>,
) -> Result<()> {
    let mine = store.get(name)?;
    let t = mine
        .info
        .type_id
        .as_deref()
        .and_then(|id| types.find(Some(id)).ok().flatten())
        .ok_or_else(|| Error::msg(format!("'{name}' isn't a login, so its password can't be updated.")))?;
    let mut fields = crate::types::read_fields(&t, &mine.info, &mine.value, false);
    let pw = t
        .fields
        .iter()
        .find(|f| f.kind == crate::types::FieldKind::Password)
        .ok_or_else(|| Error::msg(format!("'{name}' has no password field.")))?
        .id
        .clone();
    if let Some(old) = fields.get(&pw).filter(|v| !v.is_empty()) {
        older.insert(0, crate::history::Entry { field: pw.clone(), value: old.clone(), saved: mine.info.updated_at, from: None });
    }
    older.retain(|h| h.value != *e.password);
    fields.insert(pw, e.password.to_string());
    if has_codes && t.field("totp").is_some() && fields.get("totp").is_none_or(|v| v.is_empty()) {
        fields.insert("totp".into(), e.totp.trim().to_string());
    }
    let notes = mine.info.notes.clone().or_else(|| notes.map(str::to_string));
    let mut draft = typed_draft(&t, &mine.info.name, &fields, mine.info.category.clone(), notes, mine.info.icon.clone(), mine.info.color.clone())?;
    older.extend(crate::history::read(&mine.value));
    if let Some(v) = crate::history::push(&draft.value, older) {
        draft.value = v;
    }
    store.save(&draft, Some(&mine.info.name)).map(|_| ())
}

/// A CSV header's column names, trimmed and lowercase.
fn header_names(headers: &csv::StringRecord) -> Vec<String> {
    headers.iter().map(|h| h.trim().trim_start_matches('\u{feff}').to_lowercase()).collect()
}

/// Which column holds what, from the header.
struct Columns {
    format: String,
    title: Option<usize>,
    url: Option<usize>,
    username: Option<usize>,
    password: Option<usize>,
    totp: Option<usize>,
    notes: Option<usize>,
    folder: Option<usize>,
    kind: Option<usize>,
    /// Bitwarden's custom fields ("Name: value" lines).
    custom: Option<usize>,
}

impl Columns {
    fn from(headers: &csv::StringRecord) -> Columns {
        let names: Vec<String> = headers.iter().map(|h| h.trim().trim_start_matches('\u{feff}').to_lowercase()).collect();
        let find = |options: &[&str]| options.iter().find_map(|o| names.iter().position(|n| n == o));
        let has = |n: &str| names.iter().any(|x| x == n);
        let format = if has("login_password") {
            "Bitwarden"
        } else if has("grouping") && has("extra") {
            "LastPass"
        } else if has("httprealm") || has("formactionorigin") {
            "Firefox"
        } else if has("group") && has("title") {
            "KeePassXC"
        } else if has("otpauth") && has("archived") {
            "1Password"
        } else if has("otpauth") && has("title") {
            "Apple Passwords"
        } else if has("name") && has("url") && has("username") && has("password") {
            "Chrome, Edge or Brave"
        } else {
            "CSV"
        };
        Columns {
            format: format.into(),
            title: find(&["title", "name"]),
            url: find(&["url", "login_uri", "website", "web site", "uri"]),
            username: find(&["username", "login_username", "user name", "login name", "email"]),
            password: find(&["password", "login_password"]),
            totp: find(&["otpauth", "totp", "login_totp", "one-time password", "otp"]),
            notes: find(&["notes", "note", "extra", "comments", "comment"]),
            folder: find(&["folder", "grouping", "group", "tags"]),
            kind: (format == "Bitwarden").then(|| find(&["type"])).flatten(),
            custom: (format == "Bitwarden").then(|| find(&["fields"])).flatten(),
        }
    }
}

pub(crate) fn read(path: &Path) -> Result<(String, Vec<Entry>, Vec<SkippedRow>)> {
    if crate::kdbx::is_keepass(path) {
        bail!("This is a KeePass database: it opens with its master password or key file.");
    }
    if is_json(path) {
        let text = zeroize::Zeroizing::new(std::fs::read_to_string(path).map_err(|e| Error::msg(format!("Couldn't open {}: {e}", path.display())))?);
        if let Ok(doc) = serde_json::from_str::<serde_json::Value>(text.trim_start_matches('\u{feff}')) {
            if crate::pm_formats::json_format(&doc).is_some() {
                return crate::pm_formats::read_json(&doc);
            }
        }
        return read_bitwarden_json(path);
    }
    if crate::onepux::is_zip(path) {
        if !crate::onepux::detect(path) && crate::pm_formats::zip_format(path).is_some() {
            return crate::pm_formats::read_zip(path);
        }
        return crate::onepux::read(path);
    }
    let mut reader = csv::ReaderBuilder::new()
        .flexible(true)
        .from_path(path)
        .map_err(|e| Error::msg(format!("Couldn't open {}: {e}", path.display())))?;
    let headers = reader.headers().map_err(|e| Error::msg(format!("Couldn't read {}: {e}", path.display())))?.clone();
    if let Some(app) = crate::pm_formats::csv_format(&header_names(&headers)) {
        return crate::pm_formats::read_csv(path, app);
    }
    let c = Columns::from(&headers);
    if c.password.is_none() {
        bail!(
            "{} doesn't look like a password export: it has no password column. Export \"CSV\" from Chrome, Edge, Firefox, Bitwarden, 1Password, LastPass, KeePassXC, Apple Passwords, Proton Pass, Dashlane, mSecure, RoboForm or AliasVault.",
            path.display()
        );
    }

    let mut entries = Vec::new();
    let mut skipped = Vec::new();
    for (i, record) in reader.records().enumerate() {
        let row = i + 1;
        let record = match record {
            Ok(r) => r,
            Err(e) => {
                skipped.push(SkippedRow { row, title: String::new(), reason: format!("Unreadable row: {e}") });
                continue;
            }
        };
        let get = |col: Option<usize>| col.and_then(|i| record.get(i)).unwrap_or("").to_string();
        // Text cells a spreadsheet-safe export started with ' (see pm_export); never the password.
        let text = |col: Option<usize>| crate::pm_export::unneutralize(col.and_then(|i| record.get(i)).unwrap_or("")).to_string();
        let mut e = Entry {
            title: text(c.title).trim().to_string(),
            url: text(c.url).trim().to_string(),
            username: text(c.username).trim().to_string(),
            password: zeroize::Zeroizing::new(get(c.password)),
            totp: zeroize::Zeroizing::new(get(c.totp)),
            notes: zeroize::Zeroizing::new(text(c.notes)),
            folder: text(c.folder),
            note_only: false,
            folder_is_path: false,
            row,
            passkeys: Vec::new(),
            modified: None,
            ..Default::default()
        };
        match get(c.kind).trim().to_lowercase().as_str() {
            "" | "login" => {}
            "note" => e.note_only = true,
            other => {
                skipped.push(SkippedRow { row, title: e.title, reason: format!("Not imported: it's a {other}, and only logins and notes are") });
                continue;
            }
        }
        // LastPass marks secure notes with the address http://sn.
        if e.url.eq_ignore_ascii_case("http://sn") {
            e.note_only = true;
            e.url.clear();
        }
        // A row with only notes (1Password's "Secure note", a note in any CSV): no password, no
        // username, no address, no code. It's a note, not a login missing its password.
        if !e.note_only && e.password.is_empty() && e.totp.trim().is_empty() && e.username.is_empty() && e.url.is_empty() && !e.notes.trim().is_empty() {
            e.note_only = true;
        }
        if c.format == "1Password" {
            // 1Password's CSV has no vaults, only tags ("Work, Work/Cloud"; "/" nests them): every tag
            // is kept as a tag, and the first is its folder.
            e.tags = e.folder.split(',').map(str::trim).filter(|t| !t.is_empty()).map(str::to_string).collect();
            e.folder = e.tags.first().cloned().unwrap_or_default();
            e.folder_is_path = true;
        } else if c.format == "Bitwarden" {
            // Its folder, nested with "/" ("Work/Cloud").
            e.folder = e.folder.split(',').next().unwrap_or("").to_string();
            e.folder_is_path = true;
        }
        let custom = bitwarden_csv_fields(&get(c.custom));
        push_with_custom_fields(&mut entries, e, custom);
    }
    Ok((c.format, entries, skipped))
}

/// Bitwarden's CSV "fields" cell: one "Name: value" line per custom field (a line without ": "
/// continues the value before it). The CSV doesn't say which were hidden, so each comes in hidden,
/// the safe choice.
fn bitwarden_csv_fields(cell: &str) -> Vec<CustomField> {
    let mut out: Vec<CustomField> = Vec::new();
    for line in cell.lines() {
        match (line.split_once(": "), out.last_mut()) {
            (Some((name, value)), _) => out.push(CustomField::new(name, value, true)),
            (None, Some(last)) => {
                last.value.push('\n');
                last.value.push_str(line);
            }
            (None, None) if !line.trim().is_empty() => out.push(CustomField::new("", line, true)),
            (None, None) => {}
        }
    }
    out
}

/// A JSON file (its first character is "{"), rather than a CSV.
fn is_json(path: &Path) -> bool {
    use std::io::Read;
    let mut start = [0u8; 64];
    let n = std::fs::File::open(path).and_then(|mut f| f.read(&mut start)).unwrap_or(0);
    String::from_utf8_lossy(&start[..n]).trim_start_matches('\u{feff}').trim_start().starts_with('{')
}

/// Bitwarden's JSON export: logins (with their passkeys), secure notes, cards, identities and SSH
/// keys, in their folders, with their custom fields ([`push_with_custom_fields`]).
fn read_bitwarden_json(path: &Path) -> Result<(String, Vec<Entry>, Vec<SkippedRow>)> {
    use serde_json::Value;
    let text = zeroize::Zeroizing::new(std::fs::read_to_string(path).map_err(|e| Error::msg(format!("Couldn't open {}: {e}", path.display())))?);
    let doc: Value = serde_json::from_str(text.trim_start_matches('\u{feff}'))
        .map_err(|_| Error::msg(format!("{} isn't an export Keylo can read. Export \"JSON\" from Bitwarden.", path.display())))?;
    if doc["encrypted"].as_bool() == Some(true) || doc["passwordProtected"].as_bool() == Some(true) {
        bail!("This Bitwarden export is encrypted, so Keylo can't read it. In Bitwarden, export again as \"JSON\" (not \"JSON (Encrypted)\"), then delete the file after importing.");
    }
    let Some(list) = doc["items"].as_array() else {
        bail!("{} doesn't look like a Bitwarden export: it has no items.", path.display());
    };
    let folders: HashMap<String, String> = doc["folders"]
        .as_array()
        .map(|f| f.iter().filter_map(|f| Some((f["id"].as_str()?.to_string(), f["name"].as_str()?.to_string()))).collect())
        .unwrap_or_default();
    let text_of = |v: &Value| v.as_str().unwrap_or("").to_string();

    let mut entries = Vec::new();
    let mut skipped = Vec::new();
    for (i, item) in list.iter().enumerate() {
        let row = i + 1;
        let title = text_of(&item["name"]).trim().to_string();
        let folder = item["folderId"].as_str().and_then(|id| folders.get(id)).cloned().unwrap_or_default();
        let mut e = Entry {
            title: title.clone(),
            notes: zeroize::Zeroizing::new(text_of(&item["notes"])),
            folder,
            folder_is_path: true,
            row,
            modified: item["revisionDate"].as_str().and_then(|d| chrono::DateTime::parse_from_rfc3339(d).ok()).map(|d| d.with_timezone(&chrono::Utc)),
            ..Default::default()
        };
        match item["type"].as_i64() {
            Some(1) => {
                let login = &item["login"];
                e.username = text_of(&login["username"]).trim().to_string();
                e.password = zeroize::Zeroizing::new(text_of(&login["password"]));
                e.totp = zeroize::Zeroizing::new(text_of(&login["totp"]));
                e.url = login["uris"].as_array().and_then(|u| u.iter().find_map(|u| u["uri"].as_str())).unwrap_or("").trim().to_string();
                for c in login["fido2Credentials"].as_array().into_iter().flatten() {
                    match bitwarden_passkey(c) {
                        Ok(p) => e.passkeys.push(p),
                        Err(err) => skipped.push(SkippedRow { row, title: format!("{title} (passkey)"), reason: err.to_string() }),
                    }
                }
            }
            Some(2) => e.note_only = true,
            Some(3) => {
                let card = &item["card"];
                let mut f = TypedFields::default();
                let mut put = |k: &str, v: String| {
                    if !v.trim().is_empty() {
                        f.0.insert(k.to_string(), v.trim().to_string());
                    }
                };
                put("number", text_of(&card["number"]));
                put("cardholder", text_of(&card["cardholderName"]));
                put("cvv", text_of(&card["code"]));
                put("brand", card_brand(&text_of(&card["brand"])).to_string());
                let (month, year) = (text_of(&card["expMonth"]), text_of(&card["expYear"]));
                if !month.trim().is_empty() && !year.trim().is_empty() {
                    put("expiry", expiry(&month, &year));
                }
                e.typed = Some(("credit_card".into(), f));
            }
            Some(4) => {
                // An identity: Keylo's Identity type (names and address), the rest as custom fields
                // (its ID numbers hidden).
                let id = &item["identity"];
                let get = |k: &str| text_of(&id[k]).trim().to_string();
                let mut f = TypedFields::default();
                for (keylo, from) in [("first_name", "firstName"), ("middle_name", "middleName"), ("last_name", "lastName")] {
                    let v = get(from);
                    if !v.is_empty() {
                        f.0.insert(keylo.into(), v);
                    }
                }
                let address = ["address1", "address2", "address3", "city", "state", "postalCode", "country"].iter().map(|k| get(k)).filter(|v| !v.is_empty()).collect::<Vec<_>>().join(", ");
                if !address.is_empty() {
                    f.0.insert("address".into(), address);
                }
                e.typed = Some(("identity".into(), f));
                for (label, from, hidden) in [
                    ("Title", "title", false),
                    ("Company", "company", false),
                    ("Email", "email", false),
                    ("Phone", "phone", false),
                    ("Username", "username", false),
                    ("Social Security number", "ssn", true),
                    ("Passport number", "passportNumber", true),
                    ("License number", "licenseNumber", true),
                ] {
                    let v = get(from);
                    if !v.is_empty() {
                        e.custom.push(CustomField::new(label, &v, hidden));
                    }
                }
            }
            Some(5) => {
                let key = &item["sshKey"];
                let mut f = TypedFields::default();
                for (id, k) in [("private_key", "privateKey"), ("public_key", "publicKey")] {
                    let v = text_of(&key[k]);
                    if !v.trim().is_empty() {
                        f.0.insert(id.to_string(), v.trim().to_string());
                    }
                }
                e.typed = Some(("ssh_key".into(), f));
            }
            other => {
                let kind = if other.is_some() { "a kind of item Keylo doesn't know" } else { "an item with no kind" };
                skipped.push(SkippedRow { row, title, reason: format!("Not imported: it's {kind}") });
                continue;
            }
        }
        // Its custom fields (text, hidden, yes/no). A linked one only points at its username or
        // password, which came in already.
        let custom: Vec<CustomField> = item["fields"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|f| {
                let name = text_of(&f["name"]);
                let value = match &f["value"] {
                    serde_json::Value::String(v) => v.clone(),
                    serde_json::Value::Bool(b) => b.to_string(),
                    serde_json::Value::Number(n) => n.to_string(),
                    _ => String::new(),
                };
                match f["type"].as_i64().unwrap_or(0) {
                    0 => Some(CustomField::new(&name, &value, false)),
                    1 => Some(CustomField::new(&name, &value, true)),
                    2 => Some(CustomField::new(&name, if value.eq_ignore_ascii_case("true") { "Yes" } else { "No" }, false)),
                    _ => None,
                }
            })
            .collect();
        push_with_custom_fields(&mut entries, e, custom);
    }
    Ok(("Bitwarden".into(), entries, skipped))
}

/// A card brand as Keylo's Credit card type lists them ("visa" → "Visa"; one it doesn't list: "Other").
pub(crate) fn card_brand(brand: &str) -> &'static str {
    let b: String = brand.chars().filter(|c| c.is_alphanumeric()).collect::<String>().to_lowercase();
    match b.as_str() {
        "" => "",
        "visa" => "Visa",
        "mastercard" | "mc" => "Mastercard",
        "amex" | "americanexpress" => "American Express",
        "discover" => "Discover",
        _ => "Other",
    }
}

/// An expiry date as Keylo's Credit card type has it: "MM/YY".
pub(crate) fn expiry(month: &str, year: &str) -> String {
    let m: u32 = month.trim().parse().unwrap_or(0);
    let y = year.trim();
    let yy = if y.len() >= 2 { &y[y.len() - 2..] } else { y };
    if m == 0 { format!("{month}/{yy}") } else { format!("{m:02}/{yy}") }
}

/// One of Bitwarden's `fido2Credentials`: a P-256 key (PKCS#8, base64url), and ids. Its credential
/// id is a GUID when the passkey's id was 16 bytes, else "b64." and the id in base64url.
fn bitwarden_passkey(c: &serde_json::Value) -> Result<Passkey> {
    let text = |k: &str| c[k].as_str().unwrap_or("").trim().to_string();
    if !text("keyAlgorithm").eq_ignore_ascii_case("ECDSA") || !text("keyCurve").eq_ignore_ascii_case("P-256") {
        bail!("It isn't a P-256 passkey, the kind Keylo uses.");
    }
    let id = text("credentialId");
    let credential_id = if let Some(b) = id.strip_prefix("b64.") {
        b64(b)?
    } else if id.len() == 36 && id.matches('-').count() == 4 {
        hex::decode(id.replace('-', "")).map_err(|_| Error::msg("Its id is damaged."))?
    } else {
        b64(&id)?
    };
    let key = zeroize::Zeroizing::new(b64(&text("keyValue"))?);
    Passkey::from_parts(&text("rpId"), &text("userName"), &text("userDisplayName"), &b64(&text("userHandle"))?, &credential_id, &key)
}

/// Base64 in either alphabet, padded or not.
fn b64(s: &str) -> Result<Vec<u8>> {
    use base64::Engine;
    let normal: String = s.trim().trim_end_matches('=').chars().map(|c| match c {
        '+' => '-',
        '/' => '_',
        c => c,
    }).collect();
    base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(normal).map_err(|_| Error::msg("A value in it is damaged."))
}

/// A name from the title, else the site, else the username.
fn name_for(e: &Entry) -> String {
    let raw = if !e.title.is_empty() {
        e.title.clone()
    } else if let Some(host) = host_of(&e.url) {
        host
    } else if !e.username.is_empty() {
        e.username.clone()
    } else {
        "imported login".into()
    };
    let cleaned: String = raw.chars().map(|c| if c == '*' || c.is_control() { ' ' } else { c }).collect();
    let cleaned = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    // A path in the title keeps its folders, without empty, "." or ".." parts ("../x" → "x").
    let cleaned = cleaned.split('/').map(str::trim).filter(|p| !p.is_empty() && *p != "." && *p != "..").collect::<Vec<_>>().join("/");
    let cut = cleaned.chars().take(MAX_NAME_LENGTH - 24).collect::<String>().trim().trim_end_matches('/').to_string();
    if cut.is_empty() { "imported login".into() } else { cut }
}

/// A clear name for a row, in its folder: "github", else "github (octocat)", then "github 2",
/// "github 3"… never one this import used already or one the vault has. Returns the name and whether
/// the first choice was taken in the vault (another secret already has it).
fn unique(base: &str, username: &str, category: Option<&str>, used: &mut HashSet<String>, vault: &Matcher) -> (String, bool) {
    let full = |leaf: &str| compose_path(category, leaf).unwrap_or_else(|_| leaf.to_string()).to_lowercase();
    let taken_in_vault = vault.taken(&full(base));
    let mut candidates = vec![base.to_string()];
    if !username.is_empty() {
        let u: String = username.chars().filter(|c| *c != '*' && *c != '/' && !c.is_control()).take(20).collect();
        candidates.push(format!("{base} ({u})"));
    }
    for n in 2.. {
        if let Some(c) = candidates.iter().find(|c| !used.contains(&full(c)) && !vault.taken(&full(c))) {
            used.insert(full(c));
            return (c.clone(), taken_in_vault);
        }
        candidates = vec![format!("{base} {n}")];
    }
    unreachable!()
}

fn host_of(url: &str) -> Option<String> {
    let rest = url.split_once("://").map(|(_, r)| r).unwrap_or(url);
    let host = rest.split(['/', '?', '#']).next()?.rsplit('@').next()?.split(':').next()?;
    let host = host.trim_start_matches("www.");
    (!host.is_empty() && host.contains('.')).then(|| host.to_lowercase())
}

/// Web addresses are stored as item attributes (256 bytes on Windows): a long one keeps its site.
fn fit_url(url: &str) -> Option<String> {
    let url = url.trim();
    if url.is_empty() {
        return None;
    }
    if url.len() <= 250 {
        return Some(url.to_string());
    }
    let (scheme, rest) = url.split_once("://").unwrap_or(("https", url));
    let site = rest.split(['/', '?', '#']).next().unwrap_or("");
    Some(format!("{scheme}://{site}/")).filter(|u| u.len() <= 250)
}

/// A full folder path as a category: "Work / Cloud" → "Work/Cloud".
fn clean_path(path: &str) -> Option<String> {
    let parts: Vec<String> = path
        .split(['/', '\\'])
        .map(|p| p.chars().filter(|c| !c.is_control()).collect::<String>().trim().to_string())
        .filter(|p| !p.is_empty() && p != "." && p != "..")
        .collect();
    let joined: String = parts.join("/").chars().take(MAX_CATEGORY_LENGTH).collect();
    Some(joined.trim_end_matches('/').trim().to_string()).filter(|c| !c.is_empty())
}

/// Sorts rows with no folder into a folder for their kind of site (see [`Choices::organize`]).
struct Organizer {
    names: HashMap<String, String>,
    skip: Vec<String>,
    /// The folders you have, to reuse their spelling.
    existing: Vec<String>,
    /// By kind id: (suggested name, folder, rows, exists, included, icon), in first-seen order.
    found: Vec<(String, String, String, usize, bool, bool, &'static str)>,
}

impl Organizer {
    fn new(choices: &Choices, listed: &[crate::secrets::SecretInfo], dir: &Path) -> Self {
        let mut existing: Vec<String> = crate::categories::CategoryCatalog::in_dir(dir).all(listed).into_iter().map(|c| c.name).collect();
        // A folder implied by a deeper one ("Money" for "Money/Banks") counts too.
        for c in existing.clone() {
            let mut p = crate::category::parent(&c).map(str::to_string);
            while let Some(a) = p {
                if !existing.iter().any(|e| e.eq_ignore_ascii_case(&a)) {
                    existing.push(a.clone());
                }
                p = crate::category::parent(&a).map(str::to_string);
            }
        }
        Organizer { names: choices.folder_names.clone(), skip: choices.skip_kinds.clone(), existing, found: Vec::new() }
    }

    /// The folder for a row at `url`, or none: an unknown site, a kind with no folder, or one unticked.
    fn folder_for(&mut self, url: &str) -> Option<String> {
        if url.trim().is_empty() {
            return None;
        }
        let kind = crate::account_kind::kind_for_site(url)?;
        let suggested = kind_folder(kind)?;
        let id = kind.id().to_string();
        if let Some(f) = self.found.iter_mut().find(|f| f.0 == id) {
            f.3 += 1;
            return f.5.then(|| f.2.clone());
        }
        let included = !self.skip.iter().any(|k| k.eq_ignore_ascii_case(&id));
        let wanted = self.names.get(&id).and_then(|n| clean_path(n)).unwrap_or_else(|| suggested.to_string());
        let (folder, exists) = match self.existing.iter().find(|e| e.eq_ignore_ascii_case(&wanted)) {
            Some(e) => (e.clone(), true),
            None => (wanted, false),
        };
        self.found.push((id, suggested.to_string(), folder.clone(), 1, exists, included, kind_icon(kind)));
        included.then_some(folder)
    }

    fn proposed(self) -> Vec<ProposedFolder> {
        self.found
            .into_iter()
            .map(|(kind, suggested, folder, count, exists, included, icon)| ProposedFolder { kind, suggested, folder, count, exists, included, icon: icon.into() })
            .collect()
    }
}

/// A folder, group or tag as a category: KeePass "Root/Work/Cloud" → "Cloud"; "Root" alone → none.
fn clean_category(folder: &str) -> Option<String> {
    let last = folder.split(['/', '\\']).map(str::trim).rfind(|p| !p.is_empty() && *p != "." && *p != "..")?;
    if last.eq_ignore_ascii_case("root") {
        return None;
    }
    let c: String = last.chars().filter(|c| !c.is_control()).take(MAX_CATEGORY_LENGTH).collect();
    Some(c.trim().to_string()).filter(|c| !c.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing;

    fn csv_file(content: &str) -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!("keylo-pm-{}.csv", uuid::Uuid::new_v4().simple()));
        std::fs::write(&p, content).unwrap();
        p
    }

    fn store() -> SecretStore {
        let dir = testing::setup();
        SecretStore::new(Some(&dir), Some(&testing::prefix()))
    }

    #[test]
    fn chrome_exports_become_logins() {
        let s = store();
        let f = csv_file("name,url,username,password,note\ngithub.com,https://github.com/login,octocat,pw1,\n,https://accounts.example.com/x,me@example.com,pw2,\"two\nlines\"\nnopass.com,https://nopass.com,u,,\n");
        let p = plan(&f, Some("imported"), &s).unwrap();
        assert_eq!(p.format, "Chrome, Edge or Brave");
        // A row with no password still has a site and username: a login, missing its password.
        assert_eq!(p.items.iter().map(|i| i.name.as_str()).collect::<Vec<_>>(), ["github.com", "accounts.example.com", "nopass.com"]);
        assert!(p.skipped.is_empty());
        assert!(s.list().unwrap().is_empty(), "a plan writes nothing");

        let r = import(&f, Some("imported"), false, &s).unwrap();
        assert_eq!(r.imported, 3);
        let secret = s.get("imported/github.com").unwrap();
        assert_eq!(secret.info.username.as_deref(), Some("octocat"));
        assert_eq!(secret.info.category.as_deref(), Some("imported"));
        assert_eq!(secret.info.fields["url"], "https://github.com/login");
        assert!(String::from_utf8_lossy(&secret.value).contains("pw1"));
        assert_eq!(s.find("imported/accounts.example.com").unwrap().unwrap().notes.as_deref(), Some("two\nlines"));

        // Again, into the same category: they exist now, so nothing is overwritten unless asked.
        // (The category is part of a secret's identity, so the re-import must target the same one.)
        let r = import(&f, Some("imported"), false, &s).unwrap();
        assert_eq!(r.imported, 0);
        assert!(r.items.iter().all(|i| i.exists));
    }

    fn organize() -> Choices {
        Choices { organize: true, ..Default::default() }
    }

    #[test]
    fn organizing_puts_known_sites_in_a_folder_for_their_kind() {
        let s = store();
        let f = csv_file(concat!(
            "name,url,username,password,note\n",
            "chase.com,https://secure.chase.com/web/auth,me,pw1,\n",
            "github.com,https://github.com/login,octo,pw2,\n",
            "gmail,https://accounts.google.com/signin,me@gmail.com,pw3,\n",
            "my-little-blog.example,https://my-little-blog.example/login,me,pw4,\n",
            "nourl,,me,pw5,\n",
        ));
        let p = plan_with(&f, None, &organize(), &s).unwrap();
        let folders: Vec<(&str, &str, usize)> = p.folders.iter().map(|x| (x.kind.as_str(), x.folder.as_str(), x.count)).collect();
        assert_eq!(folders, [("bank", "Banking", 1), ("developer", "Developer", 1), ("email", "Email", 1)]);
        assert!(!p.has_folders);
        assert!(s.list().unwrap().is_empty(), "a plan writes nothing");

        let r = import_with(&f, None, &organize(), &s).unwrap();
        assert_eq!(r.imported, 5);
        assert!(s.exists("Banking/chase.com").unwrap());
        assert!(s.exists("Developer/github.com").unwrap());
        assert!(s.exists("Email/gmail").unwrap());
        // A site the catalog doesn't know, or no site at all, stays at the top level: no guessing.
        assert!(s.exists("my-little-blog.example").unwrap());
        assert!(s.exists("nourl").unwrap());
        // The folders it made start with their kind's icon, not a plain folder.
        let catalog = crate::categories::CategoryCatalog::in_dir(s.data_dir());
        let icon = |f: &str| catalog.style_of(f).and_then(|st| st.icon.clone());
        assert_eq!((icon("Banking"), icon("Developer"), icon("Email")), (Some("BuildingBank24".into()), Some("Code24".into()), Some("Mail24".into())));
        assert_eq!(p.folders[0].icon, "BuildingBank24", "the review shows it too");
    }

    #[test]
    fn organizing_is_off_by_default_and_never_overrides_a_chosen_or_own_folder() {
        let s = store();
        let f = csv_file("name,url,username,password,note\nchase.com,https://chase.com,me,pw1,\n");
        assert!(plan(&f, None, &s).unwrap().folders.is_empty());
        // A folder chosen for the whole import wins.
        let p = plan_with(&f, Some("Imported"), &organize(), &s).unwrap();
        assert!(p.folders.is_empty());
        assert_eq!(p.items[0].category.as_deref(), Some("Imported"));

        // A row that carries its own folder keeps it.
        let f = csv_file(concat!(
            "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n",
            "Family,,login,Chase,,,0,https://chase.com,me,pw,\n",
            ",,login,Amex,,,0,https://www.americanexpress.com,me,pw2,\n",
        ));
        let r = import_with(&f, None, &organize(), &s).unwrap();
        assert!(r.has_folders);
        assert!(s.exists("Family/Chase").unwrap());
        assert_eq!(r.folders.iter().map(|x| x.folder.as_str()).collect::<Vec<_>>(), ["Credit cards"]);
        assert!(s.exists("Credit cards/Amex").unwrap());
    }

    #[test]
    fn organizing_applies_renames_and_unticks_and_reuses_existing_folders() {
        let s = store();
        let draft = crate::secrets::SecretDraft { name: "old".into(), value: zeroize::Zeroizing::new(b"v".to_vec()), category: Some("banking".into()), ..Default::default() };
        s.save(&draft, None).unwrap();
        let f = csv_file(concat!(
            "name,url,username,password,note\n",
            "chase.com,https://chase.com,me,pw1,\n",
            "github.com,https://github.com,octo,pw2,\n",
            "amazon,https://www.amazon.com,me,pw3,\n",
        ));
        let mut choices = organize();
        choices.folder_names.insert("developer".into(), "Code/Hosts".into());
        choices.skip_kinds.push("shopping".into());
        let p = plan_with(&f, None, &choices, &s).unwrap();
        let bank = p.folders.iter().find(|x| x.kind == "bank").unwrap();
        // "Banking" matches the "banking" folder you have, and keeps its spelling.
        assert_eq!((bank.folder.as_str(), bank.exists), ("banking", true));
        let shop = p.folders.iter().find(|x| x.kind == "shopping").unwrap();
        assert!(!shop.included);

        import_with(&f, None, &choices, &s).unwrap();
        assert!(s.exists("banking/chase.com").unwrap());
        assert!(s.exists("Code/Hosts/github.com").unwrap());
        assert!(s.exists("amazon").unwrap(), "an unticked folder's logins stay at the top level");
        // What you had doesn't move.
        assert!(s.exists("banking/old").unwrap());
    }

    #[test]
    fn bitwarden_exports_keep_folders_codes_and_notes() {
        let s = store();
        let f = csv_file(concat!(
            "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n",
            "Work,,login,GitHub,,,0,https://github.com,octo,pw,otpauth://totp/GitHub:octo?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP\n",
            "Work,,login,GitHub,,,0,https://github.com,second,pw2,\n",
            ",,note,Wifi at home,the password is in the drawer,,0,,,,\n",
            ",,card,Visa,,,0,,,,\n",
            ",,login,Broken code,,,0,https://x.io,u,pw,not-a-key\n",
        ));
        let r = import(&f, None, false, &s).unwrap();
        assert_eq!(r.format, "Bitwarden");
        assert_eq!(r.imported, 4);
        let gh = s.find("Work/GitHub").unwrap().unwrap();
        assert_eq!((gh.category.as_deref(), gh.fields.get("totp").map(String::as_str)), (Some("Work"), Some("on")));
        assert!(s.exists("Work/GitHub (second)").unwrap(), "same title, different user");
        assert_eq!(s.find("Wifi at home").unwrap().unwrap().type_id.as_deref(), Some("note"));
        assert!(r.skipped.iter().any(|x| x.reason.contains("card")), "{:?}", r.skipped.iter().map(|x| &x.reason).collect::<Vec<_>>());
        let broken = r.items.iter().find(|i| i.name == "Broken code").unwrap();
        assert!(!broken.has_one_time_code && broken.warnings.iter().any(|w| w.contains("one-time code")));
    }

    /// A stored secret's fields, its value decrypted (test data only).
    fn fields_of(s: &SecretStore, name: &str) -> std::collections::BTreeMap<String, String> {
        let secret = s.get(name).unwrap();
        let t = SecretTypeCatalog::in_dir(s.data_dir()).find(secret.info.type_id.as_deref()).unwrap().unwrap();
        crate::types::read_fields(&t, &secret.info, &secret.value, false)
    }

    /// A stored secret's custom fields as (name, value, hidden) (test data only).
    fn custom_of(s: &SecretStore, name: &str) -> Vec<(String, String, bool)> {
        crate::custom_fields::read(&s.get(name).unwrap().value).iter().map(|f| (f.name.clone(), f.value.clone(), f.hidden)).collect()
    }

    fn cf(name: &str, value: &str, hidden: bool) -> (String, String, bool) {
        (name.into(), value.into(), hidden)
    }

    #[test]
    fn bitwarden_json_keeps_custom_fields() {
        let s = store();
        let json = serde_json::json!({
            "encrypted": false,
            "folders": [{ "id": "f1", "name": "Work" }],
            "items": [
                { "type": 1, "name": "Forum", "folderId": "f1", "notes": "my notes",
                  "login": { "username": "pat", "password": "sample-pw-1", "uris": [{ "uri": "https://forum.example" }] },
                  "fields": [
                    { "name": "Member id", "value": "sample-123", "type": 0 },
                    { "name": "Security answer", "value": "sample-hidden-1", "type": 1 },
                    { "name": "Newsletter", "value": "true", "type": 2 },
                    { "name": "Password", "value": "sample-other", "type": 1 },
                    { "name": "Linked", "value": null, "type": 3, "linkedId": 100 }] },
                { "type": 2, "name": "Locker", "notes": "Gym locker", "secureNote": { "type": 0 },
                  "fields": [{ "name": "Combination", "value": "sample-hidden-2", "type": 1 }] },
                { "type": 3, "name": "Visa", "card": { "cardholderName": "Pat Sample", "number": "4111111111111111", "brand": "Visa" },
                  "fields": [{ "name": "Rewards id", "value": "sample-r1", "type": 0 }] },
                { "type": 4, "name": "Me", "identity": { "firstName": "Pat", "lastName": "Sample", "city": "Springfield", "email": "pat@example.com", "ssn": "000-00-0000" },
                  "fields": [{ "name": "Blood type", "value": "sample-o", "type": 0 }] },
            ]
        });
        let f = csv_file(&json.to_string());

        let preview = plan(&f, None, &s).unwrap();
        assert!(preview.skipped.is_empty(), "{:?}", preview.skipped.iter().map(|x| &x.reason).collect::<Vec<_>>());
        let names: Vec<&str> = preview.items.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(names, ["Forum", "Locker", "Visa", "Me"], "no extra notes");
        // The review says how many came along.
        assert!(item(&preview, "Forum").warnings.iter().any(|w| w == "4 custom fields kept (2 hidden)."), "{:?}", item(&preview, "Forum").warnings);
        assert!(item(&preview, "Locker").warnings.iter().any(|w| w == "1 custom field kept (hidden)."));
        assert_eq!(item(&preview, "Me").type_id, "identity");

        let r = import(&f, None, false, &s).unwrap();
        assert_eq!(r.imported, 4);
        // Real custom fields, hidden ones hidden; a linked one is left out (it only points at the
        // username or password); one named like a type field is renamed; notes stay as they were.
        let forum = s.find("Work/Forum").unwrap().unwrap();
        assert_eq!(forum.notes.as_deref(), Some("my notes"));
        assert_eq!(
            custom_of(&s, "Work/Forum"),
            [cf("Member id", "sample-123", false), cf("Security answer", "sample-hidden-1", true), cf("Newsletter", "Yes", false), cf("Password (custom)", "sample-other", true)]
        );
        // Only their names are with its details (for search), never a value.
        assert_eq!(forum.custom_fields.iter().map(|n| n.name.as_str()).collect::<Vec<_>>(), ["Member id", "Security answer", "Newsletter", "Password (custom)"]);
        assert!(!forum.fields.values().chain(forum.notes.iter()).any(|v| v.contains("sample-hidden-1")));
        assert_eq!(fields_of(&s, "Locker")["note"], "Gym locker");
        assert_eq!(custom_of(&s, "Locker"), [cf("Combination", "sample-hidden-2", true)]);
        assert_eq!(custom_of(&s, "Visa"), [cf("Rewards id", "sample-r1", false)]);
        // An identity: Keylo's Identity type, the rest as custom fields (its ID numbers hidden).
        let me = fields_of(&s, "Me");
        assert_eq!((me["first_name"].as_str(), me["last_name"].as_str(), me["address"].as_str()), ("Pat", "Sample", "Springfield"));
        assert_eq!(custom_of(&s, "Me"), [cf("Email", "pat@example.com", false), cf("Social Security number", "000-00-0000", true), cf("Blood type", "sample-o", false)]);

        // Imported again: nothing new to add.
        let again = plan(&f, None, &s).unwrap();
        assert!(again.items.iter().all(|i| i.status == Status::Same), "{:?}", again.items.iter().map(|i| (&i.name, i.status)).collect::<Vec<_>>());
        std::fs::remove_file(&f).ok();
    }

    #[test]
    fn bitwarden_csv_custom_fields_come_in_hidden() {
        let s = store();
        // The CSV doesn't say which fields were hidden, so they all come in hidden.
        let f = csv_file(concat!(
            "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n",
            ",,login,Shop,,\"Member id: sample-1\nSecret word: sample-2\nsecond line\",0,https://shop.example,pat,sample-pw,\n",
            ",,login,Plain,,,0,https://plain.example,pat,sample-pw-3,\n",
        ));
        let r = import(&f, None, false, &s).unwrap();
        assert_eq!(r.imported, 2);
        assert_eq!(custom_of(&s, "Shop"), [cf("Member id", "sample-1", true), cf("Secret word", "sample-2\nsecond line", true)]);
        assert!(item(&r, "Plain").warnings.is_empty());
        std::fs::remove_file(&f).ok();
    }

    #[test]
    fn an_item_with_only_custom_fields_is_a_note_holding_them() {
        let mut out = Vec::new();
        push_with_custom_fields(&mut out, Entry { title: "Bare".into(), ..Default::default() }, vec![CustomField::new("Code", "sample-9", true), CustomField::new("Empty", "  ", false)]);
        assert_eq!(out.len(), 1);
        assert!(out[0].note_only && out[0].custom.len() == 1);

        let s = store();
        let r = run_entries(("Sample".into(), out, Vec::new()), None, &Choices::default(), &s, true).unwrap();
        assert_eq!(r.imported, 1);
        assert_eq!(custom_of(&s, "Bare"), [cf("Code", "sample-9", true)]);
        let out = vec![Entry { title: "Bare".into(), note_only: true, custom: vec![CustomField::new("Code", "sample-9", true)], ..Default::default() }];
        let again = run_entries(("Sample".into(), out, Vec::new()), None, &Choices::default(), &s, false).unwrap();
        assert_eq!(again.items[0].status, Status::Same, "the same custom fields: nothing new");
    }

    #[test]
    fn cxf_custom_fields_are_kept() {
        let s = store();
        let doc = serde_json::json!({
            "version": { "major": 1, "minor": 0 },
            "exporterDisplayName": "Sample app",
            "accounts": [{ "items": [
                { "id": "a", "title": "Router", "scope": { "urls": ["https://router.example"] }, "credentials": [
                    { "type": "basic-auth", "username": { "fieldType": "string", "value": "admin" }, "password": { "fieldType": "concealed-string", "value": "sample-pw" } },
                    { "type": "custom-fields", "label": "Extra", "fields": [
                        { "fieldType": "string", "label": "Model", "value": "X1" },
                        { "fieldType": "boolean", "label": "Mesh", "value": "true" }] }] },
                { "id": "b", "title": "Alarm", "credentials": [
                    { "type": "custom-fields", "fields": [{ "fieldType": "concealed-string", "label": "Code", "value": "sample-4321" }] }] },
            ] }]
        });
        let r = import_cxf(&doc.to_string(), None, false, &s).unwrap();
        assert!(r.skipped.is_empty(), "{:?}", r.skipped.iter().map(|x| &x.reason).collect::<Vec<_>>());
        assert_eq!(custom_of(&s, "Router"), [cf("Extra \u{2013} Model", "X1", false), cf("Extra \u{2013} Mesh", "Yes", false)]);
        assert_eq!(custom_of(&s, "Alarm"), [cf("Code", "sample-4321", true)]);
    }

    #[test]
    fn bitwarden_json_brings_passkeys() {
        let s = store();
        let made = Passkey::generate("github.com", b"user-1", "octo", "Octo Cat").unwrap();
        let f = made.to_fields();
        let guid = {
            let h = hex::encode(&made.credential_id);
            format!("{}-{}-{}-{}-{}", &h[0..8], &h[8..12], &h[12..16], &h[16..20], &h[20..32])
        };
        let only = Passkey::generate("shop.test", b"u-2", "bo", "Bo").unwrap();
        let g = only.to_fields();
        let json = serde_json::json!({
            "encrypted": false,
            "folders": [{ "id": "f1", "name": "Work" }],
            "items": [
                { "type": 1, "name": "GitHub", "folderId": "f1", "notes": null, "login": {
                    "username": "octo", "password": "pw", "totp": null, "uris": [{ "uri": "https://github.com/login" }],
                    "fido2Credentials": [{ "credentialId": guid, "keyType": "public-key", "keyAlgorithm": "ECDSA", "keyCurve": "P-256",
                        "keyValue": f["private_key"], "rpId": "github.com", "userHandle": f["user_handle"], "userName": "octo",
                        "userDisplayName": "Octo Cat", "counter": "0", "discoverable": "true" }] } },
                { "type": 1, "name": "Shop", "folderId": null, "login": { "username": "bo", "password": null, "uris": [],
                    "fido2Credentials": [{ "credentialId": format!("b64.{}", g["credential_id"]), "keyAlgorithm": "ECDSA", "keyCurve": "P-256",
                        "keyValue": g["private_key"], "rpId": "shop.test", "userHandle": g["user_handle"], "userName": "bo" }] } },
                { "type": 1, "name": "Odd", "login": { "username": "x", "password": "pw3",
                    "fido2Credentials": [{ "credentialId": "AAAA", "keyAlgorithm": "EdDSA", "keyCurve": "Ed25519", "keyValue": "AA", "rpId": "odd.test", "userHandle": "AA" }] } },
                { "type": 2, "name": "Wifi", "notes": "in the drawer" },
                { "type": 3, "name": "Visa" }
            ]
        });
        let file = std::env::temp_dir().join(format!("keylo-pm-{}.json", uuid::Uuid::new_v4().simple()));
        std::fs::write(&file, json.to_string()).unwrap();
        assert_eq!(detect(&file).as_deref(), Some("Bitwarden"));

        let r = import(&file, None, false, &s).unwrap();
        assert_eq!(r.format, "Bitwarden");
        let names: Vec<&str> = r.items.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(names, ["GitHub passkey", "GitHub", "Shop passkey", "Odd", "Wifi"], "a passkey-only login adds just its passkey");
        assert_eq!(r.imported, 5);
        assert!(r.skipped.iter().any(|x| x.title == "Odd (passkey)" && x.reason.contains("P-256")));
        assert!(r.skipped.iter().any(|x| x.title == "Visa"), "a card with nothing in it");

        let pk = s.find("Work/GitHub passkey").unwrap().unwrap();
        assert_eq!(pk.type_id.as_deref(), Some(passkey::TYPE_ID));
        let secret = s.get("Work/GitHub passkey").unwrap();
        let types = SecretTypeCatalog::default();
        let t = types.find(Some(passkey::TYPE_ID)).unwrap().unwrap();
        let fields = crate::types::read_fields(&t, &secret.info, &secret.value, false);
        let back = Passkey::from_fields(&fields).unwrap();
        assert_eq!((back.credential_id.clone(), back.user_handle.clone()), (made.credential_id.clone(), b"user-1".to_vec()));
        // It signs as the original would.
        assert_eq!(back.public_key_cose().unwrap(), made.public_key_cose().unwrap());
        assert_eq!(s.find("Shop passkey").unwrap().unwrap().fields.get("rp_id").map(String::as_str), Some("shop.test"));

        std::fs::write(&file, r#"{"encrypted": true, "encKeyValidation_DO_NOT_EDIT": "x", "items": []}"#).unwrap();
        assert!(plan(&file, None, &s).unwrap_err().to_string().contains("encrypted"));
    }

    #[test]
    fn other_formats_are_recognised() {
        for (header, format) in [
            ("url,username,password,totp,extra,name,grouping,fav", "LastPass"),
            ("\"url\",\"username\",\"password\",\"httpRealm\",\"formActionOrigin\",\"guid\",\"timeCreated\",\"timeLastUsed\",\"timePasswordChanged\"", "Firefox"),
            ("\"Group\",\"Title\",\"Username\",\"Password\",\"URL\",\"Notes\",\"TOTP\",\"Icon\",\"Last Modified\",\"Created\"", "KeePassXC"),
            ("Title,Url,Username,Password,OTPAuth,Favorite,Archived,Tags,Notes", "1Password"),
            ("Title,URL,Username,Password,Notes,OTPAuth", "Apple Passwords"),
        ] {
            assert_eq!(detect(&csv_file(&format!("{header}\n"))).as_deref(), Some(format));
        }
        assert_eq!(detect(&csv_file("a,b,c\n1,2,3\n")), None);
        assert!(plan(&csv_file("a,b\n1,2\n"), None, &store()).is_err());
    }

    #[test]
    fn imports_are_tagged_with_their_source_and_keep_1password_tags_as_folders() {
        let s = store();
        let f = csv_file(concat!(
            "Title,Url,Username,Password,OTPAuth,Favorite,Archived,Tags,Notes\n",
            "GitHub,https://github.com,octo,pw-1,,false,false,\"Work/Code,dev\",\n",
            "Bank,https://bank.example,me,pw-2,,false,false,,\n",
        ));
        let r = import(&f, None, false, &s).unwrap();
        assert_eq!((r.format.as_str(), r.imported), ("1Password", 2));
        let gh = s.find("Work/Code/GitHub").unwrap().unwrap();
        assert_eq!(gh.category.as_deref(), Some("Work/Code"), "1Password's nested tag is the full folder path");
        assert_eq!(gh.tags, ["1password", "Work/Code", "dev"]);
        assert_eq!(s.find("Bank").unwrap().unwrap().tags, ["1password"]);
        assert_eq!(r.items[0].tags, ["1password", "Work/Code", "dev"]);

        for (format, tag) in [("Bitwarden", "bitwarden"), ("Apple Passwords", "apple-passwords"), ("Chrome, Edge or Brave", "browser"), ("CSV", "imported"), ("KeePassXC", "keepassxc")] {
            assert_eq!(source_tag(format), tag);
        }
    }

    #[test]
    fn the_phone_organizes_only_exports_without_folders() {
        let s = store();
        let choices = Choices { organize: true, organize_unless_foldered: true, ..Default::default() };
        let plain = csv_file("name,url,username,password\nChase,https://www.chase.com,me,pw\n");
        let p = plan_with(&plain, None, &choices, &s).unwrap();
        assert_eq!(p.items[0].category.as_deref(), Some("Banking"));
        let foldered = csv_file(concat!(
            "Title,Url,Username,Password,OTPAuth,Favorite,Archived,Tags,Notes\n",
            "Chase,https://www.chase.com,me,pw,,false,false,,\n",
            "GitHub,https://github.com,octo,pw-1,,false,false,Work,\n",
        ));
        let p = plan_with(&foldered, None, &choices, &s).unwrap();
        assert_eq!(p.items.iter().map(|i| i.category.as_deref()).collect::<Vec<_>>(), [None, Some("Work")]);
    }

    #[test]
    fn a_1pux_export_keeps_vaults_kinds_and_tags() {
        use serde_json::json;
        let s = store();
        let data = crate::onepux::sample(&[
            ("Personal", vec![json!({ "categoryUuid": "001", "state": "active",
                "overview": { "title": "GitHub", "url": "https://github.com", "tags": ["dev"] },
                "details": { "loginFields": [
                    { "designation": "username", "name": "username", "fieldType": "T", "value": "octo" },
                    { "designation": "password", "name": "password", "fieldType": "P", "value": "pw-1" }] } })]),
            ("Work", vec![
                json!({ "categoryUuid": "110", "state": "active", "overview": { "title": "Build box", "tags": [] },
                    "details": { "sections": [{ "fields": [
                        { "id": "url", "title": "URL", "value": { "string": "https://ci.example" } },
                        { "id": "username", "title": "username", "value": { "string": "admin" } },
                        { "id": "password", "title": "password", "value": { "concealed": "pw-2" } }] }] } }),
                json!({ "categoryUuid": "003", "state": "active", "overview": { "title": "Door code", "tags": [] },
                    "details": { "notesPlain": "1234#" } }),
            ]),
        ]);
        let path = std::env::temp_dir().join(format!("keylo-pm-{}.1pux", uuid::Uuid::new_v4().simple()));
        {
            let mut z = zip::ZipWriter::new(std::fs::File::create(&path).unwrap());
            z.start_file("export.attributes", zip::write::SimpleFileOptions::default()).unwrap();
            std::io::Write::write_all(&mut z, b"{}").unwrap();
            z.start_file("export.data", zip::write::SimpleFileOptions::default()).unwrap();
            std::io::Write::write_all(&mut z, data.as_bytes()).unwrap();
            z.finish().unwrap();
        }
        assert_eq!(detect(&path).as_deref(), Some("1Password"));
        let r = import(&path, Some("Imported"), false, &s).unwrap();
        assert_eq!((r.format.as_str(), r.imported), ("1Password", 3), "{:?}", r.skipped.iter().map(|x| &x.reason).collect::<Vec<_>>());
        // Each vault is a folder inside the one chosen for the import.
        let gh = s.find("Imported/Personal/GitHub").unwrap().unwrap();
        assert_eq!((gh.type_id.as_deref(), gh.tags.clone()), (Some("login"), vec!["1password".to_string(), "dev".to_string()]));
        let server = s.find("Imported/Work/Build box").unwrap().unwrap();
        assert_eq!((server.type_id.as_deref(), server.username.as_deref()), (Some("server"), Some("admin")));
        assert_eq!(server.fields.get("url").map(String::as_str), Some("https://ci.example"));
        assert_eq!(s.find("Imported/Work/Door code").unwrap().unwrap().type_id.as_deref(), Some("note"));

        // Again: all there already.
        let again = plan(&path, None, &s).unwrap();
        assert!(again.items.iter().all(|i| i.status == Status::Same), "{:?}", again.items.iter().map(|i| (&i.name, i.status)).collect::<Vec<_>>());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_keepass_database_imports_with_its_password() {
        use ::keepass::db::fields;
        let s = store();
        let path = std::env::temp_dir().join(format!("keylo-pm-{}.kdbx", uuid::Uuid::new_v4().simple()));
        crate::kdbx::tests::sample(&path, "demo pass", |db| {
            let mut root = db.root_mut();
            let mut work = root.add_group();
            work.name = "Work".into();
            work.add_entry().edit(|e| {
                e.set_unprotected(fields::TITLE, "GitHub");
                e.set_unprotected(fields::USERNAME, "octo");
                e.set_protected(fields::PASSWORD, "pw-1");
                e.set_unprotected(fields::URL, "https://github.com");
                e.set_protected("otp", "otpauth://totp/GitHub?secret=JBSWY3DPEHPK3PXP");
            });
            root.add_entry().edit(|e| {
                e.set_unprotected(fields::TITLE, "Door code");
                e.set_unprotected(fields::NOTES, "1234#");
            });
        });
        assert_eq!(detect(&path).as_deref(), Some("KeePass"));
        assert!(needs_key(&path));
        assert!(plan(&path, None, &s).is_err(), "a KeePass database needs its key");

        let key = |pw: &str| crate::kdbx::KeePassKey { password: Some(zeroize::Zeroizing::new(pw.into())), key_file: None };
        assert!(plan_keepass_with(&path, &key("nope"), None, &Choices::default(), &s).is_err());
        let r = import_keepass_with(&path, &key("demo pass"), Some("Imported"), &Choices::default(), &s).unwrap();
        assert_eq!((r.format.as_str(), r.imported), ("KeePass", 2), "{:?}", r.skipped.iter().map(|x| &x.reason).collect::<Vec<_>>());
        let gh = s.find("Imported/Work/GitHub").unwrap().unwrap();
        assert_eq!(gh.type_id.as_deref(), Some("login"));
        assert_eq!(gh.tags, vec!["keepass".to_string()]);
        assert_eq!(gh.fields.get("totp").map(String::as_str), Some("on"), "the one-time code came along");
        assert_eq!(s.find("Imported/Door code").unwrap().unwrap().type_id.as_deref(), Some("note"));

        let again = plan_keepass_with(&path, &key("demo pass"), None, &Choices::default(), &s).unwrap();
        assert!(again.items.iter().all(|i| i.status == Status::Same), "{:?}", again.items.iter().map(|i| (&i.name, i.status)).collect::<Vec<_>>());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn keepass_groups_and_lastpass_notes() {
        let s = store();
        let f = csv_file("\"Group\",\"Title\",\"Username\",\"Password\",\"URL\",\"Notes\",\"TOTP\"\n\"Root/Work/Cloud\",\"AWS\",\"admin\",\"pw\",\"https://aws.amazon.com\",\"\",\"\"\n\"Root\",\"Home\",\"me\",\"pw\",\"\",\"\",\"\"\n");
        import(&f, None, false, &s).unwrap();
        assert_eq!(s.find("Cloud/AWS").unwrap().unwrap().category.as_deref(), Some("Cloud"));
        assert_eq!(s.find("Home").unwrap().unwrap().category, None);

        let f = csv_file("url,username,password,totp,extra,name,grouping,fav\nhttp://sn,,,,secret note text,My note,Personal,0\n");
        let r = import(&f, None, false, &s).unwrap();
        assert_eq!(r.imported, 1);
        assert_eq!(s.find("Personal/My note").unwrap().unwrap().type_id.as_deref(), Some("note"));
    }

    #[test]
    fn rows_without_a_password_import_as_notes_or_logins() {
        let s = store();
        let f = csv_file(concat!(
            "Title,Url,Username,Password,OTPAuth,Favorite,Archived,Tags,Notes\n",
            "Secure note only,,,,,false,false,Personal,A note with no password\n",
            "Forum,https://forum.example,me,,,false,false,,\n",
            "Nothing,,,,,false,false,,\n",
        ));
        let r = import(&f, None, false, &s).unwrap();
        assert_eq!(r.imported, 2, "{:?}", r.skipped);
        let note = s.find("Personal/Secure note only").unwrap().unwrap();
        assert_eq!(note.type_id.as_deref(), Some("note"));
        let forum = s.find("Forum").unwrap().unwrap();
        assert_eq!(forum.type_id.as_deref(), Some("login"));
        assert_eq!(forum.username.as_deref(), Some("me"));
        assert!(!forum.fields.contains_key("password"));
        assert!(r.items.iter().any(|i| i.warnings.iter().any(|w| w.contains("no password"))));
        assert_eq!(r.skipped.len(), 1);
        assert!(r.skipped[0].reason.contains("Nothing to import"), "{}", r.skipped[0].reason);
    }

    #[test]
    fn long_notes_and_addresses_are_shortened_with_a_warning() {
        let s = store();
        let long_url = format!("https://example.com/{}", "a".repeat(300));
        let f = csv_file(&format!("name,url,username,password,note\nex,{long_url},u,pw,{}\n", "n".repeat(400)));
        let r = import(&f, None, false, &s).unwrap();
        assert_eq!(r.items[0].warnings.len(), 2);
        let info = s.find("ex").unwrap().unwrap();
        assert_eq!(info.fields["url"], "https://example.com/");
        assert_eq!(info.notes.unwrap().encode_utf16().count(), MAX_NOTES_LENGTH);
    }

    fn mine(s: &SecretStore, name: &str, url: &str, user: &str, password: &str) {
        let t = SecretTypeCatalog::default().find(Some("login")).unwrap().unwrap();
        let f: std::collections::BTreeMap<String, String> =
            [("url", url), ("username", user), ("password", password)].iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        let d = typed_draft(&t, name, &f, crate::category::parent(name).map(str::to_string), None, None, None).unwrap();
        s.save(&d, None).unwrap();
    }

    fn password_of(s: &SecretStore, name: &str) -> String {
        let secret = s.get(name).unwrap();
        let t = SecretTypeCatalog::default().find(Some("login")).unwrap().unwrap();
        crate::types::read_fields(&t, &secret.info, &secret.value, false)["password"].clone()
    }

    fn item<'a>(p: &'a PasswordImport, name: &str) -> &'a ImportedLogin {
        p.items.iter().find(|i| i.name == name).unwrap_or_else(|| panic!("no {name} in {:?}", p.items.iter().map(|i| &i.name).collect::<Vec<_>>()))
    }

    #[test]
    fn another_account_with_your_name_is_added_never_written_over() {
        let s = store();
        mine(&s, "GitHub", "https://github.com", "octocat", "mine");
        let f = csv_file("name,url,username,password,note\nGitHub,https://github.com/login,jo-personal,theirs,\n");
        let p = plan(&f, None, &s).unwrap();
        let row = item(&p, "GitHub (jo-personal)");
        assert_eq!((row.status, row.choice, row.matches.as_deref()), (Status::Other, Choice::Add, Some("GitHub")));
        // Even when asked to update newer passwords, a different account is never written over.
        let r = import(&f, None, true, &s).unwrap();
        assert_eq!((r.imported, r.updated), (1, 0));
        assert_eq!(password_of(&s, "GitHub"), "mine");
        assert_eq!(password_of(&s, "GitHub (jo-personal)"), "theirs");
    }

    #[test]
    fn a_newer_password_updates_yours_and_keeps_the_old_one() {
        let s = store();
        mine(&s, "aws/prod-admin", "https://signin.aws.amazon.com", "admin", "old-pw");
        let f = csv_file("name,url,username,password,note\nAWS console,https://www.console.aws.amazon.com/,Admin,new-pw,\n");
        let p = plan(&f, None, &s).unwrap();
        let row = item(&p, "AWS console");
        assert_eq!((row.status, row.choice, row.matches.as_deref()), (Status::Newer, Choice::Update, Some("aws/prod-admin")));
        assert_eq!(row.choices, [Choice::Update, Choice::Keep, Choice::Both]);

        // The default for an import without choices keeps yours.
        let r = import(&f, None, false, &s).unwrap();
        assert_eq!(r.imported, 0);
        assert_eq!(password_of(&s, "aws/prod-admin"), "old-pw");

        let choices = Choices { rows: HashMap::from([(row.id, Choice::Update)]), ..Default::default() };
        let r = import_with(&f, None, &choices, &s).unwrap();
        assert_eq!((r.imported, r.updated), (1, 1));
        assert_eq!(password_of(&s, "aws/prod-admin"), "new-pw");
        assert!(!s.exists("AWS console").unwrap(), "updated in place, not added");
        let h = crate::history::list(&s, "aws/prod-admin").unwrap();
        assert_eq!(h.len(), 1);
        assert_eq!(&*crate::history::value(&s, "aws/prod-admin", 0).unwrap(), "old-pw");

        // Keep both: added beside yours under its own name.
        let f = csv_file("name,url,username,password,note\naws/prod-admin,https://signin.aws.amazon.com,admin,third-pw,\n");
        let p = plan(&f, None, &s).unwrap();
        let id = p.items[0].id;
        let r = import_with(&f, None, &Choices { rows: HashMap::from([(id, Choice::Both)]), ..Default::default() }, &s).unwrap();
        assert_eq!(r.imported, 1);
        assert_eq!(password_of(&s, "aws/prod-admin"), "new-pw");
        assert_eq!(password_of(&s, "aws/prod-admin (admin)"), "third-pw");
    }

    #[test]
    fn what_you_have_under_another_name_is_skipped() {
        let s = store();
        mine(&s, "stripe/dashboard", "https://dashboard.stripe.com", "jo@acme.com", "pw");
        let f = csv_file("name,url,username,password,note\nStripe dashboard,https://stripe.com,JO@acme.com,pw,\n");
        let p = plan(&f, None, &s).unwrap();
        assert_eq!((p.items[0].status, p.items[0].choice), (Status::Same, Choice::Skip));
        assert!(p.items[0].exists);
        let r = import(&f, None, true, &s).unwrap();
        assert_eq!(r.imported, 0);
        assert_eq!(s.list().unwrap().len(), 1);
    }

    #[test]
    fn rows_for_one_login_inside_the_export_are_combined() {
        let s = store();
        let f = csv_file("name,url,username,password,note\nNetflix,https://netflix.com,jo@gmail.com,first,\nNetflix (old),https://www.netflix.com,jo@gmail.com,second,\n");
        let p = plan(&f, None, &s).unwrap();
        assert_eq!(p.items.len(), 2);
        assert_eq!(p.items[0].status, Status::New);
        assert_eq!((p.items[1].status, p.items[1].matches.as_deref()), (Status::Dup, Some("Netflix")));
        let r = import(&f, None, false, &s).unwrap();
        assert_eq!(r.imported, 1);
        assert_eq!(s.list().unwrap().len(), 1);
        assert_eq!(password_of(&s, "Netflix"), "second", "the later row wins when the export has no dates");
        assert_eq!(&*crate::history::value(&s, "Netflix", 0).unwrap(), "first");

        // Keep both: two secrets.
        let s = store();
        let id = p.items[1].id;
        let r = import_with(&f, None, &Choices { rows: HashMap::from([(id, Choice::Both)]), ..Default::default() }, &s).unwrap();
        assert_eq!(r.imported, 2);
        assert_eq!(password_of(&s, "Netflix"), "first");
        assert_eq!(password_of(&s, "Netflix (old)"), "second");
    }
}


/// Adversarial tests: a password-manager export is untrusted input (a file someone sent you, or one
/// a malicious tool wrote). See site/src/content/docs/docs/import-export-backup.md ("The review").
#[cfg(test)]
mod bad_actor {
    use super::*;
    use crate::testing;

    fn store() -> SecretStore {
        let dir = testing::setup();
        SecretStore::new(Some(&dir), Some(&testing::prefix()))
    }

    fn file(ext: &str, content: &str) -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!("keylo-pm-bad-{}.{ext}", uuid::Uuid::new_v4().simple()));
        std::fs::write(&p, content).unwrap();
        p
    }

    fn names(s: &SecretStore) -> Vec<String> {
        s.list().unwrap().into_iter().map(|i| i.name).collect()
    }

    // Attack: rows named like paths ("../x", "..\x", "/etc/x", "C:\x", "\\server\share"), hoping the
    // import writes files there, or lands them outside the folder you chose. Defense: a name is only
    // a name in the vault: nothing is written to the filesystem; "." and ".." and empty parts are
    // dropped, and everything lands inside the chosen folder.
    #[test]
    fn path_like_names_never_touch_the_filesystem() {
        let s = store();
        let m = format!("keylo-escape-{}", uuid::Uuid::new_v4().simple());
        let csv = format!(
            "name,url,username,password,note\n../{m},https://a.example,u1,p1,\n..\\{m},https://b.example,u2,p2,\n/etc/{m},https://c.example,u3,p3,\nC:\\{m},https://d.example,u4,p4,\n\\\\server\\share\\{m},https://e.example,u5,p5,\n"
        );
        let f = file("csv", &csv);
        let r = import(&f, Some("Imported"), false, &s).unwrap();
        assert_eq!(r.imported, 5, "{:?}", r.skipped);
        for n in names(&s) {
            assert!(n.starts_with("Imported/") && !n.split('/').any(|p| p == ".." || p == "."), "{n}");
        }
        let tmp = std::env::temp_dir();
        for place in [tmp.join(&m), tmp.parent().unwrap_or(&tmp).join(&m), s.data_dir().join(&m), s.data_dir().parent().unwrap().join(&m)] {
            assert!(!place.exists(), "{}", place.display());
        }
        assert!(!std::path::Path::new(&format!("/etc/{m}")).exists());
        // Backslashes aren't folder separators: those stay in the folder chosen for the import.
        for n in names(&s).iter().filter(|n| n.contains('\\')) {
            assert!(n.starts_with("Imported/"), "{n}");
        }
    }

    // Attack: NUL, newlines, escape sequences and '*' (Credential Manager's wildcard) in names and
    // folders. Defense: they're replaced or dropped, so every stored name is clean.
    #[test]
    fn control_characters_in_names_and_folders_are_cleaned() {
        let s = store();
        let csv = "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n\
                   \"Wo\x07rk/\x1b[31mRed\",,login,\"nul\0name\",,,0,https://a.example,u1,p1,\n\
                   ,,login,\"two\nlines\",,,0,https://b.example,u2,p2,\n\
                   ,,login,\"esc\x1b[2Jclear\",,,0,https://c.example,u3,p3,\n\
                   ,,login,\"st*r\",,,0,https://d.example,u4,p4,\n";
        let f = file("csv", csv);
        let r = import(&f, None, false, &s).unwrap();
        assert_eq!(r.format, "Bitwarden");
        assert_eq!(r.imported, 4, "{:?}", r.skipped);
        for n in names(&s) {
            assert!(!n.chars().any(|c| c.is_control() || c == '*'), "{n:?}");
        }
        assert!(names(&s).iter().any(|n| n.starts_with("Work/[31mRed/")), "{:?}", names(&s));
    }

    // Attack: an export row with the name of a login you have, for another account, or for the same
    // account with another password. Defense (documented): nothing of yours is written over without
    // a choice; the other account is added under a clearer name, and a newer password is kept out
    // unless you chose to update.
    #[test]
    fn rows_named_like_your_logins_never_replace_them_silently() {
        let s = store();
        let mine = file("csv", "name,url,username,password,note\ngithub.com,https://github.com/login,me,mine,\n");
        import(&mine, Some("Imported"), false, &s).unwrap();
        let theirs = file("csv", "name,url,username,password,note\ngithub.com,https://github.com/login,attacker,evil,\ngithub.com,https://github.com/login,me,changed,\n");
        let r = import(&theirs, Some("Imported"), false, &s).unwrap();
        let statuses: Vec<Status> = r.items.iter().map(|i| i.status).collect();
        assert_eq!(statuses, [Status::Other, Status::Newer]);
        assert_eq!(r.items[1].choice, Choice::Keep);
        let kept = s.get("Imported/github.com").unwrap();
        assert_eq!(kept.info.username.as_deref(), Some("me"));
        assert!(String::from_utf8_lossy(&kept.value).contains("mine"));
        assert!(!String::from_utf8_lossy(&kept.value).contains("changed"));
        assert!(names(&s).contains(&"Imported/github.com (attacker)".to_string()), "{:?}", names(&s));
    }

    // Attack: a Bitwarden JSON export nested tens of thousands of levels deep (a stack overflow).
    // Defense: the JSON reader's depth limit refuses it with a clean error.
    #[test]
    fn deeply_nested_json_fails_cleanly() {
        let s = store();
        let depth = 100_000;
        let json = format!("{{\"encrypted\":false,\"items\":[{}{}]}}", "[".repeat(depth), "]".repeat(depth));
        let f = file("json", &json);
        let e = plan(&f, None, &s).expect_err("refused").to_string();
        assert!(e.contains("isn't an export Keylo can read"), "{e}");
        let nested_obj = format!("{{\"items\":[{{\"type\":1,\"name\":\"x\",\"login\":{}1{}}}]}}", "{\"a\":".repeat(depth), "}".repeat(depth));
        assert!(plan(&file("json", &nested_obj), None, &s).is_err());
    }

    // Attack: an import file with a huge field (a multi-megabyte name, folder and note). Defense: the
    // name and folder are cut to the store's limits; the row never fails the whole import.
    #[test]
    fn huge_fields_are_cut_or_refused_per_row() {
        let s = store();
        let long = "x".repeat(2 * 1024 * 1024);
        let csv = format!("folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n{long},,login,{long},{long},,0,https://a.example,u,p,\n,,login,ok,,,0,https://b.example,u,p,\n");
        let r = import(&file("csv", &csv), None, false, &s).unwrap();
        assert!(r.imported >= 1, "{:?}", r.skipped);
        for i in s.list().unwrap() {
            assert!(i.name.chars().count() <= crate::store::MAX_NAME_LENGTH + MAX_CATEGORY_LENGTH + 1, "{}", i.name.len());
        }
        assert!(s.exists("ok").unwrap());
    }

    // Attack: a CXF export whose collections nest far deeper than any app makes. Defense: the JSON
    // depth limit refuses it cleanly (no stack overflow in the collection walk).
    #[test]
    fn deeply_nested_cxf_collections_fail_cleanly() {
        let s = store();
        let depth = 20_000;
        let coll = format!("{}{{\"title\":\"leaf\"}}{}", "{\"title\":\"c\",\"subCollections\":[".repeat(depth), "]}".repeat(depth));
        let json = format!("{{\"version\":{{\"major\":1}},\"accounts\":[{{\"collections\":[{coll}],\"items\":[]}}]}}");
        assert!(plan_cxf(&json, None, &s).is_err());
    }

    // Attack: titles with "/" to place logins outside the folder you chose for the import (over your
    // own folders), or a Bitwarden folder doing the same. Defense: with a folder chosen, everything
    // lands inside it: a title's path and the row's folder go under it. Without one, a Keylo export
    // comes back with the same full names.
    #[test]
    fn titles_with_slashes_stay_inside_the_chosen_folder() {
        let s = store();
        let csv = "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n\
                   Work,,login,Work/github,,,0,https://github.com,me,p1,\n\
                   ,,login,Banking/chase,,,0,https://chase.com,me,p2,\n\
                   Personal,,login,mail,,,0,https://mail.example,me,p3,\n";
        let f = file("csv", csv);
        import(&f, Some("From Bob"), false, &s).unwrap();
        let mut got = names(&s);
        got.sort();
        assert_eq!(got, ["From Bob/Banking/chase", "From Bob/Personal/mail", "From Bob/Work/github"]);
        // Re-importing a Keylo export without choosing a folder keeps the full names.
        let s2 = store();
        import(&f, None, false, &s2).unwrap();
        let mut got = names(&s2);
        got.sort();
        assert_eq!(got, ["Banking/chase", "Personal/mail", "Work/github"]);
    }
}
