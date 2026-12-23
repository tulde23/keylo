//! Secrets stored as OS store items named "{prefix}{name}".
//!
//! Each item's blob starts with a one-byte kind tag:
//!   0x01 inline: the remaining bytes are the value.
//!   0x02 file:   a 16-byte id (GUID, mixed-endian byte order) and a 4-byte little-endian length; the value
//!                is an encrypted file blobs/{id}.bin, for values too large for the OS store.
//! Username and notes use the item's own user name and comment; category, icon, colour, type and
//! non-secret fields are attributes.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use uuid::Uuid;
use zeroize::Zeroizing;

use crate::changes::{self, Change};
use crate::platform::{self, CredentialDetails, CredentialStore, RawCredential};
use crate::secrets::{Secret, SecretDraft, SecretInfo, StorageKind};
use crate::{bail, eq_ic, paths, policy, Error, Result};

pub const MAX_VALUE_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_NAME_LENGTH: usize = 128;
pub const MAX_CATEGORY_LENGTH: usize = 64;
pub const MAX_USERNAME_LENGTH: usize = 512;
pub const MAX_NOTES_LENGTH: usize = 255;

const KIND_INLINE: u8 = 0x01;
const KIND_FILE: u8 = 0x02;
const CATEGORY_ATTRIBUTE: &str = "KeyloCategory";
const ICON_ATTRIBUTE: &str = "KeyloIcon";
const COLOR_ATTRIBUTE: &str = "KeyloColor";
const TYPE_ATTRIBUTE: &str = "KeyloType";
const FIELD_ATTRIBUTE_PREFIX: &str = "KeyloField:";
const EGRESS_ATTRIBUTE: &str = "KeyloEgress";
const COMMAND_ATTRIBUTE: &str = "KeyloCommand";
/// The secret's own app-only choice ("app" or "agents"; absent: follow its type). Signed with the
/// allowlists. See [`crate::visibility`].
const VISIBILITY_ATTRIBUTE: &str = "KeyloVisibility";
/// Set on a secret whose value is bytes, not text: the kind ("PKCS#12", "Binary"…). A display hint
/// only (lists show it without decrypting); see [`crate::binary`].
const BINARY_ATTRIBUTE: &str = "KeyloBinary";
/// When the secret was added (RFC 3339, UTC). Set once; every later save carries it over.
const CREATED_ATTRIBUTE: &str = "KeyloCreated";
/// When its value (any secret field) last changed (RFC 3339, UTC). Set when a save changes the
/// value; carried over otherwise.
const SECRET_CHANGED_ATTRIBUTE: &str = "KeyloSecretChanged";
/// Its tags ("1password", "work"…), one per line. See [`normalize_tags`].
const TAGS_ATTRIBUTE: &str = "KeyloTags";
/// Its custom fields' names (never their values): see [`crate::custom_fields`].
const CUSTOM_FIELDS_ATTRIBUTE: &str = "KeyloCustomFields";
/// The most tags a secret keeps, and the longest a tag can be (in characters). All of them together
/// fit one attribute (Windows Credential Manager holds 256 bytes in one).
pub const MAX_TAGS: usize = 16;
pub const MAX_TAG_LENGTH: usize = 40;
pub const MAX_TAGS_BYTES: usize = 256;

/// Tags as stored: trimmed, inner whitespace and line breaks collapsed to one space, cut to
/// [`MAX_TAG_LENGTH`], without empties or repeats (ignoring case; the first spelling wins), at most
/// [`MAX_TAGS`] and as many as fit one attribute. Order is kept.
pub fn normalize_tags<S: AsRef<str>>(tags: &[S]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut bytes = 0;
    for t in tags {
        let tag: String = t.as_ref().split_whitespace().collect::<Vec<_>>().join(" ").chars().take(MAX_TAG_LENGTH).collect();
        let tag = tag.trim().to_string();
        if tag.is_empty() || out.iter().any(|o| o.to_lowercase() == tag.to_lowercase()) {
            continue;
        }
        let added = tag.len() + usize::from(!out.is_empty());
        if out.len() >= MAX_TAGS || bytes + added > MAX_TAGS_BYTES {
            break;
        }
        bytes += added;
        out.push(tag);
    }
    out
}

/// Egress/command rules are stored newline-separated in one attribute.
fn parse_egress(stored: &str) -> Vec<String> {
    stored.lines().map(str::trim).filter(|l| !l.is_empty()).map(str::to_string).collect()
}

fn creds() -> &'static dyn CredentialStore {
    platform::current().credentials()
}

/// The rules as stored in an item's attribute (unverified).
fn stored_rules(attribute: Option<&str>) -> Vec<String> {
    attribute.map(parse_egress).unwrap_or_default()
}

/// The signed fingerprints of each secret's policy, loaded once per list/read
/// (see [`crate::policy::secret_policies_in`]).
struct Signed {
    map: (BTreeMap<String, String>, bool),
    protected: bool,
}

impl Signed {
    fn ok(&self, name: &str, egress: &[String], commands: &[String], visibility: Option<&str>) -> bool {
        policy::secret_policy_ok(&self.map, self.protected, name, egress, commands, visibility)
    }
}


/// A secret's own policy exactly as stored (unverified). See [`SecretStore::stored_policy`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredPolicy {
    pub egress: Vec<String>,
    pub commands: Vec<String>,
    /// "app", "agents", or `None`.
    pub visibility: Option<String>,
}

pub struct SecretStore {
    prefix: String,
    blob_dir: PathBuf,
    /// Where the signed `secret-policy.json` lives (the data folder).
    data_dir: PathBuf,
}

impl Default for SecretStore {
    fn default() -> Self {
        Self::new(None, None)
    }
}

impl SecretStore {
    pub fn new(data_dir: Option<&Path>, prefix: Option<&str>) -> Self {
        let data_dir = data_dir.map(Path::to_path_buf).unwrap_or_else(paths::data_dir);
        SecretStore {
            prefix: prefix.map(str::to_string).unwrap_or_else(paths::credential_prefix),
            blob_dir: data_dir.join("blobs"),
            data_dir,
        }
    }

    /// The data folder this store's policy and audit log live in.
    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    fn signed(&self) -> Signed {
        let protected = policy::enabled_in(&self.data_dir);
        let map = if protected { policy::secret_policies_in(&self.data_dir) } else { (BTreeMap::new(), true) };
        Signed { map, protected }
    }

    /// Signs every secret's policy as it is stored now, accepting it. For turning protection on (or
    /// re-signing after an approved review): until a secret's policy is in the signed map, a secret
    /// with egress or command rules reads as tampered once protection is on. Needs a live approval
    /// under presence-strength protection.
    pub fn sign_all_policies(&self) -> Result<()> {
        let mut map: BTreeMap<String, String> = BTreeMap::new();
        for d in creds().enumerate_details(&self.prefix)? {
            if !starts_with_ic(&d.target, &self.prefix) {
                continue;
            }
            let name = &d.target[self.prefix.len()..];
            let digest = policy::secret_digest(
                &stored_rules(d.attribute(EGRESS_ATTRIBUTE)),
                &stored_rules(d.attribute(COMMAND_ATTRIBUTE)),
                d.attribute(VISIBILITY_ATTRIBUTE),
            );
            if !digest.is_empty() {
                map.insert(name.to_lowercase(), digest);
            }
        }
        policy::write(&self.data_dir.join(policy::SECRET_POLICY_FILE), &serde_json::to_vec_pretty(&map).unwrap())?;
        // Signed as stored, which includes whatever sync delivered.
        policy::fold_synced_secrets(&self.data_dir)
    }

    /// Values up to this size live in the OS store itself (one byte of the blob is the kind tag).
    pub fn max_inline_bytes() -> usize {
        creds().max_blob_bytes() - 1
    }

    pub fn list(&self) -> Result<Vec<SecretInfo>> {
        let signed = self.signed();
        let mut list: Vec<SecretInfo> = creds()
            .enumerate_details(&self.prefix)?
            .iter()
            .filter_map(|d| self.to_info(d, &signed))
            .collect();
        let used = crate::last_used::all(&self.data_dir);
        for s in &mut list {
            s.last_used_at = used.get(&s.name.to_lowercase()).copied();
        }
        list.sort_by_key(|s| s.name.to_lowercase());
        Ok(list)
    }

    pub fn categories(&self) -> Result<Vec<String>> {
        let mut cats: Vec<String> = Vec::new();
        for c in self.list()?.into_iter().filter_map(|s| s.category) {
            if !cats.iter().any(|x| eq_ic(x, &c)) {
                cats.push(c);
            }
        }
        cats.sort_by_key(|c| c.to_lowercase());
        Ok(cats)
    }

    pub fn find(&self, name: &str) -> Result<Option<SecretInfo>> {
        Ok(creds().read_details(&self.target(name))?.and_then(|d| self.to_info(&d, &self.signed())).map(|mut s| {
            s.last_used_at = crate::last_used::of(&self.data_dir, &s.name);
            s
        }))
    }

    /// A secret's egress and command rules and app-only choice exactly as stored (unverified), for
    /// reviewing an outside change: a tampered secret reads back denied, so this is the only way to see
    /// what was written.
    pub fn stored_policy(&self, name: &str) -> Result<Option<StoredPolicy>> {
        Ok(creds().read_details(&self.target(name))?.map(|d| StoredPolicy {
            egress: stored_rules(d.attribute(EGRESS_ATTRIBUTE)),
            commands: stored_rules(d.attribute(COMMAND_ATTRIBUTE)),
            visibility: crate::visibility::normalize(d.attribute(VISIBILITY_ATTRIBUTE)).map(str::to_string),
        }))
    }

    /// Accepts a secret's stored rules as they are (after the user reviewed an outside or synced
    /// change): signs them, so the secret stops failing closed. Needs a live approval under
    /// presence-strength protection.
    pub fn accept_policy(&self, name: &str) -> Result<()> {
        let Some(p) = self.stored_policy(name)? else {
            return Err(Error::NotFound(name.to_string()));
        };
        policy::ensure_approved(&format!("the rules for '{name}'"))?;
        policy::set_secret_policy_in(&self.data_dir, name.trim(), Some((&p.egress, &p.commands, p.visibility.as_deref())))?;
        changes::record(&self.data_dir, Change::new("policy-accept").secret(name.trim()).fields(&["egress", "commands", "visibility"]));
        Ok(())
    }

    pub fn exists(&self, name: &str) -> Result<bool> {
        Ok(self.find(name)?.is_some())
    }

    /// Resolves a reference name to a secret: an exact path match wins; otherwise — as a convenience
    /// and for compatibility with references written before path identity — the unique secret whose
    /// leaf segment matches. Errors if the leaf is ambiguous (several secrets share it), naming the
    /// candidates so the caller can switch to the full path.
    pub fn resolve(&self, name: &str) -> Result<Option<SecretInfo>> {
        if let Some(info) = self.find(name)? {
            return Ok(Some(info));
        }
        let leaf = name.trim();
        let mut matches: Vec<SecretInfo> =
            self.list()?.into_iter().filter(|s| eq_ic(crate::category::leaf(&s.name), leaf)).collect();
        match matches.len() {
            0 => Ok(None),
            1 => Ok(Some(matches.remove(0))),
            _ => {
                let mut paths: Vec<String> = matches.iter().map(|s| s.name.clone()).collect();
                paths.sort_by_key(|p| p.to_lowercase());
                bail!("'{leaf}' is ambiguous — use the full path: {}.", paths.join(", "));
            }
        }
    }

    /// Whether [`Self::resolve`] would find at least one secret for `name` (exact path or by leaf),
    /// ignoring ambiguity. Drives reference parsing, where a bare leaf should be taken as a name.
    pub fn resolvable(&self, name: &str) -> Result<bool> {
        if self.exists(name)? {
            return Ok(true);
        }
        let leaf = name.trim();
        Ok(self.list()?.iter().any(|s| eq_ic(crate::category::leaf(&s.name), leaf)))
    }

    pub fn get(&self, name: &str) -> Result<Secret> {
        let raw = creds().read(&self.target(name))?.ok_or_else(|| Error::NotFound(name.to_string()))?;
        let info = self
            .to_info(&CredentialDetails::of(&raw), &self.signed())
            .ok_or_else(|| Error::msg(format!("'{name}' is not a Keylo secret or is corrupt.")))?;

        Ok(Secret { value: self.value_of(&raw, name)?, info })
    }

    /// A stored item's value: inline, or read from its encrypted file.
    fn value_of(&self, raw: &RawCredential, name: &str) -> Result<Zeroizing<Vec<u8>>> {
        if raw.blob.first() == Some(&KIND_INLINE) {
            return Ok(Zeroizing::new(raw.blob[1..].to_vec()));
        }
        if raw.blob.first() != Some(&KIND_FILE) || raw.blob.len() != 21 {
            bail!("'{name}' is not a Keylo secret or is corrupt.");
        }
        let (id, length) = read_file_reference(&raw.blob);
        let path = self.blob_path(id);
        if !path.exists() {
            bail!("The encrypted file for '{name}' is missing ({}).", path.display());
        }
        let value = platform::current().data_protector().unprotect(&fs::read(&path)?, &entropy(id))?;
        if value.len() != length {
            bail!("The encrypted file for '{name}' does not match its entry.");
        }
        Ok(value)
    }

    /// The stored record for a secret, for copying it into another store (the headless vault), with
    /// its value always **inline**: a file-backed (large or binary) value is read from its encrypted
    /// file under `blobs/`, since that reference means nothing in another store. The headless vault
    /// keeps any size inline. `None` if there's no such secret.
    pub fn raw_for_publish(&self, name: &str) -> Result<Option<RawCredential>> {
        let Some(mut c) = creds().read(&self.target(name))? else { return Ok(None) };
        if c.blob.first() != Some(&KIND_INLINE) {
            let value = self.value_of(&c, name)?;
            let mut inline = Zeroizing::new(Vec::with_capacity(value.len() + 1));
            inline.push(KIND_INLINE);
            inline.extend_from_slice(&value);
            c.blob = inline;
        }
        Ok(Some(c))
    }

    /// Adds a secret, or updates one when `original_name` is given (which may differ from the draft's
    /// name, renaming it). Adding fails if the name is taken; so does renaming onto another secret.
    pub fn save(&self, draft: &SecretDraft, original_name: Option<&str>) -> Result<SecretInfo> {
        // A secret's identity is its full category path (`category/leaf`); compose it from the draft's
        // name and category, then derive the category back from the path so the two can't disagree.
        let name = compose_path(draft.category.as_deref(), &draft.name)?;
        let category = crate::category::parent(&name).map(str::to_string);
        let username = normalize_optional(draft.username.as_deref(), MAX_USERNAME_LENGTH, "Username", false)?;
        let notes = normalize_optional(draft.notes.as_deref(), MAX_NOTES_LENGTH, "Notes", true)?;

        if draft.value.len() > MAX_VALUE_BYTES {
            bail!("Value is larger than {} MB.", MAX_VALUE_BYTES / (1024 * 1024));
        }

        let mut previous: Option<RawCredential> = None;
        let mut renaming = false;
        if let Some(original) = original_name {
            previous = Some(
                creds()
                    .read(&self.target(original))?
                    .ok_or_else(|| Error::NotFound(original.to_string()))?,
            );
            renaming = original != name;
            let case_only = renaming && eq_ic(original, &name);
            if renaming && !case_only && self.exists(&name)? {
                return Err(Error::Exists(name));
            }
        } else if self.exists(&name)? {
            return Err(Error::Exists(name));
        }

        // Egress and command allowlists: `None` keeps whatever the existing item has (so an unrelated
        // edit can't drop them); `Some` replaces; an empty result stores no attribute.
        let signed = self.signed();
        let prev_rules = |attr: &str| previous.as_ref().map(|p| stored_rules(p.attributes.get(attr).map(String::as_str))).unwrap_or_default();
        let prev_visibility = previous
            .as_ref()
            .and_then(|p| crate::visibility::normalize(p.attributes.get(VISIBILITY_ATTRIBUTE).map(String::as_str)));
        let prev_tampered = match (&previous, original_name) {
            (Some(_), Some(original)) => !signed.ok(original, &prev_rules(EGRESS_ATTRIBUTE), &prev_rules(COMMAND_ATTRIBUTE), prev_visibility),
            _ => false,
        };
        let clean = |rules: &Vec<String>| rules.iter().map(|r| r.trim().to_string()).filter(|r| !r.is_empty()).collect::<Vec<_>>();
        // A secret whose rules were changed outside Keylo keeps them only on an edit that leaves both
        // alone (it stays tampered, and denied). Setting one of them signs the other as deny-all,
        // never as the outside change.
        let keep_tampered = prev_tampered && draft.egress.is_none() && draft.commands.is_none() && draft.visibility.is_none();
        let kept = |attr: &str| if prev_tampered && !keep_tampered { vec![crate::categories::DENY_ALL.to_string()] } else { prev_rules(attr) };
        let egress = draft.egress.as_ref().map(clean).unwrap_or_else(|| kept(EGRESS_ATTRIBUTE));
        let commands = draft.commands.as_ref().map(clean).unwrap_or_else(|| kept(COMMAND_ATTRIBUTE));
        // The app-only choice: `None` keeps it; a tampered secret whose rules are being reset becomes
        // app-only rather than keep an outside change.
        let visibility: Option<&str> = match draft.visibility.as_deref() {
            Some(v) => crate::visibility::normalize(Some(v)),
            None if prev_tampered && !keep_tampered => Some(crate::visibility::APP),
            None => prev_visibility,
        };

        // What the signed map must say afterwards; refuse before writing anything if that needs a
        // signature we can't make.
        let key = name.to_lowercase();
        let moved_from = original_name.filter(|o| renaming && !eq_ic(o, &name)).map(str::to_lowercase);
        let (signed_map, _) = &signed.map;
        let mut after = signed_map.clone();
        if let Some(from) = &moved_from {
            if let Some(d) = after.remove(from) {
                after.insert(key.clone(), d);
            }
        }
        let digest = policy::secret_digest(&egress, &commands, visibility);
        if !keep_tampered {
            if digest.is_empty() {
                after.remove(&key);
            } else {
                after.insert(key.clone(), digest);
            }
        }
        let update_map = signed.protected && (after != *signed_map || !signed.map.1);
        if update_map {
            policy::ensure_approved(&format!("where '{name}' may be sent and which commands may use it"))?;
        }

        // The previous value, read once: for earlier values to carry over and for the audit log.
        let old_value = previous.as_ref().and_then(|p| self.value_of(p, &name).ok());
        // A typed secret's earlier values (crate::history) survive an edit that saves without them.
        let carried = match (&old_value, draft.type_id.is_some()) {
            (Some(old), true) => crate::history::carry(old, &draft.value),
            _ => None,
        };
        let value: &[u8] = carried.as_deref().map(|v| &v[..]).unwrap_or(&draft.value[..]);
        // Its custom fields: kept through an edit that doesn't mention them, checked when it does.
        let (custom_value, custom_names) = match draft.type_id.as_deref().filter(|t| !t.trim().is_empty()) {
            Some(type_id) => {
                let t = crate::types::SecretTypeCatalog::in_dir(&self.data_dir).find(Some(type_id)).ok().flatten();
                crate::custom_fields::on_save(t.as_ref(), old_value.as_deref().map(|v| &v[..]), value)?
            }
            None => (None, Vec::new()),
        };
        let value: &[u8] = custom_value.as_deref().map(|v| &v[..]).unwrap_or(value);
        if value.len() > MAX_VALUE_BYTES {
            bail!("Value is larger than {} MB.", MAX_VALUE_BYTES / (1024 * 1024));
        }

        let mut new_file_id: Option<Uuid> = None;
        let blob: Zeroizing<Vec<u8>> = if value.len() <= Self::max_inline_bytes() {
            let mut b = Zeroizing::new(Vec::with_capacity(value.len() + 1));
            b.push(KIND_INLINE);
            b.extend_from_slice(value);
            b
        } else {
            let id = Uuid::new_v4();
            self.write_blob_file(id, value)?;
            new_file_id = Some(id);
            let mut b = Zeroizing::new(Vec::with_capacity(21));
            b.push(KIND_FILE);
            b.extend_from_slice(&id.to_bytes_le());
            b.extend_from_slice(&(value.len() as i32).to_le_bytes());
            b
        };

        let mut attributes = base_attributes(
            category.as_deref(),
            normalize_icon(draft.icon.as_deref())?,
            normalize_color(draft.color.as_deref())?,
        );
        add_type_attributes(&mut attributes, draft.type_id.as_deref(), &draft.fields)?;
        if !egress.is_empty() {
            attributes.insert(EGRESS_ATTRIBUTE.to_string(), egress.join("\n"));
        }
        if !commands.is_empty() {
            attributes.insert(COMMAND_ATTRIBUTE.to_string(), commands.join("\n"));
        }
        if let Some(v) = visibility {
            attributes.insert(VISIBILITY_ATTRIBUTE.to_string(), v.to_string());
        }
        if let Some(kind) = crate::binary::describe(value) {
            attributes.insert(BINARY_ATTRIBUTE.to_string(), kind.to_string());
        }
        // Tags: `None` keeps the ones it has (an edit that doesn't know about tags can't drop them).
        let tags = match &draft.tags {
            Some(t) => normalize_tags(t),
            None => previous.as_ref().map(|p| stored_rules(p.attributes.get(TAGS_ATTRIBUTE).map(String::as_str))).unwrap_or_default(),
        };
        if !tags.is_empty() {
            attributes.insert(TAGS_ATTRIBUTE.to_string(), tags.join("\n"));
        }
        if let Some(names) = crate::custom_fields::names_attribute(&custom_names, creds().max_attribute_bytes()) {
            attributes.insert(CUSTOM_FIELDS_ATTRIBUTE.to_string(), names);
        }

        // Its dates: added once; the value's last change only when the value changes. Kept out of
        // `changed` below (they're not fields people edit).
        let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        let prev_attr = |attr: &str| previous.as_ref().and_then(|p| p.attributes.get(attr)).filter(|v| !v.is_empty()).cloned();
        let value_changed = match (&previous, &old_value) {
            (None, _) => true,
            (Some(_), Some(old)) => value_changes(Some(Some(&old[..])), value, draft.type_id.is_some()).iter().any(|f| f != "history"),
            (Some(_), None) => true,
        };
        match &previous {
            None => drop(attributes.insert(CREATED_ATTRIBUTE.to_string(), now.clone())),
            Some(_) => {
                if let Some(c) = prev_attr(CREATED_ATTRIBUTE) {
                    attributes.insert(CREATED_ATTRIBUTE.to_string(), c);
                }
            }
        }
        if value_changed {
            attributes.insert(SECRET_CHANGED_ATTRIBUTE.to_string(), now);
        } else if let Some(c) = prev_attr(SECRET_CHANGED_ATTRIBUTE) {
            attributes.insert(SECRET_CHANGED_ATTRIBUTE.to_string(), c);
        }

        // What this changes, by field name, for the audit log: worked out now, while a replaced
        // value's encrypted file still exists. Compared in memory; nothing about a value is kept.
        let changed = {
            changed_fields(previous.as_ref().map(|p| (p, old_value.as_deref().map(|v| &v[..]))), value, username.as_deref(), notes.as_deref(), &attributes)
        };

        let write = (|| -> Result<()> {
            // Credential Manager names are case-insensitive, so a case-only rename has to remove the
            // old entry first or the write lands on it and keeps the old spelling.
            if let (true, Some(original)) = (renaming, original_name) {
                if eq_ic(original, &name) {
                    creds().delete(&self.target(original))?;
                }
            }
            creds().write(&self.target(&name), &blob, username.as_deref(), notes.as_deref(), &attributes)
        })();

        if let Err(e) = write {
            if let Some(orphan) = new_file_id {
                let _ = fs::remove_file(self.blob_path(orphan));
            }
            if let Some(prev) = &previous {
                if matches!(creds().read(&prev.target), Ok(None)) {
                    let _ = creds().write(
                        &prev.target,
                        &prev.blob,
                        prev.user_name.as_deref(),
                        prev.comment.as_deref(),
                        &prev.attributes,
                    );
                }
            }
            return Err(e);
        }
        record_save(&self.data_dir, &name, original_name, previous.is_none(), changed);

        if let (true, Some(original)) = (renaming, original_name) {
            if !eq_ic(original, &name) {
                creds().delete(&self.target(original))?;
            }
            let _ = crate::last_used::rename(&self.data_dir, original, &name);
        }

        if let Some(prev) = &previous {
            if prev.blob.first() == Some(&KIND_FILE) && prev.blob.len() == 21 {
                let (old_id, _) = read_file_reference(&prev.blob);
                if Some(old_id) != new_file_id {
                    let _ = fs::remove_file(self.blob_path(old_id));
                }
            }
        }

        if update_map {
            if let (Some(from), Some(original)) = (&moved_from, original_name) {
                if signed_map.contains_key(from) {
                    policy::rename_secret_policy_in(&self.data_dir, original, &name)?;
                }
            }
            if !keep_tampered {
                policy::set_secret_policy_in(&self.data_dir, &name, Some((&egress, &commands, visibility)))?;
            }
        }

        self.find(&name)?.ok_or_else(|| Error::msg(format!("'{name}' wasn't saved.")))
    }

    /// Changes category, icon and/or colour without reading the value. `None` keeps the current
    /// setting; `Some("")` clears it.
    pub fn update_details(
        &self,
        name: &str,
        category: Option<&str>,
        icon: Option<&str>,
        color: Option<&str>,
    ) -> Result<SecretInfo> {
        let details = creds().read_details(&self.target(name))?.ok_or_else(|| Error::NotFound(name.to_string()))?;
        let info = self
            .to_info(&details, &self.signed())
            .ok_or_else(|| Error::msg(format!("'{name}' is not a Keylo secret or is corrupt.")))?;

        let category = match category {
            None => info.category.clone(),
            Some(c) => normalize_optional(Some(c), MAX_CATEGORY_LENGTH, "Category", false)?,
        };
        let icon = match icon {
            None => info.icon.clone(),
            Some(i) => normalize_icon(Some(i))?,
        };
        let color = match color {
            None => info.color.clone(),
            Some(c) => normalize_color(Some(c))?,
        };
        let mut attributes = base_attributes(category.as_deref(), icon, color);
        add_type_attributes(&mut attributes, info.type_id.as_deref(), &info.fields)?;
        // The policy attributes carry over exactly as stored (a restyle mustn't change or sign them),
        // and so does the binary mark (the value isn't touched).
        // Tags aren't changed by a restyle either.
        for attr in [EGRESS_ATTRIBUTE, COMMAND_ATTRIBUTE, VISIBILITY_ATTRIBUTE, BINARY_ATTRIBUTE, CREATED_ATTRIBUTE, SECRET_CHANGED_ATTRIBUTE, TAGS_ATTRIBUTE, CUSTOM_FIELDS_ATTRIBUTE] {
            if let Some(v) = details.attribute(attr).filter(|v| !v.is_empty()) {
                attributes.insert(attr.to_string(), v.to_string());
            }
        }
        // Changes details only: the value isn't read or rewritten.
        if !creds().update_details(&details.target, details.user_name.as_deref(), details.comment.as_deref(), &attributes)? {
            return Err(Error::NotFound(name.to_string()));
        }
        let fields = attribute_changes(&details.attributes, &attributes);
        if !fields.is_empty() {
            changes::record(&self.data_dir, Change::new("update").secret(&info.name).fields(&fields));
        }
        self.find(name)?.ok_or_else(|| Error::NotFound(name.to_string()))
    }

    /// Replaces a secret's tags, without reading or rewriting its value (nothing else about it
    /// changes). The tags are checked strictly ([`crate::tags::check`]): one that's too long, or too
    /// many together, is an error that says why, not cut short. An empty list clears them.
    pub fn set_tags<S: AsRef<str>>(&self, name: &str, tags: &[S]) -> Result<SecretInfo> {
        let tags = crate::tags::check(tags)?;
        let details = creds().read_details(&self.target(name))?.ok_or_else(|| Error::NotFound(name.to_string()))?;
        let info = self
            .to_info(&details, &self.signed())
            .ok_or_else(|| Error::msg(format!("'{name}' is not a Keylo secret or is corrupt.")))?;
        let mut attributes = details.attributes.clone();
        attributes.retain(|k, _| !k.eq_ignore_ascii_case(TAGS_ATTRIBUTE));
        if !tags.is_empty() {
            attributes.insert(TAGS_ATTRIBUTE.to_string(), tags.join("\n"));
        }
        if attributes != details.attributes {
            if !creds().update_details(&details.target, details.user_name.as_deref(), details.comment.as_deref(), &attributes)? {
                return Err(Error::NotFound(name.to_string()));
            }
            changes::record(&self.data_dir, Change::new("update").secret(&info.name).fields(&["tags".to_string()]));
        }
        self.find(&info.name)?.ok_or_else(|| Error::NotFound(name.to_string()))
    }

    /// Moves every secret directly in category `from` to `to` (None: uncategorized, i.e. top level).
    /// Returns how many moved. Since identity is the path, each secret is re-keyed to its new path.
    pub fn recategorize_all(&self, from: &str, to: Option<&str>) -> Result<usize> {
        let mut moved = 0;
        for s in self
            .list()?
            .into_iter()
            .filter(|s| s.category.as_deref().is_some_and(|c| eq_ic(c, from)))
        {
            let leaf = crate::category::leaf(&s.name);
            let new_name = match to.map(str::trim).filter(|t| !t.is_empty()) {
                Some(t) => format!("{t}{}{leaf}", crate::category::SEPARATOR),
                None => leaf.to_string(),
            };
            if eq_ic(&new_name, &s.name) || self.exists(&new_name)? {
                continue;
            }
            self.rekey(&s.name, &new_name, false)?;
            moved += 1;
        }
        Ok(moved)
    }

    /// Moves a whole subtree: every secret at or under `from` is re-keyed, keeping its path below
    /// `from` (`"Product Development"` → `"Products"` also moves `"Product Development/AWS/key"` →
    /// `"Products/AWS/key"`). `to` of None uncategorizes the subtree (drops the `from` prefix, so
    /// `"AWS/key"` becomes top-level `"key"`). A move onto a name that already exists is skipped.
    pub fn recategorize_subtree(&self, from: &str, to: Option<&str>) -> Result<usize> {
        let mut moved = 0;
        for s in self
            .list()?
            .into_iter()
            .filter(|s| crate::category::is_under(&s.name, from))
        {
            let new_name = match to {
                Some(to) => crate::category::rename_path(&s.name, from, to).unwrap_or_else(|| s.name.clone()),
                None => crate::category::segments(&s.name)
                    .into_iter()
                    .skip(crate::category::depth(from))
                    .collect::<Vec<_>>()
                    .join(&crate::category::SEPARATOR.to_string()),
            };
            if new_name.is_empty() || eq_ic(&new_name, &s.name) || self.exists(&new_name)? {
                continue;
            }
            self.rekey(&s.name, &new_name, false)?;
            moved += 1;
        }
        Ok(moved)
    }

    /// Re-keys a secret from path `old` to path `new`. A secret's identity is its path, so this writes
    /// a new store item and removes the old one; the encrypted blob and any file reference carry over
    /// verbatim (no value is decrypted), and the stored category attribute is set to the new parent.
    /// Errors if `new` already names a different secret, unless `overwrite` (then that secret is
    /// replaced). Never leaves two live copies: if the old item can't be removed, the new one is
    /// undone (and a replaced secret put back).
    pub(crate) fn rekey(&self, old: &str, new: &str, overwrite: bool) -> Result<()> {
        if old == new {
            return Ok(());
        }
        let case_only = eq_ic(old, new);
        let replaced = if case_only { None } else { creds().read(&self.target(new))? };
        if replaced.is_some() && !overwrite {
            return Err(Error::Exists(new.to_string()));
        }
        let raw = creds().read(&self.target(old))?.ok_or_else(|| Error::NotFound(old.to_string()))?;
        let signed = self.signed();
        let (map, _) = &signed.map;
        let move_policy = signed.protected
            && !case_only
            && (map.contains_key(&old.to_lowercase()) || (replaced.is_some() && map.contains_key(&new.to_lowercase())));
        if move_policy {
            policy::ensure_approved(&format!("the rules for '{old}' (moving it)"))?;
        }
        let mut attributes = raw.attributes.clone();
        match crate::category::parent(new) {
            Some(c) => drop(attributes.insert(CATEGORY_ATTRIBUTE.to_string(), c.to_string())),
            None => drop(attributes.remove(CATEGORY_ATTRIBUTE)),
        }
        let put_back = |c: &RawCredential| creds().write(&c.target, &c.blob, c.user_name.as_deref(), c.comment.as_deref(), &c.attributes);
        // On a case-insensitive store a case-only change must remove the old item first, or the write
        // lands on it and keeps the old spelling. If the write then fails, the old item goes back.
        if case_only {
            creds().delete(&self.target(old))?;
            if let Err(e) = creds().write(&self.target(new), &raw.blob, raw.user_name.as_deref(), raw.comment.as_deref(), &attributes) {
                return Err(match put_back(&raw) {
                    Ok(()) => e,
                    Err(e2) => Error::msg(format!("Renaming '{old}' failed ({e}) and it couldn't be put back ({e2}).")),
                });
            }
            return Ok(());
        }
        creds().write(&self.target(new), &raw.blob, raw.user_name.as_deref(), raw.comment.as_deref(), &attributes)?;
        if let Err(e) = creds().delete(&self.target(old)) {
            // Undo, so there's one live copy: the original under its old name.
            let undo = match &replaced {
                Some(r) => put_back(r),
                None => creds().delete(&self.target(new)).map(|_| ()),
            };
            return Err(match undo {
                Ok(()) => Error::msg(format!("Couldn't remove '{old}' after copying it to '{new}' ({e}); the move was undone.")),
                Err(e2) => Error::msg(format!("Couldn't remove '{old}' after copying it to '{new}' ({e}), nor undo the copy ({e2}): both exist now. Delete one.")),
            });
        }
        // A replaced secret's encrypted file is no longer referenced.
        if let Some(r) = &replaced {
            if r.blob.first() == Some(&KIND_FILE) && r.blob.len() == 21 {
                let (id, _) = read_file_reference(&r.blob);
                let keep = raw.blob.first() == Some(&KIND_FILE) && raw.blob.len() == 21 && read_file_reference(&raw.blob).0 == id;
                if !keep {
                    let _ = fs::remove_file(self.blob_path(id));
                }
            }
        }
        if move_policy {
            policy::rename_secret_policy_in(&self.data_dir, old, new)?;
        }
        let _ = crate::last_used::rename(&self.data_dir, old, new);
        Ok(())
    }

    /// One-time upgrade from name-only identity to path identity: a secret stored under a bare leaf
    /// name with a `KeyloCategory` attribute is re-keyed to `category/leaf`. Idempotent — a name that
    /// already contains a separator is left alone. Returns the `(old, new)` renames so the caller can
    /// update anything that referenced the old name (access-key grants, pins). A target that already
    /// exists is left untouched.
    pub fn migrate_to_paths(&self) -> Result<Vec<(String, String)>> {
        let mut renames = Vec::new();
        for d in creds().enumerate_details(&self.prefix)? {
            if !starts_with_ic(&d.target, &self.prefix) {
                continue;
            }
            let name = d.target[self.prefix.len()..].to_string();
            if name.contains(crate::category::SEPARATOR) {
                continue;
            }
            let Some(cat) = d.attribute(CATEGORY_ATTRIBUTE).map(str::trim).filter(|c| !c.is_empty()) else {
                continue;
            };
            let Ok(new_name) = crate::category::normalize(&format!("{cat}{}{name}", crate::category::SEPARATOR)) else {
                continue;
            };
            if eq_ic(&new_name, &name) {
                continue;
            }
            // Its path is taken (the same login imported twice, say): keep both, this one as
            // "name (2)". Left as it was, it would never move, and sync would send a record whose
            // name and folder disagree on every sync.
            let mut new_name = new_name;
            if self.exists(&new_name)? {
                let Some(free) = (2..100).map(|n| format!("{new_name} ({n})")).find(|c| utf16_len(c) <= MAX_NAME_LENGTH && !self.exists(c).unwrap_or(true)) else {
                    continue;
                };
                new_name = free;
            }
            self.rekey(&name, &new_name, false)?;
            renames.push((name, new_name));
        }
        Ok(renames)
    }

    pub fn delete(&self, name: &str) -> Result<bool> {
        let Some(details) = creds().read_details(&self.target(name))? else { return Ok(false) };
        creds().delete(&details.target)?;
        let path = details.target.get(self.prefix.len()..).unwrap_or(name).to_string();
        changes::record(&self.data_dir, Change::new("delete").secret(&path));
        let _ = crate::last_used::forget(&self.data_dir, &path);
        if details.summary.first() == Some(&KIND_FILE) && details.summary.len() == 21 {
            let _ = fs::remove_file(self.blob_path(read_file_reference(&details.summary).0));
        }
        // Best effort: a stale entry is harmless until the name is reused (it then reads as tampered).
        if policy::enabled_in(&self.data_dir) {
            let _ = policy::set_secret_policy_in(&self.data_dir, name.trim(), None);
        }
        // Best effort too: its account kind and reset link (crate::account_kind).
        if let Err(e) = crate::account_kind::AccountSettings::load(&self.data_dir).remove_secret(&path) {
            crate::diag::warn("store", format!("couldn't drop the account kind of '{path}': {e}"));
        }
        Ok(true)
    }

    fn target(&self, name: &str) -> String {
        format!("{}{}", self.prefix, name.trim())
    }

    fn to_info(&self, raw: &CredentialDetails, signed: &Signed) -> Option<SecretInfo> {
        if !starts_with_ic(&raw.target, &self.prefix) {
            return None;
        }
        let (size, storage) = match raw.summary.first() {
            Some(&KIND_INLINE) if raw.summary.len() == 5 => {
                (u32::from_le_bytes(raw.summary[1..5].try_into().unwrap()) as usize, StorageKind::CredentialManager)
            }
            Some(&KIND_FILE) if raw.summary.len() == 21 => (read_file_reference(&raw.summary).1, StorageKind::EncryptedFile),
            _ => return None,
        };
        let non_empty = |name: &str| raw.attribute(name).filter(|v| !v.is_empty()).map(str::to_string);
        let fields = raw
            .attributes
            .iter()
            .filter(|(k, v)| k.starts_with(FIELD_ATTRIBUTE_PREFIX) && !v.is_empty())
            .map(|(k, v)| (k[FIELD_ATTRIBUTE_PREFIX.len()..].to_string(), v.clone()))
            .collect();
        // Identity is the full path: the category is the parent of the name. The stored attribute is
        // only a fallback for a secret that predates path identity (a bare name not yet migrated).
        let name = raw.target[self.prefix.len()..].to_string();
        let category = crate::category::parent(&name).map(str::to_string).or_else(|| non_empty(CATEGORY_ATTRIBUTE));
        let mut egress = stored_rules(raw.attribute(EGRESS_ATTRIBUTE));
        let mut commands = stored_rules(raw.attribute(COMMAND_ATTRIBUTE));
        let visibility = crate::visibility::normalize(raw.attribute(VISIBILITY_ATTRIBUTE));
        // Rules changed outside Keylo fail closed: nothing matches DENY_ALL, so every egress and
        // command check denies, the secret counts as app-only, and the flag lets the UI explain.
        let policy_tampered = !signed.ok(&name, &egress, &commands, visibility);
        if policy_tampered {
            egress = vec![crate::categories::DENY_ALL.to_string()];
            commands = vec![crate::categories::DENY_ALL.to_string()];
        }
        Some(SecretInfo {
            name,
            category,
            username: raw.user_name.clone().filter(|u| !u.is_empty()),
            notes: raw.comment.clone().filter(|c| !c.is_empty()),
            updated_at: raw.last_written,
            created_at: date(raw.attribute(CREATED_ATTRIBUTE)),
            secret_changed_at: date(raw.attribute(SECRET_CHANGED_ATTRIBUTE)),
            last_used_at: None,
            size,
            storage,
            icon: non_empty(ICON_ATTRIBUTE),
            color: non_empty(COLOR_ATTRIBUTE),
            type_id: non_empty(TYPE_ATTRIBUTE),
            fields,
            egress,
            commands,
            policy_tampered,
            binary: non_empty(BINARY_ATTRIBUTE),
            visibility: visibility.map(str::to_string),
            tags: stored_rules(raw.attribute(TAGS_ATTRIBUTE)),
            custom_fields: crate::custom_fields::parse_names(raw.attribute(CUSTOM_FIELDS_ATTRIBUTE)),
        })
    }

    /// Writes a pre-path-identity record: a bare leaf name carrying only a `KeyloCategory` attribute,
    /// as older versions stored it. Only for exercising [`Self::migrate_to_paths`].
    #[cfg(test)]
    pub fn save_legacy_for_test(&self, name: &str, category: &str) {
        let blob = vec![KIND_INLINE, b'v'];
        let mut attributes = BTreeMap::new();
        attributes.insert(CATEGORY_ATTRIBUTE.to_string(), category.to_string());
        creds().write(&self.target(name), &blob, None, None, &attributes).unwrap();
    }

    fn blob_path(&self, id: Uuid) -> PathBuf {
        self.blob_dir.join(format!("{}.bin", id.simple()))
    }

    fn write_blob_file(&self, id: Uuid, value: &[u8]) -> Result<()> {
        fs::create_dir_all(&self.blob_dir)?;
        let path = self.blob_path(id);
        let temp = self.blob_dir.join(format!("{}.bin.tmp", id.simple()));
        fs::write(&temp, platform::current().data_protector().protect(value, &entropy(id))?)?;
        fs::rename(&temp, &path)?;
        Ok(())
    }

    /// Records whether a secret's value is binary (`kind`) or text (None), for a secret saved before
    /// the mark existed: found out when its value was read. Only the mark changes.
    pub fn mark_binary(&self, name: &str, kind: Option<&str>) -> Result<()> {
        let raw = creds().read(&self.target(name))?.ok_or_else(|| Error::NotFound(name.to_string()))?;
        let mut attributes = raw.attributes.clone();
        match kind {
            Some(k) => drop(attributes.insert(BINARY_ATTRIBUTE.to_string(), k.to_string())),
            None => drop(attributes.remove(BINARY_ATTRIBUTE)),
        }
        if attributes == raw.attributes {
            return Ok(());
        }
        creds().write(&raw.target, &raw.blob, raw.user_name.as_deref(), raw.comment.as_deref(), &attributes)
    }

    /// Stores a secret's egress and command rules as given **without signing them** (the signed
    /// `secret-policy.json` is left alone). For a policy change that arrived by sync: once protection
    /// is on, the secret reads as tampered (fails closed) until the user reviews it and
    /// [`Self::accept_policy`]. Everything else about the item is kept.
    pub fn write_unsigned_policy(&self, name: &str, egress: &[String], commands: &[String], visibility: Option<&str>) -> Result<()> {
        let raw = creds().read(&self.target(name))?.ok_or_else(|| Error::NotFound(name.to_string()))?;
        let mut attributes = raw.attributes.clone();
        let clean = |rules: &[String]| rules.iter().map(|r| r.trim()).filter(|r| !r.is_empty()).collect::<Vec<_>>().join("\n");
        let visibility = crate::visibility::normalize(visibility).unwrap_or_default().to_string();
        for (attr, rules) in [(EGRESS_ATTRIBUTE, clean(egress)), (COMMAND_ATTRIBUTE, clean(commands)), (VISIBILITY_ATTRIBUTE, visibility)] {
            if rules.is_empty() {
                attributes.remove(attr);
            } else {
                attributes.insert(attr.to_string(), rules);
            }
        }
        creds().write(&raw.target, &raw.blob, raw.user_name.as_deref(), raw.comment.as_deref(), &attributes)?;
        let fields = attribute_changes(&raw.attributes, &attributes);
        if !fields.is_empty() {
            let path = raw.target.get(self.prefix.len()..).unwrap_or(name).to_string();
            changes::record(&self.data_dir, Change::new("policy-update").secret(&path).fields(&fields));
        }
        Ok(())
    }
}

/// What a stored blob is, without its value: an inline value's kind tag and length (5 bytes), or a
/// file reference as it is (21 bytes: tag, file id, length; no secret in it). Empty for anything else.
pub fn summarize(blob: &[u8]) -> Vec<u8> {
    match blob.first() {
        Some(&KIND_INLINE) => {
            let mut s = vec![KIND_INLINE];
            s.extend_from_slice(&((blob.len() - 1) as u32).to_le_bytes());
            s
        }
        Some(&KIND_FILE) if blob.len() == 21 => blob.to_vec(),
        _ => Vec::new(),
    }
}

fn starts_with_ic(s: &str, prefix: &str) -> bool {
    s.len() >= prefix.len() && s.is_char_boundary(prefix.len()) && eq_ic(&s[..prefix.len()], prefix)
}

fn read_file_reference(blob: &[u8]) -> (Uuid, usize) {
    let mut id = [0u8; 16];
    id.copy_from_slice(&blob[1..17]);
    let len = i32::from_le_bytes(blob[17..21].try_into().unwrap());
    (Uuid::from_bytes_le(id), len.max(0) as usize)
}

fn entropy(id: Uuid) -> Vec<u8> {
    format!("keylo:blob:{}", id.simple()).into_bytes()
}

/// A stored date attribute (RFC 3339), if it's there and reads.
fn date(attribute: Option<&str>) -> Option<chrono::DateTime<chrono::Utc>> {
    chrono::DateTime::parse_from_rfc3339(attribute?.trim()).ok().map(|d| d.with_timezone(&chrono::Utc))
}

/// Length in UTF-16 code units, as the OS stores count it.
fn utf16_len(s: &str) -> usize {
    s.encode_utf16().count()
}

pub fn is_valid_name(name: &str) -> bool {
    normalize_name(name).is_ok()
}

/// Composes a secret's full identity path from a category and a name, then validates it. The name is
/// a leaf (`api-key`) or already a full path (`AWS/api-key`); when it already contains a separator it
/// is taken as the full path and the category hint is ignored — so re-saving an existing secret can't
/// double its prefix. Trims each segment and rejects empty ones, over-long names and control/`*`.
pub fn compose_path(category: Option<&str>, name: &str) -> Result<String> {
    let leaf = name.trim();
    let composed = match category.map(str::trim).filter(|c| !c.is_empty()) {
        Some(c) if !leaf.contains(crate::category::SEPARATOR) => {
            format!("{c}{}{leaf}", crate::category::SEPARATOR)
        }
        _ => leaf.to_string(),
    };
    let name = normalize_name(&composed)?; // non-empty, length, no control chars, no '*'
    crate::category::normalize(&name) // trim each segment, reject empty parts (leading/trailing/double '/')
}

pub fn normalize_name(name: &str) -> Result<String> {
    let name = name.trim();
    if name.is_empty() {
        bail!("Name is required.");
    }
    if utf16_len(name) > MAX_NAME_LENGTH {
        bail!("Name is longer than {MAX_NAME_LENGTH} characters.");
    }
    if name.chars().any(char::is_control) {
        bail!("Name cannot contain control characters.");
    }
    // '*' is the wildcard in Credential Manager filters, so a name containing it would match others.
    if name.contains('*') {
        bail!("Name cannot contain '*'.");
    }
    Ok(name.to_string())
}

fn normalize_optional(value: Option<&str>, max: usize, field: &str, allow_newlines: bool) -> Result<Option<String>> {
    let Some(v) = value.map(str::trim).filter(|v| !v.is_empty()) else { return Ok(None) };
    if utf16_len(v) > max {
        bail!("{field} is longer than {max} characters.");
    }
    if v.chars().any(|c| c.is_control() && !(allow_newlines && matches!(c, '\n' | '\r' | '\t'))) {
        bail!("{field} cannot contain control characters.");
    }
    Ok(Some(v.to_string()))
}

/// Icon names are identifiers like "Cloud24"; anything else is rejected.
pub fn normalize_icon(icon: Option<&str>) -> Result<Option<String>> {
    let Some(i) = icon.map(str::trim).filter(|v| !v.is_empty()) else { return Ok(None) };
    if i.len() > 64 || !i.chars().all(|c| c.is_ascii_alphanumeric()) {
        bail!("'{i}' isn't a valid icon name.");
    }
    Ok(Some(i.to_string()))
}

/// Colours are "#RRGGBB" (stored upper-case).
pub fn normalize_color(color: Option<&str>) -> Result<Option<String>> {
    let Some(c) = color.map(str::trim).filter(|v| !v.is_empty()) else { return Ok(None) };
    if c.len() != 7 || !c.starts_with('#') || !c[1..].chars().all(|ch| ch.is_ascii_hexdigit()) {
        bail!("'{c}' isn't a colour like #6366F1.");
    }
    Ok(Some(c.to_uppercase()))
}

fn base_attributes(category: Option<&str>, icon: Option<String>, color: Option<String>) -> BTreeMap<String, String> {
    let mut a = BTreeMap::new();
    if let Some(c) = category {
        a.insert(CATEGORY_ATTRIBUTE.to_string(), c.to_string());
    }
    if let Some(i) = icon {
        a.insert(ICON_ATTRIBUTE.to_string(), i);
    }
    if let Some(c) = color {
        a.insert(COLOR_ATTRIBUTE.to_string(), c);
    }
    a
}

// ---------------------------------------------------------------------------- audit

/// Records a save in the audit log: an addition, an edit (by field name), a policy-only edit, or a
/// rename with nothing else changed (a move).
fn record_save(dir: &Path, name: &str, original: Option<&str>, added: bool, mut fields: Vec<String>) {
    let renamed_from = original.map(str::trim).filter(|o| *o != name);
    let change = if added {
        Change::new("add").secret(name).fields(&fields)
    } else if fields.is_empty() {
        match renamed_from {
            Some(old) => Change::new("move").secrets(&[old.to_string(), name.to_string()]).moved(old, name),
            None => return,
        }
    } else {
        let op = if fields.iter().all(|f| f == "egress" || f == "commands" || f == "visibility") { "policy-update" } else { "update" };
        let mut c = Change::new(op).secret(name);
        if let Some(old) = renamed_from {
            fields.push("path".into());
            c = c.moved(old, name);
        }
        c.fields(&fields)
    };
    changes::record(dir, change);
}

/// The field an item attribute holds, by the name people know it by (None: not a field of its own;
/// the category is the path, the binary mark follows the value).
fn attribute_field(attribute: &str) -> Option<String> {
    if let Some(id) = attribute.strip_prefix(FIELD_ATTRIBUTE_PREFIX) {
        return Some(id.to_string());
    }
    Some(
        match attribute {
            ICON_ATTRIBUTE => "icon",
            COLOR_ATTRIBUTE => "color",
            TYPE_ATTRIBUTE => "type",
            EGRESS_ATTRIBUTE => "egress",
            COMMAND_ATTRIBUTE => "commands",
            VISIBILITY_ATTRIBUTE => "visibility",
            TAGS_ATTRIBUTE => "tags",
            CUSTOM_FIELDS_ATTRIBUTE => "custom fields",
            _ => return None,
        }
        .to_string(),
    )
}

/// The fields whose attributes differ between `before` and `after`.
fn attribute_changes(before: &BTreeMap<String, String>, after: &BTreeMap<String, String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for k in before.keys().chain(after.keys()) {
        if before.get(k) != after.get(k) {
            if let Some(f) = attribute_field(k) {
                if !out.contains(&f) {
                    out.push(f);
                }
            }
        }
    }
    out
}

/// A typed secret's value: its secret fields, `{ "password": "…" }`. Values are wiped on drop.
struct ValueFields(BTreeMap<String, String>);

impl ValueFields {
    fn parse(value: &[u8]) -> Option<ValueFields> {
        serde_json::from_slice::<BTreeMap<String, String>>(value).ok().map(ValueFields)
    }
}

impl Drop for ValueFields {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        for v in self.0.values_mut() {
            v.zeroize();
        }
    }
}

/// The names of the value's fields that differ: a typed secret's secret fields by id, else "value".
/// `old` is None for a new item, or when the old value couldn't be read (then it counts as changed).
fn value_changes(old: Option<Option<&[u8]>>, new: &[u8], typed: bool) -> Vec<String> {
    let parsed_new = typed.then(|| ValueFields::parse(new)).flatten();
    match old {
        None => match parsed_new {
            Some(n) => n.0.iter().filter(|(_, v)| !v.is_empty()).map(|(k, _)| if k == crate::custom_fields::KEY { "custom fields".to_string() } else { k.clone() }).collect(),
            None if new.is_empty() => vec![],
            None => vec!["value".into()],
        },
        Some(None) => vec!["value".into()],
        Some(Some(old)) => {
            if old == new {
                return vec![];
            }
            match (typed.then(|| ValueFields::parse(old)).flatten(), parsed_new) {
                (Some(o), Some(n)) => {
                    let mut out: Vec<String> = Vec::new();
                    for k in o.0.keys().chain(n.0.keys()) {
                        // Earlier values (crate::history) are named for what they are.
                        let shown = match k.as_str() {
                            crate::history::KEY => "history".to_string(),
                            crate::custom_fields::KEY => "custom fields".to_string(),
                            _ => k.clone(),
                        };
                        if o.0.get(k) != n.0.get(k) && !out.contains(&shown) {
                            out.push(shown);
                        }
                    }
                    out
                }
                _ => vec!["value".into()],
            }
        }
    }
}

/// What a save changes, by field name: everything a new item has, or what differs from the stored
/// item (`before`: it and its value, if that could be read).
fn changed_fields(
    before: Option<(&RawCredential, Option<&[u8]>)>,
    value: &[u8],
    username: Option<&str>,
    notes: Option<&str>,
    attributes: &BTreeMap<String, String>,
) -> Vec<String> {
    let typed = attributes.contains_key(TYPE_ATTRIBUTE);
    let empty = BTreeMap::new();
    let (old_attributes, old_user, old_notes) = match before {
        Some((raw, _)) => (&raw.attributes, raw.user_name.as_deref().filter(|u| !u.is_empty()), raw.comment.as_deref().filter(|c| !c.is_empty())),
        None => (&empty, None, None),
    };
    let mut out = value_changes(before.map(|(_, v)| v), value, typed);
    if old_user != username.filter(|u| !u.is_empty()) {
        out.push("username".into());
    }
    if old_notes != notes.filter(|n| !n.is_empty()) {
        out.push("notes".into());
    }
    for f in attribute_changes(old_attributes, attributes) {
        if !out.contains(&f) {
            out.push(f);
        }
    }
    out
}

/// Type id and non-secret fields as attributes.
fn add_type_attributes(
    attributes: &mut BTreeMap<String, String>,
    type_id: Option<&str>,
    fields: &BTreeMap<String, String>,
) -> Result<()> {
    let Some(t) = type_id.filter(|t| !t.trim().is_empty()) else { return Ok(()) };
    if t.len() > 64 || !t.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        bail!("'{t}' isn't a valid type id.");
    }
    attributes.insert(TYPE_ATTRIBUTE.to_string(), t.to_string());

    let max = creds().max_attribute_bytes();
    for (id, value) in fields.iter().filter(|(_, v)| !v.is_empty()) {
        if value.len() > max {
            bail!("'{id}' is longer than {max} bytes. Shorten it, or use a secret field for long text.");
        }
        // A line break is fine: a website field lists one address per line (types::addresses).
        if value.chars().any(|c| c.is_control() && c != '\n') {
            bail!("'{id}' cannot contain control characters.");
        }
        attributes.insert(format!("{FIELD_ATTRIBUTE_PREFIX}{id}"), value.clone());
    }
    let limit = creds().max_attributes();
    if attributes.len() > limit {
        bail!("Too many fields (the system store allows {limit} attributes).");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::categories::DENY_ALL;
    use crate::testing;

    fn draft(name: &str, value: &str, egress: Option<&[&str]>) -> SecretDraft {
        SecretDraft {
            name: name.into(),
            value: Zeroizing::new(value.as_bytes().to_vec()),
            egress: egress.map(|e| e.iter().map(|s| s.to_string()).collect()),
            ..Default::default()
        }
    }

    /// A store in its own folder with policy protection on (Basic: the memory platform has no
    /// presence key, so signing needs no approval).
    fn protected_store() -> (SecretStore, PathBuf) {
        let dir = testing::setup();
        let store = SecretStore::new(Some(&dir), Some(&testing::prefix()));
        store.sign_all_policies().unwrap();
        assert!(policy::enabled_in(&dir));
        (store, dir)
    }

    /// Rewrites one attribute of the stored item directly, as a program running as the user could.
    fn edit_outside(store: &SecretStore, name: &str, attr: &str, value: Option<&str>) {
        let raw = creds().read(&store.target(name)).unwrap().unwrap();
        let mut attrs = raw.attributes.clone();
        match value {
            Some(v) => drop(attrs.insert(attr.to_string(), v.to_string())),
            None => drop(attrs.remove(attr)),
        }
        creds().write(&raw.target, &raw.blob, raw.user_name.as_deref(), raw.comment.as_deref(), &attrs).unwrap();
    }

    #[test]
    fn tags_are_kept_tidy_and_survive_an_edit_that_leaves_them_alone() {
        let dir = testing::setup();
        let store = SecretStore::new(Some(&dir), Some(&testing::prefix()));
        let mut d = draft("t", "v", None);
        d.tags = Some(vec![" 1password ".into(), "Work\nStuff".into(), "1PASSWORD".into(), "".into()]);
        store.save(&d, None).unwrap();
        assert_eq!(store.find("t").unwrap().unwrap().tags, ["1password", "Work Stuff"]);
        // An edit without tags (None) keeps them; Some(empty) clears them.
        store.save(&draft("t", "v2", None), Some("t")).unwrap();
        assert_eq!(store.find("t").unwrap().unwrap().tags, ["1password", "Work Stuff"]);
        let mut clear = draft("t", "v2", None);
        clear.tags = Some(Vec::new());
        store.save(&clear, Some("t")).unwrap();
        assert!(store.find("t").unwrap().unwrap().tags.is_empty());

        let many: Vec<String> = (0..40).map(|i| format!("tag-{i}-{}", "x".repeat(50))).collect();
        let kept = normalize_tags(&many);
        assert!(kept.len() <= MAX_TAGS && kept.join("\n").len() <= MAX_TAGS_BYTES && kept.iter().all(|t| t.chars().count() <= MAX_TAG_LENGTH));
    }

    #[test]
    fn signed_policy_reads_back_untampered() {
        let (store, dir) = protected_store();
        let saved = store.save(&draft("api", "v1", Some(&["api.example.com"])), None).unwrap();
        assert_eq!(saved.egress, vec!["api.example.com".to_string()]);
        assert!(!saved.policy_tampered);
        let (map, trusted) = policy::secret_policies_in(&dir);
        assert!(trusted && map.contains_key("api"));
        let listed = store.list().unwrap();
        assert_eq!(listed[0].egress, vec!["api.example.com".to_string()]);
        assert!(!listed[0].policy_tampered);
        // A secret without a policy needs no entry.
        let plain = store.save(&draft("plain", "v", None), None).unwrap();
        assert!(!plain.policy_tampered && plain.egress.is_empty());
    }

    #[test]
    fn rewritten_egress_fails_closed() {
        let (store, _dir) = protected_store();
        store.save(&draft("api", "v1", Some(&["api.example.com"])), None).unwrap();
        edit_outside(&store, "api", EGRESS_ATTRIBUTE, Some("evil.example.net"));
        let info = store.find("api").unwrap().unwrap();
        assert!(info.policy_tampered);
        assert_eq!(info.egress, vec![DENY_ALL.to_string()]);
        assert_eq!(info.commands, vec![DENY_ALL.to_string()]);
        let got = store.get("api").unwrap();
        assert!(got.info.policy_tampered);
        assert_eq!(got.info.egress, vec![DENY_ALL.to_string()]);
        // Adding a policy to a secret that had none is caught too.
        store.save(&draft("plain", "v", None), None).unwrap();
        edit_outside(&store, "plain", COMMAND_ATTRIBUTE, Some("curl"));
        assert!(store.find("plain").unwrap().unwrap().policy_tampered);
    }

    #[test]
    fn stripped_egress_fails_closed() {
        let (store, _dir) = protected_store();
        store.save(&draft("api", "v1", Some(&["api.example.com"])), None).unwrap();
        edit_outside(&store, "api", EGRESS_ATTRIBUTE, None);
        let info = store.list().unwrap().into_iter().find(|s| s.name == "api").unwrap();
        assert!(info.policy_tampered);
        assert_eq!(info.egress, vec![DENY_ALL.to_string()]);
    }

    #[test]
    fn value_edits_keep_working() {
        let (store, dir) = protected_store();
        store.save(&draft("api", "v1", Some(&["api.example.com"])), None).unwrap();
        let before = policy::secret_policies_in(&dir).0;
        let saved = store.save(&draft("api", "v2", None), Some("api")).unwrap();
        assert!(!saved.policy_tampered);
        assert_eq!(saved.egress, vec!["api.example.com".to_string()]);
        assert_eq!(&*store.get("api").unwrap().value, b"v2");
        assert_eq!(policy::secret_policies_in(&dir).0, before);
        // A restyle keeps the policy, and it stays signed.
        let styled = store.update_details("api", None, Some("Cloud24"), None).unwrap();
        assert!(!styled.policy_tampered && styled.egress == vec!["api.example.com".to_string()]);
        // A rename moves the signed entry.
        let renamed = store.save(&draft("api2", "v3", None), Some("api")).unwrap();
        assert!(!renamed.policy_tampered && renamed.egress == vec!["api.example.com".to_string()]);
        let map = policy::secret_policies_in(&dir).0;
        assert!(map.contains_key("api2") && !map.contains_key("api"));
        // A value edit on a tampered secret works and leaves it tampered (still denied).
        edit_outside(&store, "api2", EGRESS_ATTRIBUTE, Some("evil.example.net"));
        let still = store.save(&draft("api2", "v4", None), Some("api2")).unwrap();
        assert!(still.policy_tampered && still.egress == vec![DENY_ALL.to_string()]);
        // Setting the rules again through Keylo clears it.
        let fixed = store.save(&draft("api2", "v4", Some(&["api.example.com"])), Some("api2")).unwrap();
        assert!(!fixed.policy_tampered && fixed.egress == vec!["api.example.com".to_string()]);
        // Delete drops the entry.
        assert!(store.delete("api2").unwrap());
        assert!(!policy::secret_policies_in(&dir).0.contains_key("api2"));
    }

    fn with_visibility(name: &str, visibility: Option<&str>) -> SecretDraft {
        SecretDraft { visibility: visibility.map(str::to_string), ..draft(name, "v", None) }
    }

    #[test]
    fn the_app_only_choice_is_signed_and_kept() {
        let (store, dir) = protected_store();
        let saved = store.save(&with_visibility("passport", Some("app")), None).unwrap();
        assert_eq!(saved.visibility.as_deref(), Some(crate::visibility::APP));
        assert!(!saved.policy_tampered);
        assert!(policy::secret_policies_in(&dir).0.contains_key("passport"));
        // A save that doesn't mention it keeps it.
        let again = store.save(&draft("passport", "v2", None), Some("passport")).unwrap();
        assert_eq!(again.visibility.as_deref(), Some(crate::visibility::APP));
        // "" clears it.
        let cleared = store.save(&with_visibility("passport", Some("")), Some("passport")).unwrap();
        assert_eq!(cleared.visibility, None);
        assert!(!cleared.policy_tampered);
    }

    #[test]
    fn opening_up_an_app_only_secret_outside_keylo_fails_closed() {
        let (store, _dir) = protected_store();
        store.save(&with_visibility("passport", Some("app")), None).unwrap();
        edit_outside(&store, "passport", VISIBILITY_ATTRIBUTE, Some("agents"));
        let info = store.find("passport").unwrap().unwrap();
        assert!(info.policy_tampered);
        assert_eq!(info.egress, vec![DENY_ALL.to_string()]);
        // Removing the choice altogether is a change too.
        store.save(&with_visibility("id", Some("app")), None).unwrap();
        edit_outside(&store, "id", VISIBILITY_ATTRIBUTE, None);
        assert!(store.find("id").unwrap().unwrap().policy_tampered);
    }

    #[test]
    fn resetting_a_tampered_secrets_rules_makes_it_app_only() {
        let (store, _dir) = protected_store();
        store.save(&draft("api", "v1", Some(&["api.example.com"])), None).unwrap();
        edit_outside(&store, "api", EGRESS_ATTRIBUTE, Some("evil.example.net"));
        let reset = store.save(&draft("api", "v1", Some(&[])), Some("api")).unwrap();
        assert!(!reset.policy_tampered);
        assert_eq!(reset.visibility.as_deref(), Some(crate::visibility::APP));
    }

    #[test]
    fn rules_signed_before_app_only_existed_still_verify() {
        let (store, dir) = protected_store();
        store.save(&draft("api", "v1", Some(&["api.example.com"])), None).unwrap();
        let (map, _) = policy::secret_policies_in(&dir);
        assert_eq!(map["api"], policy::secret_digest(&["api.example.com".to_string()], &[], None));
        assert!(!store.find("api").unwrap().unwrap().policy_tampered);
    }

    #[test]
    fn keeps_when_a_secret_was_added_its_value_changed_and_it_was_last_used() {
        let dir = testing::setup();
        let store = SecretStore::new(Some(&dir), Some(&testing::prefix()));
        let first = store.save(&draft("work/db", "one", None), None).unwrap();
        assert!(first.created_at.is_some(), "a new secret has its date");
        assert_eq!(first.secret_changed_at, first.created_at);
        assert_eq!(first.last_used_at, None);

        // Dated long ago, so a change shows.
        let old = "2020-01-02T03:04:05Z";
        let old_date = date(Some(old));
        edit_outside(&store, "work/db", CREATED_ATTRIBUTE, Some(old));
        edit_outside(&store, "work/db", SECRET_CHANGED_ATTRIBUTE, Some(old));

        // A restyle, or an edit that keeps the value, keeps both dates.
        store.update_details("work/db", None, Some("Cloud24"), None).unwrap();
        let mut d = draft("work/db", "one", None);
        d.notes = Some("the main one".into());
        let kept = store.save(&d, Some("work/db")).unwrap();
        assert_eq!((kept.created_at, kept.secret_changed_at), (old_date, old_date));

        // A new value dates the change; the added date stays.
        let changed = store.save(&draft("work/db", "two", None), Some("work/db")).unwrap();
        assert_eq!(changed.created_at, old_date);
        assert!(changed.secret_changed_at > old_date);

        // A read in the audit log is a use; a move takes it along; a delete drops it.
        crate::access::audit_in(&dir, "get", &["work/db".to_string()], None, "you (app)").unwrap();
        assert!(store.find("work/db").unwrap().unwrap().last_used_at.is_some());
        crate::access::audit_in(&dir, "update", &["work/db".to_string()], None, "you (app)").unwrap();
        let moved = store.save(&draft("home/db", "two", None), Some("work/db")).unwrap();
        assert!(moved.last_used_at.is_some(), "the use moves with it");
        assert_eq!(moved.created_at, old_date, "and so does the added date");
        store.delete("home/db").unwrap();
        assert!(crate::last_used::all(&dir).is_empty());
    }
}
