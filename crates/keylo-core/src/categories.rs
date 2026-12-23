//! Categories live on the secrets themselves (an item attribute). This catalog adds what a secret
//! can't hold: categories with no secrets yet, and each category's icon and colour. It's display
//! metadata, not a security setting: a plain file (categories.json).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::secrets::SecretInfo;
use crate::store::{normalize_color, normalize_icon, SecretStore, MAX_CATEGORY_LENGTH};
use crate::types::Style;
use crate::{bail, eq_ic, paths, Result};

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CategorySummary {
    pub name: String,
    pub count: usize,
    /// Effective icon/colour for display: this category's own style, or the nearest styled ancestor's
    /// (a sub-category inherits its parent's icon and colour).
    pub icon: Option<String>,
    pub color: Option<String>,
    /// This category's own explicit style (None where it only inherits), for editing in the manager.
    pub own_icon: Option<String>,
    pub own_color: Option<String>,
    /// Pinned to the top of the folder list.
    pub pinned: bool,
    /// A short note about the folder (plain metadata, visible to agents). See
    /// [`CategoryCatalog::set_description`].
    pub description: Option<String>,
    /// Egress allowlist set on this folder itself, for editing. See [`crate::egress`].
    pub own_egress: Vec<String>,
    /// What actually applies to secrets in this folder: this folder's rules plus every ancestor's
    /// (the "floor" — a folder policy can't be escaped by a secret inside it).
    pub inherited_egress: Vec<String>,
    /// Command allowlist set on this folder itself, for editing. See [`crate::command`].
    pub own_commands: Vec<String>,
    /// The effective command "floor": this folder's rules plus every ancestor's.
    pub inherited_commands: Vec<String>,
    /// This folder itself is set to Keylo app only. See [`crate::visibility`].
    pub own_app_only: bool,
    /// This folder or one above it is app-only (a floor: nothing inside can opt out).
    pub app_only: bool,
}

/// What `categories.json` stores per category: its style plus whether it's pinned. `style` is
/// flattened so the file stays `{ "Work": { "icon": ..., "color": ..., "pinned": true } }`, which
/// keeps files written before pinning existed readable (they deserialize with `pinned: false`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CategoryMeta {
    #[serde(flatten)]
    pub style: Style,
    #[serde(default, skip_serializing_if = "is_false")]
    pub pinned: bool,
    /// A short note about the folder, shown in the app and to agents. Plain metadata: like the
    /// style, it's outside what `categories.json`'s signature covers (only the allowlists are), so
    /// editing it needs no approval and can't change any rule.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Egress allowlist for every secret in this folder (and, by inheritance, its subfolders). Empty
    /// = no folder policy. See [`crate::egress`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub egress: Vec<String>,
    /// Command allowlist for every secret in this folder (and its subfolders). Empty = no folder
    /// policy. See [`crate::command`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub commands: Vec<String>,
    /// Only the Keylo app shows the secrets in this folder (and its subfolders): agents, the CLI and
    /// headless vaults never see them. Signed, like the allowlists. See [`crate::visibility`].
    #[serde(default, rename = "appOnly", skip_serializing_if = "is_false")]
    pub app_only: bool,
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// A command the run path refused: the secret it was for, the allowlist it violated (already
/// rendered by [`crate::command::describe`]), the program that was attempted, and whether any of the
/// allowed rules came from a folder floor. Each surface phrases its own error from these.
pub struct CommandDenial {
    pub secret: String,
    pub allowed: String,
    pub attempted: String,
    pub from_folder: bool,
}

pub struct CategoryCatalog {
    path: PathBuf,
    entries: BTreeMap<String, CategoryMeta>,
    /// The folder allowlists were changed outside Keylo and no good copy is left: every folder floor
    /// then denies everything (see [`crate::policy`]).
    untrusted: bool,
}

/// The longest folder description, in characters.
pub const MAX_DESCRIPTION_LENGTH: usize = 280;

/// A rule no destination or command matches: an untrusted folder floor is "nothing".
pub const DENY_ALL: &str = "policy-untrusted.invalid";

impl Default for CategoryCatalog {
    fn default() -> Self {
        Self::in_dir(&paths::data_dir())
    }
}

impl CategoryCatalog {
    pub fn in_dir(dir: &Path) -> Self {
        let path = dir.join("categories.json");
        // Verified: allowlists changed outside Keylo give way to the last good ones. A damaged file
        // only loses icons and empty categories; secrets keep their categories.
        let (bytes, status) = crate::policy::read(&path).unwrap_or((None, crate::policy::Status::Untrusted));
        let entries = bytes
            .and_then(|b| serde_json::from_str(String::from_utf8_lossy(&b).trim_start_matches('\u{feff}')).ok())
            .unwrap_or_default();
        CategoryCatalog { path, entries, untrusted: status == crate::policy::Status::Untrusted }
    }

    fn key(&self, name: &str) -> Option<String> {
        self.entries.keys().find(|k| eq_ic(k, name)).cloned()
    }

    /// Every category: those in use plus empty ones created here, with counts and styles, A-Z.
    pub fn all(&self, secrets: &[SecretInfo]) -> Vec<CategorySummary> {
        let mut out: Vec<CategorySummary> = Vec::new();
        for s in secrets {
            let Some(c) = &s.category else { continue };
            match out.iter_mut().find(|x| eq_ic(&x.name, c)) {
                Some(x) => x.count += 1,
                None => out.push(CategorySummary { name: c.clone(), count: 1, icon: None, color: None, own_icon: None, own_color: None, pinned: false, description: None, own_egress: Vec::new(), inherited_egress: Vec::new(), own_commands: Vec::new(), inherited_commands: Vec::new(), own_app_only: false, app_only: false }),
            }
        }
        for name in self.entries.keys() {
            if !out.iter().any(|x| eq_ic(&x.name, name)) {
                out.push(CategorySummary { name: name.clone(), count: 0, icon: None, color: None, own_icon: None, own_color: None, pinned: false, description: None, own_egress: Vec::new(), inherited_egress: Vec::new(), own_commands: Vec::new(), inherited_commands: Vec::new(), own_app_only: false, app_only: false });
            }
        }
        for c in out.iter_mut() {
            if let Some(meta) = self.meta_of(&c.name) {
                c.own_icon = meta.style.icon.clone();
                c.own_color = meta.style.color.clone();
                c.icon = meta.style.icon.clone();
                c.color = meta.style.color.clone();
                c.pinned = meta.pinned;
                c.description = meta.description.clone();
                c.own_egress = meta.egress.clone();
                c.own_commands = meta.commands.clone();
                c.own_app_only = meta.app_only;
            }
            c.app_only = self.app_only_folder(&c.name).is_some();
        }
        out.sort_by_key(|c| c.name.to_lowercase());
        // Inherit the effective icon/colour from the nearest styled ancestor. Paths sort parents
        // before children, and the walk skips any ancestor that isn't itself a category.
        let mut resolved: BTreeMap<String, (Option<String>, Option<String>)> = BTreeMap::new();
        for i in 0..out.len() {
            let mut ancestor = crate::category::parent(&out[i].name).map(str::to_string);
            while (out[i].icon.is_none() || out[i].color.is_none()) && ancestor.is_some() {
                let anc = ancestor.unwrap();
                if let Some((ai, ac)) = resolved.get(&anc.to_lowercase()) {
                    if out[i].icon.is_none() {
                        out[i].icon = ai.clone();
                    }
                    if out[i].color.is_none() {
                        out[i].color = ac.clone();
                    }
                }
                ancestor = crate::category::parent(&anc).map(str::to_string);
            }
            resolved.insert(out[i].name.to_lowercase(), (out[i].icon.clone(), out[i].color.clone()));
        }
        // Effective egress is the "floor": a folder's own rules plus every ancestor folder's, unioned.
        // A secret in the folder is bound by all of them and can only add more, never remove these.
        let own: BTreeMap<String, Vec<String>> =
            out.iter().map(|c| (c.name.to_lowercase(), c.own_egress.clone())).collect();
        for c in out.iter_mut() {
            let mut eff: Vec<String> = Vec::new();
            let mut node = Some(c.name.clone());
            while let Some(n) = node {
                if let Some(rules) = own.get(&n.to_lowercase()) {
                    for r in rules {
                        if !eff.iter().any(|e| eq_ic(e, r)) {
                            eff.push(r.clone());
                        }
                    }
                }
                node = crate::category::parent(&n).map(str::to_string);
            }
            c.inherited_egress = eff;
        }
        // The command floor, the same union of own + ancestors.
        let own_cmds: BTreeMap<String, Vec<String>> =
            out.iter().map(|c| (c.name.to_lowercase(), c.own_commands.clone())).collect();
        for c in out.iter_mut() {
            let mut eff: Vec<String> = Vec::new();
            let mut node = Some(c.name.clone());
            while let Some(n) = node {
                if let Some(rules) = own_cmds.get(&n.to_lowercase()) {
                    for r in rules {
                        if !eff.iter().any(|e| eq_ic(e, r)) {
                            eff.push(r.clone());
                        }
                    }
                }
                node = crate::category::parent(&n).map(str::to_string);
            }
            c.inherited_commands = eff;
        }
        out
    }

    fn meta_of(&self, category: &str) -> Option<&CategoryMeta> {
        self.entries.iter().find(|(k, _)| eq_ic(k, category)).map(|(_, v)| v)
    }

    pub fn style_of(&self, category: &str) -> Option<&Style> {
        self.meta_of(category).map(|m| &m.style)
    }

    /// Adds an empty category (keeps an existing one), with an optional style.
    pub fn create(&mut self, name: &str, icon: Option<&str>, color: Option<&str>) -> Result<()> {
        let name = validate(name)?;
        if self.key(&name).is_none() {
            self.entries.insert(name.clone(), CategoryMeta::default());
        }
        self.set_style(&name, icon, color)
    }

    /// Pins or unpins a category so it sorts to the top of the folder list. Creates a bare entry for
    /// an implicit (secrets-only) category that didn't have one yet.
    pub fn set_pinned(&mut self, name: &str, pinned: bool) -> Result<()> {
        let name = validate(name)?;
        let key = self.key(&name).unwrap_or(name);
        self.entries.entry(key).or_default().pinned = pinned;
        self.save()
    }

    /// Adds a category from elsewhere (a backup). Its style and egress allowlist apply when
    /// `overwrite`, or when the existing category has none of its own. Returns whether it's new.
    /// `app_only` only ever turns the folder's app-only setting on: a restore never loosens it.
    pub fn merge(&mut self, name: &str, style: &Style, egress: &[String], commands: &[String], app_only: bool, overwrite: bool) -> Result<bool> {
        let name = validate(name)?;
        let clean_egress: Vec<String> = egress.iter().map(|r| r.trim().to_string()).filter(|r| !r.is_empty()).collect();
        let clean_commands: Vec<String> = commands.iter().map(|r| r.trim().to_string()).filter(|r| !r.is_empty()).collect();
        let key = self.key(&name);
        let is_new = key.is_none();
        let key = key.unwrap_or(name);
        let existing = self.entries.entry(key).or_default();
        if overwrite || (existing.style.icon.is_none() && existing.style.color.is_none()) {
            existing.style = Style { icon: normalize_icon(style.icon.as_deref())?, color: normalize_color(style.color.as_deref())? };
        }
        if !clean_egress.is_empty() && (overwrite || existing.egress.is_empty()) {
            existing.egress = clean_egress;
        }
        if !clean_commands.is_empty() && (overwrite || existing.commands.is_empty()) {
            existing.commands = clean_commands;
        }
        if app_only {
            existing.app_only = true;
        }
        self.save()?;
        Ok(is_new)
    }

    pub fn set_style(&mut self, name: &str, icon: Option<&str>, color: Option<&str>) -> Result<()> {
        let name = validate(name)?;
        let style = Style { icon: normalize_icon(icon)?, color: normalize_color(color)? };
        let key = self.key(&name).unwrap_or(name);
        // Keep any pin already on this category; only its style changes here.
        self.entries.entry(key).or_default().style = style;
        self.save()
    }

    /// Sets a folder's description (`None`, `""` or only spaces removes it). Trimmed; at most
    /// [`MAX_DESCRIPTION_LENGTH`] characters; no control characters other than line breaks and tabs.
    /// Creates a bare entry for an implicit (secrets-only) folder. Needs no approval: the signature
    /// over `categories.json` covers only the allowlists, so this save keeps the existing signature.
    pub fn set_description(&mut self, name: &str, description: Option<&str>) -> Result<()> {
        let name = validate(name)?;
        let text = description.map(str::trim).filter(|d| !d.is_empty()).map(str::to_string);
        if let Some(t) = &text {
            if t.chars().count() > MAX_DESCRIPTION_LENGTH {
                bail!("A folder description can be at most {MAX_DESCRIPTION_LENGTH} characters.");
            }
            if t.chars().any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t')) {
                bail!("A folder description can't contain control characters.");
            }
        }
        let key = match self.key(&name) {
            Some(k) => k,
            None if text.is_none() => return Ok(()),
            None => name,
        };
        self.entries.entry(key).or_default().description = text;
        self.save()
    }

    /// A folder's own description, if it has one.
    pub fn description_of(&self, name: &str) -> Option<&str> {
        self.meta_of(name).and_then(|m| m.description.as_deref())
    }

    /// Replaces a folder's egress allowlist (empty clears it). Each rule is validated. Creates a bare
    /// entry for an implicit (secrets-only) folder that didn't have one yet.
    pub fn set_egress(&mut self, name: &str, rules: &[String]) -> Result<()> {
        let name = validate(name)?;
        let clean: Vec<String> = rules.iter().map(|r| r.trim().to_string()).filter(|r| !r.is_empty()).collect();
        for r in &clean {
            if !crate::egress::valid(r) {
                bail!("'{r}' is not a valid destination.");
            }
        }
        let key = self.key(&name).unwrap_or(name);
        self.entries.entry(key).or_default().egress = clean;
        self.save()
    }

    /// Sets or clears a folder's app-only flag (signed: needs an approval). Creates a bare entry for an
    /// implicit (secrets-only) folder that didn't have one yet.
    pub fn set_app_only(&mut self, name: &str, app_only: bool) -> Result<()> {
        let name = validate(name)?;
        let key = self.key(&name).unwrap_or(name);
        self.entries.entry(key).or_default().app_only = app_only;
        self.save()
    }

    /// The nearest folder at or above `category` that is app-only: `Some(Ok(folder))`; `Some(Err(()))`
    /// when the catalog can't be trusted (everything is app-only then); `None` when no folder says so.
    pub fn app_only_folder(&self, category: &str) -> Option<std::result::Result<String, ()>> {
        if self.untrusted {
            return Some(Err(()));
        }
        let mut found = None;
        let mut node = Some(category.to_string());
        while let Some(n) = node {
            // Every entry spelled like this folder counts: a second spelling (`Bank` beside `bank`)
            // can't hide the first one's setting.
            if let Some(k) = self.entries.iter().find(|(k, m)| eq_ic(k, &n) && m.app_only).map(|(k, _)| k.clone()) {
                found = Some(Ok(k));
            }
            node = crate::category::parent(&n).map(str::to_string);
        }
        found
    }

    /// Replaces a folder's command allowlist (empty clears it). Each rule is validated. Creates a bare
    /// entry for an implicit (secrets-only) folder that didn't have one yet.
    pub fn set_commands(&mut self, name: &str, rules: &[String]) -> Result<()> {
        let name = validate(name)?;
        let clean: Vec<String> = rules.iter().map(|r| r.trim().to_string()).filter(|r| !r.is_empty()).collect();
        for r in &clean {
            if !crate::command::valid(r) {
                bail!("'{r}' is not a valid command rule.");
            }
        }
        let key = self.key(&name).unwrap_or(name);
        self.entries.entry(key).or_default().commands = clean;
        self.save()
    }

    /// The effective egress "floor" for a category path: its own rules plus every ancestor folder's,
    /// unioned. Empty means no folder restricts this path. Used to enforce the limit on secrets.
    /// Whether this folder or one below it has an egress or command allowlist (signed policy).
    pub fn has_policy_under(&self, name: &str) -> bool {
        self.entries.iter().any(|(k, m)| crate::category::is_under(k, name) && (!m.egress.is_empty() || !m.commands.is_empty() || m.app_only))
    }

    pub fn effective_egress(&self, category: &str) -> Vec<String> {
        if self.untrusted {
            return vec![DENY_ALL.to_string()];
        }
        self.effective_of(category, |m| &m.egress)
    }

    /// The effective command "floor" for a category path: its own rules plus every ancestor folder's.
    /// Empty means no folder restricts this path. Used to enforce the limit on secrets.
    pub fn effective_commands(&self, category: &str) -> Vec<String> {
        if self.untrusted {
            return vec![DENY_ALL.to_string()];
        }
        self.effective_of(category, |m| &m.commands)
    }

    /// One secret's effective command allowlist: its own rules plus this catalog's folder floor for
    /// its category. Empty means nothing restricts which command it may be handed to.
    pub fn effective_commands_for(&self, info: &SecretInfo) -> Vec<String> {
        let mut rules = info.commands.clone();
        if let Some(cat) = &info.category {
            for r in self.effective_commands(cat) {
                if !rules.iter().any(|e| eq_ic(e, &r)) {
                    rules.push(r);
                }
            }
        }
        rules
    }

    /// The single command-allowlist gate both the MCP tool and `keylo run` call, so the two surfaces
    /// can't drift. Given the secrets about to be used and the argv (program first, then its args)
    /// they'd be handed to, returns the first secret whose effective allowlist forbids that command,
    /// or `None` if every secret allows it. The caller checks this *before reading any value*.
    pub fn deny_command(&self, secrets: &[SecretInfo], argv: &[String]) -> Option<CommandDenial> {
        for info in secrets {
            let rules = self.effective_commands_for(info);
            if !rules.is_empty() && !crate::command::allows(&rules, argv) {
                return Some(CommandDenial {
                    secret: info.name.clone(),
                    allowed: crate::command::describe(&rules),
                    attempted: argv.first().cloned().unwrap_or_default(),
                    from_folder: info.commands.len() != rules.len(),
                });
            }
        }
        None
    }

    fn effective_of(&self, category: &str, pick: impl Fn(&CategoryMeta) -> &Vec<String>) -> Vec<String> {
        let mut eff: Vec<String> = Vec::new();
        let mut node = Some(category.to_string());
        while let Some(n) = node {
            // Every entry spelled like this folder (`PROD` beside `prod`, which a hand edit can add
            // without touching what's signed) contributes its rules: an empty twin can't hide them.
            for meta in self.entries.iter().filter(|(k, _)| eq_ic(k, &n)).map(|(_, m)| m) {
                for r in pick(meta) {
                    if !eff.iter().any(|e| eq_ic(e, r)) {
                        eff.push(r.clone());
                    }
                }
            }
            node = crate::category::parent(&n).map(str::to_string);
        }
        eff
    }

    /// Renames a category and its whole subtree: `Product Development` → `Products` also moves
    /// `Product Development/AWS` → `Products/AWS`. Renaming onto an existing category merges the two
    /// (the target keeps its own style). Goes through [`crate::relocate`], so access-key grants,
    /// pins, the headless set and sandbox profiles follow the secrets, and the folder's style, pin and
    /// allowlists move with it. A secret whose new path is taken stops the rename (nothing is
    /// overwritten). Returns how many secrets moved.
    pub fn rename(&mut self, store: &SecretStore, from: &str, to: &str) -> Result<usize> {
        let dir = self.dir();
        // One audit entry: the folder's settings and every secret that moved with it.
        let _audit = crate::changes::Batch::begin(&dir, "folder-rename");
        let relocator = crate::relocate::Relocator::new(store, &dir);
        let plan = relocator.plan(&crate::relocate::Request::folder(from, to))?;
        let outcome = relocator.apply(&plan)?;
        self.reload();
        outcome.into_result().map(|o| o.moved.len())
    }

    /// The folder this catalog lives in (the data folder).
    pub(crate) fn dir(&self) -> PathBuf {
        self.path.parent().map(Path::to_path_buf).unwrap_or_default()
    }

    fn reload(&mut self) {
        let fresh = Self::in_dir(&self.dir());
        self.entries = fresh.entries;
        self.untrusted = fresh.untrusted;
    }

    /// Whether `name` is a folder: it has secrets under it (per `secrets`) or a catalog entry.
    pub fn exists(&self, name: &str, secrets: &[SecretInfo]) -> bool {
        self.entries.keys().any(|k| crate::category::is_under(k, name))
            || secrets.iter().any(|s| s.category.as_deref().is_some_and(|c| crate::category::is_under(c, name)))
    }

    /// The catalog entries (style, pin, allowlists) at or under `from`, as `(key, has allowlists)`.
    pub(crate) fn entries_under(&self, from: &str) -> Vec<(String, bool)> {
        self.entries
            .iter()
            .filter(|(k, _)| crate::category::is_under(k, from))
            .map(|(k, m)| (k.clone(), !m.egress.is_empty() || !m.commands.is_empty()))
            .collect()
    }

    /// Moves the entries of `from` and every folder under it to `to` (keeping the path below `from`).
    /// An entry that already exists at the target keeps its own settings (merging folders). With
    /// `keep_source` (a folder only partly moved) the entries are copied instead, so the secrets left
    /// behind keep their folder's rules too. Saves (signed when allowlists move). Returns how many
    /// entries moved or were copied.
    pub(crate) fn move_entries(&mut self, from: &str, to: &str, keep_source: bool) -> Result<usize> {
        let keys: Vec<String> = self.entries.keys().filter(|k| crate::category::is_under(k, from)).cloned().collect();
        if keys.is_empty() {
            return Ok(0);
        }
        let mut n = 0;
        for k in keys {
            let Some(new_key) = crate::category::rename_path(&k, from, to) else { continue };
            if new_key == k {
                continue;
            }
            let meta = if keep_source { self.entries.get(&k).cloned() } else { self.entries.remove(&k) };
            let Some(meta) = meta else { continue };
            // A case-only rename: the old spelling's entry is already gone; any other entry that
            // matches the new path case-insensitively is the merge target and keeps its settings.
            match self.key(&new_key) {
                Some(existing) if !eq_ic(&existing, &k) || keep_source => {}
                _ => drop(self.entries.insert(new_key, meta)),
            }
            n += 1;
        }
        self.save()?;
        Ok(n)
    }

    /// Removes a category and its whole subtree. The secrets in it (and under it) move to `move_to`
    /// keeping their path below `name` (None: uncategorized), or are deleted with `delete_secrets`.
    /// Moving goes through [`crate::relocate`] (references follow; a taken name stops it). Returns
    /// how many secrets were affected.
    pub fn delete(&mut self, store: &SecretStore, name: &str, move_to: Option<&str>, delete_secrets: bool) -> Result<usize> {
        // One audit entry for the folder and every secret deleted with it (moves are their own).
        let audit = crate::changes::Batch::begin(&self.dir(), "folder-delete");
        let affected = if delete_secrets {
            // Every secret at or under the folder, subfolders included, and their pins and recent
            // uses with them.
            let mut gone: Vec<String> = Vec::new();
            for s in store.list()?.into_iter().filter(|s| s.category.as_deref().is_some_and(|c| crate::category::is_under(c, name))) {
                if store.delete(&s.name)? {
                    gone.push(s.name);
                }
            }
            if !gone.is_empty() {
                if let Err(e) = crate::activity::Activity::in_dir(&self.dir()).removed(&gone) {
                    crate::diag::warn("folder-delete", format!("Couldn't clear pins and recent uses: {e}"));
                }
            }
            gone.len()
        } else {
            let target = match move_to {
                Some(m) => {
                    let m = validate(m)?;
                    if self.key(&m).is_none() {
                        self.entries.insert(m.clone(), CategoryMeta::default());
                        self.save()?;
                    }
                    Some(m)
                }
                None => None,
            };
            let renames: Vec<(String, String)> = store
                .list()?
                .into_iter()
                .filter(|s| crate::category::is_under(&s.name, name) && !eq_ic(&s.name, name))
                .filter_map(|s| {
                    let new_name = match target.as_deref() {
                        Some(to) => crate::category::rename_path(&s.name, name, to)?,
                        None => crate::category::segments(&s.name)
                            .into_iter()
                            .skip(crate::category::depth(name))
                            .collect::<Vec<_>>()
                            .join(&crate::category::SEPARATOR.to_string()),
                    };
                    (!new_name.is_empty()).then_some((s.name, new_name))
                })
                .collect();
            let dir = self.dir();
            let relocator = crate::relocate::Relocator::new(store, &dir);
            let plan = relocator.plan(&crate::relocate::Request { secrets: renames, ..Default::default() })?;
            let outcome = relocator.apply(&plan)?;
            self.reload();
            outcome.into_result()?.moved.len()
        };
        // Drop the style of this category and of every descendant.
        let keys: Vec<String> = self.entries.keys().filter(|k| crate::category::is_under(k, name)).cloned().collect();
        for k in keys {
            self.entries.remove(&k);
        }
        self.save()?;
        // The folder itself, even when only its secrets defined it (no catalog entry).
        audit.note(crate::changes::Change::new("folder-delete").folder(name));
        audit.finish();
        Ok(affected)
    }

    /// What deleting `name` while keeping what's inside moves: the secrets directly in it go up to
    /// its parent folder (the top level for a top-level folder), and each subfolder moves up whole,
    /// keeping everything below it ("Work/AWS/Staging/key" → "Work/Staging/key" when "Work/AWS" goes).
    /// A subfolder whose new path is already a folder joins it (a merge the caller should show).
    pub fn dissolve_request(&self, secrets: &[SecretInfo], name: &str) -> Result<crate::relocate::Request> {
        let name = validate(name)?;
        let depth = crate::category::depth(&name);
        let sep = crate::category::SEPARATOR.to_string();
        // Every folder at or under `name`, from secrets' folders and the catalog's (empty) folders.
        let under: Vec<String> = secrets
            .iter()
            .filter_map(|s| s.category.clone())
            .chain(self.entries.keys().cloned())
            .filter(|f| crate::category::is_under(f, &name))
            .collect();
        // The folder as it's spelled ("Work/AWS" when asked for "work/aws").
        let Some(name) = under.first().map(|f| crate::category::segments(f).into_iter().take(depth).collect::<Vec<_>>().join(&sep)) else {
            bail!("There's no folder '{name}'.");
        };
        let parent = crate::category::parent(&name).map(str::to_string);
        let up = |leaf: &str| match &parent {
            Some(p) => format!("{p}{}{leaf}", crate::category::SEPARATOR),
            None => leaf.to_string(),
        };
        // The direct subfolders.
        let mut children: Vec<String> = Vec::new();
        for f in &under {
            if eq_ic(f, &name) {
                continue;
            }
            let child = crate::category::segments(f).into_iter().take(depth + 1).collect::<Vec<_>>().join(&sep);
            if !children.iter().any(|c| eq_ic(c, &child)) {
                children.push(child);
            }
        }
        children.sort_by_key(|c| c.to_lowercase());
        let request = crate::relocate::Request {
            secrets: secrets
                .iter()
                .filter(|s| s.category.as_deref().is_some_and(|c| eq_ic(c, &name)))
                .map(|s| (s.name.clone(), up(crate::category::leaf(&s.name))))
                .collect(),
            folders: children.iter().map(|c| (c.clone(), up(crate::category::leaf(c)))).collect(),
            overwrite: false,
        };
        Ok(request)
    }

    /// Deletes the folder `name` itself, keeping what's inside (see [`Self::dissolve_request`]): its
    /// secrets and subfolders move up a level through [`crate::relocate`], so grants, pins and the
    /// subfolders' own settings follow. The folder's own style, pin and rules go. A secret whose new
    /// path is taken stops it before anything moves. Returns what moved.
    pub fn dissolve(&mut self, store: &SecretStore, name: &str) -> Result<crate::relocate::Outcome> {
        let dir = self.dir();
        let audit = crate::changes::Batch::begin(&dir, "folder-delete");
        let relocator = crate::relocate::Relocator::new(store, &dir);
        let plan = relocator.plan(&self.dissolve_request(&store.list()?, name)?)?;
        let outcome = relocator.apply(&plan)?.into_result()?;
        self.reload();
        self.forget(name)?;
        audit.note(crate::changes::Change::new("folder-delete").folder(name));
        audit.finish();
        Ok(outcome)
    }

    /// Removes the catalog entry of `name` alone (its style, pin, description and rules), keeping
    /// any folder under it. Once its secrets and subfolders have moved out, the folder is gone.
    pub fn forget(&mut self, name: &str) -> Result<()> {
        let name = validate(name)?;
        let Some(key) = self.key(&name) else { return Ok(()) };
        self.entries.remove(&key);
        self.save()
    }

    fn save(&self) -> Result<()> {
        if let Some(dir) = self.path.parent() {
            fs::create_dir_all(dir)?;
        }
        // What's on disk now, to audit what this save changes.
        let before: BTreeMap<String, CategoryMeta> = fs::read(&self.path)
            .ok()
            .and_then(|b| serde_json::from_str(String::from_utf8_lossy(&b).trim_start_matches('\u{feff}')).ok())
            .unwrap_or_default();
        // Signed: a change to a folder's allowlists needs an approval moments ago; a style change
        // doesn't touch what's signed, so it doesn't.
        crate::policy::write(&self.path, serde_json::to_string_pretty(&self.entries).unwrap().as_bytes())?;
        audit_folder_changes(&self.dir(), &before, &self.entries);
        Ok(())
    }
}

/// Records what changed between two versions of the folder catalog: folders created or deleted,
/// restyled, pinned, described, or given other allowlists (one audit entry per kind of change).
fn audit_folder_changes(dir: &Path, before: &BTreeMap<String, CategoryMeta>, after: &BTreeMap<String, CategoryMeta>) {
    use crate::changes::{record, Change};
    let mut by_op: BTreeMap<&str, (Vec<String>, Vec<&str>)> = BTreeMap::new();
    let mut note = |op: &'static str, folder: &str, field: Option<&'static str>| {
        let e = by_op.entry(op).or_default();
        if !e.0.iter().any(|f| f == folder) {
            e.0.push(folder.to_string());
        }
        if let Some(f) = field.filter(|f| !e.1.contains(f)) {
            e.1.push(f);
        }
    };
    for (name, new) in after {
        let Some(old) = before.get(name) else {
            note("folder-create", name, None);
            continue;
        };
        if old.style.icon != new.style.icon {
            note("folder-style", name, Some("icon"));
        }
        if old.style.color != new.style.color {
            note("folder-style", name, Some("color"));
        }
        if old.pinned != new.pinned {
            note("folder-pin", name, Some("pinned"));
        }
        if old.description != new.description {
            note("folder-description", name, Some("description"));
        }
        if old.egress != new.egress {
            note("folder-policy", name, Some("egress"));
        }
        if old.commands != new.commands {
            note("folder-policy", name, Some("commands"));
        }
    }
    for name in before.keys().filter(|k| !after.contains_key(*k)) {
        note("folder-delete", name, None);
    }
    for (op, (folders, fields)) in by_op {
        let mut c = Change::new(op).fields(&fields);
        c.folders = folders;
        record(dir, c);
    }
}

pub(crate) fn validate(name: &str) -> Result<String> {
    let name = name.trim();
    if name.is_empty() {
        bail!("Category name is required.");
    }
    if name.chars().any(char::is_control) {
        bail!("Category cannot contain control characters.");
    }
    // Categories are slash-delimited paths ("Product Development/AWS"); trim the parts and reject empties.
    let name = crate::category::normalize(name)?;
    if name.encode_utf16().count() > MAX_CATEGORY_LENGTH {
        bail!("Category is longer than {MAX_CATEGORY_LENGTH} characters.");
    }
    Ok(name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secrets::SecretDraft;
    use crate::testing;
    use zeroize::Zeroizing;

    fn add(store: &SecretStore, name: &str, category: &str) {
        let draft = SecretDraft { name: name.into(), value: Zeroizing::new(b"v".to_vec()), category: Some(category.into()), ..Default::default() };
        store.save(&draft, None).unwrap();
    }

    /// Finds the (single) secret whose leaf segment is `leaf` and returns its category. Identity is
    /// now the full path, so a secret keeps its leaf but changes path as it moves between categories.
    fn category_of(store: &SecretStore, leaf: &str) -> Option<String> {
        store
            .list()
            .unwrap()
            .into_iter()
            .find(|s| crate::category::leaf(&s.name) == leaf)
            .unwrap()
            .category
    }

    #[test]
    fn rename_moves_secrets_and_merging_keeps_the_existing_spelling() {
        let dir = testing::setup();
        let store = SecretStore::new(Some(&dir), Some(&testing::prefix()));
        let mut catalog = CategoryCatalog::in_dir(&dir);
        add(&store, "a", "prod");
        add(&store, "b", "staging");

        assert_eq!(catalog.rename(&store, "prod", "production").unwrap(), 1);
        assert_eq!(category_of(&store, "a").as_deref(), Some("production"));

        // "Production" onto the existing "production": one category, its spelling.
        assert_eq!(catalog.rename(&store, "staging", "Production").unwrap(), 1);
        assert_eq!(category_of(&store, "b").as_deref(), Some("production"));
        let all = catalog.all(&store.list().unwrap());
        assert_eq!(all.len(), 1);
        assert_eq!((all[0].name.as_str(), all[0].count), ("production", 2));
    }

    #[test]
    fn renaming_a_parent_moves_the_whole_subtree() {
        let dir = testing::setup();
        let store = SecretStore::new(Some(&dir), Some(&testing::prefix()));
        let mut catalog = CategoryCatalog::in_dir(&dir);
        add(&store, "a", "Product Development/AWS");
        add(&store, "b", "Product Development/Docker");
        add(&store, "c", "Other");

        assert_eq!(catalog.rename(&store, "Product Development", "Products").unwrap(), 2);
        assert_eq!(category_of(&store, "a").as_deref(), Some("Products/AWS"));
        assert_eq!(category_of(&store, "b").as_deref(), Some("Products/Docker"));
        assert_eq!(category_of(&store, "c").as_deref(), Some("Other"));
    }

    #[test]
    fn folder_egress_sets_persists_and_reads_back() {
        let dir = testing::setup();
        let mut catalog = CategoryCatalog::in_dir(&dir);
        catalog.set_egress("AWS", &["api.github.com".into(), "*.amazonaws.com".into()]).unwrap();
        assert_eq!(catalog.effective_egress("AWS"), vec!["api.github.com".to_string(), "*.amazonaws.com".into()]);
        // Reloading from disk keeps it (stored in categories.json).
        assert_eq!(CategoryCatalog::in_dir(&dir).effective_egress("AWS").len(), 2);
        // Clearing removes the limit.
        catalog.set_egress("AWS", &[]).unwrap();
        assert!(catalog.effective_egress("AWS").is_empty());
    }

    #[test]
    fn folder_egress_is_a_floor_inherited_by_subfolders() {
        let dir = testing::setup();
        let mut catalog = CategoryCatalog::in_dir(&dir);
        catalog.set_egress("Product Development", &["corp.example.com".into()]).unwrap();
        catalog.set_egress("Product Development/AWS", &["*.amazonaws.com".into()]).unwrap();
        // The child is bound by its own rules AND the parent's (union).
        let eff = catalog.effective_egress("Product Development/AWS");
        assert!(eff.contains(&"corp.example.com".to_string()));
        assert!(eff.contains(&"*.amazonaws.com".to_string()));
        assert_eq!(eff.len(), 2);
        // The parent is not bound by the child's rule.
        assert_eq!(catalog.effective_egress("Product Development"), vec!["corp.example.com".to_string()]);
    }

    #[test]
    fn all_reports_own_and_inherited_egress() {
        let dir = testing::setup();
        let store = SecretStore::new(Some(&dir), Some(&testing::prefix()));
        let mut catalog = CategoryCatalog::in_dir(&dir);
        add(&store, "key", "A/B");
        catalog.set_egress("A", &["a.example.com".into()]).unwrap();
        catalog.set_egress("A/B", &["b.example.com".into()]).unwrap();
        let all = catalog.all(&store.list().unwrap());
        let b = all.iter().find(|c| c.name == "A/B").unwrap();
        assert_eq!(b.own_egress, vec!["b.example.com".to_string()]);
        assert!(b.inherited_egress.contains(&"a.example.com".to_string()));
        assert!(b.inherited_egress.contains(&"b.example.com".to_string()));
        // The parent carries only its own rule, not the child's.
        let a = all.iter().find(|c| c.name == "A").unwrap();
        assert_eq!(a.inherited_egress, vec!["a.example.com".to_string()]);
    }

    #[test]
    fn folder_egress_rejects_an_invalid_rule() {
        let dir = testing::setup();
        let mut catalog = CategoryCatalog::in_dir(&dir);
        assert!(catalog.set_egress("AWS", &["/path-without-a-host".into()]).is_err());
    }

    #[test]
    fn folder_commands_are_a_floor_inherited_by_subfolders() {
        let dir = testing::setup();
        let mut catalog = CategoryCatalog::in_dir(&dir);
        catalog.set_commands("deploy", &["aws".into()]).unwrap();
        catalog.set_commands("deploy/ci", &["git push".into()]).unwrap();
        // Persisted and reloadable.
        assert_eq!(CategoryCatalog::in_dir(&dir).effective_commands("deploy"), vec!["aws".to_string()]);
        // The child is bound by its own rules AND the parent's (union).
        let eff = catalog.effective_commands("deploy/ci");
        assert!(eff.contains(&"aws".to_string()));
        assert!(eff.contains(&"git push".to_string()));
        assert_eq!(eff.len(), 2);
        // The parent is not bound by the child's rule.
        assert_eq!(catalog.effective_commands("deploy"), vec!["aws".to_string()]);
        // Clearing removes the limit.
        catalog.set_commands("deploy", &[]).unwrap();
        assert!(catalog.effective_commands("deploy").is_empty());
    }

    #[test]
    fn all_reports_own_and_inherited_commands() {
        let dir = testing::setup();
        let store = SecretStore::new(Some(&dir), Some(&testing::prefix()));
        let mut catalog = CategoryCatalog::in_dir(&dir);
        add(&store, "key", "A/B");
        catalog.set_commands("A", &["aws".into()]).unwrap();
        catalog.set_commands("A/B", &["gh".into()]).unwrap();
        let all = catalog.all(&store.list().unwrap());
        let b = all.iter().find(|c| c.name == "A/B").unwrap();
        assert_eq!(b.own_commands, vec!["gh".to_string()]);
        assert!(b.inherited_commands.contains(&"aws".to_string()));
        assert!(b.inherited_commands.contains(&"gh".to_string()));
        let a = all.iter().find(|c| c.name == "A").unwrap();
        assert_eq!(a.inherited_commands, vec!["aws".to_string()]);
    }

    fn info(name: &str, category: Option<&str>, commands: &[&str]) -> SecretInfo {
        SecretInfo {
            custom_fields: Vec::new(),
            tags: Vec::new(),
            visibility: None,
            name: name.into(),
            category: category.map(str::to_string),
            username: None,
            notes: None,
            updated_at: chrono::Utc::now(),
            created_at: None,
            secret_changed_at: None,
            last_used_at: None,
            size: 0,
            storage: crate::secrets::StorageKind::CredentialManager,
            icon: None,
            color: None,
            type_id: None,
            fields: BTreeMap::new(),
            egress: Vec::new(),
            commands: commands.iter().map(|s| s.to_string()).collect(),
            policy_tampered: false,
            binary: None,
        }
    }

    #[test]
    fn deny_command_enforces_own_rules_and_folder_floor() {
        let dir = testing::setup();
        let mut catalog = CategoryCatalog::in_dir(&dir);
        catalog.set_commands("deploy", &["aws".into()]).unwrap(); // folder floor

        // A secret under the floor with no own rules: only the floor's command passes.
        let s = info("deploy/token", Some("deploy"), &[]);
        assert!(catalog.deny_command(std::slice::from_ref(&s), &["node".into(), "-e".into()]).is_some());
        let d = catalog.deny_command(std::slice::from_ref(&s), &["node".into()]).unwrap();
        assert_eq!(d.secret, "deploy/token");
        assert!(d.from_folder); // the only rule came from the folder
        assert!(catalog.deny_command(std::slice::from_ref(&s), &["aws".into(), "s3".into(), "ls".into()]).is_none());

        // A secret with its own rule outside any floor.
        let g = info("ci/gh", Some("ci"), &["gh"]);
        assert!(catalog.deny_command(std::slice::from_ref(&g), &["curl".into()]).is_some());
        assert!(catalog.deny_command(std::slice::from_ref(&g), &["gh".into(), "auth".into()]).is_none());

        // An unrestricted secret (no own rule, no floor) allows anything.
        let free = info("misc/thing", Some("misc"), &[]);
        assert!(catalog.deny_command(std::slice::from_ref(&free), &["anything".into()]).is_none());
    }

    #[test]
    fn folder_commands_drop_blank_rules() {
        // A whitespace-only rule carries no program, so it's filtered out rather than stored.
        let dir = testing::setup();
        let mut catalog = CategoryCatalog::in_dir(&dir);
        catalog.set_commands("AWS", &["   ".into()]).unwrap();
        assert!(catalog.effective_commands("AWS").is_empty());
    }

    #[test]
    fn deleting_a_parent_moves_the_subtree_under_the_target() {
        let dir = testing::setup();
        let store = SecretStore::new(Some(&dir), Some(&testing::prefix()));
        let mut catalog = CategoryCatalog::in_dir(&dir);
        add(&store, "a", "Product Development/AWS");
        add(&store, "b", "Product Development");

        assert_eq!(catalog.delete(&store, "Product Development", Some("Archive"), false).unwrap(), 2);
        assert_eq!(category_of(&store, "a").as_deref(), Some("Archive/AWS"));
        assert_eq!(category_of(&store, "b").as_deref(), Some("Archive"));
    }

    #[test]
    fn dissolving_a_folder_moves_its_contents_up_to_the_parent() {
        let dir = testing::setup();
        let store = SecretStore::new(Some(&dir), Some(&testing::prefix()));
        let mut catalog = CategoryCatalog::in_dir(&dir);
        add(&store, "prod-key", "Work/AWS");
        add(&store, "staging-key", "Work/AWS/Staging");
        add(&store, "vpn", "Work");
        add(&store, "other", "Personal");
        catalog.create("Work/AWS", Some("Shield24"), Some("#ef4444")).unwrap();
        catalog.create("Work/AWS/Staging", None, Some("#10b981")).unwrap();
        catalog.create("Work/AWS/Empty", None, None).unwrap();

        let outcome = catalog.dissolve(&store, "Work/AWS").unwrap();
        assert_eq!(outcome.moved.len(), 2);
        // Up one level, keeping the subfolder structure below it (not flattened to the top level).
        assert_eq!(category_of(&store, "prod-key").as_deref(), Some("Work"));
        assert_eq!(category_of(&store, "staging-key").as_deref(), Some("Work/Staging"));
        assert_eq!(category_of(&store, "vpn").as_deref(), Some("Work"));
        assert_eq!(category_of(&store, "other").as_deref(), Some("Personal"));
        let all = CategoryCatalog::in_dir(&dir).all(&store.list().unwrap());
        let names: Vec<&str> = all.iter().map(|c| c.name.as_str()).collect();
        assert!(!names.iter().any(|n| crate::category::is_under(n, "Work/AWS")), "{names:?}");
        // The subfolders' own settings and empty subfolders came along.
        assert!(names.contains(&"Work/Empty"), "{names:?}");
        assert_eq!(all.iter().find(|c| c.name == "Work/Staging").unwrap().own_color.as_deref(), Some("#10B981"));
    }

    #[test]
    fn dissolving_a_top_level_folder_moves_its_contents_to_the_top_level() {
        let dir = testing::setup();
        let store = SecretStore::new(Some(&dir), Some(&testing::prefix()));
        let mut catalog = CategoryCatalog::in_dir(&dir);
        add(&store, "x", "A");
        add(&store, "y", "A/B/C");

        catalog.dissolve(&store, "A").unwrap();
        assert_eq!(category_of(&store, "x"), None);
        assert_eq!(category_of(&store, "y").as_deref(), Some("B/C"));
        assert!(store.find("x").unwrap().is_some());
    }

    #[test]
    fn dissolving_stops_before_anything_moves_when_a_name_is_taken() {
        let dir = testing::setup();
        let store = SecretStore::new(Some(&dir), Some(&testing::prefix()));
        let mut catalog = CategoryCatalog::in_dir(&dir);
        add(&store, "key", "Work");
        add(&store, "key", "Work/AWS");
        add(&store, "other", "Work/AWS");

        assert!(catalog.dissolve(&store, "Work/AWS").is_err());
        assert!(store.find("Work/AWS/key").unwrap().is_some());
        assert!(store.find("Work/AWS/other").unwrap().is_some());
        assert!(catalog.dissolve(&store, "Nowhere").is_err());
    }

    #[test]
    fn dissolve_request_lists_direct_secrets_and_subfolders() {
        let dir = testing::setup();
        let store = SecretStore::new(Some(&dir), Some(&testing::prefix()));
        let mut catalog = CategoryCatalog::in_dir(&dir);
        add(&store, "a", "P/Q");
        add(&store, "b", "P/Q/R/S");
        catalog.create("P/Q/T", None, None).unwrap();
        let req = catalog.dissolve_request(&store.list().unwrap(), "p/q").unwrap();
        assert_eq!(req.secrets, vec![("P/Q/a".to_string(), "P/a".to_string())]);
        assert_eq!(req.folders, vec![("P/Q/R".to_string(), "P/R".to_string()), ("P/Q/T".to_string(), "P/T".to_string())]);
    }

    #[test]
    fn deleting_a_folder_with_its_secrets_clears_their_pins_in_subfolders_too() {
        let dir = testing::setup();
        let store = SecretStore::new(Some(&dir), Some(&testing::prefix()));
        let mut catalog = CategoryCatalog::in_dir(&dir);
        add(&store, "top", "Work");
        add(&store, "deep", "Work/AWS/Staging");
        add(&store, "keep", "Personal");
        let activity = crate::activity::Activity::in_dir(&dir);
        for n in ["Work/top", "Work/AWS/Staging/deep", "Personal/keep"] {
            activity.set_pinned(n, true).unwrap();
        }

        assert_eq!(catalog.delete(&store, "Work", None, true).unwrap(), 2);
        assert_eq!(activity.pins(), vec!["Personal/keep".to_string()]);
    }

    #[test]
    fn sub_categories_inherit_the_parent_style() {
        let dir = testing::setup();
        let store = SecretStore::new(Some(&dir), Some(&testing::prefix()));
        let mut catalog = CategoryCatalog::in_dir(&dir);
        catalog.create("Product Development", Some("Shield24"), Some("#ef4444")).unwrap();
        add(&store, "a", "Product Development/AWS");
        add(&store, "b", "Product Development/AWS/key");

        let all = catalog.all(&store.list().unwrap());
        let find = |name: &str| all.iter().find(|c| c.name == name).unwrap().clone();

        let aws = find("Product Development/AWS");
        assert_eq!(aws.icon.as_deref(), Some("Shield24")); // inherited for display
        assert_eq!(aws.color.as_deref(), Some("#EF4444"));
        assert_eq!(aws.own_icon, None); // but not its own
        // Inherited through a styleless deeper level too.
        assert_eq!(find("Product Development/AWS/key").icon.as_deref(), Some("Shield24"));
        // The parent keeps its own style.
        assert_eq!(find("Product Development").own_icon.as_deref(), Some("Shield24"));
    }

    #[test]
    fn the_same_leaf_coexists_in_different_categories() {
        let dir = testing::setup();
        let store = SecretStore::new(Some(&dir), Some(&testing::prefix()));
        add(&store, "api-key", "AWS");
        add(&store, "api-key", "Docker");

        // Two distinct secrets: identity is the full path, so the shared leaf doesn't collide.
        let names: Vec<String> = store.list().unwrap().into_iter().map(|s| s.name).collect();
        assert_eq!(names, ["AWS/api-key", "Docker/api-key"]);
        assert_eq!(store.find("AWS/api-key").unwrap().unwrap().category.as_deref(), Some("AWS"));
        assert_eq!(store.find("Docker/api-key").unwrap().unwrap().category.as_deref(), Some("Docker"));
        // The leaf alone is not an identity any more.
        assert!(store.find("api-key").unwrap().is_none());
    }

    #[test]
    fn a_bare_leaf_resolves_when_unique_and_errors_when_ambiguous() {
        let dir = testing::setup();
        let store = SecretStore::new(Some(&dir), Some(&testing::prefix()));
        add(&store, "github-token", "Work");

        // A pre-path reference (bare leaf) still resolves while it's unique; the exact path also wins.
        assert_eq!(store.resolve("github-token").unwrap().unwrap().name, "Work/github-token");
        assert!(store.resolvable("github-token").unwrap());
        assert_eq!(store.resolve("Work/github-token").unwrap().unwrap().name, "Work/github-token");

        // A second secret with the same leaf makes the bare name ambiguous, with a helpful message.
        add(&store, "github-token", "Personal");
        let err = store.resolve("github-token").unwrap_err().to_string();
        assert!(
            err.contains("ambiguous") && err.contains("Personal/github-token") && err.contains("Work/github-token"),
            "{err}"
        );
        // The exact paths still resolve, and an unknown name is just None (not an error).
        assert_eq!(store.resolve("Personal/github-token").unwrap().unwrap().category.as_deref(), Some("Personal"));
        assert!(store.resolve("nope").unwrap().is_none());
    }

    #[test]
    fn migrating_folds_a_legacy_category_attribute_into_the_path() {
        let dir = testing::setup();
        let store = SecretStore::new(Some(&dir), Some(&testing::prefix()));
        // Simulate a pre-path secret: a bare leaf name carrying only a category attribute.
        store.save_legacy_for_test("github", "Work");
        assert!(store.find("github").unwrap().is_some());

        let renames = store.migrate_to_paths().unwrap();
        assert_eq!(renames, vec![("github".to_string(), "Work/github".to_string())]);
        assert!(store.find("github").unwrap().is_none());
        assert_eq!(store.find("Work/github").unwrap().unwrap().category.as_deref(), Some("Work"));
        // Idempotent: a second pass is a no-op.
        assert!(store.migrate_to_paths().unwrap().is_empty());
    }

    #[test]
    fn paths_with_empty_parts_are_rejected() {
        let dir = testing::setup();
        let mut catalog = CategoryCatalog::in_dir(&dir);
        assert!(catalog.create("a//b", None, None).is_err());
        assert!(catalog.create("Product Development/AWS", None, None).is_ok());
    }

    #[test]
    fn descriptions_set_clear_and_are_capped() {
        let dir = testing::setup();
        let mut catalog = CategoryCatalog::in_dir(&dir);
        catalog.set_description("Orbit", Some("  Mobile app release credentials. \n")).unwrap();
        assert_eq!(CategoryCatalog::in_dir(&dir).description_of("orbit"), Some("Mobile app release credentials."));
        let all = CategoryCatalog::in_dir(&dir).all(&[]);
        assert_eq!(all[0].description.as_deref(), Some("Mobile app release credentials."));
        // At the cap is fine (counted in characters); one over isn't, and changes nothing.
        catalog.set_description("Orbit", Some(&"é".repeat(MAX_DESCRIPTION_LENGTH))).unwrap();
        assert!(catalog.set_description("Orbit", Some(&"x".repeat(MAX_DESCRIPTION_LENGTH + 1))).is_err());
        assert!(catalog.set_description("Orbit", Some("bell\u{7}")).is_err());
        assert_eq!(CategoryCatalog::in_dir(&dir).description_of("Orbit").map(|d| d.chars().count()), Some(MAX_DESCRIPTION_LENGTH));
        // Empty removes it.
        catalog.set_description("Orbit", Some("   ")).unwrap();
        assert_eq!(CategoryCatalog::in_dir(&dir).description_of("Orbit"), None);
        // Clearing one that never had a description doesn't create a folder.
        catalog.set_description("Nowhere", None).unwrap();
        assert!(!CategoryCatalog::in_dir(&dir).all(&[]).iter().any(|c| c.name == "Nowhere"));
    }

    #[test]
    fn a_description_is_outside_the_signed_policy() {
        let dir = testing::setup();
        let mut catalog = CategoryCatalog::in_dir(&dir);
        catalog.set_egress("prod", &["api.example.com".into()]).unwrap();
        let sig = dir.join("categories.json.sig");
        let before = std::fs::read(&sig).unwrap();
        // Editing the description keeps the signature as it is: no new signature, so no approval.
        catalog.set_description("prod", Some("Production only")).unwrap();
        assert_eq!(std::fs::read(&sig).unwrap(), before, "the description needed no signature");
        let (bytes, status) = crate::policy::read(&dir.join("categories.json")).unwrap();
        assert_eq!(status, crate::policy::Status::Verified);
        assert!(String::from_utf8(bytes.unwrap()).unwrap().contains("Production only"));
        // A description changed outside Keylo is just a description: the allowlists still verify.
        let text = std::fs::read_to_string(dir.join("categories.json")).unwrap().replace("Production only", "edited elsewhere");
        std::fs::write(dir.join("categories.json"), text).unwrap();
        let reread = CategoryCatalog::in_dir(&dir);
        assert_eq!(reread.description_of("prod"), Some("edited elsewhere"));
        assert_eq!(reread.effective_egress("prod"), ["api.example.com"]);
    }

    #[test]
    fn empty_categories_and_styles_are_kept() {
        let dir = testing::setup();
        let store = SecretStore::new(Some(&dir), Some(&testing::prefix()));
        let mut catalog = CategoryCatalog::in_dir(&dir);
        catalog.create("personal", Some("Shield24"), Some("#ef4444")).unwrap();
        let reloaded = CategoryCatalog::in_dir(&dir).all(&store.list().unwrap());
        assert_eq!(reloaded.len(), 1);
        assert_eq!((reloaded[0].count, reloaded[0].icon.as_deref(), reloaded[0].color.as_deref()), (0, Some("Shield24"), Some("#EF4444")));
        assert!(catalog.set_style("personal", Some("not an icon!"), None).is_err());
    }

    #[test]
    fn delete_moves_or_deletes_the_secrets() {
        let dir = testing::setup();
        let store = SecretStore::new(Some(&dir), Some(&testing::prefix()));
        let mut catalog = CategoryCatalog::in_dir(&dir);
        add(&store, "a", "legacy");
        add(&store, "b", "old");

        assert_eq!(catalog.delete(&store, "legacy", Some("archive"), false).unwrap(), 1);
        assert_eq!(category_of(&store, "a").as_deref(), Some("archive"));
        assert_eq!(catalog.delete(&store, "archive", None, false).unwrap(), 1);
        assert_eq!(category_of(&store, "a"), None);
        assert_eq!(catalog.delete(&store, "old", None, true).unwrap(), 1);
        assert!(store.find("b").unwrap().is_none());
        assert!(catalog.all(&store.list().unwrap()).is_empty());
    }
}
