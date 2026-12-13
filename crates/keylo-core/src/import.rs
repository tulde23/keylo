//! Imports files (e.g. the contents of a .secrets folder) as secrets, one secret per file.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde::Serialize;
use zeroize::Zeroizing;

use crate::inference::{infer, split_file_name};
use crate::secrets::SecretDraft;
use crate::store::{is_valid_name, normalize_name, SecretStore, MAX_VALUE_BYTES};
use crate::types::{decode_text, typed_draft, SecretTypeCatalog};
use crate::Result;

/// A file to import (or imported) and the secret it becomes.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportItem {
    pub name: String,
    pub source_path: String,
    pub category: Option<String>,
    /// In a plan, the guessed type; after importing, the type used. None: plain.
    #[serde(rename = "type")]
    pub type_id: Option<String>,
    /// In a plan: a secret with this name already exists.
    #[serde(default)]
    pub exists: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SkippedFile {
    pub source_path: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ImportResult {
    pub imported: Vec<ImportItem>,
    pub skipped: Vec<SkippedFile>,
}

/// How to import. Every file gets `category` when it's given; otherwise files from a folder take
/// their top-level subfolder as the category when `subfolder_categories` is set. `names` overrides
/// the secret name of individual files and `types` their type ("" for plain), keyed by full path;
/// other files get a guessed type when `infer_types` is set.
#[derive(Debug, Clone, Default)]
pub struct ImportOptions {
    pub category: Option<String>,
    pub overwrite: bool,
    pub subfolder_categories: bool,
    pub names: HashMap<String, String>,
    pub types: HashMap<String, String>,
    pub infer_types: bool,
}

impl ImportOptions {
    pub fn new() -> Self {
        ImportOptions { subfolder_categories: true, infer_types: true, ..Default::default() }
    }
}

fn absolute(path: &str) -> PathBuf {
    std::path::absolute(path).unwrap_or_else(|_| PathBuf::from(path))
}

/// Why a path isn't imported: a link is never followed (a folder you import could hold one to a file
/// outside it, such as your cloud credentials).
const LINK: &str = "A link (shortcut); links aren't followed. Import the file it points to instead.";

fn is_link(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink())
}

/// The files under `dir`, and the links found there (not followed).
fn walk(dir: &Path, out: &mut Vec<PathBuf>, links: &mut Vec<PathBuf>) -> std::io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        // The entry's own type: a link isn't followed to what it points to.
        let kind = entry.file_type()?;
        if kind.is_symlink() {
            links.push(path);
        } else if kind.is_dir() {
            walk(&path, out, links)?;
        } else if kind.is_file() {
            out.push(path);
        }
    }
    Ok(())
}

/// A file's contents, refusing a link (the path may have been swapped for one since the plan).
fn read_file(path: &Path) -> std::io::Result<Zeroizing<Vec<u8>>> {
    if is_link(path) {
        return Err(std::io::Error::other(LINK));
    }
    fs::read(path).map(Zeroizing::new)
}

/// What an import would do, without touching the store: names and categories from the paths, plus
/// each file's guessed type and whether its name is taken (`store`, when given).
pub fn plan(paths: &[String], category: Option<&str>, subfolder_categories: bool, store: Option<&SecretStore>) -> Result<ImportResult> {
    let mut files: Vec<(PathBuf, Option<String>)> = Vec::new();
    let mut skipped = Vec::new();
    let category = category.map(str::trim).filter(|c| !c.is_empty());

    for input in paths {
        let full = absolute(input);
        if is_link(&full) {
            skipped.push(SkippedFile { source_path: input.clone(), reason: LINK.into() });
        } else if full.is_dir() {
            let mut found = Vec::new();
            let mut links = Vec::new();
            walk(&full, &mut found, &mut links)?;
            found.sort();
            links.sort();
            skipped.extend(links.into_iter().map(|l| SkippedFile { source_path: l.display().to_string(), reason: LINK.into() }));
            for file in found {
                let relative = file.strip_prefix(&full).unwrap_or(&file);
                let parts: Vec<_> = relative.components().collect();
                let sub = (subfolder_categories && parts.len() > 1).then(|| parts[0].as_os_str().to_string_lossy().to_string());
                files.push((file, category.map(str::to_string).or(sub)));
            }
        } else if full.is_file() {
            files.push((full, category.map(str::to_string)));
        } else {
            skipped.push(SkippedFile { source_path: input.clone(), reason: "Not found".into() });
        }
    }

    let stem_of = |p: &Path| split_file_name(&p.to_string_lossy()).0;
    let mut stems: HashMap<String, usize> = HashMap::new();
    for (p, _) in &files {
        *stems.entry(stem_of(p).to_lowercase()).or_default() += 1;
    }

    let existing: Vec<String> = match store {
        Some(s) => s.list()?.into_iter().map(|i| i.name.to_lowercase()).collect(),
        None => vec![],
    };
    let mut used = HashSet::new();
    let mut items = Vec::new();
    for (path, file_category) in files {
        let shown = path.display().to_string();
        let len = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        if len > MAX_VALUE_BYTES as u64 {
            skipped.push(SkippedFile { source_path: shown, reason: "Larger than 4 MB".into() });
            continue;
        }
        let stem = stem_of(&path);
        let name = if stem.is_empty() || stem == "." || stem == ".." || stems[&stem.to_lowercase()] > 1 {
            path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default()
        } else {
            stem
        };
        if !is_valid_name(&name) || !used.insert(name.trim().to_lowercase()) {
            skipped.push(SkippedFile { source_path: shown, reason: format!("Can't derive a unique, valid name ('{name}')") });
            continue;
        }
        let name = normalize_name(&name)?;
        let type_id = (len as usize <= 64 * 1024)
            .then(|| read_file(&path).ok())
            .flatten()
            .and_then(|content| infer(&shown, &content))
            .map(|t| t.type_id);
        let exists = existing.contains(&name.to_lowercase());
        items.push(ImportItem { name, source_path: shown, category: file_category, type_id, exists });
    }
    Ok(ImportResult { imported: items, skipped })
}

/// Imports the files. Existing secrets are skipped unless `overwrite` (then their notes, icon and
/// colour are kept).
pub fn import(store: &SecretStore, types: &SecretTypeCatalog, paths: &[String], options: &ImportOptions) -> Result<ImportResult> {
    let planned = plan(paths, options.category.as_deref(), options.subfolder_categories, None)?;
    // One audit entry for the whole import.
    let _audit = crate::changes::Batch::begin(store.data_dir(), "import");
    let mut result = ImportResult { imported: vec![], skipped: planned.skipped };
    // Doctor's matching: a file whose value you already have under another name isn't added again.
    let vault = crate::doctor::Matcher::build(store, types)?;

    for mut item in planned.imported {
        if let Some(name) = options.names.get(&item.source_path).map(|n| n.trim()).filter(|n| !n.is_empty()) {
            item.name = name.to_string();
        }
        if let Some(other) = same_value_elsewhere(&vault, &item) {
            result.skipped.push(SkippedFile { source_path: item.source_path, reason: format!("Already in your vault as '{other}'") });
            continue;
        }
        match import_one(store, types, &item, options) {
            Ok(None) => result.skipped.push(SkippedFile { source_path: item.source_path, reason: format!("'{}' already exists", item.name) }),
            Ok(Some(type_id)) => {
                item.type_id = type_id;
                item.exists = false;
                result.imported.push(item);
            }
            Err(e) => result.skipped.push(SkippedFile { source_path: item.source_path, reason: e.to_string() }),
        }
    }
    Ok(result)
}

/// Another secret (not the one this file would replace) that holds the file's value, as it is or
/// trimmed.
fn same_value_elsewhere(vault: &crate::doctor::Matcher, item: &ImportItem) -> Option<String> {
    let value = read_file(Path::new(&item.source_path)).ok()?;
    let text = std::str::from_utf8(&value).ok().map(str::trim);
    let mut found = vault.value(&value, "").to_vec();
    if let Some(t) = text {
        found.extend(vault.value(t.as_bytes(), "").iter().cloned());
    }
    let full = crate::store::compose_path(item.category.as_deref(), &item.name).unwrap_or_else(|_| item.name.clone());
    found.into_iter().find(|n| !crate::eq_ic(n, &full))
}

/// Imports one file. None: skipped (exists); Some(type): imported, with that type (or plain).
fn import_one(store: &SecretStore, types: &SecretTypeCatalog, item: &ImportItem, options: &ImportOptions) -> Result<Option<Option<String>>> {
    let value = read_file(Path::new(&item.source_path))?;
    let existing = store.find(&item.name)?;
    if existing.is_some() && !options.overwrite {
        return Ok(None);
    }
    let notes = existing
        .as_ref()
        .and_then(|e| e.notes.clone())
        .or_else(|| Path::new(&item.source_path).file_name().map(|n| format!("Imported from {}", n.to_string_lossy())));
    let category = item.category.clone().or_else(|| existing.as_ref().and_then(|e| e.category.clone()));
    let icon = existing.as_ref().and_then(|e| e.icon.clone());
    let color = existing.as_ref().and_then(|e| e.color.clone());

    let inferred = infer(&item.source_path, &value);
    let type_id = match options.types.get(&item.source_path) {
        Some(chosen) => Some(chosen.clone()),
        None if options.infer_types => inferred.as_ref().map(|i| i.type_id.clone()),
        None => None,
    }
    .filter(|t| !t.is_empty());
    let t = types.find(type_id.as_deref())?;
    let text = t.as_ref().and_then(|_| decode_text(&value).map(Zeroizing::new));

    let draft = match (&t, &text) {
        (Some(t), Some(text)) => {
            // The guessed split when the guess was kept; otherwise the whole value goes in the main field.
            let fields: BTreeMap<String, String> = match &inferred {
                Some(i) if i.type_id == t.id => i.fields.clone(),
                _ => {
                    let main = t.primary().or(t.fields.first()).map(|f| f.id.clone()).unwrap_or_default();
                    BTreeMap::from([(main, text.trim().to_string())])
                }
            };
            typed_draft(t, &item.name, &fields, category, notes, icon, color)?
        }
        _ => SecretDraft {
            name: item.name.clone(),
            value: value.clone(),
            category,
            username: existing.as_ref().and_then(|e| e.username.clone()),
            notes,
            icon,
            color,
            ..Default::default()
        },
    };
    store.save(&draft, existing.as_ref().map(|e| e.name.as_str()))?;
    Ok(Some(t.filter(|_| text.is_some()).map(|t| t.id)))
}

/// Overwrites each file with zeros, then deletes it. On an SSD that isn't a guaranteed wipe, but it
/// keeps the plaintext out of the recycle bin and casual undelete tools.
pub fn delete_originals(items: &[ImportItem]) -> Vec<SkippedFile> {
    let mut failed = vec![];
    for item in items {
        let wipe = || -> std::io::Result<()> {
            let len = fs::metadata(&item.source_path)?.len() as usize;
            fs::write(&item.source_path, vec![0u8; len])?;
            fs::remove_file(&item.source_path)
        };
        if let Err(e) = wipe() {
            failed.push(SkippedFile { source_path: item.source_path.clone(), reason: e.to_string() });
        }
    }
    failed
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing;

    #[test]
    fn imports_a_folder_with_subfolder_categories_and_guessed_types() {
        let dir = testing::setup();
        let store = SecretStore::new(Some(&dir), Some(&testing::prefix()));
        let types = SecretTypeCatalog::in_dir(&dir);
        let src = dir.join("src");
        fs::create_dir_all(src.join("prod")).unwrap();
        fs::write(src.join("github-token"), "ghp_abc\n").unwrap();
        fs::write(src.join("prod").join("orders-db.env"), "postgres://alice:pw@db:5432/orders").unwrap();
        fs::write(src.join("notes.txt"), "remember").unwrap();
        fs::write(src.join("notes.md"), "clash").unwrap();

        let paths = vec![src.display().to_string()];
        let plan = plan(&paths, None, true, Some(&store)).unwrap();
        let names: Vec<&str> = plan.imported.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(names, ["github-token", "notes.md", "notes.txt", "orders-db"]);

        let result = import(&store, &types, &paths, &ImportOptions::new()).unwrap();
        assert_eq!(result.imported.len(), 4);
        let db = store.find("prod/orders-db").unwrap().unwrap();
        assert_eq!((db.category.as_deref(), db.type_id.as_deref()), (Some("prod"), Some("database")));
        assert_eq!(db.fields.get("host").map(String::as_str), Some("db"));
        assert_eq!(store.find("github-token").unwrap().unwrap().type_id.as_deref(), Some("api_key"));
        assert_eq!(store.find("notes.txt").unwrap().unwrap().type_id, None);
        assert_eq!(&store.get("notes.txt").unwrap().value[..], b"remember");

        // A second run skips what exists.
        let again = import(&store, &types, &paths, &ImportOptions::new()).unwrap();
        assert_eq!((again.imported.len(), again.skipped.len()), (0, 4));

        // The same value under another name is skipped too, saying where it is.
        let other = dir.join("elsewhere");
        fs::create_dir_all(&other).unwrap();
        fs::write(other.join("gh"), "ghp_abc").unwrap();
        let r = import(&store, &types, &[other.display().to_string()], &ImportOptions::new()).unwrap();
        assert!(r.imported.is_empty());
        assert!(r.skipped[0].reason.contains("github-token"), "{:?}", r.skipped[0].reason);
    }
}

/// Adversarial tests: a folder of files to import is untrusted input (a downloaded or cloned folder).
#[cfg(test)]
mod bad_actor {
    use super::*;
    use crate::testing;

    fn setup() -> (PathBuf, SecretStore, SecretTypeCatalog) {
        let dir = testing::setup();
        let store = SecretStore::new(Some(&dir), Some(&testing::prefix()));
        let types = SecretTypeCatalog::in_dir(&dir);
        (dir, store, types)
    }

    // Attack: a file named like a secret you have, with another value. Defense (documented):
    // skipped unless you choose to replace it; yours keeps its value.
    #[test]
    fn a_file_named_like_your_secret_doesnt_replace_it() {
        let (dir, store, types) = setup();
        store.save(&SecretDraft { name: "github-token".into(), value: Zeroizing::new(b"mine".to_vec()), ..Default::default() }, None).unwrap();
        let src = dir.join("src");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("github-token"), "attacker").unwrap();
        let paths = vec![src.display().to_string()];
        assert!(plan(&paths, None, true, Some(&store)).unwrap().imported[0].exists, "the review says it exists");
        let r = import(&store, &types, &paths, &ImportOptions::new()).unwrap();
        assert!(r.imported.is_empty());
        assert!(r.skipped[0].reason.contains("already exists"), "{:?}", r.skipped);
        assert_eq!(&store.get("github-token").unwrap().value[..], b"mine");
    }

    // Attack: a huge file in the folder (to exhaust memory). Defense: anything over the value limit
    // is skipped by its size, without reading it.
    #[test]
    fn files_over_the_size_limit_are_skipped() {
        let (dir, store, types) = setup();
        let src = dir.join("big");
        fs::create_dir_all(&src).unwrap();
        let f = fs::File::create(src.join("huge.bin")).unwrap();
        f.set_len(MAX_VALUE_BYTES as u64 + 1).unwrap();
        fs::write(src.join("small"), "ok").unwrap();
        let r = import(&store, &types, &[src.display().to_string()], &ImportOptions::new()).unwrap();
        assert_eq!(r.imported.len(), 1);
        assert!(r.skipped.iter().any(|s| s.reason.contains("Larger than")), "{:?}", r.skipped);
        assert!(store.find("huge").unwrap().is_none());
    }

    // Attack: a subfolder named "..", or names with "..": the folder becomes a category, a name in the
    // vault. Defense: nothing is written outside the vault; the original files are left as they are.
    #[test]
    fn dotted_subfolder_names_stay_names_in_the_vault() {
        let (dir, store, types) = setup();
        let src = dir.join("src");
        fs::create_dir_all(src.join("..sneaky")).unwrap();
        fs::write(src.join("..sneaky").join("..token"), "v").unwrap();
        let r = import(&store, &types, &[src.display().to_string()], &ImportOptions::new()).unwrap();
        assert_eq!(r.imported.len(), 1, "{:?}", r.skipped);
        assert_eq!(r.imported[0].category.as_deref(), Some("..sneaky"));
        assert!(src.join("..sneaky").join("..token").exists(), "import doesn't move or delete files");
    }

    // Attack: file names with newlines or escape sequences (possible on Linux and macOS). Defense:
    // they can't make a valid name, so they're skipped and listed.
    #[cfg(unix)]
    #[test]
    fn control_characters_in_file_names_are_skipped() {
        let (dir, store, types) = setup();
        let src = dir.join("ctl");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("two\nlines"), "a").unwrap();
        fs::write(src.join("esc\u{1b}[2J"), "b").unwrap();
        fs::write(src.join("fine"), "c").unwrap();
        let r = import(&store, &types, &[src.display().to_string()], &ImportOptions::new()).unwrap();
        assert_eq!(r.imported.len(), 1);
        assert_eq!(r.skipped.len(), 2, "{:?}", r.skipped);
        for s in store.list().unwrap() {
            assert!(!s.name.chars().any(char::is_control), "{:?}", s.name);
        }
    }

    // Attack: a folder holding a symbolic link to itself (an endless tree). Defense: links aren't
    // followed, so the walk ends; the link is listed as skipped.
    #[cfg(unix)]
    #[test]
    fn a_symlink_loop_in_the_folder_ends() {
        let (dir, store, _types) = setup();
        let src = dir.join("loop");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("a"), "v").unwrap();
        std::os::unix::fs::symlink(&src, src.join("again")).unwrap();
        let p = plan(&[src.display().to_string()], None, true, Some(&store)).unwrap();
        assert_eq!(p.imported.iter().map(|i| i.name.as_str()).collect::<Vec<_>>(), ["a"]);
        assert!(p.skipped.iter().any(|s| s.source_path.ends_with("again") && s.reason.contains("link")), "{:?}", p.skipped);
    }

    // Attack: a downloaded folder holding links to files outside it (your cloud credentials, an SSH
    // key), hoping the import copies them into the vault. Defense: links are never followed: they're
    // listed as skipped, and a file swapped for a link after the review isn't read either.
    #[test]
    fn links_to_files_outside_the_folder_are_not_imported() {
        let (dir, store, types) = setup();
        let outside = dir.join("outside-secret");
        fs::write(&outside, "credentials").unwrap();
        let src = dir.join("dl");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("token"), "t").unwrap();
        #[cfg(unix)]
        let made = std::os::unix::fs::symlink(&outside, src.join("creds")).is_ok();
        // Windows needs Developer Mode (or an admin) to make a link; without, there's nothing to test.
        #[cfg(windows)]
        let made = std::os::windows::fs::symlink_file(&outside, src.join("creds")).is_ok();
        if !made {
            return;
        }
        let r = import(&store, &types, &[src.display().to_string()], &ImportOptions::new()).unwrap();
        assert_eq!(r.imported.iter().map(|i| i.name.as_str()).collect::<Vec<_>>(), ["token"]);
        assert!(r.skipped.iter().any(|s| s.reason.contains("link")), "{:?}", r.skipped);
        assert!(store.find("creds").unwrap().is_none());
        // The link itself, chosen directly, is refused too.
        let r = import(&store, &types, &[src.join("creds").display().to_string()], &ImportOptions::new()).unwrap();
        assert!(r.imported.is_empty() && r.skipped[0].reason.contains("link"), "{:?}", r.skipped);
        // A planned file swapped for a link before it's read.
        let item = ImportItem { name: "swapped".into(), source_path: src.join("creds").display().to_string(), category: None, type_id: None, exists: false };
        assert!(import_one(&store, &types, &item, &ImportOptions::new()).is_err());
    }

    // Attack: a name override (or a subfolder) of "..", to make a folder that reads as "the one
    // above". Defense: "." and ".." aren't folder names.
    #[test]
    fn dot_dot_is_not_a_folder() {
        let (dir, store, types) = setup();
        let src = dir.join("dots");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("tok"), "v").unwrap();
        let mut o = ImportOptions::new();
        o.category = Some("..".into());
        let r = import(&store, &types, &[src.join("tok").display().to_string()], &o).unwrap();
        assert!(r.imported.is_empty(), "{:?}", r.imported);
        o.category = None;
        o.names.insert(src.join("tok").display().to_string(), "../tok".into());
        let r = import(&store, &types, &[src.join("tok").display().to_string()], &o).unwrap();
        assert!(r.imported.is_empty(), "{:?}", r.imported);
        assert!(store.list().unwrap().is_empty());
    }
}
