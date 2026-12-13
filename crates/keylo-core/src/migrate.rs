//! One-time upgrade of a vault to **path identity**: a secret's name becomes its full category path
//! (`orbit/android-signing/keystore`), not a bare leaf with the category kept in a side attribute.
//!
//! The store-level re-keying lives in [`crate::store::SecretStore::migrate_to_paths`]; this module
//! wires it into launch and, crucially, rewrites the things that *referenced a secret by name* so a
//! grant or a headless choice doesn't silently stop matching after the rename:
//!   - access-key per-secret grants ([`crate::access::AccessKey::secrets`]);
//!   - the headless keep-in-sync set ([`crate::headless::HeadlessPlan`]).
//!
//! It runs at most once per vault: [`KeyloConfig::paths_migrated`] is set afterwards so later
//! launches skip the store scan. Idempotent and safe either way — re-running finds nothing to do.

use std::path::Path;

use crate::config::KeyloConfig;
use crate::eq_ic;
use crate::headless::HeadlessPlan;
use crate::store::SecretStore;
use crate::Result;

/// Set (in state.json) once a pass has also moved secrets whose path was already taken.
const LEFTOVERS_MARK: &str = "pathsMigratedKeepBoth";

/// The result of a migration pass: the `(old, new)` secret renames applied, so a caller can log them.
#[derive(Debug, Default, Clone)]
pub struct Migration {
    pub renames: Vec<(String, String)>,
    pub grants_rewritten: usize,
    pub headless_rewritten: usize,
}

impl Migration {
    pub fn is_empty(&self) -> bool {
        self.renames.is_empty()
    }
}

/// Runs the path-identity migration unless it has already run for this vault. Re-keys any pre-path
/// secret (a bare name with a category attribute) to `category/leaf`, then rewrites access-key grants
/// and the headless set that named the old spelling. Marks the config migrated and saves it to `dir`.
///
/// Never reads or decrypts a secret value (re-keying carries the encrypted blob verbatim), so it is
/// safe to call before the identity gate, at launch.
pub fn to_paths_if_needed(store: &SecretStore, config: &mut KeyloConfig, dir: &Path) -> Result<Migration> {
    // Earlier versions left a secret behind when its new path was taken: a vault migrated by one of
    // them gets one more pass, which keeps both ("name (2)").
    let leftovers_done = crate::policy::state_in(dir).get(LEFTOVERS_MARK).and_then(serde_json::Value::as_bool) == Some(true);
    if config.paths_migrated && leftovers_done {
        return Ok(Migration::default());
    }

    let renames = store.migrate_to_paths()?;
    let grants_rewritten = rewrite_grants(config, &renames);
    let headless_rewritten = HeadlessPlan::in_dir(dir).rename_many(&renames)?;

    config.paths_migrated = true;
    // Grants are policy (signed); the "done" mark is bookkeeping (state.json), so a vault with nothing
    // to rewrite needs no approval at launch.
    if grants_rewritten > 0 {
        config.save_to(dir)?;
    }
    crate::policy::set_state_in(dir, "pathsMigrated", serde_json::Value::Bool(true))?;
    crate::policy::set_state_in(dir, LEFTOVERS_MARK, serde_json::Value::Bool(true))?;

    Ok(Migration { renames, grants_rewritten, headless_rewritten })
}

/// Rewrites every access key's per-secret grant list, mapping an old name to its new path. Category
/// grants are untouched: the migration re-keys secrets, not categories, so a category path still
/// covers its subtree. Returns how many individual grant entries changed. Also used by every move
/// ([`crate::relocate`]).
pub(crate) fn rewrite_grants(config: &mut KeyloConfig, renames: &[(String, String)]) -> usize {
    if renames.is_empty() {
        return 0;
    }
    let mut changed = 0;
    // Access keys and the apps Keylo launches grant secrets the same way.
    // A key's one-time code grants follow their logins too.
    let lists = config
        .access_keys
        .iter_mut()
        .flat_map(|k| [&mut k.secrets, &mut k.codes])
        .chain(config.apps.iter_mut().map(|a| &mut a.secrets));
    for secrets in lists {
        for entry in secrets.iter_mut() {
            if let Some((_, new)) = renames.iter().find(|(old, _)| eq_ic(old, entry)) {
                if entry != new {
                    *entry = new.clone();
                    changed += 1;
                }
            }
        }
        // A move onto a name the key already granted leaves one entry.
        let mut seen: Vec<String> = Vec::new();
        secrets.retain(|s| {
            let fresh = !seen.iter().any(|x| eq_ic(x, s));
            seen.push(s.clone());
            fresh
        });
    }
    changed
}

/// Rewrites every access key's folder grants for folder moves `(from, to)`: a grant on `from` or a
/// folder under it follows the folder to `to`. With `keep_old` (a folder only partly moved), the
/// grant is added for the new path and kept for the old, so the key covers the same secrets as
/// before wherever they are. Returns how many grant entries changed or were added.
pub(crate) fn rewrite_folder_grants(config: &mut KeyloConfig, folders: &[(String, String)], keep_old: &[bool]) -> usize {
    let mut changed = 0;
    for key in &mut config.access_keys {
        changed += rewrite_paths(&mut key.categories, folders, keep_old);
    }
    for app in &mut config.apps {
        changed += rewrite_paths(&mut app.categories, folders, keep_old);
    }
    changed
}

/// Rewrites a list of folder paths for folder moves (see [`rewrite_folder_grants`]); returns how many
/// entries changed or were added.
pub(crate) fn rewrite_paths(list: &mut Vec<String>, folders: &[(String, String)], keep_old: &[bool]) -> usize {
    let mut changed = 0;
    let mut out: Vec<String> = Vec::new();
    for entry in list.iter() {
        let hit = folders.iter().enumerate().find_map(|(i, (from, to))| {
            crate::category::rename_path(entry, from, to).map(|p| (p, keep_old.get(i).copied().unwrap_or(false)))
        });
        match hit {
            Some((new, keep)) if new != *entry => {
                if keep {
                    out.push(entry.clone());
                }
                out.push(new);
                changed += 1;
            }
            _ => out.push(entry.clone()),
        }
    }
    let mut seen: Vec<String> = Vec::new();
    out.retain(|s| {
        let fresh = !seen.iter().any(|x| eq_ic(x, s));
        seen.push(s.clone());
        fresh
    });
    *list = out;
    changed
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing;
    use chrono::Local;

    fn key_granting(secrets: &[&str]) -> crate::access::AccessKey {
        crate::access::AccessKey {
            id: "k1".into(),
            name: "ci".into(),
            hash: "x".into(),
            scope: crate::access::KeyScope::Selected,
            categories: vec![],
            secrets: secrets.iter().map(|s| s.to_string()).collect(),
            created: Local::now().fixed_offset(),
            expires: None,
            sandboxed: false,
            changes: Default::default(),
            app: None,
            codes: vec![],
        }
    }

    #[test]
    fn migrates_rekeys_and_rewrites_a_grant_and_headless_entry() {
        let dir = testing::setup();
        let prefix = testing::prefix();
        let store = SecretStore::new(Some(&dir), Some(&prefix));

        // A pre-path secret: a bare leaf name carrying only a category attribute.
        store.save_legacy_for_test("android-signing", "orbit");

        // Something granted it, and it was in the headless set, under the old bare name.
        let mut config = KeyloConfig::default();
        config.access_keys.push(key_granting(&["android-signing"]));
        HeadlessPlan::in_dir(&dir).add("android-signing", true).unwrap();

        let result = to_paths_if_needed(&store, &mut config, &dir).unwrap();

        assert_eq!(result.renames, vec![("android-signing".to_string(), "orbit/android-signing".to_string())]);
        assert_eq!(result.grants_rewritten, 1);
        assert_eq!(result.headless_rewritten, 1);

        // The secret now lives at its path, the grant and headless entry follow it, and the marker is set.
        assert!(store.find("orbit/android-signing").unwrap().is_some());
        assert_eq!(config.access_keys[0].secrets, vec!["orbit/android-signing".to_string()]);
        assert_eq!(HeadlessPlan::in_dir(&dir).names(), vec!["orbit/android-signing".to_string()]);
        assert!(config.paths_migrated);
    }

    #[test]
    fn the_grant_still_covers_the_secret_after_migration() {
        let dir = testing::setup();
        let prefix = testing::prefix();
        let store = SecretStore::new(Some(&dir), Some(&prefix));
        store.save_legacy_for_test("github", "work");

        let mut config = KeyloConfig::default();
        config.access_keys.push(key_granting(&["github"]));
        to_paths_if_needed(&store, &mut config, &dir).unwrap();

        let secret = store.find("work/github").unwrap().unwrap();
        assert!(config.access_keys[0].covers(&secret), "the rewritten grant should still cover the secret");
    }

    #[test]
    fn a_secret_whose_path_is_taken_is_kept_beside_it() {
        let dir = testing::setup();
        let prefix = testing::prefix();
        let store = SecretStore::new(Some(&dir), Some(&prefix));
        let taken = crate::secrets::SecretDraft { name: "Chrome/site.com".into(), value: zeroize::Zeroizing::new(b"new".to_vec()), ..Default::default() };
        store.save(&taken, None).unwrap();
        store.save_legacy_for_test("site.com", "Chrome");

        // A vault an earlier version migrated (it skipped the leftover): one more pass moves it.
        let mut config = KeyloConfig { paths_migrated: true, ..Default::default() };
        let result = to_paths_if_needed(&store, &mut config, &dir).unwrap();
        assert_eq!(result.renames, vec![("site.com".to_string(), "Chrome/site.com (2)".to_string())]);
        assert!(store.find("site.com").unwrap().is_none());
        assert!(store.find("Chrome/site.com").unwrap().is_some());
        assert!(store.find("Chrome/site.com (2)").unwrap().is_some());
        // And only once.
        store.save_legacy_for_test("other.com", "Chrome");
        assert!(to_paths_if_needed(&store, &mut config, &dir).unwrap().is_empty());
    }

    #[test]
    fn is_a_no_op_once_migrated() {
        let dir = testing::setup();
        let prefix = testing::prefix();
        let store = SecretStore::new(Some(&dir), Some(&prefix));
        store.save_legacy_for_test("token", "ci");

        let mut config = KeyloConfig::default();
        assert!(!to_paths_if_needed(&store, &mut config, &dir).unwrap().is_empty());
        // Marker set → a second pass does nothing, even though a fresh legacy secret appears.
        store.save_legacy_for_test("another", "ci");
        let second = to_paths_if_needed(&store, &mut config, &dir).unwrap();
        assert!(second.is_empty());
        assert!(store.find("another").unwrap().is_some(), "left alone: the marker short-circuits the scan");
    }
}
