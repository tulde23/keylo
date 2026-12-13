//! Managing tags: adding and removing them on one secret or many, listing every tag with how many
//! secrets have it, and renaming or deleting a tag everywhere.
//!
//! A secret's tags are stored together in one item attribute, one per line (see
//! [`crate::store::normalize_tags`]). Windows Credential Manager keeps at most 256 bytes in one
//! attribute, so a secret has at most [`MAX_TAGS`] tags of up to [`MAX_TAG_LENGTH`] characters,
//! and [`MAX_TAGS_BYTES`] in all. Every platform keeps the same limits, so tags sync as they are.
//!
//! Tags ignore case: "Work" and "work" are one tag, and a secret keeps the spelling it got first.
//! Renaming a tag can change its spelling ("work" → "Work"). Search's `tag:` ignores case too (and
//! spaces and punctuation, and matches part of a tag; see [`crate::search`]).
//!
//! Changing tags never reads or rewrites a secret's value ([`SecretStore::set_tags`]).

use serde::Serialize;

use crate::error::{Error, Result};
use crate::secrets::SecretInfo;
use crate::store::{SecretStore, MAX_TAGS, MAX_TAGS_BYTES, MAX_TAG_LENGTH};

/// Why the tags can't all be kept, said plainly (used in errors).
fn why_limited() -> String {
    format!("A secret's tags are stored together in one {MAX_TAGS_BYTES}-byte attribute, the most Windows Credential Manager keeps")
}

/// One tag as stored: trimmed, inner spaces and line breaks collapsed to one space. An error when
/// it's longer than [`MAX_TAG_LENGTH`] characters. `None` when nothing is left (blank).
pub fn clean(raw: &str) -> Result<Option<String>> {
    let tag = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    if tag.is_empty() {
        return Ok(None);
    }
    let n = tag.chars().count();
    if n > MAX_TAG_LENGTH {
        return Err(Error::msg(format!("The tag '{tag}' is {n} characters long. A tag can be up to {MAX_TAG_LENGTH}.")));
    }
    Ok(Some(tag))
}

/// Whether two tags are the same tag (case ignored).
pub fn same(a: &str, b: &str) -> bool {
    a == b || a.to_lowercase() == b.to_lowercase()
}

/// A secret's tags, checked strictly for an edit: each [`clean`]ed, blanks and repeats (case
/// ignored, the first spelling kept) dropped, in the order given. An error that says why when there
/// are more than [`MAX_TAGS`] or they don't fit [`MAX_TAGS_BYTES`] together. (Imports use the
/// forgiving [`crate::store::normalize_tags`], which keeps what fits.)
pub fn check<S: AsRef<str>>(tags: &[S]) -> Result<Vec<String>> {
    let mut out: Vec<String> = Vec::new();
    for t in tags {
        if let Some(tag) = clean(t.as_ref())? {
            if !out.iter().any(|o| same(o, &tag)) {
                out.push(tag);
            }
        }
    }
    if out.len() > MAX_TAGS {
        return Err(Error::msg(format!("A secret can have up to {MAX_TAGS} tags, and this would give it {}. {}.", out.len(), why_limited())));
    }
    let bytes = out.join("\n").len();
    if bytes > MAX_TAGS_BYTES {
        return Err(Error::msg(format!(
            "These tags are too long together ({bytes} bytes). {}: remove a tag or use shorter ones.",
            why_limited()
        )));
    }
    Ok(out)
}

/// `current` with `add` added (at the end) and `remove` taken away, case ignored. Not checked.
pub fn edited(current: &[String], add: &[String], remove: &[String]) -> Vec<String> {
    let mut out: Vec<String> = current.iter().filter(|t| !remove.iter().any(|r| same(r.trim(), t))).cloned().collect();
    for a in add {
        if !out.iter().any(|o| same(o, a.trim())) {
            out.push(a.clone());
        }
    }
    out
}

/// One tag and how many secrets have it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TagCount {
    /// The spelling most of its secrets use (the first alphabetically on a tie).
    pub tag: String,
    pub count: usize,
}

/// Every tag `secrets` have, with how many have each, by name (case ignored).
pub fn counts(secrets: &[SecretInfo]) -> Vec<TagCount> {
    // Key: lower case; value: the spellings seen, with their counts.
    let mut groups: std::collections::BTreeMap<String, Vec<(String, usize)>> = Default::default();
    for s in secrets {
        for t in &s.tags {
            let spellings = groups.entry(t.to_lowercase()).or_default();
            match spellings.iter_mut().find(|(sp, _)| sp == t) {
                Some(e) => e.1 += 1,
                None => spellings.push((t.clone(), 1)),
            }
        }
    }
    groups
        .into_values()
        .map(|mut spellings| {
            let count = spellings.iter().map(|(_, n)| n).sum();
            spellings.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
            TagCount { tag: spellings.swap_remove(0).0, count }
        })
        .collect()
}

/// A secret a tag change left alone, and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Skipped {
    pub name: String,
    pub reason: String,
}

/// What a change to many secrets' tags did.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Outcome {
    /// The secrets whose tags changed.
    pub changed: Vec<String>,
    /// The ones that would have changed but couldn't (too many tags, say).
    pub skipped: Vec<Skipped>,
}

impl Outcome {
    /// A line for people: "Changed 3 secrets. Skipped 1: …".
    pub fn summary(&self) -> String {
        let mut out = match self.changed.len() {
            0 => "No secrets changed.".to_string(),
            1 => "Changed 1 secret.".to_string(),
            n => format!("Changed {n} secrets."),
        };
        for s in &self.skipped {
            out.push_str(&format!("\nSkipped '{}': {}", s.name, s.reason));
        }
        out
    }
}

/// Applies `edit` to the tags of each secret in `secrets` (by full path), writing only those whose
/// tags change. A secret that can't take its new tags is skipped with the reason; one that's gone
/// is skipped too. Values are never read.
pub fn edit_each(store: &SecretStore, secrets: &[String], edit: impl Fn(&[String]) -> Vec<String>) -> Result<Outcome> {
    let mut out = Outcome::default();
    for name in secrets {
        let Some(info) = store.find(name)? else {
            out.skipped.push(Skipped { name: name.clone(), reason: "It no longer exists.".into() });
            continue;
        };
        let after = edit(&info.tags);
        let unchanged = after.len() == info.tags.len() && after.iter().zip(&info.tags).all(|(a, b)| a == b);
        if unchanged {
            continue;
        }
        match store.set_tags(&info.name, &after) {
            Ok(saved) if saved.tags == info.tags => {}
            Ok(_) => out.changed.push(info.name.clone()),
            Err(e) => out.skipped.push(Skipped { name: info.name.clone(), reason: e.to_string() }),
        }
    }
    Ok(out)
}

/// Adds `add` and removes `remove` on each of `secrets` (case ignored). `add` is checked first, so
/// a tag that's too long fails before anything changes.
pub fn add_and_remove(store: &SecretStore, secrets: &[String], add: &[String], remove: &[String]) -> Result<Outcome> {
    let add = check_each(add)?;
    let remove: Vec<String> = remove.iter().filter_map(|r| clean(r).ok().flatten().or_else(|| Some(r.trim().to_string()).filter(|r| !r.is_empty()))).collect();
    if add.is_empty() && remove.is_empty() {
        return Err(Error::msg("Name at least one tag."));
    }
    edit_each(store, secrets, |current| edited(current, &add, &remove))
}

/// Each tag [`clean`]ed (an error for one that's too long), blanks dropped. Not checked together.
fn check_each(tags: &[String]) -> Result<Vec<String>> {
    let mut out = Vec::new();
    for t in tags {
        if let Some(t) = clean(t)? {
            out.push(t);
        }
    }
    Ok(out)
}

/// The names of the secrets in `among` that have `tag` (case ignored).
pub fn having(among: &[SecretInfo], tag: &str) -> Vec<String> {
    let tag = tag.trim();
    among.iter().filter(|s| s.tags.iter().any(|t| same(t, tag))).map(|s| s.name.clone()).collect()
}

/// Renames `from` to `to` on every secret in `among` that has it, in place (its position kept). A
/// secret that already has `to` just loses `from`. Changing only the case is a rename too.
pub fn rename(store: &SecretStore, among: &[SecretInfo], from: &str, to: &str) -> Result<Outcome> {
    let from = from.trim();
    let Some(to) = clean(to)? else { return Err(Error::msg("The new tag name is blank.")) };
    if from.is_empty() {
        return Err(Error::msg("Name the tag to rename."));
    }
    let names = having(among, from);
    if names.is_empty() {
        return Err(Error::msg(format!("No secret has the tag '{from}'.")));
    }
    edit_each(store, &names, |current| {
        let mut out: Vec<String> = Vec::new();
        for t in current {
            let next = if same(t, from) { to.clone() } else { t.clone() };
            // `to` may already be there (before or after): keep one.
            if let Some(i) = out.iter().position(|o| same(o, &next)) {
                if same(t, from) {
                    out[i] = to.clone();
                }
                continue;
            }
            out.push(next);
        }
        out
    })
}

/// Removes `tag` from every secret in `among` that has it.
pub fn delete(store: &SecretStore, among: &[SecretInfo], tag: &str) -> Result<Outcome> {
    let tag = tag.trim();
    let names = having(among, tag);
    if names.is_empty() {
        return Err(Error::msg(format!("No secret has the tag '{tag}'.")));
    }
    edit_each(store, &names, |current| current.iter().filter(|t| !same(t, tag)).cloned().collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secrets::SecretDraft;
    use crate::testing;

    fn store() -> SecretStore {
        let dir = testing::setup();
        SecretStore::new(Some(&dir), Some(&testing::prefix()))
    }

    fn draft(name: &str, value: &[u8]) -> SecretDraft {
        SecretDraft { name: name.into(), value: zeroize::Zeroizing::new(value.to_vec()), ..Default::default() }
    }

    fn save(store: &SecretStore, name: &str, tags: &[&str]) {
        let mut d = draft(name, b"value");
        d.tags = Some(tags.iter().map(|t| t.to_string()).collect());
        store.save(&d, None).unwrap();
    }

    fn tags_of(store: &SecretStore, name: &str) -> Vec<String> {
        store.find(name).unwrap().unwrap().tags
    }

    #[test]
    fn check_tidies_and_explains_the_limits() {
        assert_eq!(check(&["  Work  Stuff ", "work stuff", "", "dev"]).unwrap(), ["Work Stuff", "dev"]);
        let long = "x".repeat(MAX_TAG_LENGTH + 1);
        let e = check(&[long.as_str()]).unwrap_err().to_string();
        assert!(e.contains("41 characters") && e.contains("up to 40"), "{e}");
        let many: Vec<String> = (0..=MAX_TAGS).map(|i| format!("t{i}")).collect();
        let e = check(&many).unwrap_err().to_string();
        assert!(e.contains("up to 16 tags") && e.contains("Windows Credential Manager"), "{e}");
        // 16 tags of 20 characters: under the count, over the bytes.
        let wide: Vec<String> = (0..MAX_TAGS).map(|i| format!("{i:02}{}", "y".repeat(18))).collect();
        let e = check(&wide).unwrap_err().to_string();
        assert!(e.contains("256-byte") && e.contains("bytes"), "{e}");
        // Exactly at the limits is fine.
        let fits: Vec<String> = (0..MAX_TAGS).map(|i| format!("{i:02}{}", "z".repeat(13))).collect();
        assert_eq!(fits.join("\n").len(), MAX_TAGS_BYTES - 1);
        assert_eq!(check(&fits).unwrap().len(), MAX_TAGS);
    }

    #[test]
    fn set_add_remove_on_one_secret_keeps_the_value() {
        let s = store();
        save(&s, "api", &["1password"]);
        let saved = s.set_tags("api", &["work", "Work", " ci "]).unwrap();
        assert_eq!(saved.tags, ["work", "ci"]);
        assert_eq!(&s.get("api").unwrap().value[..], b"value", "the value is untouched");
        add_and_remove(&s, &["api".to_string()], &["deploy".into()], &["WORK".into()]).unwrap();
        assert_eq!(tags_of(&s, "api"), ["ci", "deploy"]);
        assert!(s.set_tags("api", &Vec::<String>::new()).unwrap().tags.is_empty());
        assert!(s.set_tags("api", &["x".repeat(41)]).is_err());
        assert!(matches!(s.set_tags("nope", &["a"]), Err(Error::NotFound(_))));
    }

    #[test]
    fn an_edit_of_details_or_value_keeps_tags() {
        let s = store();
        save(&s, "api", &["ci"]);
        s.update_details("api", None, Some("key"), None).unwrap();
        assert_eq!(tags_of(&s, "api"), ["ci"], "a restyle keeps tags");
        s.save(&draft("api", b"v2"), Some("api")).unwrap();
        assert_eq!(tags_of(&s, "api"), ["ci"], "a value change keeps tags");
    }

    #[test]
    fn counts_group_by_case_and_take_the_common_spelling() {
        let s = store();
        save(&s, "a", &["Work", "1password"]);
        save(&s, "b", &["work"]);
        save(&s, "c", &["work", "ci"]);
        let all = s.list().unwrap();
        assert_eq!(
            counts(&all),
            vec![
                TagCount { tag: "1password".into(), count: 1 },
                TagCount { tag: "ci".into(), count: 1 },
                TagCount { tag: "work".into(), count: 3 },
            ]
        );
        assert_eq!(having(&all, "WORK").len(), 3);
    }

    #[test]
    fn bulk_rename_and_delete() {
        let s = store();
        save(&s, "a", &["1password", "work"]);
        save(&s, "b", &["1Password"]);
        save(&s, "c", &["ci"]);
        let names = vec!["a".to_string(), "b".to_string(), "c".to_string()];
        let out = add_and_remove(&s, &names, &["imported".into()], &[]).unwrap();
        assert_eq!(out.changed.len(), 3);

        // Rename keeps the position; onto a tag the secret already has, it merges.
        let out = rename(&s, &s.list().unwrap(), "1PASSWORD", "work").unwrap();
        assert_eq!(out.changed, ["a", "b"]);
        assert_eq!(tags_of(&s, "a"), ["work", "imported"]);
        assert_eq!(tags_of(&s, "b"), ["work", "imported"]);
        // Case only.
        rename(&s, &s.list().unwrap(), "work", "Work").unwrap();
        assert_eq!(tags_of(&s, "a"), ["Work", "imported"]);

        let out = delete(&s, &s.list().unwrap(), "IMPORTED").unwrap();
        assert_eq!(out.changed.len(), 3);
        assert_eq!(tags_of(&s, "c"), ["ci"]);
        assert!(delete(&s, &s.list().unwrap(), "imported").is_err(), "no secret has it any more");
        assert!(rename(&s, &s.list().unwrap(), "ci", "  ").is_err());
    }

    #[test]
    fn a_secret_that_cant_take_more_is_skipped_with_the_reason() {
        let s = store();
        let full: Vec<String> = (0..MAX_TAGS).map(|i| format!("t{i}")).collect();
        let mut d = draft("full", b"v");
        d.tags = Some(full.clone());
        s.save(&d, None).unwrap();
        save(&s, "roomy", &[]);
        let out = add_and_remove(&s, &["full".into(), "roomy".into()], &["new".into()], &[]).unwrap();
        assert_eq!(out.changed, ["roomy"]);
        assert_eq!(out.skipped.len(), 1);
        assert!(out.skipped[0].reason.contains("up to 16 tags"), "{}", out.skipped[0].reason);
        assert!(out.summary().contains("Skipped 'full'"));
        assert_eq!(tags_of(&s, "full"), full);
        assert!(add_and_remove(&s, &["roomy".into()], &["y".repeat(41)], &[]).is_err(), "a long tag fails up front");
    }
}
