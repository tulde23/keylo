//! Rule changes waiting for review on the phone (see keylo_core::sync and keylo_core::policy, "Sync"):
//! looser rules that arrived from another device are held, not applied, until the person reviews
//! them here. The same review as the desktop's (app/src-tauri/src/policy.rs): a secret's rules are
//! accepted as they arrived, or left held (the secret stays blocked here until they're accepted, or
//! changed in Keylo on a computer); folder rules are accepted, or discarded (the rules last approved
//! here are put back).
//!
//! Applying one loosens what's allowed, so the app confirms it's you first (as for approving a
//! device). Rust can't ask on a phone; these trust that the app did.

use std::collections::{BTreeMap, BTreeSet};

use keylo_core::policy;

use crate::{ensure_unlocked, KeyloError, Result, Vault};

/// One rule a held change would change.
#[derive(Debug, Clone, uniffi::Record)]
pub struct HeldRule {
    /// The secret or folder it's for ("work/aws/console", "work").
    pub subject: String,
    /// Which rule: "Sites", "Tools" or "Only in the Keylo app".
    pub rule: String,
    /// What applies here now, in words.
    pub now: String,
    /// What the other device sent, in words.
    pub proposed: String,
}

/// A change to Keylo's rules waiting for review on this phone.
#[derive(Debug, Clone, uniffi::Record)]
pub struct HeldChange {
    /// What to pass to [`Vault::apply_held_change`] and [`Vault::reject_held_change`].
    pub id: String,
    /// "secret" (one secret's rules) or "folders" (folder rules; other settings files too).
    pub kind: String,
    /// The secret's path, or the settings file ("categories.json").
    pub name: String,
    /// The device it came from; none when it was changed outside Keylo on this phone.
    pub from_device: Option<String>,
    /// When it changed (milliseconds since 1970), if known: when the secret was last changed, or when
    /// the file arrived here.
    pub changed_ms: Option<i64>,
    /// What it changes. Empty when Keylo can't say in rules (a settings file other than folder rules).
    pub rules: Vec<HeldRule>,
}

const SECRET: &str = "secret:";
const DOCUMENT: &str = "document:";

/// A list of allowlist entries in words: empty means anything goes.
fn list_words(rules: &[String], anything: &str) -> String {
    let rules: Vec<&str> = rules.iter().map(|r| r.trim()).filter(|r| !r.is_empty()).collect();
    if rules.is_empty() {
        anything.to_string()
    } else {
        rules.join(", ")
    }
}

fn app_only_words(visibility: Option<&str>) -> String {
    match keylo_core::visibility::normalize(visibility) {
        Some(v) if v == keylo_core::visibility::APP => "Yes".into(),
        Some(_) => "No: agents can use it".into(),
        None => "As its type sets it".into(),
    }
}

/// A folder's rules in `categories.json`: (sites, tools, app only).
type FolderRules = (Vec<String>, Vec<String>, bool);

fn folder_rules(text: Option<&str>) -> BTreeMap<String, FolderRules> {
    let text = text.unwrap_or("").trim_start_matches('\u{feff}');
    let map: BTreeMap<String, serde_json::Value> = serde_json::from_str(text).unwrap_or_default();
    let list = |v: Option<&serde_json::Value>| -> Vec<String> {
        v.and_then(|v| v.as_array()).map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect()).unwrap_or_default()
    };
    map.into_iter()
        .map(|(name, p)| {
            let app = p.get("appOnly").and_then(serde_json::Value::as_bool).unwrap_or(false);
            (name, (list(p.get("egress")), list(p.get("commands")), app))
        })
        .filter(|(_, (e, c, a))| !e.is_empty() || !c.is_empty() || *a)
        .collect()
}

/// What changes between the folder rules in effect and the ones waiting, folder by folder.
fn folder_changes(good: Option<&str>, on_disk: Option<&str>) -> Vec<HeldRule> {
    let before = folder_rules(good);
    let after = folder_rules(on_disk);
    let none: FolderRules = (Vec::new(), Vec::new(), false);
    let folders: BTreeSet<&String> = before.keys().chain(after.keys()).collect();
    let mut out = Vec::new();
    for f in folders {
        let b = before.get(f).unwrap_or(&none);
        let a = after.get(f).unwrap_or(&none);
        let set = |l: &[String]| l.iter().map(|r| r.trim().to_ascii_lowercase()).collect::<BTreeSet<_>>();
        if set(&b.0) != set(&a.0) {
            out.push(HeldRule { subject: f.clone(), rule: "Sites".into(), now: list_words(&b.0, "Any site"), proposed: list_words(&a.0, "Any site") });
        }
        if set(&b.1) != set(&a.1) {
            out.push(HeldRule { subject: f.clone(), rule: "Tools".into(), now: list_words(&b.1, "Any tool"), proposed: list_words(&a.1, "Any tool") });
        }
        if b.2 != a.2 {
            let yes = |on: bool| if on { "Yes" } else { "No" }.to_string();
            out.push(HeldRule { subject: f.clone(), rule: "Only in the Keylo app".into(), now: yes(b.2), proposed: yes(a.2) });
        }
    }
    out
}

fn modified_ms(path: &std::path::Path) -> Option<i64> {
    let t = std::fs::metadata(path).ok()?.modified().ok()?;
    Some(t.duration_since(std::time::UNIX_EPOCH).ok()?.as_millis() as i64)
}

fn bad_id(id: &str) -> KeyloError {
    KeyloError::NotFound { message: format!("There's no change waiting for review called '{id}'.") }
}

#[uniffi::export]
impl Vault {
    /// The rule changes waiting for review here: looser rules another device sent, and any rules
    /// changed outside Keylo on this phone. No values. Cheap enough to call for a badge.
    pub fn held_changes(&self) -> Result<Vec<HeldChange>> {
        ensure_unlocked()?;
        let held = policy::held_by_sync(&self.dir);
        let mut out = Vec::new();
        for doc in policy::status().into_iter().filter(|d| matches!(d.status, policy::Status::Restored | policy::Status::Untrusted)) {
            let rules = if doc.name == "categories.json" {
                let (on_disk, good) = policy::review(&doc.name)?;
                folder_changes(good.as_deref(), on_disk.as_deref())
            } else {
                Vec::new()
            };
            out.push(HeldChange {
                id: format!("{DOCUMENT}{}", doc.name),
                kind: "folders".into(),
                changed_ms: modified_ms(&self.dir.join(&doc.name)),
                from_device: doc.from_sync.or_else(|| held.documents.get(&doc.name).cloned()),
                name: doc.name,
                rules,
            });
        }
        for s in self.store.list()?.into_iter().filter(|s| s.policy_tampered) {
            let Some(stored) = self.store.stored_policy(&s.name)? else { continue };
            let blocked = "Blocked until you review".to_string();
            let rules = vec![
                HeldRule { subject: s.name.clone(), rule: "Sites".into(), now: blocked.clone(), proposed: list_words(&stored.egress, "Any site") },
                HeldRule { subject: s.name.clone(), rule: "Tools".into(), now: blocked.clone(), proposed: list_words(&stored.commands, "Any tool") },
                HeldRule { subject: s.name.clone(), rule: "Only in the Keylo app".into(), now: blocked, proposed: app_only_words(stored.visibility.as_deref()) },
            ];
            out.push(HeldChange {
                id: format!("{SECRET}{}", s.name),
                kind: "secret".into(),
                from_device: held.secrets.get(&s.name.to_lowercase()).cloned(),
                changed_ms: Some(s.updated_at.timestamp_millis()),
                name: s.name,
                rules,
            });
        }
        Ok(out)
    }

    /// Applies a held change as it arrived: the looser rules take effect here. The app confirms it's
    /// you first.
    pub fn apply_held_change(&self, id: String) -> Result<()> {
        ensure_unlocked()?;
        let result = if let Some(name) = id.strip_prefix(SECRET) {
            self.store.accept_policy(name)
        } else if let Some(name) = id.strip_prefix(DOCUMENT) {
            policy::accept(name)
        } else {
            return Err(bad_id(&id));
        };
        policy::end_session();
        Ok(result?)
    }

    /// Turns a held folder-rule change down: the folder rules last approved here are put back (and go
    /// to your other devices on the next sync). Not for a secret: one whose change is held is already
    /// blocked here until it's applied or its rules are changed in Keylo on a computer, and re-saving
    /// it stricter would cut every device off from it. The app confirms with the person first.
    pub fn reject_held_change(&self, id: String) -> Result<()> {
        ensure_unlocked()?;
        let result = if id.starts_with(SECRET) {
            return Err(KeyloError::Failed {
                message: "Keep it held: it stays blocked here until you apply it, or change its rules in Keylo on your computer.".into(),
            });
        } else if let Some(name) = id.strip_prefix(DOCUMENT) {
            policy::discard(name)
        } else {
            return Err(bad_id(&id));
        };
        policy::end_session();
        Ok(result?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folder_changes_name_each_folder_and_rule() {
        let good = r#"{"work": {"egress": ["api.example.com"], "icon": "Folder24"}, "home": {"appOnly": true}}"#;
        let disk = r#"{"work": {"egress": ["api.example.com", "evil.example.net"]}, "home": {}}"#;
        let c = folder_changes(Some(good), Some(disk));
        assert_eq!(c.len(), 2, "{c:?}");
        assert_eq!((c[0].subject.as_str(), c[0].rule.as_str(), c[0].now.as_str()), ("home", "Only in the Keylo app", "Yes"));
        assert_eq!((c[1].subject.as_str(), c[1].rule.as_str()), ("work", "Sites"));
        assert_eq!(c[1].proposed, "api.example.com, evil.example.net");
        // Deleted: every folder's rules go.
        let gone = folder_changes(Some(good), None);
        assert!(gone.iter().any(|r| r.subject == "work" && r.proposed == "Any site"));
        // Only a style changed: nothing to review in rules.
        assert!(folder_changes(Some(good), Some(r#"{"work": {"egress": ["API.example.com"], "icon": "x"}, "home": {"appOnly": true}}"#)).is_empty());
    }
}
