//! Doctor on the phone: find duplicates and stale copies, then combine them, rename look-alikes, or
//! leave them be. The same keylo-core calls the desktop's Doctor makes (app/src-tauri/src/doctor.rs:
//! doctor::scan, doctor::merge, doctor::dismiss and a relocate for "Rename both"), so a cleanup on
//! either syncs to the other and "Not duplicates" is remembered on both.
//!
//! The scan compares values (as digests) and combining moves them, so the app confirms it's you first
//! (`authenticate()` in mobile/src/keylo.ts). Combining secrets that rules name changes signed policy;
//! the desktop asks for an approval there, and on the phone that confirmation stands in for it.

use std::collections::HashMap;

use keylo_core::doctor;
use keylo_core::relocate::{Relocator, Request};
use keylo_core::types::SecretTypeCatalog;

use crate::{ensure_unlocked, Result, Vault};

/// One secret in a group (no values).
#[derive(Debug, Clone, uniffi::Record)]
pub struct DoctorMember {
    pub name: String,
    pub title: String,
    pub folder: Option<String>,
    /// "Login", "Link" or "Secret".
    pub type_name: String,
    pub site: Option<String>,
    pub username: Option<String>,
    pub icon: Option<String>,
    pub color: Option<String>,
    /// A link to another vault: it can't be renamed, and combining into it keeps reading the live value.
    pub linked: bool,
    pub changed_ms: i64,
    pub last_used_ms: Option<i64>,
    pub uses: u32,
    /// How many rules (agents, apps, headless, sandboxes) name it.
    pub rules: u32,
}

/// A line of the side-by-side comparison: one value per member (never a password; those show as
/// "Same" or "Different").
#[derive(Debug, Clone, uniffi::Record)]
pub struct DoctorRow {
    pub label: String,
    pub values: Vec<String>,
    pub differs: bool,
    /// The field this row shows when combining can take it from any of them ("username",
    /// "password"): the person picks whose value the kept secret gets ("Use this").
    pub field: Option<String>,
}

/// A clearer name Doctor suggests for look-alikes that are different accounts.
#[derive(Debug, Clone, uniffi::Record)]
pub struct DoctorRename {
    pub from: String,
    pub to: String,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct DoctorGroup {
    pub id: String,
    /// "same" (nothing is lost by combining), "newer" (same login, other passwords), "linkCopy"
    /// (a copy of a linked secret) or "apart" (look alike, different accounts).
    pub kind: String,
    /// "safe", "check" or "apart".
    pub section: String,
    pub members: Vec<DoctorMember>,
    /// The one Doctor suggests keeping.
    pub keeper: String,
    pub why: String,
    pub detail: String,
    pub rows: Vec<DoctorRow>,
    pub renames: Vec<DoctorRename>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct DoctorReport {
    pub groups: Vec<DoctorGroup>,
    pub safe: u32,
    pub check: u32,
    pub apart: u32,
    /// Secrets that would go if every safe and worth-a-look group were combined.
    pub extra: u32,
    pub checked: u32,
    /// Groups hidden because you said they're not duplicates.
    pub dismissed: u32,
}

/// One field of the kept secret after combining. Secret fields are named, never shown.
#[derive(Debug, Clone, uniffi::Record)]
pub struct DoctorPreviewField {
    pub label: String,
    /// A field that isn't secret (a username, websites one per line); None for a secret one.
    pub value: Option<String>,
    pub secret: bool,
    /// Copied or added to from the others.
    pub changed: bool,
}

/// What combining would leave, without changing anything.
#[derive(Debug, Clone, uniffi::Record)]
pub struct DoctorMergePreview {
    pub keeper: String,
    pub removed: Vec<String>,
    pub fields: Vec<DoctorPreviewField>,
    pub notes: Option<String>,
    pub copied: Vec<String>,
    /// Where each earlier password it keeps comes from.
    pub earlier_from: Vec<String>,
    pub site_rules: Vec<String>,
    pub command_rules: Vec<String>,
    pub app_only: bool,
    pub warnings: Vec<String>,
}

/// What combining did.
#[derive(Debug, Clone, uniffi::Record)]
pub struct DoctorMerged {
    pub keeper: String,
    pub removed: Vec<String>,
    /// Field labels copied into the one kept ("One-time code", "Notes").
    pub copied: Vec<String>,
    /// Earlier passwords kept in its history.
    pub kept_in_history: u32,
    pub warnings: Vec<String>,
}

/// A core duplicate group as the phone sees it.
fn group_out(g: doctor::Group) -> DoctorGroup {
    DoctorGroup {
        id: g.id,
        kind: serde_json::to_value(g.kind).ok().and_then(|v| v.as_str().map(String::from)).unwrap_or_default(),
        section: g.section,
        members: g
            .members
            .into_iter()
            .map(|m| DoctorMember {
                name: m.name,
                title: m.leaf,
                folder: m.folder,
                type_name: m.type_name,
                site: m.site,
                username: m.username,
                icon: m.icon,
                color: m.color,
                linked: m.linked,
                changed_ms: m.changed.timestamp_millis(),
                last_used_ms: m.last_used.map(|d| d.timestamp_millis()),
                uses: m.uses as u32,
                rules: m.rules as u32,
            })
            .collect(),
        keeper: g.keeper,
        why: g.why,
        detail: g.detail,
        rows: g.rows.into_iter().map(|r| DoctorRow { label: r.label, values: r.values, differs: r.differs, field: r.field }).collect(),
        renames: g.renames.into_iter().map(|r| DoctorRename { from: r.from, to: r.to }).collect(),
    }
}

#[uniffi::export]
impl Vault {
    /// Secrets the person picked in the list, compared side by side like a duplicate group, so they
    /// can be combined with doctor_merge.
    pub fn doctor_group_of(&self, names: Vec<String>) -> Result<DoctorGroup> {
        ensure_unlocked()?;
        Ok(group_out(doctor::group_of(&self.store, &SecretTypeCatalog::in_dir(&self.dir), &self.dir, &names)?))
    }

    /// Looks for duplicates and stale copies across the vault.
    pub fn doctor_scan(&self) -> Result<DoctorReport> {
        ensure_unlocked()?;
        let r = doctor::scan(&self.store, &SecretTypeCatalog::in_dir(&self.dir), &self.dir)?;
        let groups = r
            .groups
            .into_iter()
            .map(group_out)
            .collect();
        Ok(DoctorReport {
            groups,
            safe: r.safe as u32,
            check: r.check as u32,
            apart: r.apart as u32,
            extra: r.extra as u32,
            checked: r.checked as u32,
            dismissed: r.dismissed as u32,
        })
    }

    /// What combining `others` into `keeper` would leave, changing nothing. `choices` maps a field id
    /// ("username", "password") to the secret whose value the kept one takes.
    pub fn doctor_merge_preview(&self, keeper: String, others: Vec<String>, choices: HashMap<String, String>) -> Result<DoctorMergePreview> {
        ensure_unlocked()?;
        let p = doctor::merge_preview(&self.store, &SecretTypeCatalog::in_dir(&self.dir), &self.dir, &keeper, &others, &choices.into_iter().collect())?;
        Ok(DoctorMergePreview {
            keeper: p.keeper,
            removed: p.removed,
            fields: p.fields.into_iter().map(|f| DoctorPreviewField { label: f.label, value: f.value, secret: f.secret, changed: f.changed }).collect(),
            notes: p.notes,
            copied: p.copied,
            earlier_from: p.earlier_from,
            site_rules: p.site_rules,
            command_rules: p.command_rules,
            app_only: p.app_only,
            warnings: p.warnings,
        })
    }

    /// Combines `others` into `keeper`: fields only they have are copied in, websites and notes
    /// added up, differing passwords kept in its earlier values, every rule and pin repointed, and
    /// the others deleted. `choices` as for [`Vault::doctor_merge_preview`].
    pub fn doctor_merge(&self, keeper: String, others: Vec<String>, choices: HashMap<String, String>) -> Result<DoctorMerged> {
        ensure_unlocked()?;
        let _acting = keylo_core::changes::acting_as("you (phone)");
        let o = doctor::merge(&self.store, &SecretTypeCatalog::in_dir(&self.dir), &self.dir, &keeper, &others, &choices.into_iter().collect())?;
        Ok(DoctorMerged { keeper: o.keeper, removed: o.removed, copied: o.copied, kept_in_history: o.kept_in_history as u32, warnings: o.warnings })
    }

    /// "Not duplicates" / "Leave as is": not suggested again while it's the same set of secrets.
    pub fn doctor_dismiss(&self, names: Vec<String>) -> Result<()> {
        ensure_unlocked()?;
        doctor::dismiss(&self.dir, &names)?;
        Ok(())
    }

    /// "Rename both": the suggested clearer names, as one move (pins and rules follow). The renamed
    /// set is then remembered as different accounts. Returns how many were renamed.
    pub fn doctor_rename(&self, renames: Vec<DoctorRename>) -> Result<u32> {
        ensure_unlocked()?;
        let relocator = Relocator::new(&self.store, &self.dir).audited("you (phone)");
        let request = Request { secrets: renames.into_iter().map(|r| (r.from, r.to)).collect(), ..Default::default() };
        let plan = relocator.plan(&request)?;
        let outcome = relocator.apply(&plan)?.into_result()?;
        let new_names: Vec<String> = outcome.moved.iter().map(|(_, to)| to.clone()).collect();
        if new_names.len() > 1 {
            let _ = doctor::dismiss(&self.dir, &new_names);
        }
        Ok(new_names.len() as u32)
    }
}
