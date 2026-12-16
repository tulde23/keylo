//! Managing folders on the phone: make one, rename or move it, delete it (keeping what's inside, or
//! with its secrets). The same keylo-core calls the desktop's folder manager makes
//! (app/src-tauri/src/commands.rs: create_category, rename_category, dissolve_category,
//! delete_category), so pins, grants and the folder's own settings follow, and the changes sync the
//! same way.
//!
//! A folder with rules (where agents may send its secrets, which commands may use them) carries
//! signed policy. The desktop asks for approval before moving or deleting one; Rust can't ask on a
//! phone, so the app confirms it's you first (`authenticate()` in mobile/src/keylo.ts), as it does
//! for a secret's "Keylo app only" choice (edit_meta.rs).

use keylo_core::categories::CategoryCatalog;
use keylo_core::relocate::{Relocator, Request};

use crate::{ensure_unlocked, Result, Vault};

/// What moving several secrets into a folder would do, for the question before it.
#[derive(Debug, Clone, uniffi::Record)]
pub struct MovePlan {
    /// Secrets that change folder (one already there doesn't count).
    pub moving: u32,
    /// Pins, rules for agents and other references that follow them.
    pub references: u32,
    /// The move changes rules for agents (signed policy): confirm it's you first.
    pub needs_approval: bool,
}

/// What deleting a folder would touch, for the question before it.
#[derive(Debug, Clone, uniffi::Record)]
pub struct FolderContents {
    /// Secrets in it and in every folder under it.
    pub secrets: u32,
    /// Folders under it, at any depth.
    pub subfolders: u32,
    /// It, or a folder under it, has rules for agents (signed policy): confirm it's you first.
    pub has_rules: bool,
}

/// A folder's settings, for the folder manager's Look and Rules panel.
#[derive(Debug, Clone, uniffi::Record)]
pub struct FolderDetails {
    pub path: String,
    /// A short note about the folder, which agents can read too.
    pub description: Option<String>,
    /// Shown at the top of Secrets.
    pub pinned: bool,
    /// Its own icon and colour (none: it shows the nearest folder above it's).
    pub icon: Option<String>,
    pub color: Option<String>,
    /// Where agents may send its secrets: its own rules and every folder above it's.
    pub egress: Vec<String>,
    /// Which commands may use its secrets, the same way.
    pub commands: Vec<String>,
    /// Only the Keylo app shows its secrets (set here or on a folder above it).
    pub app_only: bool,
    /// The longest description allowed.
    pub description_max: u32,
}

/// How a folder shows: its icon and colour, its own or the nearest folder above it's.
#[derive(uniffi::Record, Clone, Debug)]
pub struct FolderLook {
    pub path: String,
    pub icon: Option<String>,
    pub color: Option<String>,
}

#[uniffi::export]
impl Vault {
    /// Every folder's icon and colour, as the folder tree and list draw them.
    pub fn folder_looks(&self) -> Result<Vec<FolderLook>> {
        ensure_unlocked()?;
        let all = CategoryCatalog::in_dir(&self.dir).all(&self.store.list()?);
        Ok(all.into_iter().map(|c| FolderLook { path: c.name, icon: c.icon, color: c.color }).collect())
    }

    /// A folder's description, pin, style and rules.
    pub fn folder_details(&self, path: String) -> Result<FolderDetails> {
        ensure_unlocked()?;
        let path = path.trim().trim_matches('/').to_string();
        let all = CategoryCatalog::in_dir(&self.dir).all(&self.store.list()?);
        let c = all.into_iter().find(|c| keylo_core::eq_ic(&c.name, &path));
        Ok(match c {
            Some(c) => FolderDetails {
                path: c.name,
                description: c.description,
                pinned: c.pinned,
                icon: c.own_icon,
                color: c.own_color,
                egress: c.inherited_egress,
                commands: c.inherited_commands,
                app_only: c.app_only,
                description_max: keylo_core::categories::MAX_DESCRIPTION_LENGTH as u32,
            },
            None => FolderDetails {
                path,
                description: None,
                pinned: false,
                icon: None,
                color: None,
                egress: vec![],
                commands: vec![],
                app_only: false,
                description_max: keylo_core::categories::MAX_DESCRIPTION_LENGTH as u32,
            },
        })
    }

    /// Sets or clears a folder's description (plain metadata: no approval, can't change a rule).
    pub fn set_folder_description(&self, path: String, description: Option<String>) -> Result<()> {
        ensure_unlocked()?;
        CategoryCatalog::in_dir(&self.dir).set_description(path.trim().trim_matches('/'), description.as_deref())?;
        Ok(())
    }

    /// Pins a folder to the top of Secrets, or unpins it.
    pub fn set_folder_pinned(&self, path: String, pinned: bool) -> Result<()> {
        ensure_unlocked()?;
        CategoryCatalog::in_dir(&self.dir).set_pinned(path.trim().trim_matches('/'), pinned)?;
        Ok(())
    }

    /// The folders pinned to the top of Secrets, A-Z.
    pub fn pinned_folders(&self) -> Result<Vec<String>> {
        ensure_unlocked()?;
        Ok(CategoryCatalog::in_dir(&self.dir).all(&self.store.list()?).into_iter().filter(|c| c.pinned).map(|c| c.name).collect())
    }

    /// Makes an empty folder ("work/billing" makes "work" too). Nothing happens if it exists.
    pub fn create_folder(&self, path: String) -> Result<()> {
        ensure_unlocked()?;
        CategoryCatalog::in_dir(&self.dir).create(path.trim().trim_matches('/'), None, None)?;
        Ok(())
    }

    /// Renames or moves a folder and everything under it ("work/aws" to "cloud/aws"). Onto a folder
    /// that exists, the two merge; a secret whose new path is taken stops it before anything moves.
    /// Returns how many secrets moved.
    pub fn rename_folder(&self, from: String, to: String) -> Result<u32> {
        ensure_unlocked()?;
        let to = to.trim().trim_matches('/').to_string();
        let moved = CategoryCatalog::in_dir(&self.dir).rename(&self.store, from.trim(), &to)?;
        Ok(moved as u32)
    }

    /// What moving `names` into `folder` (`""`: the top level) would do, keeping their own names, as
    /// the desktop's Select → Move to folder… asks first. Changes nothing. Errors as the move would:
    /// a name already taken in that folder.
    pub fn plan_move_secrets(&self, names: Vec<String>, folder: String) -> Result<MovePlan> {
        ensure_unlocked()?;
        let plan = Relocator::new(&self.store, &self.dir).plan(&Request::into_folder(&names, &folder))?;
        Ok(MovePlan {
            moving: plan.renames.iter().filter(|r| r.from != r.to).count() as u32,
            references: plan.references.total() as u32,
            needs_approval: plan.needs_approval,
        })
    }

    /// Moves `names` into `folder` (`""`: the top level), keeping their names; pins, grants and rules
    /// follow, as on the desktop. When it changes rules for agents (`plan_move_secrets`), the app
    /// confirms it's you first. If it stops part-way, the error says what moved. Returns how many moved.
    pub fn move_secrets(&self, names: Vec<String>, folder: String) -> Result<u32> {
        ensure_unlocked()?;
        let relocator = Relocator::new(&self.store, &self.dir).audited("you (phone)");
        let plan = relocator.plan(&Request::into_folder(&names, &folder))?;
        let outcome = relocator.apply(&plan)?.into_result()?;
        Ok(outcome.moved.iter().filter(|(from, to)| from != to).count() as u32)
    }

    /// How many secrets and subfolders a folder holds, and whether it has rules, for the question
    /// before deleting it.
    pub fn folder_contents(&self, path: String) -> Result<FolderContents> {
        ensure_unlocked()?;
        let path = path.trim().trim_matches('/');
        let secrets = self.store.list()?;
        let n = secrets.iter().filter(|s| s.category.as_deref().is_some_and(|c| keylo_core::category::is_under(c, path))).count();
        let subfolders = self.folders()?.into_iter().filter(|f| keylo_core::category::is_under(f, path) && !keylo_core::eq_ic(f, path)).count();
        let has_rules = CategoryCatalog::in_dir(&self.dir).has_policy_under(path);
        Ok(FolderContents { secrets: n as u32, subfolders: subfolders as u32, has_rules })
    }

    /// Deletes a folder. With `delete_secrets`, every secret in it and under it goes too (with their
    /// pins and recent uses); without, its secrets and subfolders move up a level ("Work/AWS/key" to
    /// "Work/key" when "Work/AWS" goes), and a name already taken up there stops it before anything
    /// moves. Returns how many secrets were deleted or moved.
    pub fn delete_folder(&self, path: String, delete_secrets: bool) -> Result<u32> {
        ensure_unlocked()?;
        let path = path.trim().trim_matches('/');
        let mut catalog = CategoryCatalog::in_dir(&self.dir);
        let n = if delete_secrets {
            catalog.delete(&self.store, path, None, true)?
        } else {
            catalog.dissolve(&self.store, path)?.moved.len()
        };
        Ok(n as u32)
    }
}
