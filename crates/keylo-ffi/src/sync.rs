//! Syncing the phone with the user's other devices (see keylo_core::sync): the phone starts a new
//! sync vault in a folder, or joins the folder another device syncs through, as a new device in
//! it; once approved, it can make join codes and approve the devices that join with them.
//!
//! The folder is reached through a store the app sets: a folder path on the phone
//! ([`Vault::sync_use_path`]), or a [`SyncFolder`] the app implements ([`Vault::sync_use_folder`]),
//! such as a snapshot of a Google Drive or iCloud Drive folder that the app reads before a sync and
//! writes back after it. The app keeps where the folder is ([`Vault::set_sync_location`]) and sets
//! the store again each time it starts.
//!
//! The vault key from the join code is kept in `sync.key`, sealed with Keylo's files key, which is
//! itself wrapped by the phone's hardware key and held in memory only while Keylo is unlocked (the
//! same protection as the vault's own key): it's never stored in the clear, and nothing syncs while
//! Keylo is locked.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use keylo_core::store::SecretStore;
use keylo_core::sync::{self as core, Device, FsStore, StoreFile, SyncOptions, SyncStore};

use crate::{ensure_unlocked, KeyloError, Result, Vault};

/// Why the app's [`SyncFolder`] couldn't do what was asked.
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum SyncFolderError {
    #[error("{message}")]
    Failed { message: String },
}

impl From<uniffi::UnexpectedUniFFICallbackError> for SyncFolderError {
    fn from(e: uniffi::UnexpectedUniFFICallbackError) -> Self {
        SyncFolderError::Failed { message: e.reason }
    }
}

/// A file in the sync folder, as the app's [`SyncFolder`] lists it.
#[derive(Debug, Clone, uniffi::Record)]
pub struct SyncFileInfo {
    pub name: String,
    /// Changes whenever the file does (an etag, a revision, a modification time).
    pub version: String,
    pub size: u64,
}

/// The sync folder as the app reaches it. Paths are relative to the folder, `/`-separated, at most
/// one folder deep ("keylo-sync.json", "devices/{id}.keylo-sync"). Called synchronously, on the
/// thread that called the sync: an implementation in JavaScript answers from a snapshot it read
/// beforehand and writes the changes back afterwards.
#[uniffi::export(with_foreign)]
pub trait SyncFolder: Send + Sync {
    /// Where it is, for people ("Google Drive › Keylo").
    fn location(&self) -> String;
    /// The files directly in `dir` ("" for the folder itself). An error if it can't be read.
    fn list(&self, dir: String) -> std::result::Result<Vec<SyncFileInfo>, SyncFolderError>;
    /// A file's content, or none when there's no such file.
    fn read(&self, path: String) -> std::result::Result<Option<Vec<u8>>, SyncFolderError>;
    /// Replaces a file whole (making its folder).
    fn write(&self, path: String, data: Vec<u8>) -> std::result::Result<(), SyncFolderError>;
    /// Removes a file; false when there was none.
    fn delete(&self, path: String) -> std::result::Result<bool, SyncFolderError>;
    /// Makes a folder; fine when it's there.
    fn create_dir(&self, dir: String) -> std::result::Result<(), SyncFolderError>;
}

/// The app's [`SyncFolder`] as keylo-core's store.
struct AppFolder(Arc<dyn SyncFolder>);

fn folder_error(e: SyncFolderError) -> keylo_core::Error {
    keylo_core::Error::msg(e.to_string())
}

impl SyncStore for AppFolder {
    fn location(&self) -> String {
        self.0.location()
    }
    fn list(&self, dir: &str) -> keylo_core::Result<Vec<StoreFile>> {
        Ok(self
            .0
            .list(dir.to_string())
            .map_err(folder_error)?
            .into_iter()
            .map(|f| StoreFile { name: f.name, version: f.version, size: f.size })
            .collect())
    }
    fn read(&self, path: &str) -> keylo_core::Result<Option<Vec<u8>>> {
        self.0.read(path.to_string()).map_err(folder_error)
    }
    fn write(&self, path: &str, data: &[u8]) -> keylo_core::Result<()> {
        self.0.write(path.to_string(), data.to_vec()).map_err(folder_error)
    }
    fn delete(&self, path: &str) -> keylo_core::Result<bool> {
        self.0.delete(path.to_string()).map_err(folder_error)
    }
    fn create_dir(&self, dir: &str) -> keylo_core::Result<()> {
        self.0.create_dir(dir.to_string()).map_err(folder_error)
    }
}

/// The store the app set, for this process.
static STORE: Mutex<Option<Arc<dyn SyncStore>>> = Mutex::new(None);

fn store() -> Result<Arc<dyn SyncStore>> {
    STORE.lock().unwrap().clone().ok_or_else(|| KeyloError::Failed {
        message: "The sync folder isn't connected. Choose it again in Settings → Sync.".into(),
    })
}

const LOCATION_FILE: &str = "sync-location.json";

// ---------------------------------------------------------------------------------------------
// Records

#[derive(Debug, Clone, uniffi::Record)]
pub struct SyncMove {
    pub from: String,
    pub to: String,
}

/// What a sync did.
#[derive(Debug, Clone, uniffi::Record)]
pub struct SyncReport {
    /// Changes from other devices applied here (added, updated or deleted).
    pub received: u32,
    /// Changes made here, now in this phone's file.
    pub sent: u32,
    /// Conflict copies made, by name.
    pub conflicts: Vec<String>,
    /// What couldn't be applied (retried next time).
    pub errors: Vec<String>,
    /// Other devices whose files were read.
    pub devices: u32,
    pub moved: Vec<SyncMove>,
    /// Secrets deleted here and, as confirmed, on every device.
    pub deleted_everywhere: u32,
    /// This phone isn't approved yet: it synced nothing and waits for one of the other devices to
    /// approve it.
    pub waiting: bool,
    /// Devices asking to join that this phone can approve.
    pub requests: u32,
    /// Rule changes from another device that loosen the rules here, held for review (names).
    pub held: Vec<String>,
    /// Devices whose file in the folder was older than one already read: nothing from them applied.
    pub rolled_back: Vec<String>,
    /// In words: "3 changes received, 1 change sent."
    pub summary: String,
}

impl From<core::Report> for SyncReport {
    fn from(r: core::Report) -> Self {
        SyncReport {
            summary: r.summary(),
            received: r.received as u32,
            sent: r.sent as u32,
            conflicts: r.conflicts,
            errors: r.errors,
            devices: r.devices as u32,
            moved: r.moved.into_iter().map(|(from, to)| SyncMove { from, to }).collect(),
            deleted_everywhere: r.deleted_everywhere as u32,
            waiting: r.waiting,
            requests: r.requests as u32,
            held: r.held,
            rolled_back: r.rolled_back,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct SyncLast {
    /// Milliseconds since 1970.
    pub at_ms: i64,
    pub ok: bool,
    /// What it did, or why it failed.
    pub summary: String,
    /// Held back by the mass-deletion guard: how many secrets deleted here aren't synced.
    pub pending_deletions: Option<u32>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct SyncDevice {
    pub id: String,
    pub name: String,
    pub platform: String,
    pub synced_at_ms: i64,
    pub this_device: bool,
    /// "trusted", "waiting" (asked to join, not approved yet) or "removed".
    pub standing: String,
    /// Waiting: this phone can check its request and approve it.
    pub can_approve: bool,
    /// Waiting: how it asked ("code": with a join code; "key": it already had the vault key).
    pub joined_with: Option<String>,
    /// Its file in the folder is older than one this phone already read.
    pub rolled_back: bool,
    /// It hasn't synced for two weeks or more.
    pub stale: bool,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct SyncStatus {
    /// Where the folder is, in words.
    pub location: String,
    pub device_id: String,
    pub device_name: String,
    pub last: Option<SyncLast>,
    /// Every device in the folder (only while unlocked and connected).
    pub devices: Vec<SyncDevice>,
    /// Why the folder couldn't be read, if it couldn't.
    pub problem: Option<String>,
    /// This phone's standing: "trusted", "waiting" (joined, not approved yet) or "removed".
    pub standing: String,
    /// Trusted, but without the vault's newest key yet (a device was removed elsewhere): it arrives
    /// when another device syncs.
    pub waiting_for_key: bool,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct SyncFolderDeletions {
    /// The top-level folder ("" for secrets outside any).
    pub folder: String,
    pub count: u32,
    pub names: Vec<String>,
}

/// Secrets deleted here whose deletion isn't synced yet.
#[derive(Debug, Clone, uniffi::Record)]
pub struct SyncPendingDeletions {
    pub count: u32,
    /// Secrets the last sync had.
    pub synced: u32,
    /// Whether the mass-deletion guard holds them back.
    pub blocked: bool,
    pub folders: Vec<SyncFolderDeletions>,
    /// How many can come back with [`Vault::sync_restore_missing`].
    pub recoverable: u32,
}

fn standing_of(s: core::Standing) -> String {
    match s {
        core::Standing::Trusted => "trusted",
        core::Standing::Waiting => "waiting",
        core::Standing::Removed => "removed",
    }
    .to_string()
}

fn device_of(d: core::DeviceSummary) -> SyncDevice {
    SyncDevice {
        id: d.id,
        name: d.name,
        platform: d.platform,
        synced_at_ms: d.synced_at.timestamp_millis(),
        this_device: d.this_device,
        standing: standing_of(d.standing),
        can_approve: d.can_approve,
        joined_with: d.joined_with,
        rolled_back: d.rolled_back,
        stale: d.stale,
    }
}

fn last_of(l: core::LastSync) -> SyncLast {
    SyncLast { at_ms: l.at.timestamp_millis(), ok: l.ok, summary: l.summary, pending_deletions: l.pending_deletions.map(|n| n as u32) }
}

// ---------------------------------------------------------------------------------------------
// The API

/// The join code in what was scanned or pasted: the code itself, or the `keylo://sync/join?code=…`
/// link from a desktop's Add a device QR code. Fails with words to show when it's neither.
#[uniffi::export]
pub fn sync_code_from_text(text: String) -> Result<String> {
    Ok(core::code_from_text(&text)?)
}

#[uniffi::export]
impl Vault {
    /// Syncs through the app's [`SyncFolder`] from now on (in this process).
    pub fn sync_use_folder(&self, folder: Arc<dyn SyncFolder>) {
        *STORE.lock().unwrap() = Some(Arc::new(AppFolder(folder)));
    }

    /// Syncs through a folder on the phone (a path the app can read and write).
    pub fn sync_use_path(&self, path: String) -> Result<()> {
        let p = PathBuf::from(&path);
        if !p.is_dir() {
            return Err(KeyloError::Failed { message: format!("{path} isn't a folder.") });
        }
        *STORE.lock().unwrap() = Some(Arc::new(FsStore::new(p)));
        Ok(())
    }

    /// Forgets the store (the folder is no longer reachable).
    pub fn sync_disconnect(&self) {
        *STORE.lock().unwrap() = None;
    }

    /// Whether a store is set.
    pub fn sync_connected(&self) -> bool {
        STORE.lock().unwrap().is_some()
    }

    /// Where the app said the folder is (its own description: a Drive folder's id, an iOS bookmark…).
    /// Not secret; readable while locked.
    pub fn sync_location(&self) -> Option<String> {
        std::fs::read_to_string(self.dir.join(LOCATION_FILE)).ok()
    }

    pub fn set_sync_location(&self, location: Option<String>) -> Result<()> {
        let path = self.dir.join(LOCATION_FILE);
        match location {
            Some(l) => std::fs::write(&path, l).map_err(|e| KeyloError::Failed { message: format!("Couldn't save the sync folder: {e}") }),
            None => {
                let _ = std::fs::remove_file(path);
                Ok(())
            }
        }
    }

    /// Whether this phone syncs, how the last sync went, and (while unlocked and connected) the
    /// devices in the folder. Readable while locked, without the devices.
    pub fn sync_status(&self) -> Result<Option<SyncStatus>> {
        let dev = self.device();
        let connected = STORE.lock().unwrap().clone();
        let unlocked = ensure_unlocked().is_ok();
        let status = if unlocked {
            core::status_in(&dev, connected.as_deref())?
        } else {
            core::config(&dev)?.map(|c| core::Status {
                folder: c.folder,
                device_id: c.device_id,
                device_name: c.device_name,
                last: c.last,
                devices: Vec::new(),
                problem: None,
                // Not known without the folder; the last status read while unlocked says.
                standing: core::Standing::Trusted,
                waiting_for_key: false,
            })
        };
        Ok(status.map(|s| SyncStatus {
            location: s.folder.display().to_string(),
            device_id: s.device_id,
            device_name: s.device_name,
            last: s.last.map(last_of),
            devices: s.devices.into_iter().map(device_of).collect(),
            problem: s.problem,
            standing: standing_of(s.standing),
            waiting_for_key: s.waiting_for_key,
        }))
    }

    /// Joins the vault in the connected folder with a join code (or its link), as a new device named
    /// `device_name`. The phone then waits (`waiting` in the report) until a device that already
    /// syncs approves it; its next sync after that gets the vault key, and this phone's secrets
    /// merge in as in any sync (where another device has a different secret with the same name,
    /// theirs wins and the phone's is kept as a copy).
    pub fn sync_join(&self, code: String, device_name: String) -> Result<SyncReport> {
        ensure_unlocked()?;
        let code = core::code_from_text(&code)?;
        let store = store()?;
        Ok(core::join_in(&self.device(), store.as_ref(), &device_name, &code)?.into())
    }

    /// Starts a new sync vault in the connected folder (an empty one, or one without a vault), with
    /// this phone as its first device, named `device_name`, and syncs into it. Other devices then
    /// join with a code from [`Vault::sync_join_code`]. Refuses a folder that already holds a vault
    /// (join that one instead) and a phone that already syncs.
    pub fn sync_create(&self, device_name: String) -> Result<SyncReport> {
        ensure_unlocked()?;
        let store = store()?;
        Ok(core::create_in(&self.device(), store.as_ref(), &device_name)?.into())
    }

    /// A one-time join code for one more device, good for a day. The device that joins with it
    /// waits until it's approved, here (`can_approve`) or on any device that can check it. Lists the
    /// invite in this phone's file in the folder, so the app writes the folder back afterwards.
    /// Only a device that's already approved can make one. The app confirms it's you first, and
    /// shows the code only then.
    pub fn sync_join_code(&self) -> Result<String> {
        ensure_unlocked()?;
        let store = store()?;
        Ok(core::join_code_in(&self.device(), store.as_ref())?)
    }

    /// Syncs once.
    pub fn sync_now(&self) -> Result<SyncReport> {
        ensure_unlocked()?;
        let store = store()?;
        Ok(core::sync_with_in(&self.device(), store.as_ref(), &SyncOptions::default())?.into())
    }

    /// The secrets deleted here that a sync would delete everywhere, for review. Reads only.
    pub fn sync_pending_deletions(&self) -> Result<SyncPendingDeletions> {
        ensure_unlocked()?;
        let store = store()?;
        let p = core::pending_deletions_in(&self.device(), store.as_ref())?;
        Ok(SyncPendingDeletions {
            count: p.count as u32,
            synced: p.synced as u32,
            blocked: p.blocked,
            folders: p.folders.into_iter().map(|f| SyncFolderDeletions { folder: f.folder, count: f.count as u32, names: f.names }).collect(),
            recoverable: p.recoverable as u32,
        })
    }

    /// Publishes the deletions reviewed: exactly `count` of them (a different count now refuses and
    /// syncs nothing). The app confirms with the person first.
    pub fn sync_delete_missing(&self, count: u32) -> Result<SyncReport> {
        ensure_unlocked()?;
        let store = store()?;
        let opts = SyncOptions { allow_deletions: Some(count as usize), via: Some("you (phone)".into()) };
        Ok(core::sync_with_in(&self.device(), store.as_ref(), &opts)?.into())
    }

    /// Brings back the secrets deleted here that aren't synced, from their copies in the folder.
    pub fn sync_restore_missing(&self) -> Result<u32> {
        ensure_unlocked()?;
        let store = store()?;
        Ok(core::restore_missing_in(&self.device(), store.as_ref())? as u32)
    }

    /// Approves a device asking to join (one this phone can check: `can_approve`): puts it on the
    /// list of trusted devices and sends it the vault key, then syncs. The app confirms it's you
    /// first (the identity check), as for deleting secrets on every device.
    pub fn sync_approve(&self, device_id: String) -> Result<SyncReport> {
        ensure_unlocked()?;
        let store = store()?;
        Ok(core::approve_in(&self.device(), store.as_ref(), &device_id)?.into())
    }

    /// Removes another device for good, or turns down one asking to join: takes it off the list of
    /// trusted devices, makes a new vault key that only the remaining devices get, deletes its file
    /// from the folder, then syncs. It keeps what it already had but can't read anything new. The
    /// app confirms it's you first.
    pub fn sync_remove(&self, device_id: String) -> Result<SyncReport> {
        ensure_unlocked()?;
        let store = store()?;
        Ok(core::remove_device_in(&self.device(), store.as_ref(), &device_id)?.into())
    }

    /// The password of the backups sync makes before it deletes secrets on every device (the same on
    /// all your devices). The app confirms it's you first, and shows it only then.
    pub fn sync_backup_password(&self) -> Result<String> {
        ensure_unlocked()?;
        Ok(core::backup_password(&self.device())?)
    }

    pub fn sync_rename_device(&self, name: String) -> Result<()> {
        Ok(core::rename_device(&self.device(), &name)?)
    }

    /// Stops syncing on this phone: forgets the folder and the key, and removes this phone's file
    /// from the folder when it's connected. The secrets stay, here and on the other devices.
    pub fn sync_leave(&self) -> Result<()> {
        let store = STORE.lock().unwrap().take();
        core::leave_in(&self.device(), store.as_deref())?;
        self.set_sync_location(None)
    }
}

impl Vault {
    fn device(&self) -> Device {
        Device { data_dir: self.dir.clone(), store: SecretStore::new(Some(&self.dir), None) }
    }
}
