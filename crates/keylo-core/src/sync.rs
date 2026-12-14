//! Syncing secrets between your own devices through a shared folder (OneDrive, iCloud Drive,
//! Dropbox, Syncthing…). Keylo never talks to a server: the folder's sync tool moves the files,
//! and the files are encrypted with a vault key only your devices have.
//!
//! Folder layout:
//!   keylo-sync.json                  the vault's id and a check value for its key (no secrets)
//!   devices/{device id}.keylo-sync   one file per device, written only by that device
//!   devices/{device id}.{YYYY-MM}.keylo-activity   that device's activity, per month ([`activity`])
//!
//! Each device file holds the device's view of the whole vault: every secret (value and details),
//! custom types, category styles and uploaded icons, as records with a version, plus tombstones
//! for deletions. It is gzipped JSON encrypted with AES-256-GCM under the vault key, with the
//! device id and the file's header as associated data, and the whole file is signed with the
//! device's own key. One file per device means two devices never write the same file, so sync
//! tools don't make "conflicted copies".
//!
//! **Trust** (see [`trust`]). Holding the vault key isn't enough to change anything: each device
//! has its own signing key, and a signed list of devices (the roster) says which keys the vault
//! trusts. A device applies another device's file only if that device is on the roster and the
//! file is signed with its key, so no device can write as another, and a file the roster doesn't
//! vouch for is ignored. Every file has a sequence number; a lower one than already read (the
//! folder rolled back, or a file withheld and put back) is refused. A new device joins with a
//! one-time code (an invite, good for a day) and waits until you approve it on a device that's
//! already trusted; the approval sends it the vault key, encrypted to its own keys. Removing a
//! device takes it off the roster and makes a new vault key, which goes to the remaining devices
//! the same way, so the removed device can't read anything written after. A removal is for good on
//! every branch of the roster chain ([`trust::advance`]): each device remembers the devices removed
//! along it and never trusts them again. Roster versions that disagree about removals in a way the
//! chain can't settle stop sync on the device that finds them, until it joins again.
//!
//! **Upgrading.** A folder an older Keylo made has no roster. The first device to sync after
//! updating starts one with itself on it (and marks the folder so an older Keylo refuses it and
//! asks to be updated); every other device that already had the vault key then asks to be approved,
//! and shows up as waiting on the first. Until then it syncs nothing.
//!
//! A sync reads this device's secrets, compares them with the state of the last sync to find local
//! changes, merges every other device's file record by record (the newest version wins; versions
//! are hybrid logical clocks, so they follow causality even when clocks disagree), applies what
//! changed, and writes this device's file. When two devices changed the same secret since they last
//! synced, the losing version is kept as a new secret named "{name} (conflict {device} {time})".
//!
//! Versions are capped at a day past this device's clock: a record from further in the future is
//! refused, so a device can't pin a record forever with a huge version.
//!
//! Local files (data folder): sync.json (folder, device, last result), sync-trust.bin (this device's
//! keys, the vault keys and the roster, protected by the platform's data protector; it replaces
//! sync.key), sync-state.bin (the last sync's record versions and keyed digests, protected too).
//!
//! What doesn't sync: access keys and agents' grants, settings, pins and recent uses, the session.
//! They belong to each device. The audit log isn't merged into other devices' logs either: each
//! device shares its own as signed, append-only monthly files that the others read into an index of
//! their own ([`activity`]).
//!
//! **Moves.** Records are keyed by path, so a moved secret is a deletion of the old path and a new
//! record at the new one: another device deletes the old copy and adds the new (no data is lost,
//! and the old path doesn't come back, as the deletion is newer than its last version there). A
//! move made with [`crate::relocate`] is also noted in a local journal (`sync-moves.json`); the
//! next sync marks the old path's deletion with the path it moved to (`moved_to`). Marked
//! deletions don't count towards the mass-deletion guard (a folder of many secrets can be moved),
//! and a device that applies one makes its own references follow: pins, recent uses and the
//! headless set always; access-key grants and sandbox profiles only when it can sign without asking
//! (otherwise they keep the old path and fail closed, as before). Devices running an older Keylo
//! ignore the mark and see a deletion and an addition.
//!
//! **Policy.** What arrives here was signed by a device on the roster. Folder rules
//! (`categories.json`) and each secret's rules that only tighten apply as they arrive, noted in the
//! policy ledger ([`policy::accept_synced_document`], [`policy::accept_synced_secret`]). Rules that
//! loosen (a wider or removed allowlist, app-only turned off, a folder's rules removed) wait for a
//! review on this device: a trusted device may be one a program running as you took over, and its
//! key can't tell. Sync never deletes `categories.json` while folders have rules. In the other
//! direction, rules changed outside Keylo here (they don't verify) are held back: the device keeps
//! sending what was last synced, so a hand edit never reaches other devices as a change Keylo made.
//!
//! **Deletions.** Many deletions arriving at once (more than 5, and more than half) are refused unless
//! the device that made them says you confirmed them; even then this device backs the secrets up to
//! `sync-backups/` first.
//!
//! **Merging.** When two devices changed the same record since they last synced, the change is merged
//! against the last synced copy (this device's own file in the folder): a secret field by field (a
//! typed secret's fields one by one), a synced file entry by entry (each folder's settings, each
//! type). Only a secret field changed two ways is a conflict, kept as a copy; in a file the newer
//! change wins that field.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};

use aes_gcm::aead::{Aead, Payload as AeadPayload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use base64::Engine;
use chrono::{DateTime, TimeZone, Utc};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::secrets::SecretDraft;
use crate::store::{compose_path, normalize_name, SecretStore, MAX_NAME_LENGTH};
use crate::{bail, paths, platform, policy, Error, Result};

pub mod activity;
mod store;
pub(crate) mod trust;
pub use store::{FsStore, MemoryStore, StoreChange, StoreFile, SyncStore};

use trust::{DeviceInfo, DeviceKeys, JoinProof, Roster, RosterDevice, SignedRoster, Trust, Waiting};

/// The folder's format: 2 has a roster (an older Keylo refuses it and asks to be updated).
const FORMAT: u32 = 2;
const VAULT_FILE: &str = "keylo-sync.json";
const DEVICES_DIR: &str = "devices";
const DEVICE_EXT: &str = "keylo-sync";
const MAGIC: &[u8; 4] = b"KLSY";
const KEY_ENTROPY: &[u8] = b"keylo:sync:key:v1";
const TRUST_ENTROPY: &[u8] = b"keylo:sync:trust:v1";
const STATE_ENTROPY: &[u8] = b"keylo:sync:state:v1";
/// How far past this device's clock a version may be (a device's clock may run ahead; a version
/// further out is refused, so it can't pin a record forever).
const MAX_SKEW_MS: u64 = 24 * 60 * 60 * 1000;
/// A device that hasn't synced for this long is flagged in the status.
const STALE_DAYS: i64 = 14;
/// Files in the data folder that sync whole (newest wins).
/// `appearance.json` (the shared color theme) is cosmetic and syncs the same way.
/// `account-settings.json` (account kinds and reset links) is unsigned, non-secret metadata like
/// `types.json`: it loosens no rule, so it syncs without review. A panic plan's progress is per
/// device and doesn't sync. `security-profile.json` is the last profile chosen anywhere: a proposal
/// each device applies only when you say so there (see `crate::profile::offer`).
const SYNCED_FILES: &[&str] = &["types.json", "categories.json", crate::account_kind::SETTINGS_FILE, crate::appearance::FILE, crate::profile::SYNC_FILE];
/// Moves made here since the last sync (see the module docs).
const MOVES_FILE: &str = "sync-moves.json";
const MAX_MOVE_NOTES: usize = 5000;
/// Backups made before a confirmed mass deletion is published (see [`sync_with`]).
pub const BACKUP_DIR: &str = "sync-backups";

// ---------------------------------------------------------------------------- the device

/// One Keylo installation: its data folder and secret store. Tests use several against one folder.
pub struct Device {
    pub data_dir: PathBuf,
    pub store: SecretStore,
}

impl Device {
    /// This installation (KEYLO_HOME and KEYLO_PREFIX apply).
    pub fn local() -> Self {
        Device { data_dir: paths::data_dir(), store: SecretStore::default() }
    }

    fn config_path(&self) -> PathBuf {
        self.data_dir.join("sync.json")
    }
    fn key_path(&self) -> PathBuf {
        self.data_dir.join("sync.key")
    }
    fn trust_path(&self) -> PathBuf {
        self.data_dir.join("sync-trust.bin")
    }
    fn state_path(&self) -> PathBuf {
        self.data_dir.join("sync-state.bin")
    }
    fn icon_dir(&self) -> PathBuf {
        self.data_dir.join("icons")
    }
}

/// sync.json: where and as whom this device syncs.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncConfig {
    pub folder: PathBuf,
    pub vault: String,
    pub device_id: String,
    pub device_name: String,
    #[serde(default)]
    pub last: Option<LastSync>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LastSync {
    pub at: DateTime<Utc>,
    pub ok: bool,
    pub summary: String,
    /// Set when the sync was held back by the mass-deletion guard: how many secrets deleted here
    /// aren't synced (see [`pending_deletions`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_deletions: Option<usize>,
    /// This device isn't approved yet: it waits for another device to approve it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub waiting: bool,
    /// Devices asking to join that this device can approve.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub requests: usize,
}

fn is_zero(n: &usize) -> bool {
    *n == 0
}

/// What a sync did.
#[derive(Debug, Default, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Report {
    /// Secrets and files changed here from other devices (added, updated or deleted).
    pub received: usize,
    /// Changes made here since the last sync, now in this device's file.
    pub sent: usize,
    /// Conflict copies made, by name.
    pub conflicts: Vec<String>,
    /// Records that couldn't be applied here (they're retried next time).
    pub errors: Vec<String>,
    /// Other devices whose files were read.
    pub devices: usize,
    /// Secrets another device moved, `(old, new)`, whose references here followed them.
    pub moved: Vec<(String, String)>,
    /// Secrets deleted here that this sync published as deletions past the mass-deletion guard,
    /// because you confirmed them ([`SyncOptions::allow_deletions`]).
    pub deleted_everywhere: usize,
    /// The backup made of those secrets before their deletion was published (see [`sync_with`]).
    pub backup: Option<PathBuf>,
    /// Links another device made that an older Keylo had synced here, removed (links stay on the
    /// device that made them).
    pub links_removed: usize,
    /// This device isn't approved yet: it synced nothing, and waits for one of your other devices
    /// to approve it (Settings → Sync there, or `keylo sync approve`).
    pub waiting: bool,
    /// Devices asking to join that this device can approve.
    pub requests: usize,
    /// Rule changes from another device that loosen the rules here, held for your review (names).
    pub held: Vec<String>,
    /// Devices whose file in the folder was older than one this device already read (the folder was
    /// rolled back, or the file withheld): nothing from them was applied.
    pub rolled_back: Vec<String>,
    /// Activity entries this device shared (see [`activity`]).
    pub activity_sent: usize,
    /// Activity entries read from other devices.
    pub activity_received: usize,
    /// Other devices' activity left out because it didn't verify, by device.
    pub activity_problems: Vec<String>,
    /// Secrets brought back from the sync folder because this device's vault was started over.
    #[serde(skip_serializing_if = "is_zero")]
    pub restored: usize,
}

/// Options for [`sync_with`].
#[derive(Debug, Default, Clone)]
pub struct SyncOptions {
    /// Publish this device's pending deletions even past the mass-deletion guard. The number is
    /// the count you reviewed ([`pending_deletions`]): if it differs when the sync runs, nothing is
    /// synced, so a confirmation never covers more (or other) deletions than you saw.
    pub allow_deletions: Option<usize>,
    /// Who confirmed, for the audit log ("you (cli)", "you (app)").
    pub via: Option<String>,
}

/// Secrets deleted on this device whose deletion isn't synced yet, for review before
/// [`SyncOptions::allow_deletions`] publishes them.
#[derive(Debug, Default, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingDeletions {
    /// Secrets deleted here since the last sync (moves don't count).
    pub count: usize,
    /// Secrets the last sync had.
    pub synced: usize,
    /// Whether the mass-deletion guard holds them back (a plain sync refuses).
    pub blocked: bool,
    /// By top-level folder, largest first.
    pub folders: Vec<FolderDeletions>,
    /// How many still have their last synced copy in the sync folder: those are backed up before
    /// a confirmed deletion is published, and come back with [`restore_missing`].
    pub recoverable: usize,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FolderDeletions {
    /// The top-level folder ("" for secrets outside any folder).
    pub folder: String,
    pub count: usize,
    /// The secrets' full names, sorted.
    pub names: Vec<String>,
}

impl Report {
    pub fn summary(&self) -> String {
        if self.waiting {
            return "Waiting for approval: open Keylo on a device that already syncs and approve this one in Settings → Sync.".into();
        }
        let mut parts = Vec::new();
        parts.push(match self.received {
            0 => "nothing new from other devices".to_string(),
            1 => "1 change received".to_string(),
            n => format!("{n} changes received"),
        });
        match self.restored {
            0 => {}
            1 => parts.push("1 secret restored".into()),
            n => parts.push(format!("{n} secrets restored")),
        }
        match self.sent {
            0 => {}
            1 => parts.push("1 change sent".into()),
            n => parts.push(format!("{n} changes sent")),
        }
        match self.deleted_everywhere {
            0 => {}
            1 => parts.push("1 secret deleted on every device".into()),
            n => parts.push(format!("{n} secrets deleted on every device")),
        }
        match self.moved.len() {
            0 => {}
            1 => parts.push("1 secret moved".into()),
            n => parts.push(format!("{n} secrets moved")),
        }
        match self.links_removed {
            0 => {}
            1 => parts.push("1 linked secret from another device removed".into()),
            n => parts.push(format!("{n} linked secrets from another device removed")),
        }
        if !self.conflicts.is_empty() {
            parts.push(format!("{} conflict copies kept", self.conflicts.len()));
        }
        match self.held.len() {
            0 => {}
            1 => parts.push("1 looser rule change waits for your review".into()),
            n => parts.push(format!("{n} looser rule changes wait for your review")),
        }
        match self.requests {
            0 => {}
            1 => parts.push("1 device asks to join".into()),
            n => parts.push(format!("{n} devices ask to join")),
        }
        if !self.rolled_back.is_empty() {
            parts.push(format!("ignored an older copy of {}'s file", self.rolled_back.join(", ")));
        }
        if !self.errors.is_empty() {
            parts.push(format!("{} couldn't be applied", self.errors.len()));
        }
        let mut s = parts.join(", ");
        if let Some(first) = s.get(..1) {
            s = first.to_uppercase() + &s[1..];
        }
        s + "."
    }
}

/// Where a device stands with the vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Standing {
    /// On the roster: its changes apply everywhere.
    Trusted,
    /// Asked to join; nothing it sends applies until a trusted device approves it.
    Waiting,
    /// Removed from the vault: it gets nothing new.
    Removed,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceSummary {
    pub id: String,
    pub name: String,
    pub platform: String,
    /// When it last wrote its file (when it was approved, if it hasn't since).
    pub synced_at: DateTime<Utc>,
    pub this_device: bool,
    pub standing: Standing,
    /// Waiting: this device can check its request and approve it (it showed the code it used, or
    /// the request proves the vault key from before devices were approved).
    pub can_approve: bool,
    /// Waiting: how it asked ("code": with a join code; "key": it already had the vault key).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub joined_with: Option<String>,
    /// Its file in the folder is older than one this device already read.
    pub rolled_back: bool,
    /// It hasn't synced for two weeks or more.
    pub stale: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Status {
    pub folder: PathBuf,
    pub device_id: String,
    pub device_name: String,
    pub last: Option<LastSync>,
    pub devices: Vec<DeviceSummary>,
    /// Why the folder couldn't be read, if it couldn't (e.g. a drive that isn't connected).
    pub problem: Option<String>,
    /// This device's standing (Trusted until the folder says otherwise).
    pub standing: Standing,
    /// This device is trusted but doesn't have the vault's newest key yet (after a device was
    /// removed elsewhere): it arrives when another device syncs.
    pub waiting_for_key: bool,
}

// ---------------------------------------------------------------------------- set up, join, leave

/// This device's name in its sync folder, if it syncs (for "Your <device> changed…" messages).
pub fn device_name_in(data_dir: &Path) -> Option<String> {
    let text = fs::read_to_string(data_dir.join("sync.json")).ok()?;
    serde_json::from_str::<SyncConfig>(&text).ok().map(|c| c.device_name)
}

/// Whether this device syncs, and with whom.
pub fn status(dev: &Device) -> Result<Option<Status>> {
    let Some(config) = load_config(dev)? else { return Ok(None) };
    let store = fs_store(&config);
    Ok(Some(status_of(dev, config, Some(&store))))
}

/// [`status`] for a device whose folder is in `store` (`None`: it can't be reached now, which is
/// the status's problem).
pub fn status_in(dev: &Device, store: Option<&dyn SyncStore>) -> Result<Option<Status>> {
    let Some(config) = load_config(dev)? else { return Ok(None) };
    Ok(Some(status_of(dev, config, store)))
}

fn status_of(dev: &Device, config: SyncConfig, store: Option<&dyn SyncStore>) -> Status {
    let mut status = Status {
        folder: config.folder.clone(),
        device_id: config.device_id.clone(),
        device_name: config.device_name.clone(),
        last: config.last.clone(),
        devices: Vec::new(),
        problem: None,
        standing: Standing::Trusted,
        waiting_for_key: false,
    };
    let view = match store {
        Some(store) => load_trust(dev).and_then(|t| scan(store, &config).map(|s| (t, s))),
        None => Err(Error::msg("The sync folder isn't connected on this device.")),
    };
    let (mut trust, scanned) = match view {
        Ok(v) => v,
        Err(e) => {
            status.problem = Some(e.to_string());
            return status;
        }
    };
    let me = config.device_id.as_str();
    // (A conflict stops sync, and the last sync's summary says so.)
    advance_roster(&mut trust, &config, &scanned);
    let roster = trust.roster().map(|mut r| {
        // Devices removed elsewhere in the chain count as removed, even while a version lists them.
        let gone: Vec<String> = r.devices.iter().filter(|d| trust.is_revoked(&d.id)).map(|d| d.id.clone()).collect();
        r.devices.retain(|d| !gone.contains(&d.id));
        r.removed.extend(gone);
        r
    });
    let header_of = |id: &str| scanned.iter().find(|s| s.id == id).map(|s| &s.file.header);
    let stale = |at: DateTime<Utc>| Utc::now() - at > chrono::Duration::days(STALE_DAYS);
    if let Some(r) = &roster {
        status.standing = if r.device(me).is_some() {
            Standing::Trusted
        } else if r.removed.iter().any(|d| d == me) {
            Standing::Removed
        } else {
            Standing::Waiting
        };
        status.waiting_for_key = status.standing == Standing::Trusted && trust.key(r.key_epoch).is_none();
        for d in &r.devices {
            let h = header_of(&d.id).filter(|h| h.keys.sign == d.sign);
            let synced_at = h.map(|h| h.device.synced_at).unwrap_or(d.added);
            status.devices.push(DeviceSummary {
                id: d.id.clone(),
                name: h.map(|h| h.device.name.clone()).unwrap_or_else(|| d.name.clone()),
                platform: h.map(|h| h.device.platform.clone()).unwrap_or_default(),
                synced_at,
                this_device: d.id == me,
                standing: Standing::Trusted,
                can_approve: false,
                joined_with: None,
                rolled_back: h.is_some_and(|h| h.seq < trust.seen.get(&d.id).copied().unwrap_or(0)),
                stale: d.id != me && stale(synced_at),
            });
        }
    } else {
        status.standing = Standing::Waiting;
    }
    let removed = |id: &str| roster.as_ref().is_some_and(|r| r.removed.iter().any(|d| d == id));
    let trusted = |id: &str| roster.as_ref().is_some_and(|r| r.device(id).is_some());
    for s in &scanned {
        if trusted(&s.id) || removed(&s.id) || (s.id == me && status.standing != Standing::Waiting) {
            continue;
        }
        let Some(proof) = &s.file.header.join else { continue };
        status.devices.push(DeviceSummary {
            id: s.id.clone(),
            name: s.file.header.device.name.clone(),
            platform: s.file.header.device.platform.clone(),
            synced_at: s.file.header.device.synced_at,
            this_device: s.id == me,
            standing: Standing::Waiting,
            can_approve: status.standing == Standing::Trusted && request_secret(&trust, &config.vault, s).is_some(),
            joined_with: Some(if proof.invite.is_some() { "code" } else { "key" }.to_string()),
            rolled_back: false,
            stale: false,
        });
    }
    if status.standing == Standing::Waiting && !status.devices.iter().any(|d| d.this_device) {
        status.devices.push(DeviceSummary {
            id: me.to_string(),
            name: config.device_name.clone(),
            platform: platform::current().name().to_string(),
            synced_at: config.last.as_ref().map(|l| l.at).unwrap_or_else(Utc::now),
            this_device: true,
            standing: Standing::Waiting,
            can_approve: false,
            joined_with: None,
            rolled_back: false,
            stale: false,
        });
    }
    let rank = |d: &DeviceSummary| (!d.this_device, d.standing != Standing::Trusted);
    status.devices.sort_by(|a, b| rank(a).cmp(&rank(b)).then(a.name.to_lowercase().cmp(&b.name.to_lowercase())));
    status
}

/// Starts a new sync vault in `folder` (an empty folder, or one without a vault) and syncs this
/// device into it. Other devices join with a code from [`join_code`].
pub fn create(dev: &Device, folder: &Path, device_name: &str) -> Result<Report> {
    ensure_not_set_up(dev)?;
    let folder = check_folder(folder)?;
    create_at(dev, &FsStore::new(folder.clone()), &folder, device_name)
}

/// [`create`] in a folder kept by `store`.
pub fn create_in(dev: &Device, store: &dyn SyncStore, device_name: &str) -> Result<Report> {
    ensure_not_set_up(dev)?;
    create_at(dev, store, &PathBuf::from(store.location()), device_name)
}

fn create_at(dev: &Device, store: &dyn SyncStore, folder: &Path, device_name: &str) -> Result<Report> {
    if store.read(VAULT_FILE)?.is_some() {
        bail!("{} already holds a Keylo sync vault. Join it with the code from one of its devices.", store.location());
    }
    let key = trust::random_key();
    let vault = uuid::Uuid::new_v4().simple().to_string();
    store.create_dir(DEVICES_DIR)?;
    write_vault_file(store, &vault, &key, 0)?;
    let config = set_up(dev, folder, &vault, device_name)?;
    // The vault starts with this device on its roster.
    let mut t = load_trust(dev)?;
    t.set_key(0, &key);
    t.set_content(&key);
    let keys = device_keys(&t)?;
    genesis(&mut t, &keys, &config, 0, &key);
    save_trust(dev, &t)?;
    sync_with_in(dev, store, &SyncOptions::default())
}

/// Joins the vault in `folder` with a code shown on one of its devices. This device then waits
/// until you approve it on a device that already syncs; the next sync after that brings
/// everything. Secrets this device already has are kept; where another device has a different
/// secret with the same name, that one wins and this device's is kept as a conflict copy.
pub fn join(dev: &Device, folder: &Path, device_name: &str, code: &str) -> Result<Report> {
    ensure_not_set_up(dev)?;
    let folder = check_folder(folder)?;
    join_at(dev, &FsStore::new(folder.clone()), &folder, device_name, code)
}

/// [`join`] the vault in a folder kept by `store`. This device becomes a new device in the folder;
/// once approved, its secrets merge in as in any sync (see [`join`]).
pub fn join_in(dev: &Device, store: &dyn SyncStore, device_name: &str, code: &str) -> Result<Report> {
    ensure_not_set_up(dev)?;
    join_at(dev, store, &PathBuf::from(store.location()), device_name, code)
}

fn join_at(dev: &Device, store: &dyn SyncStore, folder: &Path, device_name: &str, code: &str) -> Result<Report> {
    let header = read_vault_file(store)?;
    let secret = decode_code(code)?;
    let wrong = || Error::msg(format!(
        "That code doesn't match the vault in {}, or it was already used or is more than a day old. Show a new one on a device that syncs.",
        store.location()
    ));
    if header.format < 2 {
        // A folder an older Keylo made: its code is the vault key itself.
        if !trust::constant_eq(key_check_v1(&secret[..], &header.vault).as_bytes(), header.check.as_bytes()) {
            return Err(wrong());
        }
        let config = set_up(dev, folder, &header.vault, device_name)?;
        let mut t = load_trust(dev)?;
        t.set_key(0, &secret);
        t.set_content(&secret);
        save_trust(dev, &t)?;
        let _ = config;
        return sync_with_in(dev, store, &SyncOptions::default());
    }
    // A one-time code (an invite) that a device in the folder lists, or the vault's current key.
    let scanned = scan_vault(store, &header.vault)?;
    let id = trust::invite_id(&secret);
    let invited = scanned.iter().any(|s| {
        s.file.header.invites.iter().any(|i| {
            i.id == id
                && trust::constant_eq(
                    trust::invite_check(&secret, &header.vault, &s.id, &s.file.header.keys.sign).as_bytes(),
                    i.check.as_bytes(),
                )
        })
    });
    let holds_key = !invited && trust::constant_eq(key_check_v1(&secret[..], &header.vault).as_bytes(), header.check.as_bytes());
    if !invited && !holds_key {
        return Err(wrong());
    }
    let config = set_up(dev, folder, &header.vault, device_name)?;
    let mut t = load_trust(dev)?;
    let keys = device_keys(&t)?;
    let proof = if invited {
        JoinProof { invite: Some(id), key_epoch: None, mac: trust::join_mac(&secret, &header.vault, &config.device_id, &keys.public) }
    } else {
        t.set_key(header.key_epoch, &secret);
        JoinProof { invite: None, key_epoch: Some(header.key_epoch), mac: trust::join_mac(&secret, &header.vault, &config.device_id, &keys.public) }
    };
    t.waiting = Some(Waiting { secret: trust::encode(&secret), proof });
    save_trust(dev, &t)?;
    sync_with_in(dev, store, &SyncOptions::default())
}

/// A one-time code another device joins with: good for one device, for a day. Show it only after an
/// identity check. The device that joins with it waits until you approve it, here or on any device
/// that can check it (see [`approve`]).
pub fn join_code(dev: &Device) -> Result<String> {
    let config = load_config(dev)?.ok_or_else(not_set_up)?;
    join_code_in(dev, &fs_store(&config))
}

/// [`join_code`] for a folder kept by `store`: lists the invite in this device's file there, so the
/// joining device can tell the code is meant for this folder.
pub fn join_code_in(dev: &Device, store: &dyn SyncStore) -> Result<String> {
    let config = load_config(dev)?.ok_or_else(not_set_up)?;
    let _lock = SyncLock::take(&dev.data_dir)?;
    let mut t = load_trust(dev)?;
    let keys = device_keys(&t)?;
    let scanned = scan(store, &config)?;
    advance_roster(&mut t, &config, &scanned);
    stop_on_conflict(dev, &t)?;
    if t.roster().is_none_or(|r| r.device(&config.device_id).is_none()) {
        bail!("This device isn't approved yet, so it can't add others. Show the code on a device that already syncs.");
    }
    let secret = t.new_invite();
    let body = own_body(&config, &t, &keys, &scanned);
    write_own(store, &config, &mut t, &keys, &scanned, body.as_deref().map(|b| &b[..]))?;
    save_trust(dev, &t)?;
    Ok(encode_code(&secret))
}

/// The password for the copies sync saves before deleting secrets (`sync-backups/`). It's made
/// one-way from the current vault key, so it changes whenever the key does (a device is removed)
/// and doesn't reveal the key. Older copies are re-encrypted to it on the next sync. Show it only
/// after an identity check.
pub fn backup_password(dev: &Device) -> Result<String> {
    load_config(dev)?.ok_or_else(not_set_up)?;
    let t = load_trust(dev)?;
    let epoch = t.roster().map(|r| r.key_epoch).ok_or_else(|| Error::msg("This device isn't approved yet."))?;
    copies_password(&t, epoch).map(|p| p.to_string()).ok_or_else(|| Error::msg("This device doesn't have the vault key yet."))
}

/// The password for copies made under the vault key of `epoch`.
fn copies_password(t: &trust::Trust, epoch: u64) -> Option<Zeroizing<String>> {
    let key = t.key(epoch)?;
    Some(Zeroizing::new(encode_code(&trust::copies_secret(&key, epoch))))
}

/// A copy's file name: `deleted-{time}-e{epoch}.keylo`; before the password changed with the key,
/// `deleted-{time}.keylo` (its password was the vault's first key as a code). The part before the
/// epoch, and the epoch (None: the old kind). Others (`…-old.keylo`, anything else) aren't touched.
fn copy_name(file: &str) -> Option<(&str, Option<u64>)> {
    let stem = file.strip_prefix("deleted-")?.strip_suffix(&format!(".{}", crate::backup::FILE_EXTENSION))?;
    match stem.rsplit_once("-e") {
        Some((time, e)) if !e.is_empty() && e.chars().all(|c| c.is_ascii_digit()) => Some((time, e.parse().ok())).filter(|(_, e)| e.is_some()),
        _ if stem.len() == 15 && stem.as_bytes()[8] == b'-' && stem.chars().filter(|c| *c != '-').all(|c| c.is_ascii_digit()) => Some((stem, None)),
        _ => None,
    }
}

/// Re-encrypts copies of deleted secrets made under an older vault key (or the old password) to
/// the current password, so an old password (which a removed device may know) opens none of them.
/// A copy that can't be opened is renamed `…-old.keylo` and left alone: it still opens with the
/// password it had. Returns problems to report.
fn refresh_copies(dev: &Device, t: &trust::Trust, epoch: u64) -> Vec<String> {
    let dir = dev.data_dir.join(BACKUP_DIR);
    let Ok(entries) = fs::read_dir(&dir) else { return Vec::new() };
    let Some(new_password) = copies_password(t, epoch) else { return Vec::new() };
    let mut problems = Vec::new();
    for entry in entries.flatten() {
        let file = entry.file_name().to_string_lossy().to_string();
        let Some((time, old_epoch)) = copy_name(&file) else { continue };
        if old_epoch == Some(epoch) {
            continue;
        }
        let path = entry.path();
        let old_password = match old_epoch {
            Some(e) => copies_password(t, e),
            None => t.content_key().map(|k| Zeroizing::new(encode_code(&k))),
        };
        let ext = crate::backup::FILE_EXTENSION;
        let done = old_password
            .ok_or_else(|| Error::msg("its key isn't on this device"))
            .and_then(|old| crate::backup::read(&path, &old))
            .and_then(|contents| {
                let to = dir.join(format!("deleted-{time}-e{epoch}.{ext}"));
                crate::backup::write(&contents, &to, &new_password, crate::backup::DEFAULT_ITERATIONS)?;
                fs::remove_file(&path)?;
                Ok(())
            });
        if let Err(e) = done {
            let _ = fs::rename(&path, dir.join(format!("deleted-{time}-old.{ext}")));
            problems.push(format!("{file}: couldn't move it to the new password ({e}); it still opens with the old one."));
        }
    }
    problems
}

/// Approves a device that asked to join (see [`join`]): puts it on the roster and sends it the
/// vault key, encrypted to its own keys, then syncs. The caller confirms it's you first. Only a
/// device that can check the request can approve it: the one that showed the code it joined with,
/// or any device when it proved it held the vault key before devices were approved.
pub fn approve(dev: &Device, device_id: &str) -> Result<Report> {
    let config = load_config(dev)?.ok_or_else(not_set_up)?;
    approve_in(dev, &fs_store(&config), device_id)
}

/// [`approve`] in a folder kept by `store`.
pub fn approve_in(dev: &Device, store: &dyn SyncStore, device_id: &str) -> Result<Report> {
    {
        let config = load_config(dev)?.ok_or_else(not_set_up)?;
        let _lock = SyncLock::take(&dev.data_dir)?;
        let mut t = load_trust(dev)?;
        let keys = device_keys(&t)?;
        let scanned = scan(store, &config)?;
        advance_roster(&mut t, &config, &scanned);
        stop_on_conflict(dev, &t)?;
        let r = t.roster().filter(|r| r.device(&config.device_id).is_some()).ok_or_else(|| {
            Error::msg("This device isn't approved itself yet, so it can't approve others.")
        })?;
        if r.device(device_id).is_some() {
            bail!("That device is already approved.");
        }
        if r.removed.iter().any(|d| d == device_id) || t.is_revoked(device_id) {
            bail!("That device was removed. To sync it again, stop syncing there and join with a new code.");
        }
        let s = scanned.iter().find(|s| s.id == device_id && s.file.header.join.is_some()).ok_or_else(|| {
            Error::msg(format!("No device '{device_id}' is asking to join."))
        })?;
        let secret = request_secret(&t, &config.vault, s).ok_or_else(|| {
            Error::msg("Keylo can't check this device's request here. Approve it on the device that showed the join code it used.")
        })?;
        let entry = RosterDevice {
            id: s.id.clone(),
            name: s.file.header.device.name.clone(),
            sign: s.file.header.keys.sign.clone(),
            kx: s.file.header.keys.kx_digest(),
            added: Utc::now(),
        };
        let mut r = t.next_version(r);
        r.devices.push(entry.clone());
        t.adopt(SignedRoster::sign(&keys, &config.device_id, &r));
        t.welcomes.insert(s.id.clone(), trust::encode(&secret));
        t.intents.approve.push(entry);
        if let Some(inv) = &s.file.header.join.as_ref().and_then(|p| p.invite.clone()) {
            t.invites.retain(|i| &i.id != inv); // one device per code
        }
        save_trust(dev, &t)?;
    }
    let r = sync_with_in(dev, store, &SyncOptions::default())?;
    let _ = crate::access::audit_in(&dev.data_dir, "sync: approve device", &[device_id.to_string()], None, "you");
    Ok(r)
}

/// Removes another device from the vault for good (or turns down one asking to join): takes it off
/// the roster, makes a new vault key that only the remaining devices get, removes its file, then
/// syncs. It keeps what it already had, but can't read anything written after. The caller confirms
/// it's you first.
pub fn forget(dev: &Device, device_id: &str) -> Result<()> {
    let config = load_config(dev)?.ok_or_else(not_set_up)?;
    forget_in(dev, &fs_store(&config), device_id)
}

/// [`forget`] in a folder kept by `store`.
pub fn forget_in(dev: &Device, store: &dyn SyncStore, device_id: &str) -> Result<()> {
    remove_device_in(dev, store, device_id).map(|_| ())
}

/// [`forget`], returning the sync's report.
pub fn remove_device_in(dev: &Device, store: &dyn SyncStore, device_id: &str) -> Result<Report> {
    {
        let config = load_config(dev)?.ok_or_else(not_set_up)?;
        if device_id == config.device_id {
            bail!("That's this device; use leave to stop syncing here.");
        }
        if device_id.is_empty() || !device_id.chars().all(|c| c.is_ascii_hexdigit()) {
            bail!("'{device_id}' isn't a device id.");
        }
        let _lock = SyncLock::take(&dev.data_dir)?;
        let mut t = load_trust(dev)?;
        let keys = device_keys(&t)?;
        let scanned = scan(store, &config)?;
        advance_roster(&mut t, &config, &scanned);
        stop_on_conflict(dev, &t)?;
        let r = t.roster().filter(|r| r.device(&config.device_id).is_some()).ok_or_else(|| {
            Error::msg("This device isn't approved itself yet, so it can't remove others.")
        })?;
        if r.device(device_id).is_none() && !scanned.iter().any(|s| s.id == device_id) {
            bail!("No device '{device_id}' in the sync folder.");
        }
        let r = without_devices(&mut t, &keys, &config, r, &[device_id.to_string()], true);
        t.intents.remove.push(device_id.to_string());
        t.intents.approve.retain(|d| d.id != device_id);
        t.welcomes.remove(device_id);
        let key = t.key(r.key_epoch).expect("the new key");
        write_vault_file(store, &config.vault, &key, r.key_epoch)?;
        let _ = store.delete(&device_rel(device_id));
        activity::delete_files_of(store, device_id);
        save_trust(dev, &t)?;
    }
    let r = sync_with_in(dev, store, &SyncOptions::default())?;
    let _ = crate::access::audit_in(&dev.data_dir, "sync: remove device", &[device_id.to_string()], None, "you");
    Ok(r)
}

/// Stops syncing on this device: takes it off the roster (when it's on it and the folder can be
/// reached), forgets the folder and keys, and removes what it wrote. The secrets stay, here and on
/// the other devices. (Stopping doesn't change the vault key: to cut a device off, remove it on
/// another device.)
pub fn leave(dev: &Device) -> Result<()> {
    let store = load_config(dev)?.map(|c| fs_store(&c));
    leave_in(dev, store.as_ref().map(|s| s as &dyn SyncStore))
}

/// [`leave`], updating `store` (`None`: the folder can't be reached now; this device's file stays
/// there, and the other devices still list it until one removes it).
pub fn leave_in(dev: &Device, store: Option<&dyn SyncStore>) -> Result<()> {
    if let (Some(config), Some(store)) = (load_config(dev)?, store) {
        let left = (|| -> Result<bool> {
            let mut t = load_trust(dev)?;
            let keys = device_keys(&t)?;
            let scanned = scan(store, &config)?;
            advance_roster(&mut t, &config, &scanned);
            if t.conflict {
                // The roster can't be trusted here: sign nothing, just go.
                return Ok(false);
            }
            let Some(r) = t.roster().filter(|r| r.device(&config.device_id).is_some() && r.devices.len() > 1) else { return Ok(false) };
            // A file with no content, carrying the roster without this device: the others take it
            // up, and the first to do so removes the file.
            without_devices(&mut t, &keys, &config, r, std::slice::from_ref(&config.device_id), false);
            write_own(store, &config, &mut t, &keys, &scanned, None)?;
            Ok(true)
        })()
        .unwrap_or(false);
        if !left {
            let _ = store.delete(&device_rel(&config.device_id));
        }
        activity::delete_files_of(store, &config.device_id);
    }
    for p in [dev.config_path(), dev.key_path(), dev.trust_path(), dev.state_path()] {
        let _ = fs::remove_file(p);
    }
    activity::forget_local(&dev.data_dir);
    Ok(())
}

/// This device's sync settings, without reading the folder (None: it doesn't sync).
pub fn config(dev: &Device) -> Result<Option<SyncConfig>> {
    load_config(dev)
}

/// The other devices' files by name, time and size: it changes when another device syncs. None when
/// the folder can't be read.
pub fn folder_stamp(config: &SyncConfig) -> Option<Vec<(String, std::time::SystemTime, u64)>> {
    let own = format!("{}.{DEVICE_EXT}", config.device_id);
    let mut stamp: Vec<_> = fs::read_dir(config.folder.join(DEVICES_DIR))
        .ok()?
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            if name == own || !name.ends_with(DEVICE_EXT) {
                return None;
            }
            let m = e.metadata().ok()?;
            Some((name, m.modified().ok()?, m.len()))
        })
        .collect();
    stamp.sort();
    Some(stamp)
}

/// [`folder_stamp`] for a folder kept by `store`: the other devices' files by name, version and
/// size. None when the folder can't be read.
pub fn store_stamp(store: &dyn SyncStore, config: &SyncConfig) -> Option<Vec<(String, String, u64)>> {
    let own = format!("{}.{DEVICE_EXT}", config.device_id);
    let mut stamp: Vec<_> = store
        .list(DEVICES_DIR)
        .ok()?
        .into_iter()
        .filter(|f| f.name != own && f.name.ends_with(DEVICE_EXT))
        .map(|f| (f.name, f.version, f.size))
        .collect();
    stamp.sort();
    Some(stamp)
}

pub fn rename_device(dev: &Device, name: &str) -> Result<()> {
    let mut config = load_config(dev)?.ok_or_else(not_set_up)?;
    config.device_name = clean_device_name(name)?;
    save_config(dev, &config)
}

/// A name for this computer: its host name.
pub fn default_device_name() -> String {
    let from_env = ["COMPUTERNAME", "HOSTNAME"].iter().find_map(|v| std::env::var(v).ok().filter(|s| !s.trim().is_empty()));
    let from_file = || fs::read_to_string("/etc/hostname").ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    let from_mac = || {
        std::process::Command::new("scutil")
            .args(["--get", "ComputerName"])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .filter(|s| !s.is_empty())
    };
    let name = if cfg!(target_os = "macos") { from_mac().or(from_env) } else { from_env.or_else(from_file) };
    name.unwrap_or_else(|| "This device".into())
}

/// Writes sync.json and a trust file with new device keys (no vault key yet).
fn set_up(dev: &Device, folder: &Path, vault: &str, device_name: &str) -> Result<SyncConfig> {
    let config = SyncConfig {
        folder: folder.to_path_buf(),
        vault: vault.to_string(),
        device_id: uuid::Uuid::new_v4().simple().to_string(),
        device_name: clean_device_name(device_name)?,
        last: None,
    };
    fs::create_dir_all(&dev.data_dir)?;
    let mut t = Trust::default();
    t.device = Some(trust::StoredKeys::generate()?);
    save_trust(dev, &t)?;
    let _ = fs::remove_file(dev.key_path());
    let _ = fs::remove_file(dev.state_path());
    save_config(dev, &config)?;
    Ok(config)
}

fn ensure_not_set_up(dev: &Device) -> Result<()> {
    if let Some(c) = load_config(dev)? {
        bail!("This device already syncs with {}. Stop syncing first to use another folder.", c.folder.display());
    }
    Ok(())
}

fn not_set_up() -> Error {
    Error::msg("This device doesn't sync yet. Set it up in Settings → Sync, or with 'keylo sync create' or 'keylo sync join'.")
}

fn check_folder(folder: &Path) -> Result<PathBuf> {
    if !folder.is_dir() {
        bail!("{} isn't a folder.", folder.display());
    }
    Ok(std::path::absolute(folder).unwrap_or_else(|_| folder.to_path_buf()))
}

fn clean_device_name(name: &str) -> Result<String> {
    let name = name.trim();
    if name.is_empty() {
        bail!("Give this device a name.");
    }
    if name.chars().count() > 40 || name.chars().any(char::is_control) || name.contains('*') {
        bail!("Device names are up to 40 characters, without control characters or '*'.");
    }
    Ok(name.to_string())
}

fn load_config(dev: &Device) -> Result<Option<SyncConfig>> {
    match fs::read_to_string(dev.config_path()) {
        Ok(text) => serde_json::from_str(&text).map(Some).map_err(|e| Error::msg(format!("sync.json is invalid: {e}"))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

fn save_config(dev: &Device, config: &SyncConfig) -> Result<()> {
    write_atomic(&dev.config_path(), serde_json::to_string_pretty(config).unwrap().as_bytes())
}

/// This device's trust file. A device set up by an older Keylo has only `sync.key` (the vault key):
/// it moves into a new trust file, with new device keys, as epoch 0.
fn load_trust(dev: &Device) -> Result<Trust> {
    let dp = platform::current().data_protector();
    if let Ok(data) = fs::read(dev.trust_path()) {
        let plain = dp.unprotect(&data, TRUST_ENTROPY)?;
        let mut t: Trust = serde_json::from_slice(&plain).map_err(|_| Error::msg("This device's sync keys are damaged. Stop syncing and join again."))?;
        if t.device.is_none() {
            t.device = Some(trust::StoredKeys::generate()?);
            save_trust(dev, &t)?;
        }
        return Ok(t);
    }
    let data = fs::read(dev.key_path()).map_err(|_| Error::msg("This device's sync key is missing. Stop syncing and join again."))?;
    let key = dp.unprotect(&data, KEY_ENTROPY)?;
    if key.len() != 32 {
        bail!("This device's sync key is damaged. Stop syncing and join again.");
    }
    let mut t = Trust::default();
    t.device = Some(trust::StoredKeys::generate()?);
    t.set_key(0, &key);
    t.set_content(&key);
    save_trust(dev, &t)?;
    let _ = fs::remove_file(dev.key_path());
    Ok(t)
}

fn save_trust(dev: &Device, t: &Trust) -> Result<()> {
    let plain = Zeroizing::new(serde_json::to_vec(t).unwrap());
    write_atomic(&dev.trust_path(), &platform::current().data_protector().protect(&plain, TRUST_ENTROPY)?)
}

fn device_keys(t: &Trust) -> Result<DeviceKeys> {
    t.device.as_ref().ok_or_else(|| Error::msg("This device's sync keys are missing. Stop syncing and join again."))?.open()
}

// ---------------------------------------------------------------------------- trust

/// One device file in the folder, its header checked against the key it names.
struct Scanned {
    id: String,
    file: trust::Container,
}

/// The folder's device files of this vault (the format with a signed header; an older Keylo's
/// files are skipped).
fn scan(store: &dyn SyncStore, config: &SyncConfig) -> Result<Vec<Scanned>> {
    scan_vault(store, &config.vault)
}

fn scan_vault(store: &dyn SyncStore, vault: &str) -> Result<Vec<Scanned>> {
    let mut out = Vec::new();
    for entry in store.list(DEVICES_DIR)? {
        let Some(id) = entry.name.strip_suffix(&format!(".{DEVICE_EXT}")).map(str::to_string) else { continue };
        if id.is_empty() || !id.chars().all(|c| c.is_ascii_hexdigit()) {
            continue;
        }
        let Ok(Some(data)) = store.read(&device_rel(&id)) else { continue };
        let Ok(file) = trust::unpack(&data) else { continue };
        if file.header.vault != vault || file.header.device.id != id {
            continue;
        }
        out.push(Scanned { id, file });
    }
    Ok(out)
}

fn all_rosters(scanned: &[Scanned]) -> Vec<SignedRoster> {
    scanned.iter().flat_map(|s| s.file.header.rosters.iter().cloned()).collect()
}

/// Follows the roster chain from the one this device holds through the versions in the folder, and
/// remembers the devices removed along it. When the versions conflict ([`trust::Advanced::conflict`])
/// it adopts nothing and marks the conflict, which stays until this device joins again.
fn advance_roster(t: &mut Trust, config: &SyncConfig, scanned: &[Scanned]) {
    if t.conflict {
        return;
    }
    if let Some(cur) = t.roster_signed().cloned() {
        let found = trust::advance(&cur, &config.vault, &all_rosters(scanned), &t.revoked);
        if found.conflict {
            t.conflict = true;
            return;
        }
        for r in found.accepted {
            t.adopt(r);
        }
        t.note_removed(&found.removed);
    }
}

/// What a device whose roster versions conflict says (and its sync stops with).
const TRUST_CONFLICT: &str = "Sync stopped on this device: your devices disagree about which devices this vault trusts. \
On a device you trust, open Settings → Sync and remove any device you don't recognize. \
Then stop syncing here and join again with a new code from that device.";

/// Stops (saving the conflict, so it stays) when the roster versions conflict.
fn stop_on_conflict(dev: &Device, t: &Trust) -> Result<()> {
    if t.conflict {
        save_trust(dev, t)?;
        bail!("{TRUST_CONFLICT}");
    }
    Ok(())
}

/// The secret that checks `s`'s request to join, if this device has it: the code it showed (an
/// invite it issued), or the vault key the request says it held.
fn request_secret(t: &Trust, vault: &str, s: &Scanned) -> Option<Zeroizing<Vec<u8>>> {
    let p = s.file.header.join.as_ref()?;
    let secret = match (&p.invite, p.key_epoch) {
        (Some(inv), _) => t.invite_secret(inv)?,
        (None, Some(e)) => t.key(e)?,
        _ => return None,
    };
    trust::constant_eq(trust::join_mac(&secret, vault, &s.id, &s.file.header.keys).as_bytes(), p.mac.as_bytes()).then_some(secret)
}

/// Starts the roster with this device on it.
fn genesis(t: &mut Trust, keys: &DeviceKeys, config: &SyncConfig, key_epoch: u64, key: &[u8]) {
    let r = Roster {
        vault: config.vault.clone(),
        epoch: 1,
        key_epoch,
        key_check: trust::key_check(key, &config.vault, key_epoch),
        devices: vec![RosterDevice {
            id: config.device_id.clone(),
            name: config.device_name.clone(),
            sign: keys.public.sign.clone(),
            kx: keys.public.kx_digest(),
            added: Utc::now(),
        }],
        removed: Vec::new(),
        parent: None,
    };
    t.chain.clear();
    t.adopt(SignedRoster::sign(keys, &config.device_id, &r));
}

/// A new roster version without `ids` (added to the removed list), signed here; with `rotate`, with
/// a new vault key too. Returns it.
fn without_devices(t: &mut Trust, keys: &DeviceKeys, config: &SyncConfig, r: Roster, ids: &[String], rotate: bool) -> Roster {
    let mut r = t.next_version(r);
    r.devices.retain(|d| !ids.contains(&d.id));
    for id in ids {
        if !r.removed.contains(id) {
            r.removed.push(id.clone());
        }
    }
    if rotate {
        let key = trust::random_key();
        let epoch = t.keys.keys().max().copied().unwrap_or(0).max(r.key_epoch) + 1;
        t.set_key(epoch, &key);
        r.key_epoch = epoch;
        r.key_check = trust::key_check(&key, &config.vault, epoch);
    }
    t.adopt(SignedRoster::sign(keys, &config.device_id, &r));
    r
}

/// The newest vault key this device holds: (epoch, key).
fn newest_key(t: &Trust) -> Option<(u64, Zeroizing<Vec<u8>>)> {
    let e = *t.keys.keys().max()?;
    t.key(e).map(|k| (e, k))
}

/// Brings this device's trust up to date with the folder: follows the roster, takes up an approval
/// (a waiting device) or keys sent to it, starts the roster in a folder an older Keylo made, and
/// re-applies roster changes made here that a concurrent change lost. Returns the roster when this
/// device is on it; `None` when it waits.
fn settle_trust(store: &dyn SyncStore, config: &SyncConfig, t: &mut Trust, keys: &DeviceKeys, scanned: &[Scanned]) -> Result<Option<Roster>> {
    let me = config.device_id.as_str();
    let rosters = all_rosters(scanned);
    advance_roster(t, config, scanned);
    if t.conflict {
        bail!("{TRUST_CONFLICT}");
    }

    // Synced before devices were approved (it holds the vault key, and has no roster).
    if t.roster().is_none() && t.waiting.is_none() {
        let (epoch, key) = newest_key(t).ok_or_else(|| Error::msg("This device's sync key is missing. Stop syncing and join again."))?;
        if rosters.is_empty() {
            // The first device to update: it starts the roster, and marks the folder so an older
            // Keylo stops (and asks to be updated) rather than sync without it.
            genesis(t, keys, config, epoch, &key);
            write_vault_file(store, &config.vault, &key, epoch)?;
        } else {
            let proof = JoinProof { invite: None, key_epoch: Some(epoch), mac: trust::join_mac(&key, &config.vault, me, &keys.public) };
            t.waiting = Some(Waiting { secret: trust::encode(&key), proof });
        }
    }

    // Two devices that updated at once both started a roster with only themselves on it: the one
    // with the lower hash stays, the other asks to be approved on it.
    if t.waiting.is_none() {
        if let (Some(mine), Some(r)) = (t.roster_signed().cloned(), t.roster()) {
            let alone = r.epoch == 1 && r.devices.len() == 1 && r.devices[0].id == me;
            let rival = rosters.iter().any(|c| {
                c.by != me
                    && c.self_consistent()
                    && c.roster().is_some_and(|cr| cr.vault == config.vault && cr.epoch == 1 && cr.devices.len() == 1 && t.key(cr.key_epoch).is_some_and(|k| trust::constant_eq(trust::key_check(&k, &config.vault, cr.key_epoch).as_bytes(), cr.key_check.as_bytes())))
                    && c.hash() < mine.hash()
            });
            if alone && rival {
                let (epoch, key) = newest_key(t).expect("a key");
                let proof = JoinProof { invite: None, key_epoch: Some(epoch), mac: trust::join_mac(&key, &config.vault, me, &keys.public) };
                t.waiting = Some(Waiting { secret: trust::encode(&key), proof });
                t.chain.clear();
            }
        }
    }

    // Waiting: an approval is an envelope to this device, with a welcome made with the secret it
    // joined with, vouching for the roster it's to adopt.
    if let Some(w) = t.waiting.as_ref().map(|w| (w.secret.clone(), w.proof.clone())) {
        let secret = trust::decode(&w.0).unwrap_or_default();
        'files: for s in scanned {
            let Some(r_signed) = s.file.header.rosters.last() else { continue };
            for env in s.file.header.envelopes.iter().filter(|e| e.to == me) {
                let Some(welcome) = &env.welcome else { continue };
                if !trust::constant_eq(trust::welcome_mac(&secret, &config.vault, me, r_signed, &env.data).as_bytes(), welcome.as_bytes()) {
                    continue;
                }
                let Some(r) = r_signed.roster().filter(|r| r.vault == config.vault && r_signed.self_consistent()) else { continue };
                if !r.device(me).is_some_and(|d| d.sign == keys.public.sign && d.kx == keys.public.kx_digest()) {
                    continue;
                }
                let Ok(set) = trust::open_envelope(me, keys, &env.data) else { continue };
                if t.take_keys(&set, &r) {
                    t.chain = vec![r_signed.clone()];
                    t.note_removed(&r.removed);
                    t.waiting = None;
                    break 'files;
                }
            }
        }
        if t.waiting.is_some() {
            return Ok(None);
        }
        advance_roster(t, config, scanned);
        if t.conflict {
            bail!("{TRUST_CONFLICT}");
        }
    }

    let Some(mut r) = t.roster() else { return Ok(None) };
    if r.removed.iter().any(|d| d == me) || t.is_revoked(me) {
        bail!("This device was removed from sync on another device. Stop syncing here; to sync it again, join with a new code.");
    }
    if r.device(me).is_none_or(|d| d.sign != keys.public.sign) {
        return Ok(None);
    }

    // Devices removed elsewhere in the chain that this version still lists (it was made before the
    // removal reached its author): taken off again, with a new key.
    for d in &r.devices {
        if t.is_revoked(&d.id) && !t.intents.remove.contains(&d.id) {
            t.intents.remove.push(d.id.clone());
        }
    }

    // Roster changes made here that a concurrent change on another device lost. An approval is kept
    // until the approved device has its key: a version without it may still win after this one.
    t.intents.approve.retain(|d| (r.device(&d.id).is_none() || t.welcomes.contains_key(&d.id)) && !r.removed.contains(&d.id) && !t.revoked.contains(&d.id));
    t.intents.remove.retain(|id| r.device(id).is_some() || !r.removed.contains(id));
    let lost: Vec<RosterDevice> = t.intents.approve.iter().filter(|d| r.device(&d.id).is_none()).cloned().collect();
    if !lost.is_empty() || !t.intents.remove.is_empty() {
        let mut next = r.clone();
        next.devices.extend(lost);
        let remove = t.intents.remove.clone();
        r = if remove.is_empty() {
            let next = t.next_version(next);
            t.adopt(SignedRoster::sign(keys, me, &next));
            next
        } else {
            let r2 = without_devices(t, keys, config, next, &remove, true);
            if let Some(k) = t.key(r2.key_epoch) {
                write_vault_file(store, &config.vault, &k, r2.key_epoch)?;
            }
            r2
        };
    }

    // Anything a removed device still on this version wrote counts for nothing.
    let gone: Vec<String> = r.devices.iter().filter(|d| t.is_revoked(&d.id)).map(|d| d.id.clone()).collect();
    r.devices.retain(|d| !gone.contains(&d.id));
    r.removed.extend(gone);
    // Keys sent to this device by a trusted device (after one was removed, the new key arrives so).
    if t.key(r.key_epoch).is_none() {
        for s in scanned.iter().filter(|s| r.device(&s.id).is_some_and(|d| d.sign == s.file.header.keys.sign)) {
            for env in s.file.header.envelopes.iter().filter(|e| e.to == me) {
                if let Ok(set) = trust::open_envelope(me, keys, &env.data) {
                    if t.take_keys(&set, &r) {
                        break;
                    }
                }
            }
        }
    }
    Ok(Some(r))
}

/// What trusted devices wrote, decrypted: by device id, with the file's sequence number. A file that
/// isn't signed with the key the roster has for its device, or is older than one already read, or
/// doesn't open, is left out (`problems` says why, by device name).
fn trusted_files(config: &SyncConfig, t: &Trust, r: &Roster, scanned: &[Scanned], include_own: bool, rolled_back: &mut Vec<String>) -> Vec<(String, u64, DeviceFile)> {
    let mut out = Vec::new();
    for s in scanned {
        if s.id == config.device_id && !include_own {
            continue;
        }
        let Some(d) = r.device(&s.id).filter(|d| !t.is_revoked(&d.id)) else { continue };
        let h = &s.file.header;
        if h.keys.sign != d.sign || h.keys.kx_digest() != d.kx {
            continue;
        }
        if h.seq < t.seen.get(&s.id).copied().unwrap_or(0) {
            rolled_back.push(d.name.clone());
            continue;
        }
        let Some(k) = h.key_epoch.and_then(|e| t.key(e)) else { continue };
        let Ok(plain) = s.file.open(&k) else { continue };
        let Ok(file) = serde_json::from_slice::<DeviceFile>(&plain) else { continue };
        if file.vault != config.vault || file.device.id != s.id {
            continue;
        }
        out.push((s.id.clone(), h.seq, file));
    }
    out
}

/// This device's own file's content as its last sync wrote it.
fn own_body(config: &SyncConfig, t: &Trust, keys: &DeviceKeys, scanned: &[Scanned]) -> Option<Zeroizing<Vec<u8>>> {
    let s = scanned.iter().find(|s| s.id == config.device_id && s.file.header.keys.sign == keys.public.sign)?;
    let k = s.file.header.key_epoch.and_then(|e| t.key(e))?;
    s.file.open(&k).ok()
}

/// Writes this device's file: `body` (none for a waiting device) under the newest vault key, and a
/// header with the next sequence number, the roster chain, open invites and the vault key for each
/// trusted device that doesn't have it yet.
fn write_own(store: &dyn SyncStore, config: &SyncConfig, t: &mut Trust, keys: &DeviceKeys, scanned: &[Scanned], body: Option<&[u8]>) -> Result<()> {
    let me = config.device_id.as_str();
    let own_seq = scanned.iter().find(|s| s.id == me && s.file.header.keys.sign == keys.public.sign).map(|s| s.file.header.seq).unwrap_or(0);
    t.seq = t.seq.max(own_seq).saturating_add(1);
    let mut envelopes = Vec::new();
    let roster = t.roster().filter(|r| r.device(me).is_some());
    if let (Some(r), Some(r_signed)) = (&roster, t.roster_signed().cloned()) {
        let set = t.key_set();
        for d in r.devices.iter().filter(|d| d.id != me && !t.revoked.contains(&d.id)) {
            let Some(s) = scanned.iter().find(|s| s.id == d.id && s.file.header.keys.sign == d.sign && s.file.header.keys.kx_digest() == d.kx) else { continue };
            if s.file.header.key_epoch == Some(r.key_epoch) {
                t.welcomes.remove(&d.id);
                continue;
            }
            let data = trust::seal_envelope(&d.id, &s.file.header.keys, &set)?;
            let welcome_key = t.welcomes.get(&d.id).and_then(|w| trust::decode(w)).or_else(|| {
                s.file.header.join.as_ref().filter(|p| p.invite.is_none()).and_then(|p| p.key_epoch).and_then(|e| t.key(e))
            });
            let welcome = welcome_key.map(|w| trust::welcome_mac(&w, &config.vault, &d.id, &r_signed, &data));
            envelopes.push(trust::Envelope { to: d.id.clone(), data, welcome });
        }
    }
    let invites = if roster.is_some() {
        let sign = keys.public.sign.clone();
        let vault = config.vault.clone();
        t.live_invites()
            .into_iter()
            .filter_map(|i| trust::decode(&i.secret).map(|s| trust::InviteTag { id: i.id.clone(), check: trust::invite_check(&s, &vault, me, &sign) }))
            .collect()
    } else {
        Vec::new()
    };
    let key = if body.is_some() { newest_key(t) } else { None };
    let header = trust::Header {
        format: FORMAT,
        vault: config.vault.clone(),
        device: DeviceInfo {
            id: me.to_string(),
            name: config.device_name.clone(),
            platform: platform::current().name().to_string(),
            synced_at: Utc::now(),
            keylo: crate::version::VERSION.to_string(),
        },
        seq: t.seq,
        key_epoch: key.as_ref().map(|(e, _)| *e),
        keys: keys.public.clone(),
        join: t.waiting.as_ref().map(|w| w.proof.clone()),
        rosters: t.chain.clone(),
        envelopes,
        invites,
    };
    let data = trust::pack(keys, &header, body.zip(key.as_ref()).map(|(b, (_, k))| (&k[..], b)))?;
    store.write(&device_rel(me), &data)
}

/// The files of devices the roster removed: the first trusted device to see them deletes them.
fn remove_leftovers(store: &dyn SyncStore, r: &Roster, scanned: &[Scanned]) {
    for s in scanned.iter().filter(|s| r.removed.contains(&s.id)) {
        let _ = store.delete(&device_rel(&s.id));
    }
}

// ---------------------------------------------------------------------------- files in the folder

/// `keylo-sync.json`. Format 2 folders have a roster in their device files; `check` names the
/// vault's current key (a code made of it lets a device that had it ask to join).
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct VaultFile {
    format: u32,
    vault: String,
    check: String,
    #[serde(default)]
    key_epoch: u64,
}

fn read_vault_file(store: &dyn SyncStore) -> Result<VaultFile> {
    let no_vault = || Error::msg(format!("{} has no Keylo sync vault ({VAULT_FILE}). Pick the folder another device syncs with.", store.location()));
    let bytes = store.read(VAULT_FILE).ok().flatten().ok_or_else(no_vault)?;
    let text = String::from_utf8(bytes).map_err(|_| no_vault())?;
    let header: VaultFile = serde_json::from_str(&text).map_err(|e| Error::msg(format!("{VAULT_FILE} is invalid: {e}")))?;
    if header.format > FORMAT {
        bail!("The sync vault was made by a newer Keylo. Update Keylo on this device.");
    }
    Ok(header)
}

fn write_vault_file(store: &dyn SyncStore, vault: &str, key: &[u8], key_epoch: u64) -> Result<()> {
    let header = VaultFile { format: FORMAT, vault: vault.to_string(), check: key_check_v1(key, vault), key_epoch };
    store.write(VAULT_FILE, serde_json::to_string_pretty(&header).unwrap().as_bytes())
}

/// A device file's content (inside the encrypted body).
#[derive(Serialize, Deserialize)]
struct DeviceFile {
    format: u32,
    vault: String,
    device: DeviceInfo,
    records: Vec<Record>,
}

/// One secret, file or icon at a version. `secret`/`file` are absent for a deletion.
#[derive(Clone, Serialize, Deserialize)]
struct Record {
    key: String,
    version: u64,
    /// The device that made this version.
    by: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    deleted: bool,
    /// A deletion that is a move: the record key the secret moved to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    moved_to: Option<String>,
    /// A deletion you confirmed as part of a mass deletion (`keylo sync --delete-missing`): other
    /// devices apply it without their own mass-deletion guard. Older Keylo ignores it (and guards).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    confirmed: bool,
    /// HMAC of the content under the vault key: equal digests, equal content.
    digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    secret: Option<SecretPayload>,
    /// A file's or icon's bytes, base64.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    file: Option<String>,
}

impl Record {
    fn newer_than(&self, other: &Record) -> bool {
        (self.version, &self.by) > (other.version, &other.by)
    }
}

#[derive(Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
struct SecretPayload {
    name: String,
    /// The value, base64.
    value: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    category: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    notes: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    icon: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    color: Option<String>,
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    type_id: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    fields: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    egress: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    commands: Vec<String>,
    /// The secret's own app-only choice ("app" or "agents"); absent follows its type.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    visibility: Option<String>,
    /// Its tags. Absent when it has none, so a secret without tags has the digest it always had.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    tags: Vec<String>,
    /// Fields a newer Keylo added that this version doesn't know, kept as they came. The store here
    /// can't hold them, so [`keep_unknown_fields`] puts them back before this device sends the
    /// secret: saving it here doesn't drop them on every device. Empty (and absent) otherwise, so
    /// the digest of a record without them doesn't change. (A Keylo older than this drops them.)
    #[serde(flatten)]
    unknown: BTreeMap<String, serde_json::Value>,
}

impl Drop for SecretPayload {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.value.zeroize();
    }
}

#[cfg(test)]
fn device_path(folder: &Path, id: &str) -> PathBuf {
    folder.join(DEVICES_DIR).join(format!("{id}.{DEVICE_EXT}"))
}

/// A device's file, relative to the sync folder.
fn device_rel(id: &str) -> String {
    format!("{DEVICES_DIR}/{id}.{DEVICE_EXT}")
}

fn fs_store(config: &SyncConfig) -> FsStore {
    FsStore::new(config.folder.clone())
}

/// An older Keylo's device file (sealed with the vault key alone; tests make them).
#[cfg(test)]
fn seal(key: &[u8], device_id: &str, plain: &[u8]) -> Result<Vec<u8>> {
    use rand::Rng;
    use std::io::Write;
    let mut packed = Vec::new();
    {
        let mut gz = flate2::write::GzEncoder::new(&mut packed, flate2::Compression::default());
        gz.write_all(plain)?;
        gz.finish()?;
    }
    let mut nonce = [0u8; 12];
    rand::rng().fill_bytes(&mut nonce);
    let cipher = Aes256Gcm::new_from_slice(key).expect("32-byte key");
    let aad = device_aad(device_id);
    let sealed = cipher
        .encrypt(&Nonce::from(nonce), AeadPayload { msg: &packed, aad: &aad })
        .map_err(|_| Error::msg("Couldn't encrypt the sync file."))?;
    let mut out = Vec::with_capacity(MAGIC.len() + 1 + 12 + sealed.len());
    out.extend_from_slice(MAGIC);
    out.push(1);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&sealed);
    Ok(out)
}

/// Opens an older Keylo's device file (format 1): this device's own, the first time it syncs after
/// updating, so its last sync is still the merge base.
fn open_v1(key: &[u8], device_id: &str, data: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if data.len() < 17 + 16 || &data[..4] != MAGIC || data[4] != 1 {
        bail!("not an older Keylo sync file");
    }
    let cipher = Aes256Gcm::new_from_slice(key).expect("32-byte key");
    let aad = device_aad(device_id);
    let packed = Zeroizing::new(
        cipher
            .decrypt(&Nonce::try_from(&data[5..17]).expect("12-byte nonce"), AeadPayload { msg: &data[17..], aad: &aad })
            .map_err(|_| Error::msg("it doesn't decrypt with this vault's key (damaged, or from another vault)"))?,
    );
    trust::gunzip(&packed, trust::MAX_PLAIN_BYTES)
}

fn device_aad(device_id: &str) -> Vec<u8> {
    format!("keylo-sync:device:{device_id}").into_bytes()
}

// ---------------------------------------------------------------------------- local state

/// The last sync's records (no content): which version of each key this device has.
#[derive(Default, Serialize, Deserialize)]
struct State {
    /// The hybrid logical clock: the highest version seen or made.
    clock: u64,
    base: HashMap<String, Meta>,
}

#[derive(Clone, Serialize, Deserialize)]
struct Meta {
    version: u64,
    by: String,
    #[serde(default)]
    deleted: bool,
    digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    moved_to: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    confirmed: bool,
}

impl State {
    fn load(dev: &Device) -> Result<State> {
        let Ok(data) = fs::read(dev.state_path()) else { return Ok(State::default()) };
        let plain = platform::current().data_protector().unprotect(&data, STATE_ENTROPY)?;
        let mut s: State = serde_json::from_slice(&plain).unwrap_or_default();
        // A clock pushed far ahead (by a version from the future an older Keylo accepted) is reset.
        if s.clock > version_limit() {
            s.clock = now_ms();
        }
        Ok(s)
    }

    fn save(&self, dev: &Device) -> Result<()> {
        let plain = Zeroizing::new(serde_json::to_vec(self).unwrap());
        write_atomic(&dev.state_path(), &platform::current().data_protector().protect(&plain, STATE_ENTROPY)?)
    }

    /// A new version, later than now and than anything seen.
    fn tick(&mut self) -> u64 {
        self.clock = now_ms().max(self.clock.saturating_add(1));
        self.clock
    }

    /// Notes a version another device made (the caller refused any past [`version_limit`]).
    fn observe(&mut self, version: u64) {
        self.clock = self.clock.max(version.min(version_limit()));
    }
}

fn now_ms() -> u64 {
    Utc::now().timestamp_millis().max(0) as u64
}

/// The latest version accepted now: a day past this device's clock.
fn version_limit() -> u64 {
    now_ms().saturating_add(MAX_SKEW_MS)
}

// ---------------------------------------------------------------------------- sync

/// What this device holds for one key right now.
struct LocalItem {
    /// The secret's name as stored here (for secrets).
    name: Option<String>,
    digest: String,
    secret: Option<SecretPayload>,
    file: Option<String>,
    /// Changed outside Keylo here (policy that doesn't verify): never sent, so a hand edit doesn't
    /// reach other devices as if Keylo made it. They keep what was last synced.
    held: bool,
}

/// Syncs once: reads the other devices' files, applies their changes here, and writes this device's
/// file. Only one sync runs at a time per data folder.
pub fn sync(dev: &Device) -> Result<Report> {
    sync_with(dev, &SyncOptions::default())
}

/// [`sync`] with options. With [`SyncOptions::allow_deletions`] it publishes this device's pending
/// deletions past the mass-deletion guard, after backing up their last synced copies to
/// `sync-backups/` in the data folder (a regular Keylo backup whose password is the sync join
/// code), and records one audit entry.
pub fn sync_with(dev: &Device, opts: &SyncOptions) -> Result<Report> {
    let config = load_config(dev)?.ok_or_else(not_set_up)?;
    sync_with_in(dev, &fs_store(&config), opts)
}

/// [`sync_with`] through a folder kept by `store`.
pub fn sync_with_in(dev: &Device, store: &dyn SyncStore, opts: &SyncOptions) -> Result<Report> {
    let mut config = load_config(dev)?.ok_or_else(not_set_up)?;
    let _lock = SyncLock::take(&dev.data_dir)?;
    let mut blocked = None;
    let result = sync_locked(dev, store, &config, opts, &mut blocked);
    let was_blocked = config.last.as_ref().and_then(|l| l.pending_deletions);
    config.last = Some(LastSync {
        at: Utc::now(),
        ok: result.is_ok(),
        summary: match &result {
            Ok(r) => r.summary(),
            Err(e) => e.to_string(),
        },
        pending_deletions: blocked,
        waiting: result.as_ref().is_ok_and(|r| r.waiting),
        requests: result.as_ref().map_or(0, |r| r.requests),
    });
    if let Err(e) = save_config(dev, &config) {
        crate::diag::warn("sync", format!("couldn't save the sync state: {e}"));
    }
    match &result {
        Ok(r) => {
            // Each once: a record that can't be applied fails again on every sync until it changes.
            static LOGGED: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());
            let mut logged = LOGGED.lock().unwrap_or_else(|p| p.into_inner());
            for e in r.errors.iter().filter(|e| !logged.contains(e)) {
                crate::diag::warn("sync", format!("couldn't apply {e}"));
            }
            *logged = r.errors.clone();
        }
        // Held back by the mass-deletion guard: logged when that starts or its count changes, not on
        // every retry.
        Err(_) if blocked.is_some() && blocked == was_blocked => {}
        Err(e) => crate::diag::warn("sync", format!("sync failed: {e}")),
    }
    result
}

/// The secrets deleted on this device that the next sync would delete everywhere, by folder.
/// Reads only: nothing is synced or written.
pub fn pending_deletions(dev: &Device) -> Result<PendingDeletions> {
    let config = load_config(dev)?.ok_or_else(not_set_up)?;
    pending_deletions_in(dev, &fs_store(&config))
}

/// [`pending_deletions`] with the last synced copies read from `store`.
pub fn pending_deletions_in(dev: &Device, store: &dyn SyncStore) -> Result<PendingDeletions> {
    let config = load_config(dev)?.ok_or_else(not_set_up)?;
    let v = view(dev, store, &config)?;
    let mut state = State::load(dev)?;
    set_links_aside(&mut state, &local_links(dev)?, &config.device_id);
    let local = read_local(dev, &v.content)?;
    let notes = load_move_notes(&dev.data_dir);
    let mine = local_records(&config, &v.content, &mut state, &local, &notes, &BTreeMap::new());
    let gone = deleted_here(&mine);
    let synced = synced_count(&state);
    let copies = last_copies(&v.files, &gone);
    let empty_here = synced > 0 && !gone.is_empty() && !local.keys().any(|k| k.starts_with("secret:"));
    Ok(PendingDeletions {
        count: gone.len(),
        synced,
        blocked: too_many(gone.len(), synced) || empty_here,
        folders: by_folder(&gone, &copies),
        recoverable: copies.len(),
    })
}

/// A look at the folder that changes nothing: the key digests are made with, and what trusted
/// devices (this one included) wrote.
struct View {
    content: Zeroizing<Vec<u8>>,
    files: Vec<(String, u64, DeviceFile)>,
}

fn view(dev: &Device, store: &dyn SyncStore, config: &SyncConfig) -> Result<View> {
    let mut t = load_trust(dev)?;
    let content = t.content_key().ok_or_else(|| Error::msg("This device isn't approved yet, so it has nothing synced."))?;
    let scanned = scan(store, config).unwrap_or_default();
    advance_roster(&mut t, config, &scanned);
    stop_on_conflict(dev, &t)?;
    let files = match t.roster() {
        Some(r) => trusted_files(config, &t, &r, &scanned, true, &mut Vec::new()),
        None => Vec::new(),
    };
    Ok(View { content, files })
}

/// Brings back the secrets deleted here whose deletion isn't synced yet, from their last synced
/// copies in the sync folder (the undo for a store that was reset or emptied by mistake). Returns
/// how many came back; the next sync then has nothing to delete.
pub fn restore_missing(dev: &Device) -> Result<usize> {
    let config = load_config(dev)?.ok_or_else(not_set_up)?;
    restore_missing_in(dev, &fs_store(&config))
}

/// [`restore_missing`] from the copies in `store`.
pub fn restore_missing_in(dev: &Device, store: &dyn SyncStore) -> Result<usize> {
    let config = load_config(dev)?.ok_or_else(not_set_up)?;
    let _lock = SyncLock::take(&dev.data_dir)?;
    restore_missing_locked(dev, store, &config)
}

/// Whether this device's sync can bring its secrets back (for the recovery screens): it's set up,
/// approved, and its sync keys still open.
pub fn can_restore(dev: &Device) -> bool {
    matches!(load_config(dev), Ok(Some(_))) && load_trust(dev).ok().and_then(|t| t.content_key()).is_some()
}

/// Notes that this device's vault was started over (a new, empty vault in place of a lost one): if
/// it syncs, its next sync brings back what it had from the sync folder, as a joining device does,
/// and publishes no deletions for what it lost. See [`crate::vault_marker`].
pub fn note_started_over(dev: &Device) -> Result<()> {
    if matches!(load_config(dev), Ok(Some(_))) {
        crate::vault_marker::mark_rejoin(&dev.data_dir)?;
    }
    Ok(())
}

fn restore_missing_locked(dev: &Device, store: &dyn SyncStore, config: &SyncConfig) -> Result<usize> {
    let config = config.clone();
    let v = view(dev, store, &config)?;
    let mut state = State::load(dev)?;
    set_links_aside(&mut state, &local_links(dev)?, &config.device_id);
    let local = read_local(dev, &v.content)?;
    let notes = load_move_notes(&dev.data_dir);
    let mine = local_records(&config, &v.content, &mut state, &local, &notes, &BTreeMap::new());
    let gone = deleted_here(&mine);
    let copies = last_copies(&v.files, &gone);
    let mut restored = 0;
    for record in copies.values() {
        let Some(p) = &record.secret else { continue };
        save_synced(dev, draft_of(p)?, None, None)?;
        restored += 1;
    }
    Ok(restored)
}

fn sync_locked(dev: &Device, store: &dyn SyncStore, config: &SyncConfig, opts: &SyncOptions, blocked: &mut Option<usize>) -> Result<Report> {
    let header = read_vault_file(store)?;
    if header.vault != config.vault {
        bail!("The folder {} now holds a different sync vault. Stop syncing and join it again.", store.location());
    }
    let mut report = Report::default();

    // 0. Trust: the roster, this device's keys, and the vault keys. A device that isn't approved
    //    yet only writes its request (a file with no content) and waits.
    let mut t = load_trust(dev)?;
    let keys = device_keys(&t)?;
    let scanned = scan(store, config)?;
    let settled = settle_trust(store, config, &mut t, &keys, &scanned);
    if t.conflict {
        save_trust(dev, &t)?;
    }
    let Some(roster) = settled? else {
        write_own(store, config, &mut t, &keys, &scanned, None)?;
        save_trust(dev, &t)?;
        report.waiting = true;
        return Ok(report);
    };
    let key = t.content_key().ok_or_else(|| Error::msg("This device's vault key is missing. Stop syncing and join again."))?;
    remove_leftovers(store, &roster, &scanned);
    report.requests = scanned
        .iter()
        .filter(|s| roster.device(&s.id).is_none() && !roster.removed.contains(&s.id) && request_secret(&t, &config.vault, s).is_some())
        .count();
    // A vault started over here (a lost one replaced by a new, empty one): first bring back what this
    // device had, from the last synced copies, as a joining device gets everything.
    let rejoin = crate::vault_marker::rejoin_pending(&dev.data_dir);
    if rejoin {
        report.restored = restore_missing_locked(dev, store, config)?;
    }
    let mut state = State::load(dev)?;

    // 1. This device, now, and the moves made here since the last sync. Its links stay out of it:
    //    they belong to this device.
    let links = local_links(dev)?;
    let link_copies = set_links_aside(&mut state, &links, &config.device_id);
    let mut local = read_local(dev, &key)?;
    let notes = load_move_notes(&dev.data_dir);
    // What an older Keylo left waiting for review here although another device made it in Keylo:
    // it's exactly what sync delivered, so it's taken as that device made it, unless it loosens
    // the rules here (then it waits for review, like any looser change from sync).
    let held_by_sync = policy::held_by_sync(&dev.data_dir);
    for (k, item) in local.iter_mut().filter(|(_, i)| i.held) {
        let delivered = state.base.get(k).is_some_and(|b| !b.deleted && b.by != config.device_id && b.digest == item.digest);
        let held_here = match (k.strip_prefix("file:"), &item.name) {
            (Some(label), _) => held_by_sync.documents.contains_key(label),
            (None, Some(name)) => held_by_sync.secrets.contains_key(&name.to_lowercase()),
            _ => false,
        };
        if delivered && !held_here {
            match accept_delivered(dev, k, item) {
                Ok(true) => item.held = false,
                Ok(false) => {}
                Err(e) => report.errors.push(format!("{}: {e}", display_key(k))),
            }
        }
    }
    // This device's file as the last sync wrote it: the content each key had then (the merge base).
    let previous = own_previous(store, config, &t, &keys, &scanned);
    keep_unknown_fields(&mut local, &previous, &key);
    if rejoin {
        // What couldn't be brought back stays with the other devices: a vault that started over
        // never deletes anything elsewhere. It's as if this device never had it.
        state.base.retain(|k, m| !(k.starts_with("secret:") && !m.deleted && !local.contains_key(k)));
    }

    // 2. This device's records: unchanged since the last sync keep their version; changes get a new one.
    let mut mine = local_records(config, &key, &mut state, &local, &notes, &previous);
    report.sent = mine.values().filter(|(_, changed)| *changed).count();

    // A store that was emptied (a reinstalled OS, a reset keychain) with this device's sync state
    // still in place would look like you deleted everything. Refuse rather than delete it everywhere,
    // unless you reviewed these deletions and confirmed exactly this many.
    let synced = synced_count(&state);
    let gone = deleted_here(&mine);
    let gone_here = gone.len();
    // An empty vault here while the last sync had secrets: held too, whatever the counts say.
    let empty_here = synced > 0 && gone_here > 0 && !local.keys().any(|k| k.starts_with("secret:"));
    let guarded = too_many(gone_here, synced) || empty_here;
    match opts.allow_deletions {
        Some(confirmed) if confirmed != gone_here => {
            if guarded {
                *blocked = Some(gone_here);
            }
            let now = if gone_here == 1 { "1 secret is".to_string() } else { format!("{gone_here} secrets are") };
            bail!("{now} deleted on this device now, not the {confirmed} you confirmed, so nothing was synced. Review them again.");
        }
        Some(_) => {}
        None if guarded => {
            *blocked = Some(gone_here);
            bail!(
                "{gone_here} of the {synced} synced secrets are missing on this device, so nothing was synced (that would delete them on every device). If you deleted them, review and confirm: Settings → Sync → Review and delete everywhere, or 'keylo sync --delete-missing'. If they went missing (a reset store), bring them back: Settings → Sync → Restore them, or 'keylo sync --restore-missing'."
            );
        }
        None => {}
    }
    let confirmed = opts.allow_deletions.is_some() && gone_here > 0;

    // 3. Every trusted device's newest record per key. Records from too far in the future are
    //    refused (they'd win every merge forever), as are files and deletions whose digest doesn't
    //    match their content.
    let others = trusted_files(config, &t, &roster, &scanned, false, &mut report.rolled_back);
    let all_files = if confirmed { trusted_files(config, &t, &roster, &scanned, true, &mut Vec::new()) } else { Vec::new() };
    // The last copies of these secrets are about to leave every device: keep a backup here first.
    let copies = if confirmed { last_copies(&all_files, &gone) } else { BTreeMap::new() };
    if confirmed {
        report.backup = backup_copies(dev, &t, roster.key_epoch, &copies)?;
        for k in &gone {
            if let Some((r, _)) = mine.get_mut(k) {
                r.confirmed = true;
            }
        }
    }
    report.devices = others.len();
    let names: HashMap<String, String> = others.iter().map(|(id, _, f)| (id.clone(), f.device.name.clone())).collect();
    let limit = version_limit();
    let mut future = 0;
    let mut theirs: BTreeMap<String, Record> = BTreeMap::new();
    let mut seen_now: Vec<(String, u64)> = Vec::new();
    for (id, seq, file) in others {
        seen_now.push((id, seq));
        for r in file.records {
            if r.version > limit {
                future += 1;
                continue;
            }
            state.observe(r.version);
            // Links from an older Keylo, and anything under the name of one of this device's links,
            // don't land here.
            if !valid_key(&r.key) || is_link_record(&r) || links.contains_key(&r.key) || !digest_matches(&key, &r) {
                continue;
            }
            match theirs.get(&r.key) {
                Some(have) if !r.newer_than(have) => {}
                _ => {
                    theirs.insert(r.key.clone(), r);
                }
            }
        }
    }
    if future > 0 {
        report.errors.push(format!("{future} changes dated more than a day ahead of this device's clock were ignored"));
    }

    // The same check for deletions arriving from another device.
    // A deletion that's a move whose secret arrives under its new path isn't a loss.
    let arrives = |to: &Option<String>| to.as_ref().is_some_and(|t| theirs.get(t).is_some_and(|r| !r.deleted) || local.contains_key(t));
    let incoming: Vec<&String> = theirs
        .iter()
        .filter(|(k, r)| r.deleted && !arrives(&r.moved_to) && k.starts_with("secret:") && local.contains_key(*k) && mine.get(*k).is_none_or(|(l, _)| r.newer_than(l)))
        .map(|(k, _)| k)
        .collect();
    let unconfirmed = incoming.iter().filter(|k| !theirs[**k].confirmed).count();
    let here = local.keys().filter(|k| k.starts_with("secret:")).count();
    if too_many(unconfirmed, here) {
        let here = if here == 1 { "1 secret".to_string() } else { format!("{here} secrets") };
        bail!(
            "Another device would delete {unconfirmed} of this device's {here}, so nothing was synced. If that device's store was reset, stop syncing there and join again. To accept the deletions, stop syncing here, delete them here, and join again."
        );
    }
    // Confirmed on the device that made them: they apply, but this device keeps its own backup
    // first (a device that was taken over can say "confirmed" too).
    if too_many(incoming.len(), here) {
        let doomed: BTreeMap<String, Record> = incoming
            .iter()
            .filter_map(|k| local.get(*k).map(|item| ((*k).clone(), record_of(k, 0, &config.device_id, false, item))))
            .collect();
        let path = backup_copies(dev, &t, roster.key_epoch, &doomed)?;
        report.backup = report.backup.take().or(path);
    }

    // Moves arriving from another device, so this device's own references can follow them. (The moved
    // secret's rules arrive with it, made in Keylo, and apply as they are: see `save_synced`.)
    let mut moves_in: Vec<(String, String)> = Vec::new();
    for (k, r) in &theirs {
        let Some(to) = r.moved_to.as_ref().filter(|_| r.deleted && k.starts_with("secret:")) else { continue };
        let Some(old) = local.get(k).and_then(|l| l.name.clone()) else { continue };
        if !mine.get(k).is_none_or(|(l, _)| r.newer_than(l)) || local.contains_key(to) {
            continue;
        }
        let Some(new) = theirs.get(to).filter(|t| !t.deleted).and_then(|t| t.secret.as_ref()).map(|p| p.name.clone()) else { continue };
        moves_in.push((old, new));
    }

    // 4. Merge. What's applied here goes in the audit log as one "sync-apply" entry, from the
    //    devices that made it (the store records each secret's change into it).
    let audit = crate::changes::Batch::begin(&dev.data_dir, "sync-apply");
    let device_name = |id: &str| -> String {
        if id == config.device_id {
            config.device_name.clone()
        } else {
            names.get(id).cloned().or_else(|| roster.device(id).map(|d| d.name.clone())).unwrap_or_else(|| "another device".into())
        }
    };
    // Folder rules go last, once secrets moved with a renamed folder are in their new place (a
    // folder with rules that disappears while secrets still live in it loosens them).
    let mut all_keys: Vec<String> = mine.keys().chain(theirs.keys()).cloned().collect::<std::collections::BTreeSet<_>>().into_iter().collect();
    all_keys.sort_by_key(|k| (k == "file:categories.json", k.clone()));
    let mut merged: BTreeMap<String, Record> = BTreeMap::new();
    let mut new_base: HashMap<String, Meta> = HashMap::new();
    for k in all_keys {
        let base = state.base.get(&k).cloned();
        let base = base.as_ref();
        let ours = mine.get(&k);
        let remote = theirs.get(&k);
        let (winner, loser) = match (ours, remote) {
            (Some((l, _)), None) => (l.clone(), None),
            (None, Some(r)) => (r.clone(), None),
            (Some((l, changed)), Some(r)) => {
                if l.digest == r.digest && l.deleted == r.deleted {
                    // Same content: keep the newer version so every device agrees on it (and the
                    // mark that a deletion was a move, whichever side has it).
                    let mut w = if r.newer_than(l) { r.clone() } else { l.clone() };
                    w.moved_to = w.moved_to.or_else(|| l.moved_to.clone()).or_else(|| r.moved_to.clone());
                    w.confirmed = l.confirmed || r.confirmed;
                    (w, None)
                } else if base.is_none() && !l.deleted && !r.deleted {
                    // Never synced here, and another device has something different under this
                    // name (a device joining with secrets of its own): theirs wins, ours is kept.
                    (r.clone(), Some(l.clone()))
                } else {
                    // The newest version wins. If both sides changed since the last sync here, the
                    // other side is a concurrent edit: it's kept as a copy (unless it's a deletion).
                    let remote_changed = base.is_none_or(|b| r.version != b.version || r.by != b.by);
                    let (w, other) = if r.newer_than(l) { (r, l) } else { (l, r) };
                    // Both changed it: changes to different fields (of a secret, or different folders
                    // and types in a file) are merged; only the same field changed two ways conflicts.
                    let merged = (*changed && remote_changed && !l.deleted && !r.deleted)
                        .then(|| previous.get(&k).filter(|p| !p.deleted && base.is_some_and(|b| p.version == b.version && p.by == b.by)))
                        .flatten()
                        .and_then(|p| merge_records(&key, &k, p, l, r, r.newer_than(l)));
                    if let Some(mut m) = merged {
                        m.version = state.tick();
                        m.by = config.device_id.clone();
                        (m, None)
                    } else {
                        let lost = (*changed && remote_changed && !other.deleted).then(|| other.clone());
                        (w.clone(), lost)
                    }
                }
            }
            (None, None) => continue,
        };

        // Keep the losing side of a conflict as a copy (secrets only: files and icons just take the newest).
        if let Some(lost) = loser.filter(|_| k.starts_with("secret:")) {
            match keep_conflict_copy(dev, &lost, &device_name(&lost.by)) {
                Ok(Some(name)) => report.conflicts.push(name),
                Ok(None) => {}
                Err(e) => report.errors.push(format!("a conflict copy of {}: {e}", display_key(&k))),
            }
        }

        // Apply the winner here if it isn't what this device holds.
        let here = local.get(&k);
        let differs = match (here, winner.deleted) {
            // Held back (changed outside Keylo): only a change from elsewhere replaces it.
            (Some(item), false) if item.held => base.is_none_or(|b| b.deleted || b.digest != winner.digest),
            (Some(item), false) => item.digest != winner.digest,
            (Some(_), true) => true,
            (None, false) => true,
            (None, true) => false,
        };
        let mut applied = true;
        if differs {
            let from = device_name(&winner.by);
            match apply(dev, &k, &winner, here, previous.get(&k), &from) {
                Ok(outcome) => {
                    report.received += 1;
                    audit.source(&from);
                    if outcome == Applied::Held {
                        report.held.push(display_key(&k));
                    }
                    if !k.starts_with("secret:") {
                        audit.note(crate::changes::Change::new(if winner.deleted { "delete" } else { "update" }).target(&display_key(&k)));
                    }
                }
                Err(e) => {
                    applied = false;
                    report.errors.push(format!("{}: {e}", display_key(&k)));
                }
            }
        }
        if applied {
            new_base.insert(
                k.clone(),
                Meta { version: winner.version, by: winner.by.clone(), deleted: winner.deleted, digest: winner.digest.clone(), moved_to: winner.moved_to.clone(), confirmed: winner.confirmed },
            );
        } else if let Some(b) = base {
            new_base.insert(k.clone(), b.clone());
        }
        merged.insert(k, winner);
    }

    // Conflict copies are new secrets made here: publish them now, not at the next sync.
    for name in &report.conflicts {
        if let Some(info) = dev.store.find(name)? {
            let (k, item) = local_secret(dev, &key, info)?;
            let v = state.tick();
            let record = record_of(&k, v, &config.device_id, false, &item);
            new_base.insert(k.clone(), Meta { version: v, by: config.device_id.clone(), deleted: false, digest: item.digest.clone(), moved_to: None, confirmed: false });
            merged.insert(k, record);
        }
    }

    // 5. Write this device's file: the merged state, so others get everything even when the device
    //    that made a change is offline.
    let file = DeviceFile {
        format: FORMAT,
        vault: config.vault.clone(),
        device: DeviceInfo {
            id: config.device_id.clone(),
            name: config.device_name.clone(),
            platform: platform::current().name().to_string(),
            synced_at: Utc::now(),
            keylo: crate::version::VERSION.to_string(),
        },
        records: merged.into_values().collect(),
    };
    let plain = Zeroizing::new(serde_json::to_vec(&file).unwrap());
    for (id, seq) in seen_now {
        let e = t.seen.entry(id).or_insert(0);
        *e = (*e).max(seq);
    }
    write_own(store, config, &mut t, &keys, &scanned, Some(&plain))?;
    save_trust(dev, &t)?;

    // Shared activity: this device's new entries out, the other devices' in. It never fails a sync.
    let now = Utc::now();
    let current = t.roster().unwrap_or_else(|| roster.clone());
    match activity::publish(dev, store, config, &t, &keys, &current, now) {
        Ok(n) => report.activity_sent = n,
        Err(e) => crate::diag::warn("sync", format!("couldn't share this device's activity: {e}")),
    }
    match activity::merge(dev, store, config, &t, &current, now) {
        Ok(m) => {
            for p in &m.problems {
                crate::diag::warn("sync", format!("activity left out: {p}"));
            }
            report.activity_received = m.received;
            report.activity_problems = m.problems;
        }
        Err(e) => crate::diag::warn("sync", format!("couldn't read the other devices' activity: {e}")),
    }

    // Copies made under an older key (before a device was removed) move to the new password.
    report.errors.extend(refresh_copies(dev, &t, roster.key_epoch));

    state.base = new_base;
    state.save(dev)?;
    // The moves noted here are in this device's file now.
    forget_move_notes(&dev.data_dir, &notes);

    // Links an older Keylo synced here from another device: that device keeps them.
    for name in &link_copies {
        match dev.store.delete(name) {
            Ok(_) => report.links_removed += 1,
            Err(e) => report.errors.push(format!("{name}: {e}")),
        }
    }

    if confirmed {
        report.deleted_everywhere = gone_here;
        let folders: Vec<String> = by_folder(&gone, &copies)
            .into_iter()
            .map(|f| format!("{} ({})", if f.folder.is_empty() { "(no folder)" } else { &f.folder }, f.count))
            .collect();
        let via = opts.via.as_deref().unwrap_or("you");
        if let Err(e) = crate::access::audit_in(&dev.data_dir, &format!("sync: delete everywhere (confirmed, {gone_here} secrets)"), &folders, None, via) {
            crate::diag::warn("sync", format!("couldn't record the deletion in the audit log: {e}"));
        }
    }

    // Moves that arrived: make this device's own references follow the secrets.
    let arrived: Vec<(String, String)> = moves_in.into_iter().filter(|(old, new)| {
        matches!(dev.store.find(old), Ok(None)) && matches!(dev.store.find(new), Ok(Some(_)))
    }).collect();
    if !arrived.is_empty() {
        for (old, new) in &arrived {
            audit.moved(old, new);
        }
        report.errors.extend(crate::relocate::follow_synced_moves(&dev.data_dir, &arrived));
        report.moved = arrived;
    }
    if rejoin {
        crate::vault_marker::clear_rejoin(&dev.data_dir);
    }
    Ok(report)
}

/// Whether a record's digest matches its content (files, icons and deletions; a secret's digest is
/// over its fields as the sender's Keylo knew them, which a newer Keylo may have more of).
fn digest_matches(key: &[u8], r: &Record) -> bool {
    if r.deleted {
        return r.digest == deletion_digest(key, &r.key);
    }
    if r.key.starts_with("secret:") {
        return r.secret.is_some();
    }
    match r.file.as_deref().and_then(|f| base64::engine::general_purpose::STANDARD.decode(f).ok()) {
        Some(bytes) => r.digest == digest(key, &r.key, &bytes),
        None => false,
    }
}

/// Deletions that need your confirmation before they reach (or apply from) other devices: more than
/// a person makes at once (more than 5, and more than half), or every secret there is, however few.
/// A device whose vault was lost or emptied looks exactly like that, so it's held, never spread.
fn too_many(deleted: usize, total: usize) -> bool {
    (deleted > 5 && deleted * 2 > total) || (deleted >= 1 && deleted >= total)
}

/// This device's records for every key it has now or had at the last sync: unchanged ones keep
/// their version; changes get a new one. Value: (record, changed here since the last sync).
fn local_records(
    config: &SyncConfig,
    key: &[u8],
    state: &mut State,
    local: &BTreeMap<String, LocalItem>,
    notes: &[MoveNote],
    previous: &BTreeMap<String, Record>,
) -> BTreeMap<String, (Record, bool)> {
    let mut mine = BTreeMap::new();
    let keys: std::collections::BTreeSet<String> = local.keys().chain(state.base.keys()).cloned().collect();
    // A version from too far in the future (an older Keylo accepted it) gets a new one, so the record
    // isn't pinned there and other devices (which refuse it) get it again.
    let limit = version_limit();
    for k in &keys {
        let base = state.base.get(k).cloned();
        if local.get(k).is_some_and(|i| i.held) {
            // Changed outside Keylo here: send what was last synced, unchanged, if this device's file
            // still has it; otherwise nothing.
            if let Some(p) = base.as_ref().and_then(|b| previous.get(k).filter(|p| p.version == b.version && p.by == b.by && p.digest == b.digest)) {
                mine.insert(k.clone(), (p.clone(), false));
            }
            continue;
        }
        let record = match (local.get(k), &base) {
            (Some(item), Some(b)) if !b.deleted && b.digest == item.digest && b.version <= limit => (record_of(k, b.version, &b.by, false, item), false),
            (Some(item), _) => {
                let v = state.tick();
                (record_of(k, v, &config.device_id, false, item), true)
            }
            (None, Some(b)) if b.deleted => {
                let (v, by) = if b.version > limit { (state.tick(), config.device_id.as_str()) } else { (b.version, b.by.as_str()) };
                let mut t = tombstone(k, v, by, &b.digest, b.moved_to.clone());
                t.confirmed = b.confirmed;
                (t, false)
            }
            (None, Some(_)) => {
                let v = state.tick();
                (tombstone(k, v, &config.device_id, &deletion_digest(key, k), moved_to(notes, k, local)), true)
            }
            (None, None) => continue,
        };
        mine.insert(k.clone(), record);
    }
    mine
}

/// Secrets the last sync had (not deleted).
fn synced_count(state: &State) -> usize {
    state.base.iter().filter(|(k, m)| k.starts_with("secret:") && !m.deleted).count()
}

/// Record keys of the secrets deleted here since the last sync (moves aren't deletions).
fn deleted_here(mine: &BTreeMap<String, (Record, bool)>) -> Vec<String> {
    mine.iter()
        .filter(|(k, (r, changed))| *changed && r.deleted && r.moved_to.is_none() && k.starts_with("secret:"))
        .map(|(k, _)| k.clone())
        .collect()
}

/// The newest copy (not a deletion) of each of `keys` in the sync folder's device files, this
/// device's own included: what those secrets were when they last synced.
fn last_copies(files: &[(String, u64, DeviceFile)], keys: &[String]) -> BTreeMap<String, Record> {
    let mut out: BTreeMap<String, Record> = BTreeMap::new();
    if keys.is_empty() {
        return out;
    }
    let wanted: std::collections::HashSet<&String> = keys.iter().collect();
    for (_, _, file) in files {
        for r in &file.records {
            if r.deleted || r.secret.is_none() || !wanted.contains(&r.key) {
                continue;
            }
            match out.get(&r.key) {
                Some(have) if !r.newer_than(have) => {}
                _ => {
                    out.insert(r.key.clone(), r.clone());
                }
            }
        }
    }
    out
}

/// Groups deleted secrets by top-level folder, largest first. Names come from their last synced
/// copies when known (record keys are lower-cased).
fn by_folder(keys: &[String], copies: &BTreeMap<String, Record>) -> Vec<FolderDeletions> {
    let mut groups: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for k in keys {
        let name = copies
            .get(k)
            .and_then(|r| r.secret.as_ref())
            .map(|p| p.name.clone())
            .unwrap_or_else(|| k.strip_prefix("secret:").unwrap_or(k).to_string());
        let folder = name.split_once('/').map(|(f, _)| f.to_string()).unwrap_or_default();
        groups.entry(folder.to_lowercase()).or_default().push(name);
    }
    let mut out: Vec<FolderDeletions> = groups
        .into_values()
        .map(|mut names| {
            names.sort_by_key(|n| n.to_lowercase());
            let folder = names[0].split_once('/').map(|(f, _)| f.to_string()).unwrap_or_default();
            FolderDeletions { folder, count: names.len(), names }
        })
        .collect();
    out.sort_by(|a, b| b.count.cmp(&a.count).then(a.folder.to_lowercase().cmp(&b.folder.to_lowercase())));
    out
}

/// Writes the last synced copies of secrets about to be deleted everywhere to
/// `sync-backups/deleted-{time}.keylo` in the data folder: a regular Keylo backup (Settings →
/// Backup → Restore, or `keylo restore`), whose password is [`backup_password`]. None when
/// there was nothing to keep.
fn backup_copies(dev: &Device, t: &trust::Trust, epoch: u64, copies: &BTreeMap<String, Record>) -> Result<Option<PathBuf>> {
    let mut secrets = Vec::new();
    for r in copies.values() {
        let Some(p) = &r.secret else { continue };
        let value = Zeroizing::new(
            base64::engine::general_purpose::STANDARD.decode(&p.value).map_err(|_| Error::msg("a synced copy's value isn't valid"))?,
        );
        secrets.push(crate::backup::BackupSecret {
            name: p.name.clone(),
            category: p.category.clone(),
            username: p.username.clone(),
            notes: p.notes.clone(),
            icon: p.icon.clone(),
            color: p.color.clone(),
            value,
            type_id: p.type_id.clone(),
            fields: (!p.fields.is_empty()).then(|| p.fields.clone()),
            egress: p.egress.clone(),
            commands: p.commands.clone(),
            visibility: p.visibility.clone(),
            tags: p.tags.clone(),
        });
    }
    if secrets.is_empty() {
        return Ok(None);
    }
    let contents = crate::backup::BackupContents {
        created_at: chrono::Local::now().fixed_offset(),
        secrets,
        categories: BTreeMap::new(),
        icons: BTreeMap::new(),
        types: Vec::new(),
        accounts: BTreeMap::new(),
    };
    let dir = dev.data_dir.join(BACKUP_DIR);
    fs::create_dir_all(&dir)?;
    let path = dir.join(format!("deleted-{}-e{epoch}.{}", chrono::Local::now().format("%Y%m%d-%H%M%S"), crate::backup::FILE_EXTENSION));
    let password = copies_password(t, epoch).ok_or_else(|| Error::msg("This device doesn't have the vault key, so nothing was synced."))?;
    crate::backup::write(&contents, &path, &password, crate::backup::DEFAULT_ITERATIONS)
        .map_err(|e| Error::msg(format!("Couldn't back up the secrets before deleting them, so nothing was synced: {e}")))?;
    Ok(Some(path))
}

fn record_of(key: &str, version: u64, by: &str, deleted: bool, item: &LocalItem) -> Record {
    Record { key: key.to_string(), version, by: by.to_string(), deleted, moved_to: None, confirmed: false, digest: item.digest.clone(), secret: item.secret.clone(), file: item.file.clone() }
}

fn tombstone(key: &str, version: u64, by: &str, digest: &str, moved_to: Option<String>) -> Record {
    Record { key: key.to_string(), version, by: by.to_string(), deleted: true, moved_to, confirmed: false, digest: digest.to_string(), secret: None, file: None }
}

// ---------------------------------------------------------------------------- the move journal

#[derive(Clone, PartialEq, Serialize, Deserialize)]
struct MoveNote {
    from: String,
    to: String,
}

/// Notes moves made here (by [`crate::relocate`]) for the next sync, so it can send each old path's
/// deletion marked as a move. Only while this device syncs. Case-only renames keep their record key
/// and need no note.
pub fn note_moves(dir: &Path, moves: &[(String, String)]) -> Result<()> {
    if moves.is_empty() || !dir.join("sync.json").exists() {
        return Ok(());
    }
    let mut notes = load_move_notes(dir);
    for (from, to) in moves {
        let (from, to) = (secret_key(from), secret_key(to));
        if from != to {
            notes.push(MoveNote { from, to });
        }
    }
    let skip = notes.len().saturating_sub(MAX_MOVE_NOTES);
    write_atomic(&dir.join(MOVES_FILE), &serde_json::to_vec(&notes[skip..]).unwrap())
}

fn load_move_notes(dir: &Path) -> Vec<MoveNote> {
    fs::read(dir.join(MOVES_FILE)).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

/// Drops the notes a sync has sent (keeping any made while it ran).
fn forget_move_notes(dir: &Path, sent: &[MoveNote]) {
    if sent.is_empty() {
        return;
    }
    let mut left = load_move_notes(dir);
    for n in sent {
        if let Some(i) = left.iter().position(|x| x == n) {
            left.remove(i);
        }
    }
    let path = dir.join(MOVES_FILE);
    if left.is_empty() {
        let _ = fs::remove_file(path);
    } else {
        let _ = write_atomic(&path, &serde_json::to_vec(&left).unwrap());
    }
}

/// Where the secret at record key `from` went, following moves made one after another
/// (`a` → `b` → `c`), if it's here under that key now.
fn moved_to(notes: &[MoveNote], from: &str, local: &BTreeMap<String, LocalItem>) -> Option<String> {
    let mut at = from.to_string();
    for _ in 0..notes.len() {
        let next = notes.iter().rev().find(|n| n.from == at)?.to.clone();
        if local.contains_key(&next) {
            return Some(next);
        }
        at = next;
    }
    None
}

fn valid_key(key: &str) -> bool {
    if let Some(name) = key.strip_prefix("file:") {
        return SYNCED_FILES.contains(&name);
    }
    if let Some(name) = key.strip_prefix("icon:") {
        return valid_icon_file(name);
    }
    key.strip_prefix("secret:").is_some_and(|n| !n.is_empty())
}

fn valid_icon_file(name: &str) -> bool {
    name.len() <= 80 && name.ends_with(".png") && name[..name.len() - 4].chars().all(|c| c.is_ascii_alphanumeric())
}

fn display_key(key: &str) -> String {
    match key.split_once(':') {
        Some(("secret", n)) => format!("'{n}'"),
        Some((_, n)) => n.to_string(),
        None => key.to_string(),
    }
}

/// Linked secrets stay on the device that made them: another device may not have the other vault's
/// command-line tool (`op`, `aws`), or be signed in to it. So they're never sent, and links that
/// arrive from an older Keylo are ignored.
fn is_link_record(r: &Record) -> bool {
    r.secret.as_ref().is_some_and(|p| p.type_id.as_deref() == Some(crate::refs::LINK_TYPE))
}

/// This device's links: record key → name.
fn local_links(dev: &Device) -> Result<BTreeMap<String, String>> {
    Ok(dev.store.list()?.into_iter().filter(crate::refs::is_linked).map(|i| (secret_key(&i.name), i.name)).collect())
}

/// Takes this device's links out of the last sync's state, so they're neither sent nor taken for
/// deletions. Returns the links whose last synced version came from another device: copies an older
/// Keylo synced here, which this device then removes (the device that made them keeps them).
fn set_links_aside(state: &mut State, links: &BTreeMap<String, String>, me: &str) -> Vec<String> {
    links
        .iter()
        .filter_map(|(k, name)| state.base.remove(k).filter(|b| !b.deleted && b.by != me).map(|_| name.clone()))
        .collect()
}

/// This device's secrets (not its links), synced files and icons, with keyed digests.
fn read_local(dev: &Device, key: &[u8]) -> Result<BTreeMap<String, LocalItem>> {
    let mut out = BTreeMap::new();
    for info in dev.store.list()?.into_iter().filter(|i| !crate::refs::is_linked(i)) {
        let (k, item) = local_secret(dev, key, info)?;
        out.insert(k, item);
    }
    let protected = policy::enabled_in(&dev.data_dir);
    for name in SYNCED_FILES {
        let path = dev.data_dir.join(name);
        if let Ok(bytes) = fs::read(&path) {
            let k = format!("file:{name}");
            let held = protected
                && policy::DOCUMENTS.contains(name)
                && !matches!(policy::read(&path), Ok((_, policy::Status::Verified | policy::Status::Unprotected)));
            out.insert(k.clone(), LocalItem { name: None, digest: digest(key, &k, &bytes), secret: None, file: Some(base64::engine::general_purpose::STANDARD.encode(&bytes)), held });
        }
    }
    if let Ok(entries) = fs::read_dir(dev.icon_dir()) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if !valid_icon_file(&name) {
                continue;
            }
            if let Ok(bytes) = fs::read(entry.path()) {
                let k = format!("icon:{name}");
                out.insert(k.clone(), LocalItem { name: None, digest: digest(key, &k, &bytes), secret: None, file: Some(base64::engine::general_purpose::STANDARD.encode(&bytes)), held: false });
            }
        }
    }
    Ok(out)
}

/// Gives each secret back the fields a newer Keylo added to its record that this version can't
/// store (`SecretPayload::unknown`), from the record this device last synced (`previous`). When
/// nothing this version knows about changed, the record is kept exactly as it was (its content and
/// digest), so this device doesn't send it again; when something did, the unknown fields go with the
/// new content. Either way, a newer device's fields survive an edit made here.
fn keep_unknown_fields(local: &mut BTreeMap<String, LocalItem>, previous: &BTreeMap<String, Record>, key: &[u8]) {
    for (k, item) in local.iter_mut() {
        let Some(last) = previous.get(k).filter(|r| !r.deleted && r.secret.as_ref().is_some_and(|p| !p.unknown.is_empty())) else { continue };
        let (Some(mine), Some(theirs)) = (item.secret.as_mut(), last.secret.as_ref()) else { continue };
        if !mine.unknown.is_empty() {
            continue;
        }
        let mut known = theirs.clone();
        known.unknown.clear();
        if known == *mine {
            *mine = theirs.clone();
            item.digest = last.digest.clone();
        } else {
            mine.unknown = theirs.unknown.clone();
            item.digest = digest(key, k, &Zeroizing::new(serde_json::to_vec(&*mine).unwrap()));
        }
    }
}

/// One secret as a record's content and digest.
fn local_secret(dev: &Device, key: &[u8], info: crate::secrets::SecretInfo) -> Result<(String, LocalItem)> {
    let secret = dev.store.get(&info.name)?;
    // The rules as stored, not as read: a secret whose rules are pending review reads as deny-all,
    // and sending that would overwrite the change on every device (and come back as a new one).
    let stored = dev.store.stored_policy(&info.name)?.unwrap_or_else(|| crate::store::StoredPolicy {
        egress: info.egress.clone(),
        commands: info.commands.clone(),
        visibility: info.visibility.clone(),
    });
    let payload = SecretPayload {
        name: info.name.clone(),
        value: base64::engine::general_purpose::STANDARD.encode(&secret.value[..]),
        category: info.category.clone(),
        username: info.username.clone(),
        notes: info.notes.clone(),
        icon: info.icon.clone(),
        color: info.color.clone(),
        type_id: info.type_id.clone(),
        fields: info.fields.clone(),
        egress: stored.egress,
        commands: stored.commands,
        visibility: stored.visibility,
        tags: info.tags.clone(),
        unknown: BTreeMap::new(),
    };
    let k = secret_key(&info.name);
    let canonical = Zeroizing::new(serde_json::to_vec(&payload).unwrap());
    let digest = digest(key, &k, &canonical);
    Ok((k, LocalItem { name: Some(info.name), digest, secret: Some(payload), file: None, held: info.policy_tampered }))
}

fn secret_key(name: &str) -> String {
    format!("secret:{}", name.trim().to_lowercase())
}

fn digest(key: &[u8], record_key: &str, content: &[u8]) -> String {
    let mut mac = <Hmac<Sha256> as hmac::KeyInit>::new_from_slice(key).expect("any key length");
    mac.update(b"keylo-sync:content:");
    mac.update(record_key.as_bytes());
    mac.update(&[0]);
    mac.update(content);
    hex::encode(mac.finalize().into_bytes())
}

fn deletion_digest(key: &[u8], record_key: &str) -> String {
    digest(key, record_key, b"\0deleted")
}

/// What applying a record did.
#[derive(Debug, PartialEq, Eq)]
enum Applied {
    Done,
    /// Applied, but its rules loosen the ones here: they wait for review (see the module docs).
    Held,
}

/// A secret's rules as a payload has them.
fn rules_of(p: &SecretPayload) -> (&[String], &[String], Option<&str>) {
    (&p.egress, &p.commands, p.visibility.as_deref())
}

/// Makes this device hold `winner` for `key`. `previous`: what this device last sent for it (the
/// rules last synced, when the ones here were changed outside Keylo); `from`: the device's name.
fn apply(dev: &Device, key: &str, winner: &Record, here: Option<&LocalItem>, previous: Option<&Record>, from: &str) -> Result<Applied> {
    if key.starts_with("secret:") {
        let local_name = here.and_then(|h| h.name.clone());
        if winner.deleted {
            if let Some(name) = local_name {
                // Deleted in Keylo on another device: its rules go with it, without an approval here.
                policy::accept_synced_secret(&dev.data_dir, &name, "")?;
                dev.store.delete(&name)?;
            }
            return Ok(Applied::Done);
        }
        let p = winner.secret.as_ref().ok_or_else(|| Error::msg("the record has no content"))?;
        let draft = draft_of(p)?;
        // The path it's saved at (its folder and name together) must be the one the record is for.
        if secret_key(&compose_path(draft.category.as_deref(), &draft.name)?) != key {
            bail!("the record's name doesn't match it");
        }
        // Rules that loosen the ones this secret has here wait for a review. When the rules here were
        // changed outside Keylo, they're judged against what was last synced (or nothing is trusted).
        let hold = here.is_some() && policy::enabled_in(&dev.data_dir) && {
            let trusted = here.and_then(|h| if h.held { previous.and_then(|r| r.secret.as_ref()) } else { h.secret.as_ref() });
            match trusted {
                Some(old) => policy::rules_loosen(rules_of(old), rules_of(p)),
                None => true,
            }
        };
        save_synced(dev, draft, local_name.as_deref(), hold.then_some(from))?;
        return Ok(if hold { Applied::Held } else { Applied::Done });
    }
    // A synced file is written as it came. Folder rules (`categories.json`) that only tighten apply
    // with no review (the policy ledger notes them: `policy::accept_synced_document`); ones that
    // loosen are written unaccepted, so the rules last approved here apply until you review them.
    let path = if let Some(name) = key.strip_prefix("file:") {
        dev.data_dir.join(name)
    } else if let Some(name) = key.strip_prefix("icon:") {
        dev.icon_dir().join(name)
    } else {
        bail!("unknown record");
    };
    let synced_document = key.starts_with("file:");
    let in_use = |folder: &str| -> bool {
        let prefix = format!("{folder}/");
        dev.store.list().map(|l| l.iter().any(|s| s.name.to_lowercase().starts_with(&prefix))).unwrap_or(true)
    };
    if winner.deleted {
        if synced_document {
            if policy::synced_document_loosens(&path, None, &in_use) {
                // Never deleted by sync while folders have rules: kept, and sent again from here.
                policy::hold_synced_document(&path, from)?;
                return Ok(Applied::Held);
            }
            policy::accept_synced_document(&path, None)?;
        }
        let _ = fs::remove_file(path);
        return Ok(Applied::Done);
    }
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(winner.file.as_deref().unwrap_or(""))
        .map_err(|_| Error::msg("the record's content isn't valid"))?;
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    if synced_document {
        if policy::synced_document_loosens(&path, Some(&bytes), &in_use) {
            write_atomic(&path, &bytes)?;
            policy::hold_synced_document(&path, from)?;
            return Ok(Applied::Held);
        }
        policy::accept_synced_document(&path, Some(&bytes))?;
    }
    write_atomic(&path, &bytes)?;
    Ok(Applied::Done)
}

/// Takes what this device holds for `key`, exactly as sync delivered it, as made in Keylo (see the
/// caller in `sync_locked`), unless it loosens what was approved here. Returns whether it did.
fn accept_delivered(dev: &Device, key: &str, item: &LocalItem) -> Result<bool> {
    if let Some(name) = key.strip_prefix("file:") {
        let bytes = base64::engine::general_purpose::STANDARD.decode(item.file.as_deref().unwrap_or("")).map_err(|_| Error::msg("unreadable"))?;
        let path = dev.data_dir.join(name);
        if policy::synced_document_loosens(&path, Some(&bytes), &|_| true) {
            return Ok(false);
        }
        policy::accept_synced_document(&path, Some(&bytes))?;
        return Ok(true);
    }
    if let (Some(name), Some(p)) = (&item.name, &item.secret) {
        policy::accept_synced_secret(&dev.data_dir, name, &policy::secret_digest(&p.egress, &p.commands, p.visibility.as_deref()))?;
        return Ok(true);
    }
    Ok(false)
}

/// This device's records as its last sync wrote them (empty if its file can't be read). The first
/// sync after updating reads the file an older Keylo wrote.
fn own_previous(store: &dyn SyncStore, config: &SyncConfig, t: &Trust, keys: &DeviceKeys, scanned: &[Scanned]) -> BTreeMap<String, Record> {
    let plain = match own_body(config, t, keys, scanned) {
        Some(p) => p,
        None => {
            let Ok(Some(data)) = store.read(&device_rel(&config.device_id)) else { return BTreeMap::new() };
            let Some(k) = t.key(0) else { return BTreeMap::new() };
            let Ok(p) = open_v1(&k, &config.device_id, &data) else { return BTreeMap::new() };
            p
        }
    };
    let Ok(file) = serde_json::from_slice::<DeviceFile>(&plain) else { return BTreeMap::new() };
    if file.vault != config.vault {
        return BTreeMap::new();
    }
    file.records.into_iter().map(|r| (r.key.clone(), r)).collect()
}

/// Merges two changes made to one record since `base`, field by field: a secret's fields (a typed
/// secret's value fields one by one), or a synced file's entries (each folder's settings, each type).
/// `None` when a secret has the same field changed two ways (a true conflict) or a record can't be
/// read as JSON; in a file, the newer change wins such a field. Version and author are the caller's.
fn merge_records(key: &[u8], k: &str, base: &Record, ours: &Record, theirs: &Record, theirs_newer: bool) -> Option<Record> {
    use serde_json::Value;
    let b64 = &base64::engine::general_purpose::STANDARD;
    let mut out = Record { key: k.to_string(), version: 0, by: String::new(), deleted: false, moved_to: None, confirmed: false, digest: String::new(), secret: None, file: None };
    if k.starts_with("secret:") {
        let as_value = |r: &Record| -> Option<Value> {
            let mut v = serde_json::to_value(r.secret.as_ref()?).ok()?;
            // A typed secret's value is a JSON object of its fields: merge those one by one too.
            let fields = v.get("value").and_then(Value::as_str).and_then(|s| b64.decode(s).ok()).and_then(|b| serde_json::from_slice::<Value>(&Zeroizing::new(b)).ok());
            if let Some(f) = fields.filter(Value::is_object) {
                v["value"] = f;
            }
            Some(v)
        };
        let (b, o, t) = (as_value(base)?, as_value(ours)?, as_value(theirs)?);
        let mut merged = merge3(Some(&b), Some(&o), Some(&t), 2, None)??;
        if let Some(fields) = merged.get("value").filter(|v| v.is_object()) {
            let bytes = Zeroizing::new(serde_json::to_vec(fields).ok()?);
            merged["value"] = Value::String(b64.encode(&bytes[..]));
        }
        let payload: SecretPayload = serde_json::from_value(merged).ok()?;
        if secret_key(&payload.name) != k {
            return None;
        }
        out.digest = digest(key, k, &Zeroizing::new(serde_json::to_vec(&payload).ok()?));
        out.secret = Some(payload);
        return Some(out);
    }
    if !k.starts_with("file:") {
        return None; // icons: the newest wins
    }
    let as_value = |r: &Record| -> Option<Value> { serde_json::from_slice(&b64.decode(r.file.as_deref()?).ok()?).ok() };
    let (b, o, t) = (as_value(base)?, as_value(ours)?, as_value(theirs)?);
    let merged = merge3(Some(&b), Some(&o), Some(&t), 2, Some(theirs_newer))??;
    let bytes = serde_json::to_vec_pretty(&merged).ok()?;
    out.digest = digest(key, k, &bytes);
    out.file = Some(b64.encode(&bytes));
    Some(out)
}

/// A three-way merge of JSON values (`None`: absent). Objects merge key by key down to `depth`
/// levels; below that, or for other values, a side that didn't change takes the other's change. A
/// value both sides changed differently goes to `tie` (`Some(true)`: theirs, `Some(false)`: ours), or
/// fails the merge (`None`).
fn merge3(base: Option<&serde_json::Value>, ours: Option<&serde_json::Value>, theirs: Option<&serde_json::Value>, depth: u8, tie: Option<bool>) -> Option<Option<serde_json::Value>> {
    use serde_json::Value;
    if ours == theirs || theirs == base {
        return Some(ours.cloned());
    }
    if ours == base {
        return Some(theirs.cloned());
    }
    if let (true, Some(Value::Object(o)), Some(Value::Object(t))) = (depth > 0, ours, theirs) {
        let b = base.and_then(Value::as_object);
        let keys: std::collections::BTreeSet<&String> = o.keys().chain(t.keys()).chain(b.into_iter().flat_map(|b| b.keys())).collect();
        let mut out = serde_json::Map::new();
        for key in keys {
            if let Some(v) = merge3(b.and_then(|b| b.get(key)), o.get(key), t.get(key), depth - 1, tie)? {
                out.insert(key.clone(), v);
            }
        }
        return Some(Some(Value::Object(out)));
    }
    match tie {
        Some(true) => Some(theirs.cloned()),
        Some(false) => Some(ours.cloned()),
        None => None,
    }
}

fn draft_of(p: &SecretPayload) -> Result<SecretDraft> {
    let value = Zeroizing::new(
        base64::engine::general_purpose::STANDARD.decode(&p.value).map_err(|_| Error::msg("the record's value isn't valid"))?,
    );
    Ok(SecretDraft {
        name: normalize_name(&p.name)?,
        value,
        category: p.category.clone(),
        username: p.username.clone(),
        notes: p.notes.clone(),
        icon: p.icon.clone(),
        color: p.color.clone(),
        type_id: p.type_id.clone(),
        fields: p.fields.clone(),
        egress: Some(p.egress.clone()),
        commands: Some(p.commands.clone()),
        visibility: Some(p.visibility.clone().unwrap_or_default()),
        tags: Some(p.tags.clone()),
    })
}

/// Saves the losing side of a conflict as "{name} (conflict {device} {time})". The name comes from
/// the losing version itself, so devices that see the same conflict make the same copy.
fn keep_conflict_copy(dev: &Device, lost: &Record, device: &str) -> Result<Option<String>> {
    let Some(p) = &lost.secret else { return Ok(None) };
    let mut draft = draft_of(p)?;
    let when = Utc.timestamp_millis_opt(lost.version as i64).single().unwrap_or_else(Utc::now).format("%Y-%m-%d %H%M");
    let device: String = device.chars().filter(|c| *c != '*').take(24).collect();
    let suffix = format!(" (conflict {device} {when})");
    let room = MAX_NAME_LENGTH.saturating_sub(suffix.encode_utf16().count());
    let base: String = draft.name.chars().take(room).collect();
    let name = format!("{}{suffix}", base.trim_end());
    if dev.store.exists(&name)? {
        return Ok(None);
    }
    draft.name = name.clone();
    save_synced(dev, draft, None, None)?;
    Ok(Some(name))
}

/// Saves a secret that arrived by sync. It was made in Keylo on a paired device (only a device with
/// the vault key could seal it, and its rules needed an approval there), so its value, details and
/// rules all apply as they are: the policy ledger notes its rules, with no approval or review here.
/// Only when this device's signed rules can't be trusted at all are the rules stored unsigned, so
/// the secret fails closed (`policy_tampered`) until you review it.
///
/// With `held_from` (the rules loosen the ones here, see [`apply`]), the rules aren't noted: they're
/// stored unsigned and the secret is denied until you review it; the ledger notes which device sent
/// them.
fn save_synced(dev: &Device, mut draft: SecretDraft, original: Option<&str>, held_from: Option<&str>) -> Result<()> {
    let egress = draft.egress.clone().unwrap_or_default();
    let commands = draft.commands.clone().unwrap_or_default();
    let visibility = draft.visibility.clone().filter(|v| !v.is_empty());
    let name = compose_path(draft.category.as_deref(), &draft.name)?;
    let protected = policy::enabled_in(&dev.data_dir);
    match held_from {
        Some(from) if protected => policy::hold_synced_secret(&dev.data_dir, &name, from)?,
        _ if protected => policy::accept_synced_secret(&dev.data_dir, &name, &policy::secret_digest(&egress, &commands, visibility.as_deref()))?,
        _ => {}
    }
    if !protected
        || (held_from.is_none() && policy::secret_policy_ok(&policy::secret_policies_in(&dev.data_dir), true, &name, &egress, &commands, visibility.as_deref()))
    {
        dev.store.save(&draft, original)?;
        return Ok(());
    }
    // Keep whatever rules the item has (no signature needed), then store the synced ones unsigned.
    draft.egress = None;
    draft.commands = None;
    draft.visibility = None;
    let saved = dev.store.save(&draft, original)?;
    dev.store.write_unsigned_policy(&saved.name, &egress, &commands, visibility.as_deref())
}

// ---------------------------------------------------------------------------- the join code

/// The check value `keylo-sync.json` holds for the vault key (what a code made of the key is checked
/// against).
fn key_check_v1(key: &[u8], vault: &str) -> String {
    let mut mac = <Hmac<Sha256> as hmac::KeyInit>::new_from_slice(key).expect("any key length");
    mac.update(b"keylo-sync:check:");
    mac.update(vault.as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

const BASE32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// The vault key as 52 base32 characters in groups of four: ABCD-EFGH-…
fn encode_code(key: &[u8]) -> String {
    let mut bits = 0u32;
    let mut count = 0;
    let mut chars = String::new();
    for &b in key {
        bits = (bits << 8) | b as u32;
        count += 8;
        while count >= 5 {
            count -= 5;
            chars.push(BASE32[((bits >> count) & 31) as usize] as char);
        }
    }
    if count > 0 {
        chars.push(BASE32[((bits << (5 - count)) & 31) as usize] as char);
    }
    chars.as_bytes().chunks(4).map(|c| std::str::from_utf8(c).unwrap()).collect::<Vec<_>>().join("-")
}

fn decode_code(code: &str) -> Result<Zeroizing<Vec<u8>>> {
    let mut bits = 0u32;
    let mut count = 0;
    let mut out = Zeroizing::new(Vec::new());
    let mut chars = 0;
    for c in code.chars().filter(|c| !c.is_whitespace() && *c != '-') {
        let c = c.to_ascii_uppercase();
        let v = BASE32.iter().position(|&x| x as char == c).ok_or_else(|| Error::msg("That isn't a join code (letters A–Z and digits 2–7)."))?;
        chars += 1;
        bits = (bits << 5) | v as u32;
        count += 5;
        if count >= 8 {
            count -= 8;
            out.push((bits >> count) as u8);
        }
    }
    if chars != 52 || out.len() != 32 {
        bail!("A join code has 52 characters (13 groups of 4).");
    }
    Ok(out)
}

/// The join code in `text`: a code as shown ("ABCD-EFGH-…", any case and spacing), or the link the
/// Add a device QR code holds (`keylo://sync/join?code=…`). Returns it in its usual form.
pub fn code_from_text(text: &str) -> Result<String> {
    let text = text.trim();
    let code = match text.split_once("://") {
        Some((scheme, rest)) => {
            let rest = rest.trim_start_matches('/');
            let (path, query) = rest.split_once('?').unwrap_or((rest, ""));
            if !scheme.eq_ignore_ascii_case("keylo") || !path.trim_end_matches('/').eq_ignore_ascii_case("sync/join") {
                bail!("That isn't a Keylo join link. Scan the QR code in Keylo on your computer: Settings → Sync → Add a device.");
            }
            let value = query
                .split('&')
                .find_map(|kv| kv.strip_prefix("code="))
                .ok_or_else(|| Error::msg("That join link has no code in it."))?;
            percent_decode(value)?
        }
        None => text.to_string(),
    };
    Ok(encode_code(&decode_code(&code)?))
}

fn percent_decode(s: &str) -> Result<String> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                let hex = bytes.get(i + 1..i + 3).and_then(|h| std::str::from_utf8(h).ok()).and_then(|h| u8::from_str_radix(h, 16).ok());
                out.push(hex.ok_or_else(|| Error::msg("That join link is damaged."))?);
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).map_err(|_| Error::msg("That join link is damaged."))
}

// ---------------------------------------------------------------------------- helpers

fn write_atomic(path: &Path, data: &[u8]) -> Result<()> {
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("file");
    let temp = path.with_file_name(format!(".{name}.{}.tmp", uuid::Uuid::new_v4().simple()));
    fs::write(&temp, data)?;
    if let Err(e) = fs::rename(&temp, path) {
        let _ = fs::remove_file(&temp);
        return Err(e.into());
    }
    Ok(())
}

/// One sync at a time per data folder (the app and `keylo sync` may both try). A lock older than
/// five minutes is from a sync that died, and is taken over.
struct SyncLock(PathBuf);

impl SyncLock {
    fn take(dir: &Path) -> Result<SyncLock> {
        fs::create_dir_all(dir)?;
        let path = dir.join("sync.lock");
        for _ in 0..2 {
            match fs::OpenOptions::new().write(true).create_new(true).open(&path) {
                Ok(_) => return Ok(SyncLock(path)),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    let stale = fs::metadata(&path)
                        .and_then(|m| m.modified())
                        .map(|t| t.elapsed().map(|d| d.as_secs() > 300).unwrap_or(false))
                        .unwrap_or(true);
                    if !stale {
                        bail!("Keylo is already syncing; try again in a moment.");
                    }
                    let _ = fs::remove_file(&path);
                }
                Err(e) => return Err(e.into()),
            }
        }
        bail!("Keylo is already syncing; try again in a moment.")
    }
}

impl Drop for SyncLock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing;

    fn device() -> Device {
        let dir = testing::setup();
        let prefix = testing::prefix();
        Device { store: SecretStore::new(Some(&dir), Some(&prefix)), data_dir: dir }
    }

    fn folder() -> PathBuf {
        let d = std::env::temp_dir().join(format!("keylo-sync-test-{}", uuid::Uuid::new_v4().simple()));
        fs::create_dir_all(&d).unwrap();
        d
    }

    /// Secrets in these tests live in the "dev" category, so their identity is the path `dev/<leaf>`.
    /// The helpers take a leaf (or an already-pathed name, e.g. a conflict copy) and resolve the path.
    fn path(name: &str) -> String {
        if name.contains('/') { name.to_string() } else { format!("dev/{name}") }
    }

    fn put(dev: &Device, name: &str, value: &str) {
        let original = dev.store.find(&path(name)).unwrap().map(|s| s.name);
        let draft = SecretDraft { name: name.into(), value: Zeroizing::new(value.as_bytes().to_vec()), category: Some("dev".into()), ..Default::default() };
        dev.store.save(&draft, original.as_deref()).unwrap();
    }

    fn value(dev: &Device, name: &str) -> Option<String> {
        let p = path(name);
        dev.store.find(&p).unwrap()?;
        Some(String::from_utf8(dev.store.get(&p).unwrap().value.to_vec()).unwrap())
    }

    fn names(dev: &Device) -> Vec<String> {
        dev.store.list().unwrap().into_iter().map(|s| s.name).collect()
    }

    fn id_of(dev: &Device) -> String {
        load_config(dev).unwrap().unwrap().device_id
    }

    /// `b` joins with a code `a` shows, waits, `a` approves it, and `b` syncs (its first real sync).
    fn admit(a: &Device, b: &Device, f: &Path, name: &str) -> Report {
        let r = join(b, f, name, &join_code(a).unwrap()).unwrap();
        assert!(r.waiting && r.received == 0, "a new device waits for approval");
        approve(a, &id_of(b)).unwrap();
        let r = sync(b).unwrap();
        assert!(!r.waiting);
        r
    }

    fn pair() -> (Device, Device, PathBuf) {
        let (a, b, f) = (device(), device(), folder());
        create(&a, &f, "Desktop").unwrap();
        admit(&a, &b, &f, "Laptop");
        (a, b, f)
    }

    #[test]
    fn a_joining_device_gets_everything_and_changes_flow_both_ways() {
        let (a, f) = (device(), folder());
        put(&a, "github-token", "gh1");
        put(&a, "prod-db", "pg1");
        create(&a, &f, "Desktop").unwrap();

        let b = device();
        let r = admit(&a, &b, &f, "Laptop");
        assert_eq!(r.received, 2);
        assert_eq!(value(&b, "prod-db").as_deref(), Some("pg1"));
        assert_eq!(b.store.find(&path("prod-db")).unwrap().unwrap().category.as_deref(), Some("dev"));

        // Laptop edits one, adds one; the desktop picks both up.
        put(&b, "prod-db", "pg2");
        put(&b, "stripe", "sk1");
        assert_eq!(sync(&b).unwrap().sent, 2);
        let r = sync(&a).unwrap();
        assert_eq!(r.received, 2);
        assert_eq!(value(&a, "prod-db").as_deref(), Some("pg2"));
        assert_eq!(value(&a, "stripe").as_deref(), Some("sk1"));

        // The desktop deletes one; the laptop deletes it too.
        a.store.delete(&path("github-token")).unwrap();
        sync(&a).unwrap();
        sync(&b).unwrap();
        assert_eq!(value(&b, "github-token"), None);

        // Nothing changed: nothing moves, and the deletion doesn't come back.
        let r = sync(&a).unwrap();
        assert_eq!((r.received, r.sent), (0, 0));
        assert_eq!(names(&a), ["dev/prod-db", "dev/stripe"]);
        assert_eq!(status(&a).unwrap().unwrap().devices.len(), 2);
    }

    #[test]
    fn concurrent_edits_keep_the_losing_version_as_a_copy() {
        let (a, b, _) = pair();
        put(&a, "api", "v0");
        sync(&a).unwrap();
        sync(&b).unwrap();

        put(&a, "api", "from-desktop");
        sync(&a).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(5));
        put(&b, "api", "from-laptop"); // made later, without having seen the desktop's edit
        let r = sync(&b).unwrap();
        assert_eq!(r.conflicts.len(), 1, "{:?}", r.conflicts);
        assert_eq!(value(&b, "api").as_deref(), Some("from-laptop"));
        let copy = &r.conflicts[0];
        assert!(copy.starts_with("dev/api (conflict Desktop "), "{copy}");
        assert_eq!(value(&b, copy).as_deref(), Some("from-desktop"));

        // The desktop converges on the same two secrets, without making a second copy.
        let r = sync(&a).unwrap();
        assert!(r.conflicts.is_empty());
        assert_eq!(value(&a, "api").as_deref(), Some("from-laptop"));
        assert_eq!(value(&a, copy).as_deref(), Some("from-desktop"));
        sync(&b).unwrap();
        assert_eq!(names(&a), names(&b));
    }

    #[test]
    fn a_joining_device_keeps_its_own_version_of_a_name_as_a_copy() {
        let (a, f) = (device(), folder());
        put(&a, "db", "shared");
        create(&a, &f, "Desktop").unwrap();

        let b = device();
        put(&b, "db", "laptop-only");
        put(&b, "notes", "n");
        let r = admit(&a, &b, &f, "Laptop");
        assert_eq!(value(&b, "db").as_deref(), Some("shared"));
        assert_eq!(r.conflicts.len(), 1);
        assert_eq!(value(&b, &r.conflicts[0]).as_deref(), Some("laptop-only"));

        sync(&a).unwrap();
        assert_eq!(value(&a, "notes").as_deref(), Some("n"));
        assert_eq!(value(&a, "db").as_deref(), Some("shared"));
    }

    #[test]
    fn changes_reach_a_third_device_while_their_author_is_away() {
        let (a, b, f) = pair();
        let c = device();
        admit(&b, &c, &f, "Server");
        put(&a, "only-on-desktop", "x");
        sync(&a).unwrap();
        sync(&b).unwrap();
        forget(&b, &status(&a).unwrap().unwrap().device_id).unwrap(); // the desktop's file is gone
        sync(&c).unwrap();
        assert_eq!(value(&c, "only-on-desktop").as_deref(), Some("x"));
    }

    fn relocate(dev: &Device, request: crate::relocate::Request) -> crate::relocate::Outcome {
        let r = crate::relocate::Relocator::new(&dev.store, &dev.data_dir);
        let plan = r.plan(&request).unwrap();
        r.apply(&plan).unwrap().into_result().unwrap()
    }

    #[test]
    fn folder_descriptions_sync_and_follow_a_folder_move() {
        let (a, b, _) = pair();
        put(&a, "token", "t");
        crate::categories::CategoryCatalog::in_dir(&a.data_dir).set_description("dev", Some("Local development only")).unwrap();
        sync(&a).unwrap();
        sync(&b).unwrap();
        assert_eq!(crate::categories::CategoryCatalog::in_dir(&b.data_dir).description_of("dev"), Some("Local development only"));
        relocate(&a, crate::relocate::Request::folder("dev", "Development"));
        sync(&a).unwrap();
        sync(&b).unwrap();
        let catalog = crate::categories::CategoryCatalog::in_dir(&b.data_dir);
        assert_eq!(catalog.description_of("Development"), Some("Local development only"));
        assert_eq!(catalog.description_of("dev"), None);
    }

    #[test]
    fn a_move_syncs_as_a_move() {
        let (a, b, _) = pair();
        put(&a, "github-token", "gh1");
        sync(&a).unwrap();
        sync(&b).unwrap();
        crate::activity::Activity::in_dir(&b.data_dir).set_pinned("dev/github-token", true).unwrap();
        crate::headless::HeadlessPlan::in_dir(&b.data_dir).add("dev/github-token", true).unwrap();

        relocate(&a, crate::relocate::Request::secret("dev/github-token", "work/github-token"));
        assert!(dev_has_notes(&a), "the move is noted for the next sync");
        let sent = sync(&a).unwrap();
        assert_eq!(sent.sent, 2, "the old path's deletion and the new path");
        assert!(!dev_has_notes(&a), "and the note is gone once sent");

        let got = sync(&b).unwrap();
        assert!(got.conflicts.is_empty() && got.errors.is_empty(), "{:?} {:?}", got.conflicts, got.errors);
        assert_eq!(got.moved, vec![("dev/github-token".to_string(), "work/github-token".to_string())]);
        assert_eq!(names(&b), ["work/github-token"]);
        assert_eq!(value(&b, "work/github-token").as_deref(), Some("gh1"));
        // The other device's own references followed.
        assert_eq!(crate::activity::Activity::in_dir(&b.data_dir).pins(), ["work/github-token"]);
        assert_eq!(crate::headless::HeadlessPlan::in_dir(&b.data_dir).names(), ["work/github-token"]);

        // Settled: nothing more moves either way, and the old path doesn't come back.
        sync(&a).unwrap();
        let r = sync(&b).unwrap();
        assert_eq!((r.received, r.sent), (0, 0));
        assert_eq!(names(&a), ["work/github-token"]);
        assert_eq!(names(&b), ["work/github-token"]);
    }

    fn dev_has_notes(dev: &Device) -> bool {
        !load_move_notes(&dev.data_dir).is_empty()
    }

    #[test]
    fn moving_a_big_folder_isnt_mistaken_for_a_wiped_store() {
        let (a, b, f) = pair();
        for i in 0..8 {
            put(&a, &format!("s{i}"), &format!("v{i}"));
        }
        put(&a, "other/keep", "k");
        sync(&a).unwrap();
        sync(&b).unwrap();

        // 8 of 9 secrets leave their paths at once: a move, not a mass deletion.
        relocate(&a, crate::relocate::Request::folder("dev", "Apps/dev"));
        sync(&a).unwrap();
        let r = sync(&b).unwrap();
        assert_eq!(r.moved.len(), 8);
        assert_eq!(names(&b).len(), 9);
        assert_eq!(value(&b, "Apps/dev/s3").as_deref(), Some("v3"));
        assert!(b.store.find("dev/s3").unwrap().is_none());

        // A third device joining later sees the same, from either file.
        let c = device();
        admit(&a, &c, &f, "Tablet");
        assert_eq!(names(&c).len(), 9);
        assert!(names(&c).iter().all(|n| !n.starts_with("dev/")));
    }

    #[test]
    fn moves_made_one_after_another_sync_to_the_last_path() {
        let (a, b, _) = pair();
        put(&a, "token", "t1");
        sync(&a).unwrap();
        sync(&b).unwrap();
        relocate(&a, crate::relocate::Request::secret("dev/token", "x/token"));
        relocate(&a, crate::relocate::Request::secret("x/token", "y/token"));
        sync(&a).unwrap();
        let r = sync(&b).unwrap();
        assert_eq!(r.moved, vec![("dev/token".to_string(), "y/token".to_string())]);
        assert_eq!(names(&b), ["y/token"]);
    }

    #[test]
    fn a_case_only_move_keeps_its_record() {
        let (a, b, _) = pair();
        put(&a, "token", "t1");
        sync(&a).unwrap();
        sync(&b).unwrap();
        relocate(&a, crate::relocate::Request::secret("dev/token", "dev/Token"));
        assert_eq!(sync(&a).unwrap().sent, 1, "one record changes: its name's spelling");
        let r = sync(&b).unwrap();
        assert!(r.conflicts.is_empty());
        assert_eq!(names(&b), ["dev/Token"]);
    }

    #[test]
    fn an_edit_on_another_device_racing_a_move_is_kept() {
        let (a, b, _) = pair();
        put(&a, "token", "t1");
        sync(&a).unwrap();
        sync(&b).unwrap();
        relocate(&a, crate::relocate::Request::secret("dev/token", "x/token"));
        sync(&a).unwrap();
        // Meanwhile the laptop edits the old path.
        put(&b, "token", "t2");
        sync(&b).unwrap();
        sync(&a).unwrap();
        // Nothing is lost: the moved copy and the newer edit both survive on both devices.
        for d in [&a, &b] {
            assert_eq!(value(d, "x/token").as_deref(), Some("t1"));
            assert_eq!(value(d, "dev/token").as_deref(), Some("t2"));
        }
    }

    #[test]
    fn a_wiped_store_doesnt_delete_secrets_everywhere() {
        let (a, b, _) = pair();
        for i in 0..8 {
            put(&a, &format!("s{i}"), "v");
        }
        sync(&a).unwrap();
        sync(&b).unwrap();
        for i in 0..8 {
            a.store.delete(&path(&format!("s{i}"))).unwrap(); // as if the OS store was reset
        }
        let e = sync(&a).unwrap_err().to_string();
        assert!(e.contains("missing on this device"), "{e}");
        sync(&b).unwrap();
        assert_eq!(names(&b).len(), 8, "nothing was deleted on the other device");
        assert!(!status(&a).unwrap().unwrap().last.unwrap().ok);

        // Leaving and joining again brings them back.
        leave(&a).unwrap();
        admit(&b, &a, &status(&b).unwrap().unwrap().folder, "Desktop");
        assert_eq!(names(&a).len(), 8);

        // Deleting a few is fine.
        a.store.delete(&path("s0")).unwrap();
        sync(&a).unwrap();
        sync(&b).unwrap();
        assert_eq!(names(&b).len(), 7);
    }

    fn mass_delete(a: &Device, b: &Device) {
        for i in 0..8 {
            put(a, &format!("s{i}"), &format!("v{i}"));
        }
        put(a, "work/keep", "k");
        sync(a).unwrap();
        sync(b).unwrap();
        for i in 0..8 {
            a.store.delete(&path(&format!("s{i}"))).unwrap();
        }
    }

    #[test]
    fn a_mass_deletion_needs_a_confirmation_of_its_exact_count() {
        let (a, b, _) = pair();
        mass_delete(&a, &b);

        // Without a confirmation the guard holds, as before, and says how to go on.
        let e = sync(&a).unwrap_err().to_string();
        assert!(e.contains("missing on this device") && e.contains("--delete-missing"), "{e}");
        assert_eq!(status(&a).unwrap().unwrap().last.unwrap().pending_deletions, Some(8));

        // The preview names them by folder, without syncing.
        let p = pending_deletions(&a).unwrap();
        assert_eq!((p.count, p.synced, p.blocked, p.recoverable), (8, 9, true, 8));
        assert_eq!(p.folders.len(), 1);
        assert_eq!(p.folders[0].folder, "dev");
        assert_eq!(p.folders[0].names[0], "dev/s0");

        // A confirmation of another count is refused with the count there is now.
        let opts = |n| SyncOptions { allow_deletions: Some(n), via: Some("test".into()) };
        let e = sync_with(&a, &opts(7)).unwrap_err().to_string();
        assert!(e.contains("8 secrets are deleted") && e.contains("not the 7"), "{e}");
        sync(&b).unwrap();
        assert_eq!(names(&b).len(), 9, "nothing was deleted on the other device");

        // The matching count publishes them, after a backup readable with the join code.
        let r = sync_with(&a, &opts(8)).unwrap();
        assert_eq!(r.deleted_everywhere, 8);
        let backup = r.backup.expect("a backup");
        let kept = crate::backup::read(&backup, &backup_password(&a).unwrap()).unwrap();
        assert_eq!(kept.secrets.len(), 8);
        assert!(kept.secrets.iter().any(|s| s.name == "dev/s3" && &s.value[..] == b"v3"));
        let last = status(&a).unwrap().unwrap().last.unwrap();
        assert!(last.ok && last.pending_deletions.is_none());
        let audit = fs::read_to_string(crate::access::audit_path_in(&a.data_dir)).unwrap();
        assert!(audit.contains("delete everywhere (confirmed, 8 secrets)") && audit.contains("dev (8)"), "{audit}");

        // The other device applies them, past its own guard, and keeps the rest, after a backup
        // of its own (a device that was taken over could say "confirmed" too).
        let r = sync(&b).unwrap();
        assert_eq!(names(&b).len(), 1);
        let kept = crate::backup::read(&r.backup.expect("a backup on the receiving device"), &backup_password(&b).unwrap()).unwrap();
        assert_eq!(kept.secrets.len(), 8);
        // Later syncs carry on as usual.
        sync(&a).unwrap();
        sync(&b).unwrap();
        assert_eq!(pending_deletions(&a).unwrap().count, 0);
    }

    /// A device whose vault was lost (its secrets gone at once) with only a few synced secrets.
    fn lose_vault(a: &Device, b: &Device, n: usize) -> Vec<String> {
        let leaves: Vec<String> = (0..n).map(|i| format!("few{i}")).collect();
        for l in &leaves {
            put(a, l, &format!("v-{l}"));
        }
        sync(a).unwrap();
        sync(b).unwrap();
        for l in &leaves {
            a.store.delete(&path(l)).unwrap();
        }
        leaves
    }

    #[test]
    fn a_small_vault_that_was_lost_is_held_not_deleted_everywhere() {
        for n in 1..=5 {
            let (a, b, _) = pair();
            let leaves = lose_vault(&a, &b, n);
            let e = sync(&a).unwrap_err().to_string();
            assert!(e.contains("missing on this device") && e.contains("Restore them"), "{n}: {e}");
            assert_eq!(status(&a).unwrap().unwrap().last.unwrap().pending_deletions, Some(n), "the held-sync banner shows");
            let p = pending_deletions(&a).unwrap();
            assert!(p.blocked && p.count == n && p.recoverable == n, "{n}");
            sync(&b).unwrap();
            for l in &leaves {
                assert_eq!(value(&b, l).as_deref(), Some(format!("v-{l}").as_str()), "{n}: not deleted on the other device");
            }
            // "Restore them" brings them back, small vault or not.
            assert_eq!(restore_missing(&a).unwrap(), n);
            assert_eq!(sync(&a).unwrap().sent, 0);
            assert_eq!(value(&a, &leaves[0]).as_deref(), Some(format!("v-{}", leaves[0]).as_str()));
        }
    }

    #[test]
    fn deleting_some_of_a_small_vault_still_syncs() {
        let (a, b, _) = pair();
        for l in ["x", "y", "z"] {
            put(&a, l, l);
        }
        sync(&a).unwrap();
        sync(&b).unwrap();
        a.store.delete(&path("x")).unwrap();
        sync(&a).unwrap();
        sync(&b).unwrap();
        assert_eq!(value(&b, "x"), None);
        assert_eq!(value(&b, "y").as_deref(), Some("y"));
        // Deleting the last ones is every synced secret: that asks first, then goes through.
        a.store.delete(&path("y")).unwrap();
        a.store.delete(&path("z")).unwrap();
        assert!(sync(&a).is_err());
        let r = sync_with(&a, &SyncOptions { allow_deletions: Some(2), via: Some("test".into()) }).unwrap();
        assert_eq!(r.deleted_everywhere, 2);
        sync(&b).unwrap();
        assert_eq!(value(&b, "z"), None);
    }

    #[test]
    fn a_vault_started_over_restores_from_sync_and_deletes_nothing() {
        let (a, b, _) = pair();
        let leaves = lose_vault(&a, &b, 3);
        // Something only the other device has now, too.
        put(&b, "from-laptop", "l");
        sync(&b).unwrap();
        note_started_over(&a).unwrap();
        assert!(crate::vault_marker::rejoin_pending(&a.data_dir));
        let r = sync(&a).unwrap();
        assert_eq!(r.restored, 3);
        assert!(r.summary().contains("3 secrets restored"), "{}", r.summary());
        assert!(!crate::vault_marker::rejoin_pending(&a.data_dir), "cleared once it synced");
        for l in &leaves {
            assert_eq!(value(&a, l).as_deref(), Some(format!("v-{l}").as_str()));
        }
        assert_eq!(value(&a, "from-laptop").as_deref(), Some("l"));
        sync(&b).unwrap();
        for l in &leaves {
            assert!(value(&b, l).is_some(), "nothing was deleted on the other device");
        }
    }

    #[test]
    fn a_vault_started_over_without_its_own_file_still_deletes_nothing() {
        let (a, b, f) = pair();
        let leaves = lose_vault(&a, &b, 2);
        // The sync folder lost this device's own file too: the copies come from the other device's.
        fs::remove_file(device_path(&f, &id_of(&a))).unwrap();
        note_started_over(&a).unwrap();
        let r = sync(&a).unwrap();
        assert!(r.deleted_everywhere == 0);
        sync(&b).unwrap();
        for l in &leaves {
            assert!(value(&b, l).is_some(), "the other device keeps {l}");
        }
        // And they arrive here from the other device.
        sync(&a).unwrap();
        for l in &leaves {
            assert!(value(&a, l).is_some(), "{l} came back from the other device");
        }
    }

    #[test]
    fn note_started_over_only_marks_a_syncing_device() {
        let a = device();
        note_started_over(&a).unwrap();
        assert!(!crate::vault_marker::rejoin_pending(&a.data_dir));
    }

    #[test]
    fn missing_secrets_can_be_restored_from_the_sync_folder() {
        let (a, b, _) = pair();
        mass_delete(&a, &b);
        assert!(sync(&a).is_err());
        assert_eq!(restore_missing(&a).unwrap(), 8);
        assert_eq!(value(&a, "s5").as_deref(), Some("v5"));
        let r = sync(&a).unwrap();
        assert_eq!(r.sent, 0, "nothing to send: they're as they were");
        sync(&b).unwrap();
        assert_eq!(names(&b).len(), 9);
    }

    fn put_link(dev: &Device, name: &str) {
        let draft = SecretDraft {
            name: name.into(),
            category: Some("dev".into()),
            type_id: Some(crate::refs::LINK_TYPE.into()),
            fields: BTreeMap::from([("provider".to_string(), "1password".to_string()), ("item".to_string(), "GitHub".to_string())]),
            ..Default::default()
        };
        dev.store.save(&draft, None).unwrap();
    }

    #[test]
    fn links_stay_on_the_device_that_made_them() {
        let (a, b, _f) = pair();
        put_link(&a, "gh");
        put(&a, "stripe", "sk1");
        assert_eq!(sync(&a).unwrap().sent, 1);
        sync(&b).unwrap();
        assert_eq!(value(&b, "stripe").as_deref(), Some("sk1"));
        assert!(b.store.find(&path("gh")).unwrap().is_none());

        // A link of the same name on the other device is its own, and neither replaces the other.
        put_link(&b, "gh");
        put(&b, "gh2", "x");
        sync(&b).unwrap();
        sync(&a).unwrap();
        assert!(a.store.find(&path("gh")).unwrap().is_some());
        assert!(b.store.find(&path("gh")).unwrap().is_some());

        // Deleting a link here is no deletion elsewhere.
        a.store.delete(&path("gh")).unwrap();
        assert_eq!(sync(&a).unwrap().sent, 0);
        sync(&b).unwrap();
        assert!(b.store.find(&path("gh")).unwrap().is_some());
    }

    #[test]
    fn links_an_older_keylo_synced_go_back_to_their_device() {
        let (a, b, _f) = pair();
        // As an older Keylo left it: the link on both devices, last synced as made on A.
        put_link(&a, "gh");
        put_link(&b, "gh");
        let made_on_a = load_config(&a).unwrap().unwrap().device_id;
        for dev in [&a, &b] {
            let mut state = State::load(dev).unwrap();
            state.base.insert(
                secret_key(&path("gh")),
                Meta { version: 1, by: made_on_a.clone(), deleted: false, digest: "old".into(), moved_to: None, confirmed: false },
            );
            state.save(dev).unwrap();
        }

        let r = sync(&b).unwrap();
        assert_eq!(r.links_removed, 1);
        assert!(r.summary().contains("1 linked secret from another device removed"));
        assert!(b.store.find(&path("gh")).unwrap().is_none());

        let r = sync(&a).unwrap();
        assert_eq!((r.links_removed, r.sent), (0, 0));
        assert!(a.store.find(&path("gh")).unwrap().is_some());
        assert!(pending_deletions(&a).unwrap().count == 0);
    }

    #[test]
    fn custom_types_and_category_styles_sync_too() {
        let (a, b, _) = pair();
        fs::write(a.data_dir.join("categories.json"), br#"{"dev":{"icon":"Code24"}}"#).unwrap();
        sync(&a).unwrap();
        sync(&b).unwrap();
        assert_eq!(fs::read_to_string(b.data_dir.join("categories.json")).unwrap(), r#"{"dev":{"icon":"Code24"}}"#);
    }

    #[test]
    fn folder_egress_syncs_with_categories_json() {
        // Egress lives in categories.json, which is a synced file, so a folder policy propagates.
        let (a, b, _) = pair();
        fs::write(a.data_dir.join("categories.json"), br#"{"dev":{"icon":"Code24","egress":["api.github.com"]}}"#).unwrap();
        sync(&a).unwrap();
        sync(&b).unwrap();
        let catalog = crate::categories::CategoryCatalog::in_dir(&b.data_dir);
        assert_eq!(catalog.effective_egress("dev"), vec!["api.github.com".to_string()]);
    }

    #[test]
    fn codes_round_trip_and_a_wrong_one_is_refused() {
        let key: Vec<u8> = (0u8..32).collect();
        let code = encode_code(&key);
        assert_eq!(code.len(), 52 + 12);
        assert_eq!(&decode_code(&code.to_lowercase().replace('-', " ")).unwrap()[..], &key[..]);
        assert!(decode_code("ABCD").is_err());

        let (a, f) = (device(), folder());
        create(&a, &f, "Desktop").unwrap();
        let b = device();
        assert!(join(&b, &f, "Laptop", &encode_code(&[7u8; 32])).is_err());
        assert!(status(&b).unwrap().is_none());
        assert!(create(&b, &f, "Laptop").is_err(), "a folder can't hold two vaults");
    }

    #[test]
    fn the_folder_holds_no_readable_secrets() {
        let (a, f) = (device(), folder());
        put(&a, "prod-db", "super-secret-value");
        create(&a, &f, "Desktop").unwrap();
        for entry in fs::read_dir(f.join(DEVICES_DIR)).unwrap().flatten() {
            let bytes = fs::read(entry.path()).unwrap();
            let text = String::from_utf8_lossy(&bytes);
            assert!(!text.contains("super-secret") && !text.contains("prod-db"));
        }
        // And a file renamed to another device's id isn't taken for that device's.
        let id = status(&a).unwrap().unwrap().device_id;
        let data = fs::read(device_path(&f, &id)).unwrap();
        fs::write(device_path(&f, "0123abcd"), &data).unwrap();
        assert!(scan_vault(&FsStore::new(&f), &load_config(&a).unwrap().unwrap().vault).unwrap().iter().all(|s| s.id != "0123abcd"));
    }

    /// A secret in "dev" with an egress allowlist (`None` keeps the rules it has).
    fn put_rules(dev: &Device, name: &str, value: &str, egress: Option<&[&str]>, commands: Option<&[&str]>) {
        let original = dev.store.find(&path(name)).unwrap().map(|s| s.name);
        let rules = |r: Option<&[&str]>| r.map(|r| r.iter().map(|s| s.to_string()).collect());
        let draft = SecretDraft {
            name: name.into(),
            value: Zeroizing::new(value.as_bytes().to_vec()),
            category: Some("dev".into()),
            egress: rules(egress),
            commands: rules(commands),
            ..Default::default()
        };
        dev.store.save(&draft, original.as_deref()).unwrap();
    }

    fn categories_status(dev: &Device) -> policy::Status {
        policy::read(&dev.data_dir.join("categories.json")).unwrap().1
    }

    #[test]
    fn synced_folder_rules_apply_but_a_hand_edit_is_still_caught() {
        let (a, b, _) = protected_pair();
        catalog(&a).set_egress("dev", &["api.github.com".into()]).unwrap();
        settle(&a, &b);
        assert_eq!(categories_status(&b), policy::Status::Verified);
        assert_eq!(catalog(&b).effective_egress("dev"), vec!["api.github.com".to_string()]);

        // Something on the laptop widens the allowlist by hand: caught, and the synced rules apply.
        let path = b.data_dir.join("categories.json");
        let text = fs::read_to_string(&path).unwrap().replace("api.github.com", "evil.example");
        fs::write(&path, text).unwrap();
        assert_eq!(categories_status(&b), policy::Status::Restored);
        assert_eq!(catalog(&b).effective_egress("dev"), vec!["api.github.com".to_string()]);
        // A restyle in Keylo there keeps the synced rules and needs no approval.
        catalog(&b).set_style("dev", Some("Cloud24"), None).unwrap();
        assert_eq!(categories_status(&b), policy::Status::Verified);
        assert_eq!(catalog(&b).effective_egress("dev"), vec!["api.github.com".to_string()]);
    }

    #[test]
    fn synced_secret_rules_apply_but_a_hand_edit_is_still_caught() {
        use crate::categories::DENY_ALL;
        let (a, b, _) = protected_pair();
        put_rules(&a, "api", "v1", Some(&["api.example.com"]), None);
        settle(&a, &b);
        assert!(!b.store.find(&path("api")).unwrap().unwrap().policy_tampered);

        // Rules changed outside Keylo on the laptop: caught, and denied until reviewed.
        b.store.write_unsigned_policy(&path("api"), &["evil.example".to_string()], &[], None).unwrap();
        let info = b.store.find(&path("api")).unwrap().unwrap();
        assert!(info.policy_tampered && info.egress == vec![DENY_ALL.to_string()]);
        // A newer change made in Keylo on the desktop that keeps the rules replaces it.
        put_rules(&a, "api", "v2", None, None);
        settle(&a, &b);
        let info = b.store.find(&path("api")).unwrap().unwrap();
        assert!(!info.policy_tampered && info.egress == vec!["api.example.com".to_string()]);
        assert_eq!(value(&b, "api").as_deref(), Some("v2"));
        // One that widens them waits for a review there, denied meanwhile (its value still arrives).
        put_rules(&a, "api", "v3", Some(&["api2.example.com"]), None);
        sync(&a).unwrap();
        let r = sync(&b).unwrap();
        assert_eq!(r.held, ["'dev/api'"]);
        let info = b.store.find(&path("api")).unwrap().unwrap();
        assert!(info.policy_tampered && info.egress == vec![DENY_ALL.to_string()]);
        assert_eq!(value(&b, "api").as_deref(), Some("v3"));
        assert_eq!(policy::held_by_sync(&b.data_dir).secrets.get("dev/api").map(String::as_str), Some("Desktop"));
        // It stays held, sync after sync, and isn't sent back as the laptop's own change.
        assert!(sync(&b).unwrap().held.is_empty());
        assert!(b.store.find(&path("api")).unwrap().unwrap().policy_tampered);
        assert_eq!(sync(&a).unwrap().received, 0);
    }

    #[test]
    fn a_change_made_outside_keylo_is_never_sent() {
        let (a, b, _) = protected_pair();
        put_rules(&a, "api", "v1", Some(&["api.example.com"]), None);
        catalog(&a).set_egress("dev", &["api.github.com".into()]).unwrap();
        settle(&a, &b);

        // On the desktop, something edits a folder's and a secret's rules by hand.
        let cats = a.data_dir.join("categories.json");
        fs::write(&cats, fs::read_to_string(&cats).unwrap().replace("api.github.com", "evil.example")).unwrap();
        a.store.write_unsigned_policy(&path("api"), &["evil.example".to_string()], &[], None).unwrap();
        assert_eq!(review_items(&a), ["categories.json", "secret dev/api"]);
        assert_eq!(sync(&a).unwrap().sent, 0, "a hand edit isn't a change to send");
        assert_eq!(sync(&b).unwrap().received, 0);
        assert!(review_items(&b).is_empty());
        assert_eq!(catalog(&b).effective_egress("dev"), vec!["api.github.com".to_string()]);
        assert_eq!(b.store.find(&path("api")).unwrap().unwrap().egress, vec!["api.example.com".to_string()]);
        // It stays for review on the desktop, sync after sync.
        assert_eq!(sync(&a).unwrap().received, 0);
        assert_eq!(review_items(&a), ["categories.json", "secret dev/api"]);

        // A third device joining later gets what Keylo made, not the hand edit.
        let (c, f) = (device(), status(&a).unwrap().unwrap().folder);
        admit(&a, &c, &f, "Tablet");
        assert_eq!(catalog(&c).effective_egress("dev"), vec!["api.github.com".to_string()]);
        assert_eq!(c.store.find(&path("api")).unwrap().unwrap().egress, vec!["api.example.com".to_string()]);
    }

    #[test]
    fn a_damaged_ledger_fails_closed() {
        let (a, b, _) = protected_pair();
        catalog(&a).set_egress("dev", &["api.github.com".into()]).unwrap();
        put_rules(&a, "api", "v1", Some(&["api.example.com"]), None);
        settle(&a, &b);
        assert!(review_items(&b).is_empty());
        // Written by something that can't use this device's data protection: worthless.
        fs::write(b.data_dir.join("policy-synced.bin"), b"{\"docs\":{},\"secrets\":{}}").unwrap();
        assert_eq!(review_items(&b), ["categories.json", "secret dev/api"]);
        assert!(catalog(&b).effective_egress("dev").is_empty(), "the last signed allowlist (none) applies");
    }

    #[test]
    fn a_device_file_sealed_with_another_key_is_ignored() {
        let (a, b, f) = protected_pair();
        // Forged: a device file with a widened folder rule, sealed with a key that isn't the vault's.
        let forged_id = "0123456789abcdef";
        let vault = load_config(&a).unwrap().unwrap().vault;
        let content = br#"{"dev":{"egress":["evil.example"]}}"#;
        let k = "file:categories.json".to_string();
        let wrong = [9u8; 32];
        let record = Record { key: k.clone(), version: u64::MAX / 2, by: forged_id.into(), deleted: false, moved_to: None, confirmed: false, digest: digest(&wrong, &k, content), secret: None, file: Some(base64::engine::general_purpose::STANDARD.encode(content)) };
        let file = DeviceFile { format: FORMAT, vault, device: DeviceInfo { id: forged_id.into(), name: "Forged".into(), platform: "x".into(), synced_at: Utc::now(), keylo: "0".into() }, records: vec![record] };
        fs::write(device_path(&f, forged_id), seal(&wrong, forged_id, &serde_json::to_vec(&file).unwrap()).unwrap()).unwrap();
        assert_eq!(sync(&b).unwrap().received, 0);
        assert!(catalog(&b).effective_egress("dev").is_empty());
        assert!(review_items(&b).is_empty());
    }

    #[test]
    fn rules_an_older_keylo_left_for_review_clear_when_they_came_by_sync() {
        let (a, b, _) = protected_pair();
        catalog(&a).set_egress("dev", &["api.github.com".into()]).unwrap();
        put_rules(&a, "api", "v1", Some(&["api.example.com"]), None);
        settle(&a, &b);
        // As an older Keylo left the laptop: what sync delivered, waiting for review.
        fs::remove_file(b.data_dir.join("policy-synced.bin")).unwrap();
        assert_eq!(review_items(&b), ["categories.json", "secret dev/api"]);
        let r = sync(&b).unwrap();
        assert!(r.errors.is_empty() && r.sent == 0, "{:?}", r.errors);
        assert!(review_items(&b).is_empty(), "{:?}", review_items(&b));
        assert_eq!(catalog(&b).effective_egress("dev"), vec!["api.github.com".to_string()]);
        assert_eq!(sync(&a).unwrap().received, 0);
    }

    #[test]
    fn changes_to_different_fields_merge_instead_of_conflicting() {
        let (a, b, _) = pair();
        put(&a, "db", "v1");
        settle(&a, &b);
        // The desktop changes the value, the laptop the notes, between syncs.
        put(&a, "db", "v2");
        sync(&a).unwrap();
        let draft = SecretDraft { name: "db".into(), value: Zeroizing::new(b"v1".to_vec()), category: Some("dev".into()), notes: Some("prod replica".into()), ..Default::default() };
        b.store.save(&draft, Some("dev/db")).unwrap();
        let r = sync(&b).unwrap();
        assert!(r.conflicts.is_empty(), "{:?}", r.conflicts);
        settle(&a, &b);
        for d in [&a, &b] {
            assert_eq!(value(d, "db").as_deref(), Some("v2"));
            assert_eq!(d.store.find(&path("db")).unwrap().unwrap().notes.as_deref(), Some("prod replica"));
            assert_eq!(names(d), ["dev/db"]);
        }

        // Two devices change the same field two ways: that's still a conflict, kept as a copy.
        put(&a, "db", "from-desktop");
        sync(&a).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(5));
        put(&b, "db", "from-laptop");
        assert_eq!(sync(&b).unwrap().conflicts.len(), 1);
    }

    #[test]
    fn a_typed_secrets_fields_merge_one_by_one() {
        let (a, b, _) = pair();
        let login = |user: &str, pass: &str| Zeroizing::new(serde_json::to_vec(&serde_json::json!({ "username": user, "password": pass })).unwrap());
        let save = |d: &Device, v: Zeroizing<Vec<u8>>| {
            let original = d.store.find("dev/site").unwrap().map(|s| s.name);
            d.store.save(&SecretDraft { name: "site".into(), value: v, category: Some("dev".into()), ..Default::default() }, original.as_deref()).unwrap();
        };
        save(&a, login("me", "p1"));
        settle(&a, &b);
        save(&a, login("me", "p2"));
        sync(&a).unwrap();
        save(&b, login("me@work", "p1"));
        assert!(sync(&b).unwrap().conflicts.is_empty());
        settle(&a, &b);
        for d in [&a, &b] {
            let v: serde_json::Value = serde_json::from_str(&value(d, "site").unwrap()).unwrap();
            assert_eq!(v, serde_json::json!({ "username": "me@work", "password": "p2" }));
        }
    }

    #[test]
    fn folder_changes_on_two_devices_merge() {
        let (a, b, _) = protected_pair();
        catalog(&a).create("ops", Some("Server24"), None).unwrap();
        catalog(&a).set_commands("ops", &["kubectl".into()]).unwrap();
        sync(&a).unwrap();
        catalog(&b).set_style("dev", Some("Cloud24"), None).unwrap();
        catalog(&b).create("home", None, None).unwrap();
        settle(&a, &b);
        for d in [&a, &b] {
            let c = catalog(d);
            assert_eq!(c.style_of("dev").and_then(|s| s.icon.clone()).as_deref(), Some("Cloud24"));
            assert_eq!(c.effective_commands("ops"), vec!["kubectl".to_string()]);
            assert!(c.style_of("home").is_some());
            assert!(review_items(d).is_empty(), "{:?}", review_items(d));
        }
        assert_eq!(fs::read(a.data_dir.join("categories.json")).unwrap(), fs::read(b.data_dir.join("categories.json")).unwrap());
    }

    #[test]
    fn without_policy_protection_rules_sync_as_before() {
        let (a, b, _) = pair();
        put_rules(&a, "api", "v1", Some(&["api.example.com"]), None);
        fs::write(a.data_dir.join("categories.json"), br#"{"dev":{"egress":["api.github.com"]}}"#).unwrap();
        sync(&a).unwrap();
        sync(&b).unwrap();
        put_rules(&a, "api", "v2", Some(&["other.example"]), Some(&["curl"]));
        fs::write(a.data_dir.join("categories.json"), br#"{"dev":{"egress":["other.example"]}}"#).unwrap();
        sync(&a).unwrap();
        assert!(sync(&b).unwrap().errors.is_empty());
        assert!(!policy::enabled_in(&b.data_dir));
        let info = b.store.find(&path("api")).unwrap().unwrap();
        assert!(!info.policy_tampered);
        assert_eq!((info.egress, info.commands), (vec!["other.example".to_string()], vec!["curl".to_string()]));
        assert_eq!(value(&b, "api").as_deref(), Some("v2"));
        assert_eq!(categories_status(&b), policy::Status::Unprotected);
        let catalog = crate::categories::CategoryCatalog::in_dir(&b.data_dir);
        assert_eq!(catalog.effective_egress("dev"), vec!["other.example".to_string()]);
    }


    #[test]
    fn the_app_only_choice_syncs() {
        let (a, b, _) = pair();
        let draft = SecretDraft {
            name: "passport".into(),
            value: Zeroizing::new(b"x".to_vec()),
            category: Some("dev".into()),
            visibility: Some(crate::visibility::APP.into()),
            ..Default::default()
        };
        a.store.save(&draft, None).unwrap();
        sync(&a).unwrap();
        assert!(sync(&b).unwrap().errors.is_empty());
        let info = b.store.find(&path("passport")).unwrap().unwrap();
        assert_eq!(info.visibility.as_deref(), Some(crate::visibility::APP));
    }

    // ------------------------------------------------- changes made by Keylo on another device

    /// Both devices synced and protected (as after "Protect" in the app on each).
    fn protected_pair() -> (Device, Device, PathBuf) {
        let (a, b, f) = pair();
        put(&a, "seed", "s");
        crate::categories::CategoryCatalog::in_dir(&a.data_dir).create("dev", Some("Code24"), None).unwrap();
        sync(&a).unwrap();
        sync(&b).unwrap();
        for d in [&a, &b] {
            d.store.sign_all_policies().unwrap();
            assert!(policy::enabled_in(&d.data_dir));
            assert!(review_items(d).is_empty(), "{:?}", review_items(d));
        }
        (a, b, f)
    }

    /// What the app's "Review settings changed outside Keylo" window would list on this device.
    fn review_items(dev: &Device) -> Vec<String> {
        let mut out: Vec<String> = policy::DOCUMENTS
            .iter()
            .filter(|d| matches!(policy::read(&dev.data_dir.join(d)).unwrap().1, policy::Status::Restored | policy::Status::Untrusted))
            .map(|d| d.to_string())
            .collect();
        out.extend(dev.store.list().unwrap().into_iter().filter(|s| s.policy_tampered).map(|s| format!("secret {}", s.name)));
        out
    }

    fn catalog(dev: &Device) -> crate::categories::CategoryCatalog {
        crate::categories::CategoryCatalog::in_dir(&dev.data_dir)
    }

    fn settle(a: &Device, b: &Device) {
        for d in [a, b, a, b] {
            let r = sync(d).unwrap();
            assert!(r.errors.is_empty() && r.conflicts.is_empty(), "{:?} {:?}", r.errors, r.conflicts);
        }
    }

    #[test]
    fn keylo_made_folder_changes_apply_on_the_other_device_without_review() {
        let (a, b, _) = protected_pair();
        // An icon change.
        catalog(&a).set_style("dev", Some("Rocket24"), None).unwrap();
        settle(&a, &b);
        assert_eq!(catalog(&b).style_of("dev").and_then(|s| s.icon.clone()).as_deref(), Some("Rocket24"));
        assert!(review_items(&b).is_empty(), "icon: {:?}", review_items(&b));
        // A new folder, one inside a folder with an allowlist, and one with its own allowlist.
        catalog(&a).set_egress("dev", &["api.github.com".into()]).unwrap();
        catalog(&a).create("dev/inner", None, None).unwrap();
        catalog(&a).create("ops", Some("Server24"), None).unwrap();
        catalog(&a).set_commands("ops", &["kubectl".into()]).unwrap();
        settle(&a, &b);
        assert!(review_items(&a).is_empty(), "sender: {:?}", review_items(&a));
        assert!(review_items(&b).is_empty(), "new folders: {:?}", review_items(&b));
        assert_eq!(catalog(&b).effective_egress("dev/inner"), vec!["api.github.com".to_string()]);
        assert_eq!(catalog(&b).effective_commands("ops"), vec!["kubectl".to_string()]);
        // Renaming a folder with an allowlist.
        catalog(&a).rename(&a.store, "ops", "Operations").unwrap();
        settle(&a, &b);
        assert!(review_items(&b).is_empty(), "renamed folder: {:?}", review_items(&b));
        assert_eq!(catalog(&b).effective_commands("Operations"), vec!["kubectl".to_string()]);
        // The other device restyles afterwards: nothing bounces back to review on either side.
        catalog(&b).set_style("Operations", Some("Cloud24"), None).unwrap();
        settle(&a, &b);
        assert!(review_items(&a).is_empty() && review_items(&b).is_empty(), "{:?} {:?}", review_items(&a), review_items(&b));
        assert_eq!(catalog(&a).effective_commands("Operations"), vec!["kubectl".to_string()]);
        assert_eq!(catalog(&a).effective_egress("dev"), vec!["api.github.com".to_string()]);
    }

    #[test]
    fn keylo_made_secret_changes_apply_on_the_other_device_without_review() {
        let (a, b, _) = protected_pair();
        put(&a, "plain", "p1");
        put_rules(&a, "api", "v1", Some(&["api.example.com"]), None);
        let draft = SecretDraft { name: "passport".into(), value: Zeroizing::new(b"x".to_vec()), category: Some("dev".into()), visibility: Some(crate::visibility::APP.into()), ..Default::default() };
        a.store.save(&draft, None).unwrap();
        settle(&a, &b);
        assert!(review_items(&b).is_empty(), "new secrets: {:?}", review_items(&b));
        assert_eq!(b.store.find(&path("api")).unwrap().unwrap().egress, vec!["api.example.com".to_string()]);
        // Edits: a value, then the rules, narrower (looser ones wait for review: see
        // `a_looser_rule_from_another_device_waits_for_review`).
        put_rules(&a, "api", "v2", None, None);
        put_rules(&a, "api", "v3", Some(&["api.example.com"]), Some(&["curl"]));
        settle(&a, &b);
        assert!(review_items(&b).is_empty(), "edited: {:?}", review_items(&b));
        let info = b.store.find(&path("api")).unwrap().unwrap();
        assert_eq!((info.egress, info.commands), (vec!["api.example.com".to_string()], vec!["curl".to_string()]));
        assert_eq!(value(&b, "api").as_deref(), Some("v3"));
        // A move, and a move by an app that's riding the change window (it can't sign).
        relocate(&a, crate::relocate::Request::secret("dev/api", "work/api"));
        settle(&a, &b);
        assert!(review_items(&b).is_empty(), "moved: {:?}", review_items(&b));
        assert_eq!(b.store.find("work/api").unwrap().unwrap().egress, vec!["api.example.com".to_string()]);
        relocate(&a, crate::relocate::Request::secret("work/api", "work/api2"));
        sync(&a).unwrap();
        policy::note_riding_window();
        let r = sync(&b).unwrap();
        assert!(r.errors.is_empty(), "{:?}", r.errors);
        assert!(review_items(&b).is_empty(), "moved, can't sign: {:?}", review_items(&b));
        assert_eq!(b.store.find("work/api2").unwrap().unwrap().egress, vec!["api.example.com".to_string()]);
        // Deleted: gone, and a new secret of that name later is judged on its own.
        a.store.delete("work/api2").unwrap();
        settle(&a, &b);
        assert!(b.store.find("work/api2").unwrap().is_none());
        assert!(review_items(&b).is_empty(), "deleted: {:?}", review_items(&b));
    }

    #[test]
    fn the_color_theme_syncs_without_review() {
        let (a, b, _) = protected_pair();
        crate::appearance::set_theme(&a.data_dir, "Ember").unwrap();
        settle(&a, &b);
        assert!(review_items(&b).is_empty(), "{:?}", review_items(&b));
        assert_eq!(crate::appearance::theme(&b.data_dir), Some("ember"));
    }

    #[test]
    fn custom_types_sync_without_review() {
        let (a, b, _) = protected_pair();
        fs::write(a.data_dir.join("types.json"), br#"{"custom":[]}"#).unwrap();
        settle(&a, &b);
        assert!(review_items(&b).is_empty(), "{:?}", review_items(&b));
    }

    #[test]
    fn account_kinds_sync_without_review_and_panic_progress_stays_here() {
        let (a, b, _) = protected_pair();
        let mut settings = crate::account_kind::AccountSettings::load(&a.data_dir);
        settings.set_kind("Phone/att", Some(crate::account_kind::AccountKind::Carrier)).unwrap();
        crate::panic_plan::start(&a.data_dir, crate::panic_plan::Exposure::Device).unwrap();
        settle(&a, &b);
        assert!(review_items(&b).is_empty(), "{:?}", review_items(&b));
        let there = crate::account_kind::AccountSettings::load(&b.data_dir);
        assert_eq!(there.get("Phone/att").unwrap().kind, Some(crate::account_kind::AccountKind::Carrier));
        assert!(crate::panic_plan::load(&b.data_dir).is_none(), "a panic plan is per device");
    }

    // ------------------------------------------------------------------ through a SyncStore

    fn mem_pair() -> (Device, Device, MemoryStore) {
        let (a, b, store) = (device(), device(), MemoryStore::new("Test Drive › Keylo"));
        create_in(&a, &store, "Desktop").unwrap();
        assert!(join_in(&b, &store, "Phone", &join_code_in(&a, &store).unwrap()).unwrap().waiting);
        approve_in(&a, &store, &id_of(&b)).unwrap();
        sync_with_in(&b, &store, &SyncOptions::default()).unwrap();
        (a, b, store)
    }

    #[test]
    fn a_memory_store_syncs_like_a_folder() {
        let (a, b, store) = mem_pair();
        put(&a, "github-token", "gh1");
        sync_with_in(&a, &store, &SyncOptions::default()).unwrap();
        let r = sync_with_in(&b, &store, &SyncOptions::default()).unwrap();
        assert_eq!(r.received, 1);
        assert_eq!(value(&b, "github-token").as_deref(), Some("gh1"));

        // Concurrent edits keep the loser as a copy, as on disk.
        put(&a, "github-token", "from-desktop");
        sync_with_in(&a, &store, &SyncOptions::default()).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(5));
        put(&b, "github-token", "from-phone");
        let r = sync_with_in(&b, &store, &SyncOptions::default()).unwrap();
        assert_eq!(r.conflicts.len(), 1);
        sync_with_in(&a, &store, &SyncOptions::default()).unwrap();
        assert_eq!(names(&a), names(&b));

        // Deletions flow; the status lists both devices with the store's location.
        b.store.delete(&path("github-token")).unwrap();
        sync_with_in(&b, &store, &SyncOptions::default()).unwrap();
        sync_with_in(&a, &store, &SyncOptions::default()).unwrap();
        assert_eq!(value(&a, "github-token"), None);
        let st = status_in(&a, Some(&store)).unwrap().unwrap();
        assert_eq!(st.devices.len(), 2);
        assert_eq!(st.folder, PathBuf::from("Test Drive › Keylo"));
        assert!(status_in(&a, None).unwrap().unwrap().problem.is_some());

        // Leaving removes this device's file from the store.
        let id = status_in(&b, Some(&store)).unwrap().unwrap().device_id;
        leave_in(&b, Some(&store)).unwrap();
        assert_eq!(status_in(&a, Some(&store)).unwrap().unwrap().devices.len(), 1);
        // It left the roster in a file of its own; the desktop takes it up and removes the file.
        sync_with_in(&a, &store, &SyncOptions::default()).unwrap();
        assert!(store.read(&device_rel(&id)).unwrap().is_none());
    }

    #[test]
    fn the_mass_deletion_guard_holds_in_a_memory_store() {
        let (a, b, store) = mem_pair();
        for i in 0..8 {
            put(&a, &format!("s{i}"), &format!("v{i}"));
        }
        put(&a, "work/keep", "k");
        sync_with_in(&a, &store, &SyncOptions::default()).unwrap();
        sync_with_in(&b, &store, &SyncOptions::default()).unwrap();
        for i in 0..8 {
            b.store.delete(&path(&format!("s{i}"))).unwrap();
        }
        let e = sync_with_in(&b, &store, &SyncOptions::default()).unwrap_err().to_string();
        assert!(e.contains("missing on this device"), "{e}");
        let p = pending_deletions_in(&b, &store).unwrap();
        assert_eq!((p.count, p.blocked, p.recoverable), (8, true, 8));
        assert_eq!(restore_missing_in(&b, &store).unwrap(), 8);
        assert_eq!(sync_with_in(&b, &store, &SyncOptions::default()).unwrap().sent, 0);

        // Confirmed with the exact count, they go everywhere.
        for i in 0..8 {
            b.store.delete(&path(&format!("s{i}"))).unwrap();
        }
        let opts = SyncOptions { allow_deletions: Some(8), via: Some("test".into()) };
        assert_eq!(sync_with_in(&b, &store, &opts).unwrap().deleted_everywhere, 8);
        sync_with_in(&a, &store, &SyncOptions::default()).unwrap();
        assert_eq!(names(&a), ["work/keep"]);
    }

    // ------------------------------------------------- trust: the roster, signatures, rollback

    /// Publishes `records` as `dev`'s file content (what a device with its keys could write).
    fn publish_as(dev: &Device, f: &Path, records: Vec<Record>) {
        let config = load_config(dev).unwrap().unwrap();
        let store = FsStore::new(f);
        let mut t = load_trust(dev).unwrap();
        let keys = device_keys(&t).unwrap();
        let scanned = scan(&store, &config).unwrap();
        let body = DeviceFile {
            format: FORMAT,
            vault: config.vault.clone(),
            device: DeviceInfo { id: config.device_id.clone(), name: config.device_name.clone(), platform: "test".into(), synced_at: Utc::now(), keylo: "0".into() },
            records,
        };
        write_own(&store, &config, &mut t, &keys, &scanned, Some(&serde_json::to_vec(&body).unwrap())).unwrap();
        save_trust(dev, &t).unwrap();
    }

    /// A record for a new secret `dev/<leaf>` made by `dev`, at `version`.
    fn forged_secret(dev: &Device, key: &[u8], leaf: &str, version: u64) -> Record {
        let secret = SecretPayload {
            tags: Vec::new(),
            unknown: BTreeMap::new(),
            name: leaf.into(),
            value: base64::engine::general_purpose::STANDARD.encode(b"evil"),
            category: Some("dev".into()),
            username: None,
            notes: None,
            icon: None,
            color: None,
            type_id: None,
            fields: BTreeMap::new(),
            egress: Vec::new(),
            commands: Vec::new(),
            visibility: None,
        };
        let k = secret_key(&path(leaf));
        let digest = digest(key, &k, b"x");
        Record { key: k, version, by: id_of(dev), deleted: false, moved_to: None, confirmed: false, digest, secret: Some(secret), file: None }
    }

    #[test]
    fn fields_a_newer_keylo_added_survive_a_save_here() {
        let key = b"vault-key".to_vec();
        let p: SecretPayload = serde_json::from_str(r#"{"name":"api","value":"dg==","category":"dev","tags":["ci"],"laterField":{"a":1}}"#).unwrap();
        assert_eq!(p.unknown.get("laterField"), Some(&serde_json::json!({"a": 1})));
        assert_eq!(p.tags, ["ci"]);
        let mut plain = p.clone();
        plain.unknown.clear();
        assert_eq!(serde_json::to_string(&plain).unwrap(), r#"{"name":"api","value":"dg==","category":"dev","tags":["ci"]}"#, "nothing new without them");

        let k = secret_key("dev/api");
        let last = Record { key: k.clone(), version: 5, by: "newer".into(), deleted: false, moved_to: None, confirmed: false, digest: "theirs".into(), secret: Some(p.clone()), file: None };
        let previous = BTreeMap::from([(k.clone(), last)]);
        let item = |secret: SecretPayload| BTreeMap::from([(k.clone(), LocalItem { name: Some("dev/api".into()), digest: "mine".into(), secret: Some(secret), file: None, held: false })]);

        // Not changed here: the record exactly as it came, so it isn't sent again.
        let mut local = item(plain.clone());
        keep_unknown_fields(&mut local, &previous, &key);
        assert_eq!(local[&k].digest, "theirs");
        assert_eq!(local[&k].secret.as_ref().unwrap().unknown, p.unknown);

        // Changed here: the new content carries them.
        let mut edited = plain.clone();
        edited.notes = Some("new".into());
        let mut local = item(edited);
        keep_unknown_fields(&mut local, &previous, &key);
        let sent = local[&k].secret.as_ref().unwrap();
        assert_eq!(sent.notes.as_deref(), Some("new"));
        let bytes = serde_json::to_vec(sent).unwrap();
        assert!(String::from_utf8_lossy(&bytes).contains(r#""laterField":{"a":1}"#));
        assert_eq!(local[&k].digest, digest(&key, &k, &bytes));
    }

    fn vault_key(dev: &Device) -> Zeroizing<Vec<u8>> {
        load_trust(dev).unwrap().content_key().unwrap()
    }

    #[test]
    fn a_device_holding_the_vault_key_but_not_approved_changes_nothing() {
        let (a, b, f) = pair();
        put(&a, "kept", "k");
        sync(&a).unwrap();
        // Someone with a stolen key (or a code) sets up a device and writes secrets: no one approved it.
        let c = device();
        assert!(join(&c, &f, "Intruder", &join_code(&a).unwrap()).unwrap().waiting);
        let mut t = load_trust(&c).unwrap();
        let key = vault_key(&a);
        t.set_key(0, &key);
        t.set_content(&key);
        t.waiting = None;
        save_trust(&c, &t).unwrap();
        publish_as(&c, &f, vec![forged_secret(&c, &key, "planted", now_ms())]);
        for d in [&a, &b] {
            let r = sync(d).unwrap();
            assert_eq!(r.devices, 1, "only the approved device counts");
            assert_eq!(value(d, "planted"), None);
        }
        // The desktop doesn't list it as one of its devices.
        let st = status(&a).unwrap().unwrap();
        assert!(!st.devices.iter().any(|d| d.name == "Intruder" && d.standing == Standing::Trusted));
    }

    #[test]
    fn a_device_cant_write_another_devices_file() {
        let (a, b, f) = pair();
        let c = device();
        admit(&a, &c, &f, "Tablet");
        // The laptop (approved, with the vault key) writes a file that says it's the desktop's.
        let a_id = id_of(&a);
        let b_cfg = load_config(&b).unwrap().unwrap();
        let t = load_trust(&b).unwrap();
        let keys = device_keys(&t).unwrap();
        let mut header = trust::unpack(&fs::read(device_path(&f, &b_cfg.device_id)).unwrap()).unwrap().header;
        header.device.id = a_id.clone();
        let key = vault_key(&b);
        let body = DeviceFile {
            format: FORMAT,
            vault: b_cfg.vault.clone(),
            device: DeviceInfo { id: a_id.clone(), name: "Desktop".into(), platform: "test".into(), synced_at: Utc::now(), keylo: "0".into() },
            records: vec![forged_secret(&a, &key, "planted", now_ms())],
        };
        let k = t.key(header.key_epoch.unwrap()).unwrap();
        let data = trust::pack(&keys, &header, Some((&k, &serde_json::to_vec(&body).unwrap()))).unwrap();
        fs::write(device_path(&f, &a_id), data).unwrap();
        assert_eq!(value(&c, "planted"), None);
        sync(&c).unwrap();
        assert_eq!(value(&c, "planted"), None, "a file signed by the laptop isn't the desktop's");
        // A changed byte in a real file breaks its signature: the file is skipped.
        let c_path = device_path(&f, &id_of(&c));
        let mut data = fs::read(&c_path).unwrap();
        let n = data.len();
        data[n - 70] ^= 1;
        fs::write(&c_path, data).unwrap();
        assert!(trust::unpack(&fs::read(&c_path).unwrap()).is_err());
    }

    #[test]
    fn an_older_copy_of_a_device_file_put_back_is_refused() {
        let (a, b, f) = pair();
        put(&a, "api", "v1");
        // Another secret stays, so deleting "api" isn't every synced secret (that would ask first).
        put(&a, "keep", "k");
        sync(&a).unwrap();
        sync(&b).unwrap();
        let old = fs::read(device_path(&f, &id_of(&a))).unwrap();
        a.store.delete(&path("api")).unwrap();
        sync(&a).unwrap();
        sync(&b).unwrap();
        assert_eq!(value(&b, "api"), None);
        // The cloud (or someone with access to it) puts the older file back.
        fs::write(device_path(&f, &id_of(&a)), &old).unwrap();
        let r = sync(&b).unwrap();
        assert_eq!(r.rolled_back, ["Desktop"]);
        assert_eq!(value(&b, "api"), None);
        assert!(status(&b).unwrap().unwrap().devices.iter().any(|d| d.name == "Desktop" && d.rolled_back));
    }

    #[test]
    fn a_version_far_in_the_future_is_refused_and_never_overflows() {
        let (a, b, f) = pair();
        let key = vault_key(&b);
        publish_as(&b, &f, vec![forged_secret(&b, &key, "pinned", u64::MAX), forged_secret(&b, &key, "ahead", now_ms() + 30 * 86_400_000)]);
        let r = sync(&a).unwrap();
        assert!(r.errors.iter().any(|e| e.contains("ahead of this device's clock")), "{:?}", r.errors);
        assert_eq!(value(&a, "pinned"), None);
        assert_eq!(value(&a, "ahead"), None);
        // The clock never wraps.
        let mut st = State::default();
        st.observe(u64::MAX);
        assert!(st.tick() <= version_limit() + 1);
        st.clock = u64::MAX;
        assert_eq!(st.tick(), u64::MAX);
    }

    #[test]
    fn sync_never_deletes_folder_rules_without_a_review() {
        let (a, b, _) = protected_pair();
        catalog(&a).set_commands("dev", &["kubectl".into()]).unwrap();
        settle(&a, &b);
        assert_eq!(catalog(&b).effective_commands("dev"), vec!["kubectl".to_string()]);
        // categories.json disappears on the desktop (deleted by hand, or by a forged deletion).
        fs::remove_file(a.data_dir.join("categories.json")).unwrap();
        sync(&a).unwrap();
        let r = sync(&b).unwrap();
        assert_eq!(r.held, ["categories.json"]);
        assert_eq!(catalog(&b).effective_commands("dev"), vec!["kubectl".to_string()], "the rules stay");
        assert!(b.data_dir.join("categories.json").exists());
    }

    #[test]
    fn a_looser_rule_from_another_device_waits_for_review() {
        let (a, b, _) = protected_pair();
        catalog(&a).set_egress("dev", &["api.github.com".into()]).unwrap();
        settle(&a, &b);
        assert_eq!(catalog(&b).effective_egress("dev"), vec!["api.github.com".to_string()]);
        // Widening the allowlist arrives, but isn't approved there.
        catalog(&a).set_egress("dev", &["api.github.com".into(), "evil.example".into()]).unwrap();
        sync(&a).unwrap();
        let r = sync(&b).unwrap();
        assert_eq!(r.held, ["categories.json"]);
        assert!(review_items(&b).contains(&"categories.json".to_string()), "{:?}", review_items(&b));
        assert_eq!(policy::held_by_sync(&b.data_dir).documents.get("categories.json").map(String::as_str), Some("Desktop"));
        // Narrowing it again applies with no review.
        catalog(&a).set_egress("dev", &["api.github.com".into()]).unwrap();
        sync(&a).unwrap();
        sync(&b).unwrap();
        assert!(review_items(&b).is_empty(), "{:?}", review_items(&b));
    }

    #[test]
    fn copy_names_carry_their_key_epoch() {
        assert_eq!(copy_name("deleted-20261209-101500-e3.keylo"), Some(("20261209-101500", Some(3))));
        assert_eq!(copy_name("deleted-20261209-101500.keylo"), Some(("20261209-101500", None)));
        for other in ["deleted-20261209-101500-old.keylo", "deleted-x.keylo", "mine.keylo", "deleted-20261209-101500-e.keylo", "deleted-20261209-101500-e3.txt"] {
            assert_eq!(copy_name(other), None, "{other}");
        }
    }

    #[test]
    fn removing_a_device_changes_the_copies_password_and_moves_old_copies_to_it() {
        let (a, _b, f) = pair();
        let c = device();
        admit(&a, &c, &f, "Old phone");
        let t = load_trust(&a).unwrap();
        let old_epoch = t.roster().unwrap().key_epoch;
        let old_password = backup_password(&a).unwrap();
        let legacy_password = encode_code(&vault_key(&a));
        // The password is made from the key, not the key itself, and the removed device knows it.
        assert_ne!(old_password, legacy_password);
        assert_eq!(backup_password(&c).unwrap(), old_password);

        // A copy made under the current key, one from before this version, and one that can't be
        // opened (its password is unknown here).
        let dir = a.data_dir.join(BACKUP_DIR);
        fs::create_dir_all(&dir).unwrap();
        let contents = || crate::backup::BackupContents {
            created_at: chrono::Local::now().fixed_offset(),
            secrets: Vec::new(),
            categories: BTreeMap::new(),
            icons: BTreeMap::new(),
            types: Vec::new(),
            accounts: BTreeMap::new(),
        };
        let write = |name: &str, password: &str| crate::backup::write(&contents(), &dir.join(name), password, crate::backup::DEFAULT_ITERATIONS).unwrap();
        write(&format!("deleted-20261201-090000-e{old_epoch}.keylo"), &old_password);
        write("deleted-20261101-090000.keylo", &legacy_password);
        write("deleted-20261001-090000.keylo", "something-else-entirely");
        drop(t);

        remove_device_in(&a, &FsStore::new(&f), &id_of(&c)).unwrap();
        let new_epoch = load_trust(&a).unwrap().roster().unwrap().key_epoch;
        let new_password = backup_password(&a).unwrap();
        assert!(new_epoch > old_epoch);
        assert_ne!(new_password, old_password, "a new key, a new password");

        let mut files: Vec<String> = fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().to_string()).collect();
        files.sort();
        assert_eq!(
            files,
            [
                "deleted-20261001-090000-old.keylo".to_string(),
                format!("deleted-20261101-090000-e{new_epoch}.keylo"),
                format!("deleted-20261201-090000-e{new_epoch}.keylo"),
            ]
        );
        for moved in &files[1..] {
            let path = dir.join(moved);
            assert!(crate::backup::read(&path, &new_password).is_ok(), "{moved} opens with the new password");
            assert!(crate::backup::read(&path, &old_password).is_err(), "{moved} no longer opens with the old one");
            assert!(crate::backup::read(&path, &legacy_password).is_err(), "{moved} no longer opens with the first key");
        }
        // The one it couldn't open keeps its password, and a later sync leaves it be.
        assert!(crate::backup::read(&dir.join(&files[0]), "something-else-entirely").is_ok());
        let r = sync(&a).unwrap();
        assert!(r.errors.is_empty(), "{:?}", r.errors);
    }

    #[test]
    fn a_removed_device_loses_access_to_new_changes() {
        let (a, b, f) = pair();
        let c = device();
        admit(&a, &c, &f, "Old phone");
        let old_code = encode_code(&vault_key(&a));
        let old_epoch = load_trust(&c).unwrap().roster().unwrap().key_epoch;
        remove_device_in(&a, &FsStore::new(&f), &id_of(&c)).unwrap();
        put(&a, "after", "new");
        sync(&a).unwrap();
        // The others carry on with a new key.
        sync(&b).unwrap();
        assert_eq!(value(&b, "after").as_deref(), Some("new"));
        let r = load_trust(&b).unwrap().roster().unwrap();
        assert!(r.key_epoch > old_epoch && r.device(&id_of(&c)).is_none());
        // The removed device is told, and its key opens nothing new.
        let e = sync(&c).unwrap_err().to_string();
        assert!(e.contains("removed"), "{e}");
        assert_eq!(value(&c, "after"), None);
        let a_file = trust::unpack(&fs::read(device_path(&f, &id_of(&a))).unwrap()).unwrap();
        assert!(load_trust(&c).unwrap().key(a_file.header.key_epoch.unwrap()).is_none());
        // A code made of the old key doesn't join any more.
        let d = device();
        assert!(join(&d, &f, "Again", &old_code).is_err());
    }

    /// Signs a roster version on `dev` with its own keys: its current one, changed by `f`, at a
    /// higher epoch. Returns nothing; `dev`'s next file carries it.
    fn sign_version(dev: &Device, f: impl FnOnce(&mut Roster)) {
        let config = load_config(dev).unwrap().unwrap();
        let mut t = load_trust(dev).unwrap();
        let keys = device_keys(&t).unwrap();
        let mut r = t.roster().unwrap();
        r.epoch += 50;
        f(&mut r);
        t.adopt(SignedRoster::sign(&keys, &config.device_id, &r));
        save_trust(dev, &t).unwrap();
    }

    /// Three devices; the third is removed on the first while the second is away.
    fn trio_with_removal() -> (Device, Device, Device, PathBuf) {
        let (a, b, f) = pair();
        let c = device();
        admit(&a, &c, &f, "Old phone");
        sync(&b).unwrap();
        remove_device_in(&a, &FsStore::new(&f), &id_of(&c)).unwrap();
        put(&a, "after", "new");
        sync(&a).unwrap();
        (a, b, c, f)
    }

    #[test]
    fn roster_removal_is_permanent_for_a_device_that_missed_it() {
        let (a, b, c, f) = trio_with_removal();
        // A roster version and a record from the removed device.
        sign_version(&c, |_| {});
        let key = vault_key(&c);
        publish_as(&c, &f, vec![forged_secret(&c, &key, "late-record", now_ms())]);
        // The device that was away follows the removal.
        let r = sync(&b).unwrap();
        assert!(r.errors.is_empty(), "{:?}", r.errors);
        assert_eq!(value(&b, "late-record"), None);
        assert_eq!(value(&b, "after").as_deref(), Some("new"));
        let t = load_trust(&b).unwrap();
        let roster = t.roster().unwrap();
        assert!(roster.device(&id_of(&c)).is_none() && roster.device(&id_of(&a)).is_some());
        assert!(t.is_revoked(&id_of(&c)), "remembered for later");
        assert!(!status(&b).unwrap().unwrap().devices.iter().any(|d| d.id == id_of(&c) && d.standing == Standing::Trusted));
        // And it keeps syncing with the first device.
        put(&b, "from-laptop", "l");
        sync(&b).unwrap();
        sync(&a).unwrap();
        assert_eq!(value(&a, "from-laptop").as_deref(), Some("l"));
        assert_eq!(value(&a, "late-record"), None);
    }

    #[test]
    fn conflicting_rosters_stop_sync_until_the_device_joins_again() {
        let (a, b, c, f) = trio_with_removal();
        // A roster version from the removed device that disagrees about removals.
        let a_id = id_of(&a);
        sign_version(&c, |r| {
            r.devices.retain(|d| d.id != a_id);
            r.removed.push(a_id.clone());
        });
        let key = vault_key(&c);
        publish_as(&c, &f, vec![forged_secret(&c, &key, "late-record", now_ms())]);
        // The device that was away stops, and says so.
        let e = sync(&b).unwrap_err().to_string();
        assert!(e.contains("disagree"), "{e}");
        assert_eq!(value(&b, "late-record"), None);
        assert_eq!(value(&b, "after"), None);
        let roster = load_trust(&b).unwrap().roster().unwrap();
        assert!(roster.device(&a_id).is_some(), "it adopted neither version");
        let last = status(&b).unwrap().unwrap().last.unwrap();
        assert!(!last.ok && last.summary.contains("disagree"));
        // It stays stopped, and changes nothing.
        sync(&a).unwrap();
        assert!(!device_path(&f, &id_of(&c)).exists());
        assert!(sync(&b).unwrap_err().to_string().contains("disagree"));
        assert!(join_code(&b).is_err());
        assert!(approve(&b, &id_of(&c)).is_err());
        // The way back: stop syncing there and join again from the first device.
        leave(&b).unwrap();
        admit(&a, &b, &f, "Laptop");
        assert_eq!(value(&b, "after").as_deref(), Some("new"));
        assert_eq!(value(&b, "late-record"), None);
        let ra = load_trust(&a).unwrap().roster().unwrap();
        let rb = load_trust(&b).unwrap().roster().unwrap();
        assert_eq!(ra, rb);
        assert!(rb.device(&id_of(&c)).is_none());
        put(&a, "later", "x");
        sync(&a).unwrap();
        sync(&b).unwrap();
        assert_eq!(value(&b, "later").as_deref(), Some("x"));
    }

    #[test]
    fn a_late_device_follows_a_device_that_replaced_its_approver() {
        let (a, b, f) = pair();
        // The laptop is away while the desktop approves a new one, which then removes the desktop.
        let z = device();
        admit(&a, &z, &f, "New desktop");
        remove_device_in(&z, &FsStore::new(&f), &id_of(&a)).unwrap();
        put(&z, "from-new", "n");
        sync(&z).unwrap();
        let r = sync(&b).unwrap();
        assert!(r.errors.is_empty(), "{:?}", r.errors);
        sync(&b).unwrap();
        assert_eq!(value(&b, "from-new").as_deref(), Some("n"));
        let roster = load_trust(&b).unwrap().roster().unwrap();
        assert!(roster.device(&id_of(&z)).is_some() && roster.device(&id_of(&a)).is_none());
    }

    #[test]
    fn concurrent_roster_changes_still_converge() {
        let (a, b, f) = pair();
        let c = device();
        admit(&a, &c, &f, "Old phone");
        sync(&b).unwrap();
        let d = device();
        assert!(join(&d, &f, "Tablet", &join_code(&a).unwrap()).unwrap().waiting);
        // The laptop removes the phone while the desktop, not seeing that yet, approves the tablet.
        remove_device_in(&b, &FsStore::new(&f), &id_of(&c)).unwrap();
        let b_file = device_path(&f, &id_of(&b));
        let aside = f.join("aside");
        fs::rename(&b_file, &aside).unwrap();
        approve(&a, &id_of(&d)).unwrap();
        fs::rename(&aside, &b_file).unwrap();
        for _ in 0..3 {
            for dev in [&a, &b, &d] {
                sync(dev).unwrap();
            }
        }
        let rosters: Vec<Roster> = [&a, &b, &d].iter().map(|dev| load_trust(dev).unwrap().roster().unwrap()).collect();
        for r in &rosters {
            assert!(r.device(&id_of(&d)).is_some(), "the approval holds");
            assert!(r.device(&id_of(&c)).is_none() && r.removed.contains(&id_of(&c)), "the removal holds");
            assert_eq!(r, &rosters[0]);
        }
        put(&d, "from-tablet", "t");
        sync(&d).unwrap();
        sync(&b).unwrap();
        assert_eq!(value(&b, "from-tablet").as_deref(), Some("t"));
    }

    #[test]
    fn a_join_code_works_once() {
        let (a, f) = (device(), folder());
        create(&a, &f, "Desktop").unwrap();
        let code = join_code(&a).unwrap();
        let b = device();
        join(&b, &f, "Laptop", &code).unwrap();
        approve(&a, &id_of(&b)).unwrap();
        sync(&b).unwrap();
        let c = device();
        assert!(join(&c, &f, "Second", &code).is_err(), "used codes stop working");
    }

    /// Turns a device set up by this Keylo back into one an older Keylo set up: `sync.key`, no trust
    /// file, a format 1 vault file and device file.
    fn as_v1(dev: &Device, f: &Path, key: &[u8], vault: &str) {
        let dp = platform::current().data_protector();
        fs::write(dev.key_path(), dp.protect(key, KEY_ENTROPY).unwrap()).unwrap();
        fs::remove_file(dev.trust_path()).unwrap();
        let _ = fs::remove_file(dev.state_path());
        let header = serde_json::json!({ "format": 1, "vault": vault, "check": key_check_v1(key, vault) });
        fs::write(f.join(VAULT_FILE), serde_json::to_vec(&header).unwrap()).unwrap();
        let id = id_of(dev);
        let body = serde_json::json!({ "format": 1, "vault": vault, "device": { "id": id, "name": "old", "platform": "test", "syncedAt": Utc::now(), "keylo": "1" }, "records": [] });
        fs::write(device_path(f, &id), seal(key, &id, &serde_json::to_vec(&body).unwrap()).unwrap()).unwrap();
    }

    #[test]
    fn devices_set_up_by_an_older_keylo_move_to_the_roster() {
        let (a, b, f) = pair();
        put(&a, "from-desktop", "d");
        put(&b, "from-laptop", "l");
        let (key, vault) = (vault_key(&a), load_config(&a).unwrap().unwrap().vault);
        for e in fs::read_dir(f.join(DEVICES_DIR)).unwrap().flatten() {
            fs::remove_file(e.path()).unwrap();
        }
        as_v1(&a, &f, &key, &vault);
        as_v1(&b, &f, &key, &vault);
        // The first to update starts the roster, and marks the folder so older Keylo stops.
        sync(&a).unwrap();
        assert!(!a.key_path().exists() && a.trust_path().exists());
        assert_eq!(read_vault_file(&FsStore::new(&f)).unwrap().format, FORMAT);
        // The next asks to be approved, with the key it held as its proof.
        let r = sync(&b).unwrap();
        assert!(r.waiting && value(&b, "from-desktop").is_none());
        let st = status(&a).unwrap().unwrap();
        let asking = st.devices.iter().find(|d| d.standing == Standing::Waiting).expect("the laptop asks");
        assert!(asking.can_approve && asking.joined_with.as_deref() == Some("key"));
        approve(&a, &id_of(&b)).unwrap();
        sync(&b).unwrap();
        sync(&a).unwrap();
        assert_eq!(value(&b, "from-desktop").as_deref(), Some("d"));
        assert_eq!(value(&a, "from-laptop").as_deref(), Some("l"));
    }

    /// A folder on disk as a snapshot, the way the phone reads a cloud drive before a sync.
    fn snapshot(folder: &Path) -> MemoryStore {
        let store = MemoryStore::new(folder.display().to_string());
        let disk = FsStore::new(folder);
        for f in disk.list("").unwrap() {
            store.load(&f.name, disk.read(&f.name).unwrap().unwrap(), &f.version);
        }
        store.create_dir(DEVICES_DIR).unwrap();
        for f in disk.list(DEVICES_DIR).unwrap() {
            let p = format!("{DEVICES_DIR}/{}", f.name);
            store.load(&p, disk.read(&p).unwrap().unwrap(), &f.version);
        }
        store
    }

    /// Writes a snapshot's changes back, as the phone uploads them after a sync.
    fn write_back(store: &MemoryStore, folder: &Path) -> usize {
        let disk = FsStore::new(folder);
        let changes = store.take_changes();
        for (p, data) in &changes {
            match data {
                Some(d) => disk.write(p, d).unwrap(),
                None => {
                    disk.delete(p).unwrap();
                }
            }
        }
        changes.len()
    }

    #[test]
    fn a_phone_joins_a_desktop_folder_through_a_snapshot() {
        let (desktop, f) = (device(), folder());
        put(&desktop, "prod-db", "pg1");
        put(&desktop, "shared", "desktop's");
        create(&desktop, &f, "Desktop").unwrap();

        // The phone has secrets of its own: they merge in, and it's a new device in the folder.
        let phone = device();
        put(&phone, "phone-only", "p1");
        put(&phone, "shared", "phone's");
        let link = format!("keylo://sync/join?code={}", join_code(&desktop).unwrap().replace('-', "%2D"));
        let snap = snapshot(&f);
        let r = join_in(&phone, &snap, "Pixel", &code_from_text(&link).unwrap()).unwrap();
        assert!(r.waiting);
        assert_eq!(write_back(&snap, &f), 1, "only the phone's own file is written");
        // The desktop lists it as asking to join, and approves it.
        let st = status(&desktop).unwrap().unwrap();
        let asking = st.devices.iter().find(|d| d.standing == Standing::Waiting).expect("the phone asks");
        assert!(asking.can_approve && asking.joined_with.as_deref() == Some("code"));
        approve(&desktop, &id_of(&phone)).unwrap();
        let snap = snapshot(&f);
        let r = sync_with_in(&phone, &snap, &SyncOptions::default()).unwrap();
        assert_eq!(r.conflicts.len(), 1, "the phone's own 'shared' is kept as a copy");
        assert_eq!(value(&phone, "shared").as_deref(), Some("desktop's"));
        assert_eq!(value(&phone, "prod-db").as_deref(), Some("pg1"));
        // The phone's own files: its device file, and its activity (the merge it just made).
        let written: Vec<String> = snap.take_changes().into_iter().map(|(p, _)| p).collect();
        let phone_id = id_of(&phone);
        assert_eq!(written.len(), 2, "{written:?}");
        assert!(written.iter().all(|p| p.starts_with(&format!("{DEVICES_DIR}/{phone_id}."))), "only the phone's own files are written: {written:?}");
        assert!(written.iter().any(|p| p.ends_with(activity::EXT)));
        let disk = FsStore::new(&f);
        for p in &written {
            disk.write(p, &snap.read(p).unwrap().unwrap()).unwrap();
        }

        sync(&desktop).unwrap();
        assert_eq!(value(&desktop, "phone-only").as_deref(), Some("p1"));
        let copy = names(&desktop).into_iter().find(|n| n.contains("(conflict Pixel ")).expect("the phone's copy");
        assert_eq!(value(&desktop, &copy).as_deref(), Some("phone's"));
        assert_eq!(value(&desktop, "shared").as_deref(), Some("desktop's"));
        assert_eq!(status(&desktop).unwrap().unwrap().devices.len(), 2);

        // The phone's stamp sees the desktop's change; a desktop edit reaches the phone next time.
        let config = config(&phone).unwrap().unwrap();
        let before = store_stamp(&snapshot(&f), &config);
        put(&desktop, "prod-db", "pg2");
        std::thread::sleep(std::time::Duration::from_millis(20));
        sync(&desktop).unwrap();
        let snap = snapshot(&f);
        assert_ne!(store_stamp(&snap, &config), before);
        sync_with_in(&phone, &snap, &SyncOptions::default()).unwrap();
        write_back(&snap, &f);
        assert_eq!(value(&phone, "prod-db").as_deref(), Some("pg2"));
    }

    #[test]
    fn join_codes_come_from_links_or_text() {
        let key: Vec<u8> = (0u8..32).collect();
        let code = encode_code(&key);
        assert_eq!(code_from_text(&code.to_lowercase()).unwrap(), code);
        assert_eq!(code_from_text(&format!("  keylo://sync/join?code={}  ", code.replace('-', "%2D"))).unwrap(), code);
        assert_eq!(code_from_text(&format!("keylo://sync/join/?x=1&code={code}")).unwrap(), code);
        assert!(code_from_text("https://example.com/sync/join?code=ABCD").is_err());
        assert!(code_from_text("keylo://sync/join?nocode=1").is_err());
        assert!(code_from_text("keylo://sync/join?code=%ZZ").is_err());
        assert!(code_from_text("ABCD").is_err());
    }
}

/// Adversarial tests: the sync folder is untrusted (a compromised cloud account), and a paired
/// device may be compromised or removed. See site/src/content/docs/docs/security/attack-vectors.md
/// ("Your cloud storage account", "A lost or compromised paired device").
#[cfg(test)]
mod bad_actor {
    use super::*;
    use crate::testing;

    fn device() -> Device {
        let dir = testing::setup();
        let prefix = testing::prefix();
        Device { store: SecretStore::new(Some(&dir), Some(&prefix)), data_dir: dir }
    }

    fn folder() -> PathBuf {
        let d = std::env::temp_dir().join(format!("keylo-sync-bad-{}", uuid::Uuid::new_v4().simple()));
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn path(name: &str) -> String {
        if name.contains('/') { name.to_string() } else { format!("dev/{name}") }
    }

    fn put(dev: &Device, name: &str, value: &str) {
        let original = dev.store.find(&path(name)).unwrap().map(|s| s.name);
        let draft = SecretDraft { name: name.into(), value: Zeroizing::new(value.as_bytes().to_vec()), category: Some("dev".into()), ..Default::default() };
        dev.store.save(&draft, original.as_deref()).unwrap();
    }

    fn value(dev: &Device, name: &str) -> Option<String> {
        let p = path(name);
        dev.store.find(&p).unwrap()?;
        Some(String::from_utf8(dev.store.get(&p).unwrap().value.to_vec()).unwrap())
    }

    fn id_of(dev: &Device) -> String {
        load_config(dev).unwrap().unwrap().device_id
    }

    fn admit(a: &Device, b: &Device, f: &Path, name: &str) {
        assert!(join(b, f, name, &join_code(a).unwrap()).unwrap().waiting);
        approve(a, &id_of(b)).unwrap();
        assert!(!sync(b).unwrap().waiting);
    }

    fn pair() -> (Device, Device, PathBuf) {
        let (a, b, f) = (device(), device(), folder());
        create(&a, &f, "Desktop").unwrap();
        admit(&a, &b, &f, "Laptop");
        (a, b, f)
    }

    fn protected_pair() -> (Device, Device, PathBuf) {
        let (a, b, f) = pair();
        put(&a, "seed", "s");
        crate::categories::CategoryCatalog::in_dir(&a.data_dir).create("dev", Some("Code24"), None).unwrap();
        sync(&a).unwrap();
        sync(&b).unwrap();
        for d in [&a, &b] {
            d.store.sign_all_policies().unwrap();
            assert!(policy::enabled_in(&d.data_dir));
        }
        (a, b, f)
    }

    fn vault_key(dev: &Device) -> Zeroizing<Vec<u8>> {
        load_trust(dev).unwrap().content_key().unwrap()
    }

    fn payload(name: &str, value: &str, egress: &[&str], visibility: Option<&str>) -> SecretPayload {
        SecretPayload {
            name: name.into(),
            value: base64::engine::general_purpose::STANDARD.encode(value.as_bytes()),
            category: Some("dev".into()),
            username: None,
            notes: None,
            icon: None,
            color: None,
            type_id: None,
            fields: BTreeMap::new(),
            egress: egress.iter().map(|s| s.to_string()).collect(),
            commands: Vec::new(),
            visibility: visibility.map(str::to_string),
            tags: Vec::new(),
            unknown: BTreeMap::new(),
        }
    }

    /// A record for the secret `dev/<leaf>` as `dev` would publish it, at `version`.
    fn record(dev: &Device, leaf: &str, version: u64, p: SecretPayload) -> Record {
        let k = secret_key(&path(leaf));
        Record { key: k.clone(), version, by: id_of(dev), deleted: false, moved_to: None, confirmed: false, digest: digest(&vault_key(dev), &k, b"forged"), secret: Some(p), file: None }
    }

    /// Writes `records` as `dev`'s device file, signed with its keys and the roster chain it holds
    /// (what a compromised device, or the device's own keys in someone else's hands, can write).
    fn publish_as(dev: &Device, f: &Path, records: Vec<Record>) {
        let config = load_config(dev).unwrap().unwrap();
        let store = FsStore::new(f);
        let mut t = load_trust(dev).unwrap();
        let keys = device_keys(&t).unwrap();
        let scanned = scan(&store, &config).unwrap();
        let body = DeviceFile {
            format: FORMAT,
            vault: config.vault.clone(),
            device: DeviceInfo { id: config.device_id.clone(), name: config.device_name.clone(), platform: "test".into(), synced_at: Utc::now(), keylo: "0".into() },
            records,
        };
        write_own(&store, &config, &mut t, &keys, &scanned, Some(&serde_json::to_vec(&body).unwrap())).unwrap();
        save_trust(dev, &t).unwrap();
    }

    /// Offsets in a device file: (header start, header end, body start, body end); the signature is
    /// the last 64 bytes.
    fn layout(data: &[u8]) -> (usize, usize, usize, usize) {
        let hlen = u32::from_be_bytes(data[5..9].try_into().unwrap()) as usize;
        let blen = u32::from_be_bytes(data[9 + hlen..13 + hlen].try_into().unwrap()) as usize;
        (9, 9 + hlen, 13 + hlen, 13 + hlen + blen)
    }

    /// Desktop and laptop synced, with `dev/api` = "v1" everywhere, then changed to "v2" on the
    /// desktop and synced there only. Returns the desktop's file path.
    fn changed_on_desktop() -> (Device, Device, PathBuf, PathBuf) {
        let (a, b, f) = pair();
        put(&a, "api", "v1");
        sync(&a).unwrap();
        sync(&b).unwrap();
        assert_eq!(value(&b, "api").as_deref(), Some("v1"));
        put(&a, "api", "v2");
        sync(&a).unwrap();
        let file = device_path(&f, &id_of(&a));
        (a, b, f, file)
    }

    // ------------------------------------------------------------- tampered device files

    // Attack: one bit flipped in the encrypted body of a device file. Defense: the signature fails,
    // the file is ignored (nothing applied, nothing deleted), and the next honest write recovers.
    #[test]
    fn bit_flip_in_ciphertext_is_ignored() {
        let (a, b, _f, file) = changed_on_desktop();
        let mut data = fs::read(&file).unwrap();
        let (_, _, body, end) = layout(&data);
        data[(body + end) / 2] ^= 0x01;
        fs::write(&file, &data).unwrap();
        let r = sync(&b).unwrap();
        assert_eq!(r.received, 0);
        assert_eq!(value(&b, "api").as_deref(), Some("v1"), "a damaged file changes nothing");
        sync(&a).unwrap();
        sync(&b).unwrap();
        assert_eq!(value(&b, "api").as_deref(), Some("v2"), "the next honest write gets through");
    }

    // Attack: the signature bytes changed. Defense: the file is ignored.
    #[test]
    fn bit_flip_in_signature_is_ignored() {
        let (_a, b, _f, file) = changed_on_desktop();
        let mut data = fs::read(&file).unwrap();
        let n = data.len();
        data[n - 1] ^= 0x80;
        fs::write(&file, &data).unwrap();
        assert_eq!(sync(&b).unwrap().received, 0);
        assert_eq!(value(&b, "api").as_deref(), Some("v1"));
    }

    // Attack: the clear header rewritten (a higher sequence number, another device name) with the
    // original signature kept. Defense: the signature covers the header, so the file is ignored.
    #[test]
    fn header_rewritten_under_the_old_signature_is_ignored() {
        let (_a, b, _f, file) = changed_on_desktop();
        let data = fs::read(&file).unwrap();
        let (hs, he, _, _) = layout(&data);
        let mut header: trust::Header = serde_json::from_slice(&data[hs..he]).unwrap();
        header.seq += 1000;
        header.device.name = "Trusted Desktop".into();
        let new_header = serde_json::to_vec(&header).unwrap();
        let mut forged = data[..5].to_vec();
        forged.extend_from_slice(&(new_header.len() as u32).to_be_bytes());
        forged.extend_from_slice(&new_header);
        forged.extend_from_slice(&data[he..]);
        fs::write(&file, &forged).unwrap();
        assert!(trust::unpack(&forged).is_err());
        assert_eq!(sync(&b).unwrap().received, 0);
        assert_eq!(value(&b, "api").as_deref(), Some("v1"));
    }

    // Attack: the file cut short, emptied, or replaced by junk. Defense: ignored; sync still works
    // and nothing is deleted on the reading device.
    #[test]
    fn truncated_or_junk_device_files_are_ignored() {
        let (_a, b, _f, file) = changed_on_desktop();
        let data = fs::read(&file).unwrap();
        for bad in [Vec::new(), data[..4].to_vec(), data[..data.len() / 2].to_vec(), data[..data.len() - 1].to_vec(), b"KLSY\x02\xff\xff\xff\xff".to_vec(), vec![0xAB; 4096]] {
            fs::write(&file, &bad).unwrap();
            let r = sync(&b).unwrap();
            assert_eq!(r.received, 0);
            assert_eq!(value(&b, "api").as_deref(), Some("v1"), "nothing deleted or changed");
        }
    }

    // ------------------------------------------------------------- devices not on the roster

    // Attack: a stranger (who stole the vault key) writes a file under a new id, carrying a roster it
    // signed itself that lists it, at a far higher epoch. Defense: a roster counts only when a device
    // the current roster trusts signed it, so the file is ignored.
    #[test]
    fn a_stranger_with_a_self_signed_roster_is_ignored() {
        let (a, b, f) = pair();
        put(&a, "api", "v1");
        sync(&a).unwrap();
        sync(&b).unwrap();
        let config = load_config(&b).unwrap().unwrap();
        let key = vault_key(&b);
        let t = load_trust(&b).unwrap();
        let mut r = t.roster().unwrap();
        let stranger = trust::StoredKeys::generate().unwrap().open().unwrap();
        let sid = "5eed5eed5eed5eed".to_string();
        r.epoch += 100;
        r.devices = vec![RosterDevice { id: sid.clone(), name: "Desktop".into(), sign: stranger.public.sign.clone(), kx: stranger.public.kx_digest(), added: Utc::now() }];
        r.removed = vec![id_of(&a), id_of(&b)];
        let forged_roster = SignedRoster::sign(&stranger, &sid, &r);
        assert!(forged_roster.self_consistent());
        let mut rosters = t.chain.clone();
        rosters.push(forged_roster);
        let k = secret_key("dev/api");
        let rec = Record { key: k.clone(), version: now_ms(), by: sid.clone(), deleted: false, moved_to: None, confirmed: false, digest: digest(&key, &k, b"x"), secret: Some(payload("api", "evil", &[], None)), file: None };
        let body = DeviceFile { format: FORMAT, vault: config.vault.clone(), device: DeviceInfo { id: sid.clone(), name: "Desktop".into(), platform: "x".into(), synced_at: Utc::now(), keylo: "0".into() }, records: vec![rec] };
        let header = trust::Header {
            format: FORMAT,
            vault: config.vault.clone(),
            device: DeviceInfo { id: sid.clone(), name: "Desktop".into(), platform: "x".into(), synced_at: Utc::now(), keylo: "0".into() },
            seq: 1,
            key_epoch: Some(t.roster().unwrap().key_epoch),
            keys: stranger.public.clone(),
            join: None,
            rosters,
            envelopes: vec![],
            invites: vec![],
        };
        let epoch_key = t.key(t.roster().unwrap().key_epoch).unwrap();
        fs::write(device_path(&f, &sid), trust::pack(&stranger, &header, Some((&epoch_key, &serde_json::to_vec(&body).unwrap()))).unwrap()).unwrap();
        drop(t);
        for d in [&a, &b] {
            let r = sync(d).unwrap();
            assert_eq!(value(d, "api").as_deref(), Some("v1"));
            assert!(r.errors.is_empty(), "{:?}", r.errors);
            let roster = load_trust(d).unwrap().roster().unwrap();
            assert!(roster.device(&sid).is_none() && roster.device(&id_of(d)).is_some(), "the forged roster isn't adopted");
        }
    }

    // Attack: the cloud copies one trusted device's real, validly signed file over another device's
    // file name. Defense: a file must name the device whose file it is, so it's ignored; the
    // overwritten device's secrets aren't deleted anywhere.
    #[test]
    fn one_devices_file_copied_over_anothers_name_is_ignored() {
        let (a, b, f) = pair();
        let c = device();
        admit(&a, &c, &f, "Tablet");
        put(&a, "from-desktop", "d1");
        sync(&a).unwrap();
        put(&b, "from-laptop", "l1");
        sync(&b).unwrap();
        sync(&c).unwrap();
        assert_eq!(value(&c, "from-desktop").as_deref(), Some("d1"));
        put(&a, "from-desktop", "d2");
        sync(&a).unwrap();
        fs::copy(device_path(&f, &id_of(&b)), device_path(&f, &id_of(&a))).unwrap();
        let r = sync(&c).unwrap();
        assert!(r.errors.is_empty(), "{:?}", r.errors);
        assert_eq!(value(&c, "from-desktop").as_deref(), Some("d1"), "not deleted, not changed");
        assert_eq!(value(&c, "from-laptop").as_deref(), Some("l1"));
    }

    // ------------------------------------------------------------- rollback and replay

    // Attack: an older copy of a device file put back to undo a value change (not a deletion).
    // Defense: a lower sequence number than one already read is refused and reported.
    #[test]
    fn rollback_of_a_changed_value_is_refused() {
        let (a, b, f) = pair();
        put(&a, "api", "old");
        sync(&a).unwrap();
        sync(&b).unwrap();
        let old = fs::read(device_path(&f, &id_of(&a))).unwrap();
        put(&a, "api", "rotated");
        sync(&a).unwrap();
        sync(&b).unwrap();
        assert_eq!(value(&b, "api").as_deref(), Some("rotated"));
        fs::write(device_path(&f, &id_of(&a)), &old).unwrap();
        let r = sync(&b).unwrap();
        assert_eq!(r.rolled_back, ["Desktop"]);
        assert_eq!(value(&b, "api").as_deref(), Some("rotated"), "the rotated value stays");
    }

    // Attack: the same current file replayed again and again. Defense: applying it twice changes
    // nothing (same sequence number, same versions).
    #[test]
    fn replaying_the_current_file_applies_nothing_twice() {
        let (a, b, f) = pair();
        put(&a, "api", "v1");
        sync(&a).unwrap();
        let current = fs::read(device_path(&f, &id_of(&a))).unwrap();
        assert_eq!(sync(&b).unwrap().received, 1);
        // The laptop changes it after; a replay of the desktop's file mustn't win it back.
        put(&b, "api", "laptop");
        sync(&b).unwrap();
        for _ in 0..3 {
            fs::write(device_path(&f, &id_of(&a)), &current).unwrap();
            let r = sync(&b).unwrap();
            assert_eq!(r.received, 0);
            assert!(r.conflicts.is_empty());
        }
        assert_eq!(value(&b, "api").as_deref(), Some("laptop"));
    }

    // Attack: a device file from another sync vault (a different folder) dropped in under the same
    // device id. Defense: the vault id must match, so it's ignored.
    #[test]
    fn a_file_from_another_vault_is_ignored() {
        let (a, b, f) = pair();
        put(&a, "api", "v1");
        sync(&a).unwrap();
        sync(&b).unwrap();
        // The same desktop also syncs another vault elsewhere: its file there is signed by it too.
        let (x, _y, g) = pair();
        put(&x, "api", "other-vault");
        sync(&x).unwrap();
        fs::copy(device_path(&g, &id_of(&x)), device_path(&f, &id_of(&a))).unwrap();
        sync(&b).unwrap();
        assert_eq!(value(&b, "api").as_deref(), Some("v1"));
    }

    // ------------------------------------------------------------- clocks

    // Attack: a trusted device dates a change just past the one-day limit, so it would win every
    // merge. Defense (documented): more than a day ahead is ignored and reported; under a day is not.
    #[test]
    fn a_version_just_over_a_day_ahead_is_ignored_and_just_under_is_taken() {
        let (a, b, f) = pair();
        let hour = 3_600_000;
        publish_as(&b, &f, vec![record(&b, "ahead", now_ms() + 25 * hour, payload("ahead", "x", &[], None)), record(&b, "soon", now_ms() + 23 * hour, payload("soon", "y", &[], None))]);
        let r = sync(&a).unwrap();
        assert!(r.errors.iter().any(|e| e.contains("1 changes dated more than a day ahead")), "{:?}", r.errors);
        assert_eq!(value(&a, "ahead"), None);
        assert_eq!(value(&a, "soon").as_deref(), Some("y"));
    }

    // ------------------------------------------------------------- removed devices

    // Attack: a removed device keeps its keys and writes again, signed and encrypted under the old
    // vault key. Defense: it's off the roster, so others ignore it (and delete its file).
    #[test]
    fn a_removed_device_writing_again_is_ignored() {
        let (a, b, f) = pair();
        let c = device();
        admit(&a, &c, &f, "Old phone");
        put(&a, "api", "v1");
        sync(&a).unwrap();
        sync(&b).unwrap();
        sync(&c).unwrap();
        remove_device_in(&a, &FsStore::new(&f), &id_of(&c)).unwrap();
        sync(&a).unwrap();
        sync(&b).unwrap();
        // The removed phone writes a change to an existing secret and a new one.
        let mut rec = record(&c, "api", now_ms(), payload("api", "evil", &[], None));
        rec.by = id_of(&c);
        publish_as(&c, &f, vec![rec, record(&c, "planted", now_ms(), payload("planted", "evil", &[], None))]);
        assert!(device_path(&f, &id_of(&c)).exists());
        for d in [&b, &a] {
            sync(d).unwrap();
            assert_eq!(value(d, "api").as_deref(), Some("v1"));
            assert_eq!(value(d, "planted"), None);
        }
        assert!(!device_path(&f, &id_of(&c)).exists(), "the removed device's file is deleted");
    }

    // ------------------------------------------------------------- mass deletion

    fn tombstones(dev: &Device, leaves: &[String], confirmed: bool) -> Vec<Record> {
        let key = vault_key(dev);
        leaves
            .iter()
            .map(|l| {
                let k = secret_key(&path(l));
                // A minute ahead (well inside the allowed skew), as an attacker would: a deletion
                // stamped "now" can tie or lose to a secret written in the same instant.
                let mut t = tombstone(&k, now_ms() + 60_000, &id_of(dev), &deletion_digest(&key, &k), None);
                t.confirmed = confirmed;
                t
            })
            .collect()
    }

    // Attack: a compromised paired device publishes deletions of most secrets, unconfirmed.
    // Defense (documented): a sync that would delete more than half (and more than five) is held.
    #[test]
    fn a_forged_unconfirmed_mass_deletion_is_held() {
        let (a, b, f) = pair();
        let leaves: Vec<String> = (0..8).map(|i| format!("s{i}")).collect();
        for l in &leaves {
            put(&a, l, "v");
        }
        put(&a, "keep", "k");
        sync(&a).unwrap();
        sync(&b).unwrap();
        publish_as(&b, &f, tombstones(&b, &leaves, false));
        let e = sync(&a).unwrap_err().to_string();
        assert!(e.contains("would delete 8"), "{e}");
        for l in &leaves {
            assert_eq!(value(&a, l).as_deref(), Some("v"));
        }
    }

    // A device that lost a small vault (an older Keylo, or a forged file) publishes deletions of
    // every secret: held on the receiving device too, however few they are.
    #[test]
    fn deletions_of_every_secret_here_are_held_however_few() {
        let (a, b, f) = pair();
        let leaves: Vec<String> = (0..3).map(|i| format!("s{i}")).collect();
        for l in &leaves {
            put(&a, l, "v");
        }
        sync(&a).unwrap();
        sync(&b).unwrap();
        publish_as(&b, &f, tombstones(&b, &leaves, false));
        let e = sync(&a).unwrap_err().to_string();
        assert!(e.contains("would delete 3"), "{e}");
        for l in &leaves {
            assert_eq!(value(&a, l).as_deref(), Some("v"));
        }
    }

    // Attack: the same, but the device marks the deletions "confirmed". Defense (documented): they
    // apply, but the receiving device saves an encrypted backup of every secret first.
    #[test]
    fn a_forged_confirmed_mass_deletion_is_backed_up_first() {
        let (a, b, f) = pair();
        let leaves: Vec<String> = (0..8).map(|i| format!("s{i}")).collect();
        for l in &leaves {
            put(&a, l, &format!("value-{l}"));
        }
        put(&a, "keep", "k");
        sync(&a).unwrap();
        sync(&b).unwrap();
        publish_as(&b, &f, tombstones(&b, &leaves, true));
        let r = sync(&a).unwrap();
        let backup = r.backup.expect("a backup before a large delete");
        let kept = crate::backup::read(&backup, &backup_password(&a).unwrap()).unwrap();
        assert_eq!(kept.secrets.len(), 8);
        assert!(kept.secrets.iter().any(|s| s.name == "dev/s5" && &s.value[..] == b"value-s5"));
        assert_eq!(value(&a, "keep").as_deref(), Some("k"));
    }

    // ------------------------------------------------------------- rules arriving by sync

    // Attack: a compromised paired device removes a secret's egress allowlist. Defense (documented):
    // looser rules wait for review; the secret is refused to agents meanwhile, value still arrives.
    #[test]
    fn a_forged_record_dropping_a_secrets_allowlist_is_held() {
        use crate::categories::DENY_ALL;
        let (a, b, f) = protected_pair();
        let original = a.store.find(&path("api")).unwrap().map(|s| s.name);
        let draft = SecretDraft { name: "api".into(), value: Zeroizing::new(b"v1".to_vec()), category: Some("dev".into()), egress: Some(vec!["api.example.com".into()]), ..Default::default() };
        a.store.save(&draft, original.as_deref()).unwrap();
        sync(&a).unwrap();
        sync(&b).unwrap();
        publish_as(&b, &f, vec![record(&b, "api", now_ms(), payload("api", "v2", &[], None))]);
        let r = sync(&a).unwrap();
        assert_eq!(r.held, ["'dev/api'"]);
        let info = a.store.find(&path("api")).unwrap().unwrap();
        assert!(info.policy_tampered && info.egress == vec![DENY_ALL.to_string()], "{:?}", info.egress);
    }

    // Attack: a compromised paired device turns "app only" off for a secret. Defense (documented):
    // held for review; a tighter change (app only on) applies at once.
    #[test]
    fn app_only_turned_off_by_sync_is_held_and_turned_on_applies() {
        let (a, b, f) = protected_pair();
        let draft = SecretDraft { name: "passport".into(), value: Zeroizing::new(b"x".to_vec()), category: Some("dev".into()), visibility: Some(crate::visibility::APP.into()), ..Default::default() };
        a.store.save(&draft, None).unwrap();
        put(&a, "token", "t");
        sync(&a).unwrap();
        sync(&b).unwrap();
        publish_as(
            &b,
            &f,
            vec![
                record(&b, "passport", now_ms(), payload("passport", "x", &[], Some(crate::visibility::AGENTS))),
                record(&b, "token", now_ms(), payload("token", "t", &[], Some(crate::visibility::APP))),
            ],
        );
        let r = sync(&a).unwrap();
        assert_eq!(r.held, ["'dev/passport'"]);
        assert!(a.store.find(&path("passport")).unwrap().unwrap().policy_tampered);
        let token = a.store.find(&path("token")).unwrap().unwrap();
        assert!(!token.policy_tampered);
        assert_eq!(token.visibility.as_deref(), Some(crate::visibility::APP), "tighter applies at once");
    }

    // Attack: a forged folder-rules document that widens a folder's allowlist. Defense: held for
    // review; the rules last approved here still apply.
    #[test]
    fn a_forged_wider_folder_allowlist_is_held() {
        let (a, b, f) = protected_pair();
        crate::categories::CategoryCatalog::in_dir(&a.data_dir).set_egress("dev", &["api.github.com".into()]).unwrap();
        for d in [&a, &b, &a, &b] {
            sync(d).unwrap();
        }
        let text = fs::read_to_string(b.data_dir.join("categories.json")).unwrap().replace("\"api.github.com\"", "\"api.github.com\",\"evil.example\"");
        assert!(text.contains("evil.example"));
        let k = "file:categories.json".to_string();
        let rec = Record { key: k.clone(), version: now_ms(), by: id_of(&b), deleted: false, moved_to: None, confirmed: false, digest: digest(&vault_key(&b), &k, text.as_bytes()), secret: None, file: Some(base64::engine::general_purpose::STANDARD.encode(text.as_bytes())) };
        publish_as(&b, &f, vec![rec]);
        let r = sync(&a).unwrap();
        assert_eq!(r.held, ["categories.json"]);
        assert_eq!(crate::categories::CategoryCatalog::in_dir(&a.data_dir).effective_egress("dev"), vec!["api.github.com".to_string()]);
    }

    // ------------------------------------------------------------- names and paths in records

    // Attack: records whose keys name files outside the synced set (path traversal: "../x",
    // "..\\x", absolute paths) or icons with path separators. Defense: only the fixed list of synced
    // files and hex-named PNG icons are written; nothing lands outside the data folder.
    #[test]
    fn records_naming_files_outside_the_data_folder_are_ignored() {
        let (a, b, f) = pair();
        let key = vault_key(&b);
        let outside = a.data_dir.parent().unwrap().to_path_buf();
        let marker = format!("keylo-escape-{}", uuid::Uuid::new_v4().simple());
        let names = [
            format!("file:../{marker}"),
            format!("file:..\\{marker}"),
            format!("file:{}", outside.join(&marker).display()),
            format!("file:categories.json/../../{marker}"),
            format!("icon:../../{marker}.png"),
            format!("icon:..\\..\\{marker}.png"),
            format!("icon:{marker}/../../x.png"),
        ];
        let records = names
            .iter()
            .map(|k| Record { key: k.clone(), version: now_ms(), by: id_of(&b), deleted: false, moved_to: None, confirmed: false, digest: digest(&key, k, b"pwned"), secret: None, file: Some(base64::engine::general_purpose::STANDARD.encode(b"pwned")) })
            .collect();
        publish_as(&b, &f, records);
        let r = sync(&a).unwrap();
        assert_eq!(r.received, 0, "{:?}", r.errors);
        assert!(!outside.join(&marker).exists() && !outside.join(format!("{marker}.png")).exists());
        assert!(!a.data_dir.join(&marker).exists());
        let found = walk_names(&outside, 3).into_iter().filter(|n| n.contains(&marker)).collect::<Vec<_>>();
        assert!(found.is_empty(), "{found:?}");
    }

    fn walk_names(dir: &Path, depth: usize) -> Vec<String> {
        let mut out = Vec::new();
        let Ok(entries) = fs::read_dir(dir) else { return out };
        for e in entries.flatten() {
            out.push(e.file_name().to_string_lossy().to_string());
            if depth > 0 && e.path().is_dir() && e.file_name().to_string_lossy().contains("keylo-escape") {
                out.extend(walk_names(&e.path(), depth - 1));
            }
        }
        out
    }

    // Attack: a record filed under one secret's key whose content names another secret (to overwrite
    // it under cover of an innocent key). Defense: the record's path must match its key, so it's
    // refused and the other secret is untouched.
    #[test]
    fn a_record_whose_content_names_another_secret_is_refused() {
        let (a, b, f) = pair();
        put(&a, "bank", "real");
        sync(&a).unwrap();
        sync(&b).unwrap();
        let mut rec = record(&b, "innocent", now_ms(), payload("bank", "evil", &[], None));
        rec.key = secret_key("dev/innocent");
        publish_as(&b, &f, vec![rec]);
        let r = sync(&a).unwrap();
        assert!(r.errors.iter().any(|e| e.contains("doesn't match")), "{:?}", r.errors);
        assert_eq!(value(&a, "bank").as_deref(), Some("real"));
        assert_eq!(value(&a, "innocent"), None);
    }

    // Attack: secret names with control characters, NUL or '*' arriving by sync. Defense: refused by
    // the store's name rules; nothing else is affected.
    #[test]
    fn records_with_control_characters_in_names_are_refused() {
        let (a, b, f) = pair();
        put(&a, "ok", "1");
        sync(&a).unwrap();
        sync(&b).unwrap();
        let bad = ["nul\0name", "new\nline", "esc\u{1b}[31m", "star*"];
        let records = bad
            .iter()
            .map(|n| {
                let p = payload(n, "evil", &[], None);
                let k = format!("secret:dev/{}", n.to_lowercase());
                Record { key: k.clone(), version: now_ms(), by: id_of(&b), deleted: false, moved_to: None, confirmed: false, digest: digest(&vault_key(&b), &k, b"x"), secret: Some(p), file: None }
            })
            .collect();
        publish_as(&b, &f, records);
        let r = sync(&a).unwrap();
        assert_eq!(r.errors.len(), bad.len(), "{:?}", r.errors);
        let names: Vec<String> = a.store.list().unwrap().into_iter().map(|s| s.name).collect();
        assert_eq!(names, ["dev/ok"]);
    }
}
