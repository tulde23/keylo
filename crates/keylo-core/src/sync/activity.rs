//! Shared activity: one Activity view across your synced devices, without a shared database.
//!
//! A database file in a sync folder breaks: file-sync tools copy whole files and ignore SQLite's
//! locks, so two devices writing one file make "conflicted copies" and lose writes. So each device
//! only ever writes its own files, as it does for its device file:
//!
//!   devices/{device id}.{YYYY-MM}.keylo-activity   one per device per month
//!
//! **The file.** `KLAC`, a format byte, then blocks. A sync that has new lines in this device's audit
//! log adds one block to the current month's file. A block is a header in the clear (vault, device,
//! month, sequence number, the previous block's hash, the vault key's epoch, how many entries), the
//! entries (gzipped JSON, the audit log's own lines) encrypted with AES-256-GCM under a key derived
//! from the vault key with the header as associated data, and an Ed25519 signature over both with
//! the device's own key. Each block names the hash of the one before, so the file only grows: a
//! block changed, removed or put in another device's file doesn't verify.
//!
//! **Reading.** Every sync reads the other trusted devices' files (only those on the roster, with the
//! key the roster names), checks each block's signature and chain, decrypts it, and adds entries it
//! hasn't seen (an entry's id is a hash of its device and content, so reading a file twice adds
//! nothing) to `sync-activity.log` in the data folder: a local, read-side index. Blocks after one
//! that doesn't verify are left out. What was read stays read: a device that later rewrites its file
//! can't take back entries others already have.
//!
//! **Removed devices.** A device off the roster isn't read any more, and its files are deleted from
//! the folder. Its entries already read stay here, marked as from a removed device. It can't read
//! blocks written after it was removed (they're under the new vault key).
//!
//! **Pruning.** Files for months older than the activity log's retention (at most a year) are
//! deleted by the device that wrote them; the index drops entries older than that too.
//!
//! **Keeping it local.** The `activityLocalOnly` setting stops this device publishing its activity
//! and deletes what it published. It still reads the other devices'.
//!
//! **Paths stay home.** An entry goes out as the audit log has it, except that the programs' paths
//! and scripts are left out (they can name your user folder): names, process ids and the agent go.
//!
//! **Limits.** A device can leave entries out of its own log (a compromised device can hide what it
//! did); signatures only stop it forging or changing another device's entries. And the logs show
//! how and when you use your secrets to anyone with the vault key: every device you sync.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::io::Write;
use std::path::Path;

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use chrono::{DateTime, Duration, FixedOffset, Timelike, Utc};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::trust::{self, DeviceKeys, Roster, Trust};
use super::{Device, SyncConfig, SyncStore, DEVICES_DIR};
use crate::config::KeyloConfig;
use crate::{bail, Error, Result};

/// The extension of activity files in the folder's `devices/`.
pub(crate) const EXT: &str = "keylo-activity";
const MAGIC: &[u8; 4] = b"KLAC";
const FORMAT: u8 = 1;
const BLOCK_TAG: &[u8] = b"keylo-sync:activity:v1\0";
const KEY_TAG: &[u8] = b"keylo-sync:activity-key:v1";
const SIG_LEN: usize = 64;
/// This device's bookkeeping: what it published, and how far it read each other device's files.
const STATE_FILE: &str = "sync-activity.json";
/// The read-side index of the other devices' entries (one JSON object per line).
const INDEX_FILE: &str = "sync-activity.log";
/// The setting (in config.json) that keeps this device's activity off the sync folder.
pub const LOCAL_ONLY_SETTING: &str = "activityLocalOnly";
/// Shared activity covers at most this many days, whatever the local log keeps.
const MAX_DAYS: i64 = 366;
/// At most this many entries go into one block (the newest, after a long time offline).
const MAX_PER_BLOCK: usize = 5000;
/// A file bigger than this isn't read (a month of activity is far smaller).
const MAX_FILE_BYTES: usize = 16 << 20;
/// The most one block's entries may unpack to.
const MAX_BLOCK_PLAIN_BYTES: usize = 64 << 20;
/// An entry dated more than this far ahead isn't taken: it would sort first and never age out.
const MAX_AHEAD_HOURS: i64 = 24;

// ---------------------------------------------------------------------------- the setting

/// Whether this device keeps its activity to itself (doesn't publish it to the sync folder).
pub fn local_only(config: &KeyloConfig) -> bool {
    config.other.get(LOCAL_ONLY_SETTING).and_then(Value::as_bool).unwrap_or(false)
}

pub fn set_local_only(config: &mut KeyloConfig, on: bool) {
    if on {
        config.other.insert(LOCAL_ONLY_SETTING.into(), Value::Bool(true));
    } else {
        config.other.remove(LOCAL_ONLY_SETTING);
    }
}

fn local_only_in(dir: &Path) -> bool {
    KeyloConfig::load_from(dir).map(|c| local_only(&c)).unwrap_or(false)
}

/// How many days of shared activity to keep: the activity log's retention, at most a year.
fn retention_days(dir: &Path) -> i64 {
    let d = KeyloConfig::load_from(dir).map(|c| c.audit_retention_days).unwrap_or(90);
    if d <= 0 { MAX_DAYS } else { d.min(MAX_DAYS) }
}

fn cutoff_of(now: DateTime<Utc>, days: i64) -> DateTime<Utc> {
    now - Duration::days(days)
}

fn month_of(t: DateTime<Utc>) -> String {
    t.format("%Y-%m").to_string()
}

// ---------------------------------------------------------------------------- file names

/// A device's activity file for `month` ("2026-12"), relative to the sync folder.
pub(crate) fn file_rel(id: &str, month: &str) -> String {
    format!("{DEVICES_DIR}/{id}.{month}.{EXT}")
}

/// A file name's device id and month, if it's an activity file.
fn parse_name(name: &str) -> Option<(String, String)> {
    let stem = name.strip_suffix(&format!(".{EXT}"))?;
    let (id, month) = stem.split_once('.')?;
    let b = month.as_bytes();
    let month_ok = b.len() == 7 && b[4] == b'-' && b.iter().enumerate().all(|(i, c)| i == 4 || c.is_ascii_digit());
    (!id.is_empty() && id.chars().all(|c| c.is_ascii_hexdigit()) && month_ok).then(|| (id.to_string(), month.to_string()))
}

/// One device's activity files in the folder: (file name, month).
fn files_of(store: &dyn SyncStore, id: &str) -> Vec<(String, String)> {
    store
        .list(DEVICES_DIR)
        .unwrap_or_default()
        .into_iter()
        .filter_map(|f| parse_name(&f.name).filter(|(d, _)| d == id).map(|(_, m)| (f.name, m)))
        .collect()
}

/// Deletes every activity file of device `id` from the folder.
pub(crate) fn delete_files_of(store: &dyn SyncStore, id: &str) {
    for (name, _) in files_of(store, id) {
        let _ = store.delete(&format!("{DEVICES_DIR}/{name}"));
    }
}

// ---------------------------------------------------------------------------- blocks

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BlockHeader {
    vault: String,
    device: String,
    month: String,
    /// 0 for the file's first block, then one more each time.
    seq: u64,
    /// The previous block's hash ("" for the first).
    prev: String,
    /// The vault key the entries are encrypted under.
    key_epoch: u64,
    count: usize,
    written: DateTime<Utc>,
}

/// A block as read from a file, before its signature is checked.
struct RawBlock {
    /// Everything the signature covers: header length, header, body length, body.
    signed: Vec<u8>,
    header_bytes: Vec<u8>,
    body: Vec<u8>,
    sig: Vec<u8>,
}

impl RawBlock {
    fn hash(&self) -> String {
        hex::encode(Sha256::new().chain_update(&self.signed).chain_update(&self.sig).finalize())
    }
}

/// A block whose signature, place in the chain and header check out.
struct Block {
    header: BlockHeader,
    header_bytes: Vec<u8>,
    body: Vec<u8>,
    hash: String,
    /// Its length in the file.
    len: usize,
}

/// The key activity is encrypted with: one-way from the vault key, so it's never the vault key itself.
fn activity_key(vault_key: &[u8]) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(trust::mac(vault_key, &[KEY_TAG]))
}

fn aad(header_bytes: &[u8]) -> Vec<u8> {
    [BLOCK_TAG, header_bytes].concat()
}

/// A new block: `entries` gzipped and encrypted under `key` (an [`activity_key`]), signed with `keys`.
fn seal_block(keys: &DeviceKeys, header: &BlockHeader, key: &[u8], entries: &[Value]) -> Result<Vec<u8>> {
    let header_bytes = serde_json::to_vec(header).unwrap();
    let plain = Zeroizing::new(serde_json::to_vec(entries).unwrap());
    let mut packed = Zeroizing::new(Vec::new());
    {
        let mut gz = flate2::write::GzEncoder::new(&mut *packed, flate2::Compression::default());
        gz.write_all(&plain)?;
        gz.finish()?;
    }
    let mut nonce = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce);
    let ct = Aes256Gcm::new_from_slice(key)
        .map_err(|_| Error::msg("The vault key is damaged."))?
        .encrypt(&Nonce::from(nonce), Payload { msg: &packed, aad: &aad(&header_bytes) })
        .map_err(|_| Error::msg("Couldn't encrypt the activity log."))?;
    let mut body = nonce.to_vec();
    body.extend_from_slice(&ct);
    let mut signed = Vec::with_capacity(8 + header_bytes.len() + body.len());
    signed.extend_from_slice(&(header_bytes.len() as u32).to_be_bytes());
    signed.extend_from_slice(&header_bytes);
    signed.extend_from_slice(&(body.len() as u32).to_be_bytes());
    signed.extend_from_slice(&body);
    let sig = keys.sign(&[BLOCK_TAG, &signed].concat());
    signed.extend_from_slice(&sig);
    Ok(signed)
}

fn empty_file() -> Vec<u8> {
    let mut v = MAGIC.to_vec();
    v.push(FORMAT);
    v
}

/// Splits a file into blocks. A damaged tail ends the list (the problem says so).
fn split_blocks(data: &[u8]) -> (Vec<RawBlock>, Option<String>) {
    if data.len() < 5 || &data[..4] != MAGIC {
        return (vec![], Some("not a Keylo activity file".into()));
    }
    if data[4] != FORMAT {
        return (vec![], Some(if data[4] > FORMAT { "written by a newer Keylo".into() } else { "an unknown format".into() }));
    }
    let mut out = Vec::new();
    let mut at = 5;
    let u32_at = |i: usize| data.get(i..i + 4).map(|b| u32::from_be_bytes(b.try_into().unwrap()) as usize);
    while at < data.len() {
        let start = at;
        let Some(hlen) = u32_at(at) else { return (out, Some("it's cut short".into())) };
        let Some(header_bytes) = data.get(at + 4..at + 4 + hlen) else { return (out, Some("it's cut short".into())) };
        at += 4 + hlen;
        let Some(blen) = u32_at(at) else { return (out, Some("it's cut short".into())) };
        let Some(body) = data.get(at + 4..at + 4 + blen) else { return (out, Some("it's cut short".into())) };
        at += 4 + blen;
        let Some(sig) = data.get(at..at + SIG_LEN) else { return (out, Some("it's cut short".into())) };
        out.push(RawBlock { signed: data[start..at].to_vec(), header_bytes: header_bytes.to_vec(), body: body.to_vec(), sig: sig.to_vec() });
        at += SIG_LEN;
    }
    (out, None)
}

/// The blocks of one device's file for `month` that verify: signed with `sign` (the device's key on
/// the roster), naming this vault, that device and month, each in its place in the chain. Stops at
/// the first that doesn't, and says why.
fn verify_blocks(data: &[u8], sign: &str, vault: &str, device: &str, month: &str) -> (Vec<Block>, Option<String>) {
    let (raw, mut problem) = split_blocks(data);
    let mut out: Vec<Block> = Vec::new();
    for (i, r) in raw.into_iter().enumerate() {
        if !trust::verify_sig(sign, &[BLOCK_TAG, &r.signed].concat(), &r.sig) {
            problem = Some(format!("block {} isn't signed with the device's key", i + 1));
            break;
        }
        let Ok(header) = serde_json::from_slice::<BlockHeader>(&r.header_bytes) else {
            problem = Some(format!("block {} is damaged", i + 1));
            break;
        };
        let prev = out.last().map(|b| b.hash.as_str()).unwrap_or("");
        if header.vault != vault || header.device != device || header.month != month {
            problem = Some(format!("block {} belongs to another file", i + 1));
            break;
        }
        if header.seq != i as u64 || header.prev != prev {
            problem = Some(format!("block {} is out of order", i + 1));
            break;
        }
        let hash = r.hash();
        let len = r.signed.len() + r.sig.len();
        out.push(Block { header, header_bytes: r.header_bytes, body: r.body, hash, len });
    }
    (out, problem)
}

/// A block's entries, decrypted with `key` (an [`activity_key`]).
fn open_block(b: &Block, key: &[u8]) -> Result<Vec<Value>> {
    if b.body.len() < 12 + 16 {
        bail!("it has no content");
    }
    let (nonce, ct) = b.body.split_at(12);
    let packed = Zeroizing::new(
        Aes256Gcm::new_from_slice(key)
            .map_err(|_| Error::msg("The vault key is damaged."))?
            .decrypt(&Nonce::try_from(nonce).expect("12-byte nonce"), Payload { msg: ct, aad: &aad(&b.header_bytes) })
            .map_err(|_| Error::msg("it doesn't decrypt with this vault's key"))?,
    );
    let plain = super::trust::gunzip(&packed, MAX_BLOCK_PLAIN_BYTES)?;
    serde_json::from_slice(&plain).map_err(|_| Error::msg("its entries are damaged"))
}

// ---------------------------------------------------------------------------- local state

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
struct Cursor {
    /// The last audit log line published: its time and hash.
    time: String,
    hash: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct Tip {
    blocks: u64,
    hash: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct ReadTip {
    /// The file's version in the store when it was read.
    version: String,
    blocks: u64,
    hash: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct Known {
    name: String,
    /// No longer on the roster: its files aren't read, its entries here stay.
    #[serde(default)]
    removed: bool,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct LocalState {
    #[serde(default)]
    cursor: Option<Cursor>,
    /// This device's files, by month: how many blocks, and the last one's hash.
    #[serde(default)]
    own: BTreeMap<String, Tip>,
    /// Other devices' files, by file name: how far they were read.
    #[serde(default)]
    read: BTreeMap<String, ReadTip>,
    /// Other devices whose activity is (or was) read, by id.
    #[serde(default)]
    devices: BTreeMap<String, Known>,
}

impl LocalState {
    fn load(dir: &Path) -> LocalState {
        fs::read(dir.join(STATE_FILE)).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
    }

    fn save(&self, dir: &Path) -> Result<()> {
        super::write_atomic(&dir.join(STATE_FILE), serde_json::to_string_pretty(self).unwrap().as_bytes())
    }
}

fn line_hash(line: &str) -> String {
    hex::encode(Sha256::digest(line.as_bytes()))
}

fn time_of(v: &Value) -> Option<DateTime<FixedOffset>> {
    DateTime::parse_from_rfc3339(v.get("time")?.as_str()?).ok()
}

fn audit_lines(dir: &Path) -> Vec<String> {
    fs::read_to_string(crate::access::audit_path_in(dir))
        .unwrap_or_default()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(str::to_string)
        .collect()
}

/// The audit log's lines after `cursor` (all of them without one): the line it names, else the first
/// line later than its time (the log was pruned or replaced since).
fn lines_after(lines: &[String], cursor: Option<&Cursor>) -> usize {
    let Some(c) = cursor else { return 0 };
    if let Some(i) = lines.iter().rposition(|l| line_hash(l) == c.hash) {
        return i + 1;
    }
    let Ok(t) = DateTime::parse_from_rfc3339(&c.time) else { return 0 };
    lines
        .iter()
        .position(|l| serde_json::from_str::<Value>(l).ok().as_ref().and_then(time_of).is_some_and(|lt| lt > t))
        .unwrap_or(lines.len())
}

/// The first audit log line written after `t`.
fn cursor_back_to(lines: &[String], t: DateTime<Utc>) -> usize {
    lines
        .iter()
        .position(|l| serde_json::from_str::<Value>(l).ok().as_ref().and_then(time_of).is_some_and(|lt| lt > t))
        .unwrap_or(lines.len())
}

fn cursor_at(lines: &[String]) -> Option<Cursor> {
    let last = lines.last()?;
    let time = serde_json::from_str::<Value>(last).ok().as_ref().and_then(time_of).map(|t| t.to_rfc3339()).unwrap_or_default();
    Some(Cursor { time, hash: line_hash(last) })
}

// ---------------------------------------------------------------------------- publishing

/// Adds this device's new activity to its file for this month, prunes its old months, and (with
/// [`LOCAL_ONLY_SETTING`] on) deletes what it published instead. Returns how many entries went out.
pub(super) fn publish(dev: &Device, store: &dyn SyncStore, config: &SyncConfig, t: &Trust, keys: &DeviceKeys, roster: &Roster, now: DateTime<Utc>) -> Result<usize> {
    let dir = &dev.data_dir;
    let me = config.device_id.as_str();
    let mut st = LocalState::load(dir);
    let lines = audit_lines(dir);

    if local_only_in(dir) {
        delete_files_of(store, me);
        st.own.clear();
        // What happens while it's on stays here, even if it's turned off later.
        st.cursor = cursor_at(&lines).or(st.cursor);
        st.save(dir)?;
        return Ok(0);
    }

    let cutoff = cutoff_of(now, retention_days(dir));
    let cutoff_month = month_of(cutoff);
    for (name, month) in files_of(store, me) {
        if month < cutoff_month {
            let _ = store.delete(&format!("{DEVICES_DIR}/{name}"));
            st.own.remove(&month);
        }
    }

    let start = lines_after(&lines, st.cursor.as_ref());
    let mut entries: Vec<Value> = lines[start..]
        .iter()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .filter(|v| v.is_object() && time_of(v).is_some_and(|t| t >= cutoff))
        .collect();
    if entries.is_empty() {
        st.cursor = cursor_at(&lines).or(st.cursor);
        st.save(dir)?;
        return Ok(0);
    }
    let skip = entries.len().saturating_sub(MAX_PER_BLOCK);
    entries.drain(..skip);

    // The roster's key: a device removed since can't read what's written now.
    let Some(vault_key) = t.key(roster.key_epoch) else { return Ok(0) };
    let key = activity_key(&vault_key);
    let month = month_of(now);
    let rel = file_rel(me, &month);

    // Append to this month's file. When its end is damaged, or the folder brought back an older copy
    // (blocks this device wrote are missing), keep the blocks that check out and add after them, so
    // the others don't lose blocks they haven't read yet; and send again what went into the missing
    // ones (readers skip what they already have). Only a file with no good block starts again.
    let mut data = empty_file();
    let (mut seq, mut prev) = (0u64, String::new());
    if let Some(existing) = store.read(&rel)? {
        let (blocks, problem) = verify_blocks(&existing, &keys.public.sign, &config.vault, me, &month);
        let tip_ok = st.own.get(&month).is_none_or(|tip| tip.blocks == 0 || blocks.get(tip.blocks as usize - 1).is_some_and(|b| b.hash == tip.hash));
        let keep = 5 + blocks.iter().map(|b| b.len).sum::<usize>();
        if blocks.is_empty() || keep >= MAX_FILE_BYTES {
            if problem.is_some() || !tip_ok {
                crate::diag::warn("sync", format!("this device's activity file for {month} was damaged or changed; starting it again"));
            }
        } else {
            if problem.is_some() || !tip_ok {
                crate::diag::warn("sync", format!("this device's activity file for {month} was damaged or an older copy; keeping its first {} blocks", blocks.len()));
                if let Some(last) = blocks.last() {
                    // Everything after the last block that's there goes again.
                    let again = cursor_back_to(&lines, last.header.written);
                    entries = lines[again..]
                        .iter()
                        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
                        .filter(|v| v.is_object() && time_of(v).is_some_and(|t| t >= cutoff))
                        .collect();
                    let skip = entries.len().saturating_sub(MAX_PER_BLOCK);
                    entries.drain(..skip);
                }
            }
            data = existing[..keep].to_vec();
            seq = blocks.len() as u64;
            prev = blocks.last().map(|b| b.hash.clone()).unwrap_or_default();
        }
    }
    let header = BlockHeader {
        vault: config.vault.clone(),
        device: me.to_string(),
        month: month.clone(),
        seq,
        prev,
        key_epoch: roster.key_epoch,
        count: entries.len(),
        written: now,
    };
    // Program paths can name your user folder: they stay on this device (see caller::for_sharing).
    entries.iter_mut().for_each(crate::caller::for_sharing);
    let block = seal_block(keys, &header, &key, &entries)?;
    let hash = hex::encode(Sha256::digest(&block));
    data.extend_from_slice(&block);
    store.write(&rel, &data)?;
    st.own.insert(month, Tip { blocks: seq + 1, hash });
    st.cursor = cursor_at(&lines);
    st.save(dir)?;
    Ok(entries.len())
}

// ---------------------------------------------------------------------------- reading

/// What [`merge`] did.
#[derive(Debug, Default)]
pub(super) struct Merged {
    pub received: usize,
    /// Files, or parts of them, left out: "Laptop: block 3 isn't signed with the device's key".
    pub problems: Vec<String>,
}

#[derive(Serialize, Deserialize)]
struct IndexLine {
    id: String,
    device: String,
    entry: Value,
}

/// An entry's id: the same entry from the same device, read twice, is one entry.
fn entry_id(device: &str, entry: &Value) -> String {
    let content = serde_json::to_string(entry).unwrap_or_default();
    hex::encode(&Sha256::new().chain_update(device.as_bytes()).chain_update([0]).chain_update(content.as_bytes()).finalize()[..16])
}

fn read_index(dir: &Path) -> Vec<IndexLine> {
    fs::read_to_string(dir.join(INDEX_FILE))
        .unwrap_or_default()
        .lines()
        .filter_map(|l| serde_json::from_str::<IndexLine>(l).ok())
        .collect()
}

/// Every read of a secret in the other devices' entries read so far: name and time.
pub fn index_reads(dir: &Path) -> Vec<(String, DateTime<Utc>)> {
    let mut out = Vec::new();
    for l in read_index(dir) {
        if is_read(&l.entry) {
            if let Some(t) = time_of(&l.entry) {
                out.extend(secrets_of(&l.entry).map(|n| (n.to_string(), t.with_timezone(&Utc))));
            }
        }
    }
    out
}

fn write_index(dir: &Path, lines: &[IndexLine]) -> Result<()> {
    let mut body = String::new();
    for l in lines {
        body.push_str(&serde_json::to_string(l).unwrap());
        body.push('\n');
    }
    super::write_atomic(&dir.join(INDEX_FILE), body.as_bytes())
}

/// Reads the other trusted devices' activity files, verifies them and adds what's new to the index.
/// Deletes the files of devices the roster removed, and prunes the index.
pub(super) fn merge(dev: &Device, store: &dyn SyncStore, config: &SyncConfig, t: &Trust, roster: &Roster, now: DateTime<Utc>) -> Result<Merged> {
    let dir = &dev.data_dir;
    let me = config.device_id.as_str();
    let mut st = LocalState::load(dir);
    let mut out = Merged::default();
    let cutoff = cutoff_of(now, retention_days(dir));
    let cutoff_month = month_of(cutoff);

    for d in roster.devices.iter().filter(|d| d.id != me) {
        st.devices.insert(d.id.clone(), Known { name: d.name.clone(), removed: false });
    }
    for (id, k) in st.devices.iter_mut() {
        if roster.device(id).is_none() {
            k.removed = true;
        }
    }

    let mut index = read_index(dir);
    let mut ids: BTreeSet<String> = index.iter().map(|l| l.id.clone()).collect();
    let mut reads: Vec<(String, DateTime<Utc>)> = Vec::new();
    let listed = store.list(DEVICES_DIR).unwrap_or_default();
    let mut present = BTreeSet::new();
    for f in &listed {
        let Some((id, month)) = parse_name(&f.name) else { continue };
        if id == me {
            continue;
        }
        let rel = format!("{DEVICES_DIR}/{}", f.name);
        if roster.removed.contains(&id) {
            let _ = store.delete(&rel);
            continue;
        }
        // Only devices on the roster are read, with the key the roster has for them.
        let Some(d) = roster.device(&id) else { continue };
        if month < cutoff_month || f.size as usize > MAX_FILE_BYTES {
            continue;
        }
        present.insert(f.name.clone());
        if st.read.get(&f.name).is_some_and(|r| r.version == f.version && !f.version.is_empty()) {
            continue;
        }
        let Some(data) = store.read(&rel)? else { continue };
        let (blocks, problem) = verify_blocks(&data, &d.sign, &config.vault, &id, &month);
        if let Some(p) = problem {
            out.problems.push(format!("{} ({month}): {p}", d.name));
        }
        let start = match st.read.get(&f.name) {
            Some(r) if r.blocks > 0 => {
                if blocks.get(r.blocks as usize - 1).is_some_and(|b| b.hash == r.hash) {
                    r.blocks as usize
                } else {
                    out.problems.push(format!("{} ({month}): the file was started again; entries already read are kept", d.name));
                    0
                }
            }
            _ => 0,
        };
        // How far this file is read. A block this device can't open yet (written under a vault key
        // that hasn't reached it: the folder can deliver a device's activity before the device file
        // with the new key) stops the reading there, so a later sync starts from it again.
        let mut done = start;
        let mut stalled = false;
        for b in blocks.iter().skip(start) {
            let Some(vk) = t.key(b.header.key_epoch) else {
                out.problems.push(format!("{} ({month}): block {} is under a vault key this device doesn't have yet", d.name, b.header.seq + 1));
                stalled = true;
                break;
            };
            match open_block(b, &activity_key(&vk)) {
                Ok(entries) => {
                    let mut ahead = 0;
                    for e in entries.into_iter().filter(|e| e.is_object()) {
                        if time_of(&e).is_none_or(|t| t < cutoff) {
                            continue;
                        }
                        if time_of(&e).is_some_and(|t| t > now + Duration::hours(MAX_AHEAD_HOURS)) {
                            ahead += 1;
                            continue;
                        }
                        let eid = entry_id(&id, &e);
                        if ids.insert(eid.clone()) {
                            if is_read(&e) {
                                if let Some(t) = time_of(&e) {
                                    let t = t.with_timezone(&Utc);
                                    reads.extend(secrets_of(&e).map(|n| (n.to_string(), t)));
                                }
                            }
                            index.push(IndexLine { id: eid, device: id.clone(), entry: e });
                            out.received += 1;
                        }
                    }
                    if ahead > 0 {
                        out.problems.push(format!("{} ({month}): block {}: {ahead} entries dated in the future left out", d.name, b.header.seq + 1));
                    }
                }
                Err(e) => {
                    out.problems.push(format!("{} ({month}): block {}: {e}", d.name, b.header.seq + 1));
                    stalled = true;
                    break;
                }
            }
            done += 1;
        }
        // Stalled: no version, so the next sync reads the file again even if it hasn't changed.
        st.read.insert(
            f.name.clone(),
            ReadTip {
                version: if stalled { String::new() } else { f.version.clone() },
                blocks: done as u64,
                hash: done.checked_sub(1).and_then(|i| blocks.get(i)).map(|b| b.hash.clone()).unwrap_or_default(),
            },
        );
    }
    st.read.retain(|name, _| present.contains(name));

    // Other devices' reads count as uses here too (see crate::last_used).
    let _ = crate::last_used::note(dir, reads.iter().map(|(n, t)| (n.as_str(), *t)));

    let before = index.len();
    let ahead = now + Duration::hours(MAX_AHEAD_HOURS);
    index.retain(|l| time_of(&l.entry).is_some_and(|t| t >= cutoff && t <= ahead));
    if out.received > 0 || index.len() != before || !dir.join(INDEX_FILE).exists() {
        write_index(dir, &index)?;
    }
    st.save(dir)?;
    Ok(out)
}

/// Forgets this device's shared activity bookkeeping and the other devices' entries (when it stops
/// syncing).
pub(super) fn forget_local(dir: &Path) {
    let _ = fs::remove_file(dir.join(STATE_FILE));
    let _ = fs::remove_file(dir.join(INDEX_FILE));
}

// ---------------------------------------------------------------------------- queries

/// An entry from another device, as the index has it.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SharedEntry {
    pub device_id: String,
    pub device_name: String,
    /// The device isn't on the roster any more: its entries stay, nothing new is read.
    pub removed: bool,
    /// The audit log line as that device wrote it.
    pub entry: Value,
}

/// The other devices' entries, newest first (at most `limit`).
pub fn shared_entries(dir: &Path, limit: usize) -> Vec<SharedEntry> {
    all_shared(dir).iter().take(limit).cloned().collect()
}

/// A file's size and time, to tell when it changed.
type Stamp = Option<(u64, std::time::SystemTime)>;

fn stamp(path: &Path) -> Stamp {
    let m = fs::metadata(path).ok()?;
    Some((m.len(), m.modified().ok()?))
}

/// Every entry in the index, newest first. Kept in memory until the index (or the device names)
/// change: the Activity view, its alerts and "which devices read this" all ask often, and a year of
/// several devices' activity is a lot to read and sort each time.
fn all_shared(dir: &Path) -> std::sync::Arc<Vec<SharedEntry>> {
    type Cached = (std::path::PathBuf, Stamp, Stamp, std::sync::Arc<Vec<SharedEntry>>);
    static CACHE: std::sync::Mutex<Option<Cached>> = std::sync::Mutex::new(None);
    let (index_stamp, state_stamp) = (stamp(&dir.join(INDEX_FILE)), stamp(&dir.join(STATE_FILE)));
    let mut cache = CACHE.lock().unwrap_or_else(|p| p.into_inner());
    if let Some((d, i, s, entries)) = cache.as_ref() {
        if d == dir && *i == index_stamp && *s == state_stamp && index_stamp.is_some() {
            return entries.clone();
        }
    }
    let st = LocalState::load(dir);
    let mut lines = read_index(dir);
    lines.sort_by_key(|l| std::cmp::Reverse(time_of(&l.entry)));
    let entries: std::sync::Arc<Vec<SharedEntry>> = std::sync::Arc::new(
        lines
            .into_iter()
            .map(|l| {
                let known = st.devices.get(&l.device);
                SharedEntry {
                    device_name: known.map(|k| k.name.clone()).unwrap_or_else(|| short_id(&l.device)),
                    removed: known.is_none_or(|k| k.removed),
                    device_id: l.device,
                    entry: l.entry,
                }
            })
            .collect(),
    );
    *cache = Some((dir.to_path_buf(), index_stamp, state_stamp, entries.clone()));
    entries
}

fn short_id(id: &str) -> String {
    format!("Device {}", &id[..id.len().min(6)])
}

/// Whether an audit line is a read of a secret's value (by you or an agent): not a change, and not
/// a sync or settings note.
pub fn is_read(v: &Value) -> bool {
    if crate::changes::is_change(v) {
        return false;
    }
    is_read_operation(v.get("operation").and_then(Value::as_str).unwrap_or(""))
}

/// Whether an audit operation reads a secret's value (by you or an agent).
pub fn is_read_operation(op: &str) -> bool {
    matches!(op, "get" | "run" | "fill" | "call" | "passkey used") || op.starts_with("run ")
}

fn secrets_of(v: &Value) -> impl Iterator<Item = &str> {
    v.get("secrets").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str)
}

/// One device's reads over a period: for "which devices read this secret?".
#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct DeviceReads {
    pub device_id: String,
    pub device_name: String,
    pub this_device: bool,
    pub removed: bool,
    /// How many reads.
    pub reads: usize,
    /// How many different secrets they read.
    pub secrets: usize,
    pub last: Option<DateTime<FixedOffset>>,
}

/// Which devices read `secret` (any secret, without one) in the last `days` days, most reads first.
/// Devices that read nothing aren't listed. This device's reads come from its own log, the others'
/// from what they shared: a device that keeps its activity local, or left entries out, reads as less.
pub fn readers(dev: &Device, secret: Option<&str>, days: i64, now: DateTime<Utc>) -> Vec<DeviceReads> {
    let dir = &dev.data_dir;
    let since = now - Duration::days(days.max(1));
    let config = super::load_config(dev).ok().flatten();
    let mut by: BTreeMap<String, (DeviceReads, BTreeSet<String>)> = BTreeMap::new();
    let mut add = |id: &str, name: String, this: bool, removed: bool, v: &Value| {
        let Some(t) = time_of(v) else { return };
        if t < since || !is_read(v) {
            return;
        }
        let names: Vec<&str> = secrets_of(v).filter(|s| secret.is_none_or(|w| crate::eq_ic(s, w))).collect();
        if names.is_empty() {
            return;
        }
        let e = by.entry(id.to_string()).or_insert_with(|| {
            (DeviceReads { device_id: id.to_string(), device_name: name, this_device: this, removed, reads: 0, secrets: 0, last: None }, BTreeSet::new())
        });
        e.0.reads += 1;
        e.0.last = e.0.last.max(Some(t));
        e.1.extend(names.iter().map(|s| s.to_lowercase()));
    };
    let (my_id, my_name) = config.as_ref().map(|c| (c.device_id.clone(), c.device_name.clone())).unwrap_or_else(|| (String::new(), "This device".into()));
    for l in audit_lines(dir) {
        if let Ok(v) = serde_json::from_str::<Value>(&l) {
            add(&my_id, my_name.clone(), true, false, &v);
        }
    }
    if config.is_some() {
        for e in all_shared(dir).iter() {
            add(&e.device_id, e.device_name.clone(), false, e.removed, &e.entry);
        }
    }
    let mut out: Vec<DeviceReads> = by
        .into_values()
        .map(|(mut r, s)| {
            r.secrets = s.len();
            r
        })
        .collect();
    out.sort_by(|a, b| b.reads.cmp(&a.reads).then(b.last.cmp(&a.last)));
    out
}

/// Something unusual in another device's activity.
#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Alert {
    pub device_id: String,
    pub device_name: String,
    /// "burst": many reads within minutes. "hours": reads at hours that device doesn't usually read at.
    pub kind: String,
    /// The burst's start, or the latest read at an unusual hour.
    pub at: DateTime<FixedOffset>,
    pub count: usize,
    pub message: String,
}

/// Reads within this many minutes count towards a burst.
const BURST_MINUTES: i64 = 10;
/// This many reads in [`BURST_MINUTES`] is a burst.
const BURST_READS: usize = 30;
/// Alerts look at this many recent days.
const ALERT_DAYS: i64 = 7;
/// Unusual hours need this much history (reads in the 30 days before) to say what's usual.
const USUAL_MIN_READS: usize = 50;

/// Bursts of reads, and reads at unusual hours, on your other devices in the last week. Hours are
/// the device's own local time (as its entries carry it), and "usual" is the 30 days before.
pub fn alerts(dir: &Path, now: DateTime<Utc>) -> Vec<Alert> {
    let recent_from = now - Duration::days(ALERT_DAYS);
    let history_from = recent_from - Duration::days(30);
    let mut by: HashMap<String, (String, Vec<DateTime<FixedOffset>>)> = HashMap::new();
    for e in all_shared(dir).iter() {
        if e.removed || !is_read(&e.entry) {
            continue;
        }
        let Some(t) = time_of(&e.entry) else { continue };
        if t >= history_from {
            by.entry(e.device_id.clone()).or_insert_with(|| (e.device_name.clone(), Vec::new())).1.push(t);
        }
    }
    let mut out = Vec::new();
    for (id, (name, mut times)) in by {
        times.sort();
        let (history, recent): (Vec<_>, Vec<_>) = times.into_iter().partition(|t| *t < recent_from);

        // Bursts: the busiest window, once per device.
        let mut best: Option<(DateTime<FixedOffset>, usize)> = None;
        let mut j = 0;
        for i in 0..recent.len() {
            while recent[j] < recent[i] - Duration::minutes(BURST_MINUTES) {
                j += 1;
            }
            let n = i - j + 1;
            if n >= BURST_READS && best.is_none_or(|(_, b)| n > b) {
                best = Some((recent[j], n));
            }
        }
        if let Some((at, n)) = best {
            out.push(Alert {
                device_id: id.clone(),
                device_name: name.clone(),
                kind: "burst".into(),
                at,
                count: n,
                message: format!("{name} read secrets {n} times within {BURST_MINUTES} minutes."),
            });
        }

        // Unusual hours: reads in an hour (with the hours either side) it never read in before.
        if history.len() >= USUAL_MIN_READS {
            let mut usual = [false; 24];
            for t in &history {
                let h = t.hour() as usize;
                for d in [23, 0, 1] {
                    usual[(h + d) % 24] = true;
                }
            }
            let odd: Vec<&DateTime<FixedOffset>> = recent.iter().filter(|t| !usual[t.hour() as usize]).collect();
            if let Some(last) = odd.last() {
                out.push(Alert {
                    device_id: id.clone(),
                    device_name: name.clone(),
                    kind: "hours".into(),
                    at: **last,
                    count: odd.len(),
                    message: format!(
                        "{name} read secrets at {} its time, an hour it doesn't usually use them ({} time{} this week).",
                        last.format("%H:%M"),
                        odd.len(),
                        if odd.len() == 1 { "" } else { "s" }
                    ),
                });
            }
        }
    }
    out.sort_by(|a, b| b.at.cmp(&a.at));
    out
}

#[cfg(test)]
mod tests {
    use super::super::{approve, create, join, join_code, load_trust, remove_device_in, sync, FsStore};
    use super::*;
    use crate::store::SecretStore;
    use crate::testing;
    use std::path::PathBuf;

    fn device() -> Device {
        let dir = testing::setup();
        let prefix = testing::prefix();
        Device { store: SecretStore::new(Some(&dir), Some(&prefix)), data_dir: dir }
    }

    fn folder() -> PathBuf {
        let d = std::env::temp_dir().join(format!("keylo-activity-test-{}", uuid::Uuid::new_v4().simple()));
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn id_of(dev: &Device) -> String {
        super::super::load_config(dev).unwrap().unwrap().device_id
    }

    /// A desktop and a laptop syncing through one folder.
    fn pair() -> (Device, Device, PathBuf) {
        let (a, b, f) = (device(), device(), folder());
        create(&a, &f, "Desktop").unwrap();
        join(&b, &f, "Laptop", &join_code(&a).unwrap()).unwrap();
        approve(&a, &id_of(&b)).unwrap();
        sync(&b).unwrap();
        sync(&a).unwrap();
        (a, b, f)
    }

    fn read(dev: &Device, secret: &str) {
        crate::access::audit_in(&dev.data_dir, "get", &[secret.to_string()], None, "you (app)").unwrap();
    }

    /// The other devices' reads of `secret` as `dev`'s index has them.
    fn reads_of(dev: &Device, secret: &str) -> Vec<SharedEntry> {
        shared_entries(&dev.data_dir, usize::MAX)
            .into_iter()
            .filter(|e| is_read(&e.entry) && secrets_of(&e.entry).any(|s| s == secret))
            .collect()
    }

    fn file_of(f: &Path, dev: &Device) -> PathBuf {
        f.join(DEVICES_DIR).join(format!("{}.{}.{EXT}", id_of(dev), month_of(Utc::now())))
    }

    #[test]
    fn a_device_reads_another_devices_activity_once() {
        let (a, b, f) = pair();
        read(&a, "dev/api");
        let r = sync(&a).unwrap();
        assert!(r.activity_sent >= 1);
        // The log in the folder is encrypted: the secret's name isn't in it.
        let data = fs::read(file_of(&f, &a)).unwrap();
        assert!(!data.windows(7).any(|w| w == b"dev/api"));

        let r = sync(&b).unwrap();
        assert!(r.activity_received >= 1 && r.activity_problems.is_empty(), "{:?}", r.activity_problems);
        let got = reads_of(&b, "dev/api");
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].device_name, "Desktop");
        assert!(!got[0].removed);
        // The desktop's read is a use of the secret on the laptop too.
        assert_eq!(crate::last_used::of(&b.data_dir, "dev/api"), crate::last_used::of(&a.data_dir, "dev/api"));
        assert!(crate::last_used::of(&b.data_dir, "dev/api").is_some());

        // Reading again adds nothing; a second read on the desktop is a second block, read once.
        assert_eq!(sync(&b).unwrap().activity_received, 0);
        read(&a, "dev/api");
        sync(&a).unwrap();
        sync(&b).unwrap();
        assert_eq!(reads_of(&b, "dev/api").len(), 2);
        let (blocks, problem) = verify_blocks(&fs::read(file_of(&f, &a)).unwrap(), &load_trust(&a).unwrap().device.as_ref().unwrap().open().unwrap().public.sign, &super::super::load_config(&a).unwrap().unwrap().vault, &id_of(&a), &month_of(Utc::now()));
        assert!(problem.is_none() && blocks.len() >= 2);

        // Which devices read it: the desktop, from what it shared; the laptop's own reads from its log.
        read(&b, "dev/api");
        let who = readers(&b, Some("DEV/API"), 30, Utc::now());
        assert_eq!(who.len(), 2);
        let desktop = who.iter().find(|w| !w.this_device).unwrap();
        assert_eq!((desktop.device_name.as_str(), desktop.reads, desktop.secrets), ("Desktop", 2, 1));
        assert!(who.iter().any(|w| w.this_device && w.reads == 1 && w.device_name == "Laptop"));
        assert!(readers(&b, Some("dev/other"), 30, Utc::now()).is_empty());
    }

    #[test]
    fn shared_entries_name_the_programs_and_agent_but_not_their_paths() {
        let (a, b, _f) = pair();
        {
            let procs = vec![
                crate::caller::ProcessInfo { name: "node".into(), pid: 41, path: Some("/home/jane/.nvm/bin/node".into()), script: Some("/home/jane/.npm/@anthropic-ai/claude-code/cli.js".into()) },
                crate::caller::ProcessInfo { name: "zsh".into(), pid: 40, path: Some("/bin/zsh".into()), script: None },
            ];
            let _who = crate::access::on_behalf_of(procs);
            crate::access::audit_in(&a.data_dir, "run", &["dev/shared".to_string()], None, "access key").unwrap();
        }
        // This device keeps the paths.
        let own = fs::read_to_string(crate::access::audit_path_in(&a.data_dir)).unwrap();
        assert!(own.contains("/home/jane/.nvm/bin/node"));
        sync(&a).unwrap();
        sync(&b).unwrap();
        let got = reads_of(&b, "dev/shared");
        assert_eq!(got.len(), 1);
        let e = &got[0].entry;
        assert_eq!(e["agent"], "Claude Code");
        assert_eq!(e["processes"][0], serde_json::json!({ "name": "node", "pid": 41 }));
        assert!(!e.to_string().contains("jane"));
    }

    #[test]
    fn a_block_this_device_cant_open_yet_is_read_again_later() {
        let (a, b, f) = pair();
        read(&a, "dev/one");
        sync(&a).unwrap();
        let path = file_of(&f, &a);
        let good = fs::read(&path).unwrap();

        // The desktop's next block, under a vault key the laptop doesn't have yet, then one under the
        // current key.
        let t = load_trust(&a).unwrap();
        let config = super::super::load_config(&a).unwrap().unwrap();
        let r = t.roster().unwrap();
        let keys = t.device.as_ref().unwrap().open().unwrap();
        let month = month_of(Utc::now());
        let (blocks, _) = verify_blocks(&good, &keys.public.sign, &config.vault, &config.device_id, &month);
        let key = activity_key(&t.key(r.key_epoch).unwrap());
        let entry = |name: &str| serde_json::json!({ "time": chrono::Local::now().to_rfc3339(), "operation": "get", "secrets": [name], "via": "you (app)" });
        let mut data = good.clone();
        let mut prev = blocks.last().unwrap().hash.clone();
        for (i, (epoch, name)) in [(r.key_epoch + 1, "dev/two"), (r.key_epoch, "dev/three")].into_iter().enumerate() {
            let header = BlockHeader {
                vault: config.vault.clone(),
                device: config.device_id.clone(),
                month: month.clone(),
                seq: (blocks.len() + i) as u64,
                prev: prev.clone(),
                key_epoch: epoch,
                count: 1,
                written: Utc::now(),
            };
            let block = seal_block(&keys, &header, &key, &[entry(name)]).unwrap();
            prev = hex::encode(Sha256::digest(&block));
            data.extend_from_slice(&block);
        }
        fs::write(&path, &data).unwrap();

        // The laptop reads up to that block and stops there: nothing after it is skipped for good.
        let r = sync(&b).unwrap();
        assert!(r.activity_problems.iter().any(|p| p.contains("doesn't have yet")), "{:?}", r.activity_problems);
        assert_eq!(reads_of(&b, "dev/one").len(), 1);
        assert!(reads_of(&b, "dev/three").is_empty());
        let st = LocalState::load(&b.data_dir);
        let tip = st.read.values().next().unwrap();
        assert_eq!((tip.blocks, tip.version.as_str()), (blocks.len() as u64, ""));

        // The next sync tries that block again, though the file hasn't changed.
        let r = sync(&b).unwrap();
        assert!(r.activity_problems.iter().any(|p| p.contains("doesn't have yet")), "{:?}", r.activity_problems);
    }

    #[test]
    fn an_older_copy_of_a_devices_own_file_keeps_its_blocks_and_sends_the_rest_again() {
        let (a, b, f) = pair();
        read(&a, "dev/one");
        sync(&a).unwrap();
        let path = file_of(&f, &a);
        let older = fs::read(&path).unwrap();
        read(&a, "dev/two");
        sync(&a).unwrap();

        // The folder brings back the older copy before the laptop reads the second block.
        fs::write(&path, &older).unwrap();
        read(&a, "dev/three");
        sync(&a).unwrap();
        let data = fs::read(&path).unwrap();
        assert!(data.starts_with(&older), "the blocks that were there are kept");
        assert!(data.len() > older.len());

        sync(&b).unwrap();
        for s in ["dev/one", "dev/two", "dev/three"] {
            assert_eq!(reads_of(&b, s).len(), 1, "{s}");
        }
    }

    #[test]
    fn entries_dated_far_ahead_are_left_out() {
        let (a, b, f) = pair();
        read(&a, "dev/now");
        sync(&a).unwrap();
        let path = file_of(&f, &a);
        let good = fs::read(&path).unwrap();
        let t = load_trust(&a).unwrap();
        let config = super::super::load_config(&a).unwrap().unwrap();
        let r = t.roster().unwrap();
        let keys = t.device.as_ref().unwrap().open().unwrap();
        let month = month_of(Utc::now());
        let (blocks, _) = verify_blocks(&good, &keys.public.sign, &config.vault, &config.device_id, &month);
        let later = (chrono::Local::now() + Duration::days(3)).to_rfc3339();
        let header = BlockHeader {
            vault: config.vault.clone(),
            device: config.device_id.clone(),
            month,
            seq: blocks.len() as u64,
            prev: blocks.last().unwrap().hash.clone(),
            key_epoch: r.key_epoch,
            count: 1,
            written: Utc::now(),
        };
        let entry = serde_json::json!({ "time": later, "operation": "get", "secrets": ["dev/later"], "via": "you (app)" });
        let block = seal_block(&keys, &header, &activity_key(&t.key(r.key_epoch).unwrap()), &[entry]).unwrap();
        fs::write(&path, [good, block].concat()).unwrap();

        let r = sync(&b).unwrap();
        assert!(r.activity_problems.iter().any(|p| p.contains("in the future")), "{:?}", r.activity_problems);
        assert_eq!(reads_of(&b, "dev/now").len(), 1);
        assert!(reads_of(&b, "dev/later").is_empty());
    }

    #[test]
    fn a_changed_or_forged_block_is_left_out() {
        let (a, b, f) = pair();
        read(&a, "dev/one");
        sync(&a).unwrap();
        let path = file_of(&f, &a);
        let good = fs::read(&path).unwrap();

        // One bit changed in the encrypted entries: the signature no longer matches.
        let mut bad = good.clone();
        let n = bad.len();
        bad[n - SIG_LEN - 5] ^= 1;
        fs::write(&path, &bad).unwrap();
        let r = sync(&b).unwrap();
        assert!(r.activity_problems.iter().any(|p| p.contains("isn't signed")), "{:?}", r.activity_problems);
        assert!(reads_of(&b, "dev/one").is_empty());

        // A block another key signed, added to the desktop's file: the desktop's own blocks are read,
        // the forged one isn't.
        let t = load_trust(&a).unwrap();
        let config = super::super::load_config(&a).unwrap().unwrap();
        let r = t.roster().unwrap();
        let month = month_of(Utc::now());
        let (blocks, _) = verify_blocks(&good, &t.device.as_ref().unwrap().open().unwrap().public.sign, &config.vault, &config.device_id, &month);
        let stranger = trust::StoredKeys::generate().unwrap().open().unwrap();
        let header = BlockHeader {
            vault: config.vault.clone(),
            device: config.device_id.clone(),
            month: month.clone(),
            seq: blocks.len() as u64,
            prev: blocks.last().unwrap().hash.clone(),
            key_epoch: r.key_epoch,
            count: 1,
            written: Utc::now(),
        };
        let forged_entry = serde_json::json!({ "time": chrono::Local::now().to_rfc3339(), "operation": "get", "secrets": ["dev/forged"], "via": "you (app)" });
        let forged = seal_block(&stranger, &header, &activity_key(&t.key(r.key_epoch).unwrap()), &[forged_entry]).unwrap();
        fs::write(&path, [good.clone(), forged].concat()).unwrap();
        let r = sync(&b).unwrap();
        assert!(r.activity_problems.iter().any(|p| p.contains(&format!("block {}", blocks.len() + 1))), "{:?}", r.activity_problems);
        assert_eq!(reads_of(&b, "dev/one").len(), 1);
        assert!(reads_of(&b, "dev/forged").is_empty());

        // The laptop's own key can't speak for the desktop either.
        let laptop = load_trust(&b).unwrap().device.as_ref().unwrap().open().unwrap();
        let as_laptop = seal_block(&laptop, &header, &activity_key(&t.key(r_epoch(&t)).unwrap()), &[serde_json::json!({ "time": chrono::Local::now().to_rfc3339(), "operation": "get", "secrets": ["dev/forged"] })]).unwrap();
        fs::write(&path, [good, as_laptop].concat()).unwrap();
        sync(&b).unwrap();
        assert!(reads_of(&b, "dev/forged").is_empty());
    }

    fn r_epoch(t: &Trust) -> u64 {
        t.roster().unwrap().key_epoch
    }

    #[test]
    fn a_rewritten_file_adds_nothing_twice_and_keeps_what_was_read() {
        let (a, b, f) = pair();
        read(&a, "dev/x");
        sync(&a).unwrap();
        sync(&b).unwrap();
        assert_eq!(reads_of(&b, "dev/x").len(), 1);

        // The desktop's file is replaced by one without that entry (it starts again, from a later
        // read only): the laptop keeps the entry it read, and doesn't count the new one twice.
        fs::remove_file(file_of(&f, &a)).unwrap();
        read(&a, "dev/y");
        sync(&a).unwrap();
        let r = sync(&b).unwrap();
        assert!(r.activity_problems.iter().any(|p| p.contains("started again")), "{:?}", r.activity_problems);
        assert_eq!(reads_of(&b, "dev/x").len(), 1);
        assert_eq!(reads_of(&b, "dev/y").len(), 1);

        // The desktop forgets what it published and shares everything again: nothing new arrives.
        fs::remove_file(a.data_dir.join(STATE_FILE)).unwrap();
        fs::remove_file(file_of(&f, &a)).unwrap();
        sync(&a).unwrap();
        sync(&b).unwrap();
        assert_eq!(reads_of(&b, "dev/x").len(), 1);
        assert_eq!(reads_of(&b, "dev/y").len(), 1);
    }

    #[test]
    fn a_removed_devices_entries_stay_and_its_files_go() {
        let (a, b, f) = pair();
        read(&b, "dev/stolen");
        sync(&b).unwrap();
        let laptop_file = file_of(&f, &b);
        let old = fs::read(&laptop_file).unwrap();
        sync(&a).unwrap();
        assert_eq!(reads_of(&a, "dev/stolen").len(), 1);

        remove_device_in(&a, &FsStore::new(&f), &id_of(&b)).unwrap();
        assert!(!laptop_file.exists(), "the removed device's activity is deleted from the folder");
        let got = reads_of(&a, "dev/stolen");
        assert_eq!(got.len(), 1);
        assert!(got[0].removed && got[0].device_name == "Laptop");
        let who = readers(&a, Some("dev/stolen"), 30, Utc::now());
        assert!(who[0].removed);

        // Its file put back (by the removed device, or the folder) isn't read, and goes again.
        fs::write(&laptop_file, &old).unwrap();
        fs::remove_file(a.data_dir.join(INDEX_FILE)).unwrap();
        sync(&a).unwrap();
        assert!(reads_of(&a, "dev/stolen").is_empty());
        assert!(!laptop_file.exists());
    }

    #[test]
    fn old_months_are_pruned() {
        let (a, b, f) = pair();
        // A file of the desktop's from long ago, and an old entry in the laptop's index.
        let old_name = f.join(DEVICES_DIR).join(format!("{}.2020-01.{EXT}", id_of(&a)));
        fs::write(&old_name, empty_file()).unwrap();
        let old = IndexLine { id: "x".into(), device: id_of(&a), entry: serde_json::json!({ "time": "2020-01-05T10:00:00+00:00", "operation": "get", "secrets": ["dev/old"] }) };
        let mut index = read_index(&b.data_dir);
        index.push(old);
        write_index(&b.data_dir, &index).unwrap();
        // An audit line older than the retention isn't shared at all.
        fs::write(
            crate::access::audit_path_in(&a.data_dir),
            format!("{}\n", serde_json::json!({ "time": "2020-01-05T10:00:00+00:00", "operation": "get", "secrets": ["dev/ancient"], "via": "you" })),
        )
        .unwrap();
        fs::remove_file(a.data_dir.join(STATE_FILE)).unwrap();
        read(&a, "dev/new");

        sync(&a).unwrap();
        assert!(!old_name.exists(), "the device deletes its own old months");
        sync(&b).unwrap();
        assert!(reads_of(&b, "dev/old").is_empty(), "the index drops old entries");
        assert!(reads_of(&b, "dev/ancient").is_empty());
        assert_eq!(reads_of(&b, "dev/new").len(), 1);
    }

    #[test]
    fn local_only_shares_nothing_and_takes_back_what_it_shared() {
        let (a, b, f) = pair();
        read(&a, "dev/before");
        sync(&a).unwrap();
        assert!(file_of(&f, &a).exists());

        let mut c = KeyloConfig::load_from(&a.data_dir).unwrap();
        set_local_only(&mut c, true);
        c.save_to(&a.data_dir).unwrap();
        assert!(local_only(&KeyloConfig::load_from(&a.data_dir).unwrap()));
        read(&a, "dev/private");
        assert_eq!(sync(&a).unwrap().activity_sent, 0);
        assert!(!file_of(&f, &a).exists(), "what it shared is deleted");
        sync(&b).unwrap();
        assert!(reads_of(&b, "dev/private").is_empty());

        // It still reads the others'.
        read(&b, "dev/laptop");
        sync(&b).unwrap();
        sync(&a).unwrap();
        assert_eq!(reads_of(&a, "dev/laptop").len(), 1);

        // Turned off again: what happened meanwhile stays local; new activity is shared.
        let mut c = KeyloConfig::load_from(&a.data_dir).unwrap();
        set_local_only(&mut c, false);
        c.save_to(&a.data_dir).unwrap();
        read(&a, "dev/after");
        sync(&a).unwrap();
        sync(&b).unwrap();
        assert!(reads_of(&b, "dev/private").is_empty());
        assert_eq!(reads_of(&b, "dev/after").len(), 1);
    }

    #[test]
    fn bursts_and_unusual_hours_on_another_device_are_flagged() {
        let dir = testing::setup();
        let now = Utc::now();
        let mut st = LocalState::default();
        st.devices.insert("ab12".into(), Known { name: "Laptop".into(), removed: false });
        st.save(&dir).unwrap();
        let tz = FixedOffset::east_opt(0).unwrap();
        let mut lines = Vec::new();
        let mut push = |t: DateTime<Utc>, n: usize| {
            let entry = serde_json::json!({ "time": t.with_timezone(&tz).to_rfc3339(), "operation": "get", "secrets": [format!("dev/s{n}")] });
            lines.push(IndexLine { id: format!("{n}"), device: "ab12".into(), entry });
        };
        // History: 60 reads at 10:00 over the month before last week.
        let base = (now - Duration::days(20)).date_naive().and_hms_opt(10, 0, 0).unwrap().and_utc();
        for i in 0..60 {
            push(base - Duration::days(i % 15), i as usize);
        }
        // This week: 40 reads within 5 minutes at 03:00.
        let night = (now - Duration::days(2)).date_naive().and_hms_opt(3, 0, 0).unwrap().and_utc();
        for i in 0..40 {
            push(night + Duration::seconds(7 * i), 100 + i as usize);
        }
        write_index(&dir, &lines).unwrap();
        let a = alerts(&dir, now);
        let burst = a.iter().find(|x| x.kind == "burst").expect("a burst");
        assert_eq!((burst.device_name.as_str(), burst.count), ("Laptop", 40));
        let hours = a.iter().find(|x| x.kind == "hours").expect("unusual hours");
        assert_eq!(hours.count, 40);

        // A removed device's entries don't raise alerts, and quiet use raises none.
        let mut st = LocalState::load(&dir);
        st.devices.get_mut("ab12").unwrap().removed = true;
        st.save(&dir).unwrap();
        assert!(alerts(&dir, now).is_empty());
    }

    #[test]
    fn names_and_reads() {
        assert_eq!(parse_name("ab12.2026-12.keylo-activity"), Some(("ab12".into(), "2026-12".into())));
        assert_eq!(parse_name("ab12.keylo-sync"), None);
        assert_eq!(parse_name("zz.2026-12.keylo-activity"), None);
        assert_eq!(parse_name("ab12.2026-1x.keylo-activity"), None);
        assert!(is_read(&serde_json::json!({ "operation": "run", "secrets": ["a"] })));
        assert!(!is_read(&serde_json::json!({ "operation": "sync: remove device", "secrets": ["ab"] })));
        assert!(!is_read(&serde_json::json!({ "kind": "change", "operation": "update", "secrets": ["a"] })));
    }
}

/// Adversarial tests: activity files sit in the untrusted sync folder. Blocks are signed, chained
/// and bound to their device and month, so they can't be reordered, moved or replayed.
#[cfg(test)]
mod bad_actor {
    use super::super::{approve, create, join, join_code, sync};
    use super::*;
    use crate::store::SecretStore;
    use crate::testing;
    use std::path::PathBuf;

    fn device() -> Device {
        let dir = testing::setup();
        Device { store: SecretStore::new(Some(&dir), Some(&testing::prefix())), data_dir: dir }
    }

    fn id_of(dev: &Device) -> String {
        super::super::load_config(dev).unwrap().unwrap().device_id
    }

    fn pair() -> (Device, Device, PathBuf) {
        let (a, b, f) = (device(), device(), std::env::temp_dir().join(format!("keylo-activity-bad-{}", uuid::Uuid::new_v4().simple())));
        fs::create_dir_all(&f).unwrap();
        create(&a, &f, "Desktop").unwrap();
        join(&b, &f, "Laptop", &join_code(&a).unwrap()).unwrap();
        approve(&a, &id_of(&b)).unwrap();
        sync(&b).unwrap();
        sync(&a).unwrap();
        (a, b, f)
    }

    fn read(dev: &Device, secret: &str) {
        crate::access::audit_in(&dev.data_dir, "get", &[secret.to_string()], None, "you (app)").unwrap();
    }

    fn reads_of(dev: &Device, secret: &str) -> usize {
        shared_entries(&dev.data_dir, usize::MAX).into_iter().filter(|e| is_read(&e.entry) && secrets_of(&e.entry).any(|s| s == secret)).count()
    }

    fn file_of(f: &Path, dev: &Device, month: &str) -> PathBuf {
        f.join(DEVICES_DIR).join(format!("{}.{month}.{EXT}", id_of(dev)))
    }

    /// The desktop's file, ending with two blocks (reads of dev/one, then dev/two) the laptop hasn't
    /// read yet. Returns the file and the byte spans of those last two blocks.
    fn two_blocks() -> (Device, Device, PathBuf, Vec<u8>, [(usize, usize); 2]) {
        let (a, b, f) = pair();
        read(&a, "dev/one");
        sync(&a).unwrap();
        read(&a, "dev/two");
        sync(&a).unwrap();
        let data = fs::read(file_of(&f, &a, &month_of(Utc::now()))).unwrap();
        let (raw, problem) = split_blocks(&data);
        assert!(problem.is_none() && raw.len() >= 2);
        let mut at = 5;
        let spans: Vec<(usize, usize)> = raw
            .iter()
            .map(|r| {
                let len = r.signed.len() + r.sig.len();
                at += len;
                (at - len, at)
            })
            .collect();
        assert_eq!(at, data.len());
        let n = spans.len();
        (a, b, f, data, [spans[n - 2], spans[n - 1]])
    }

    // Attack: the folder swaps the order of a device's blocks. Defense: each block names its place
    // and the hash of the one before, so the reordered file isn't read past the first bad block.
    #[test]
    fn reordered_blocks_are_left_out() {
        let (a, b, f, data, spans) = two_blocks();
        let (s0, s1) = (spans[0], spans[1]);
        let mut swapped = data[..s0.0].to_vec();
        swapped.extend_from_slice(&data[s1.0..s1.1]);
        swapped.extend_from_slice(&data[s0.0..s0.1]);
        fs::write(file_of(&f, &a, &month_of(Utc::now())), &swapped).unwrap();
        let r = sync(&b).unwrap();
        assert!(r.activity_problems.iter().any(|p| p.contains("out of order")), "{:?}", r.activity_problems);
        assert_eq!(reads_of(&b, "dev/one") + reads_of(&b, "dev/two"), 0);
    }

    // Attack: a block dropped from the middle (hiding one read). Defense: the next block's chain link
    // no longer matches, so blocks after the gap are left out and the gap is reported. (A device can
    // still leave entries out of its own log: documented as a limit; this is the folder doing it.)
    #[test]
    fn a_block_removed_from_the_middle_is_reported() {
        let (a, b, f, data, spans) = two_blocks();
        let mut cut = data[..spans[0].0].to_vec();
        cut.extend_from_slice(&data[spans[1].0..]);
        fs::write(file_of(&f, &a, &month_of(Utc::now())), &cut).unwrap();
        let r = sync(&b).unwrap();
        assert!(r.activity_problems.iter().any(|p| p.contains("out of order")), "{:?}", r.activity_problems);
        assert_eq!(reads_of(&b, "dev/two"), 0);
    }

    // Attack: a device's genuine blocks copied into another device's file (to blame the other device
    // for the reads). Defense: blocks are signed by their device and name it, so they're left out.
    #[test]
    fn genuine_blocks_in_another_devices_file_are_left_out() {
        let (a, b, f, data, _) = two_blocks();
        // The desktop's blocks, under the laptop's name, read by the desktop.
        fs::write(file_of(&f, &b, &month_of(Utc::now())), &data).unwrap();
        let r = sync(&a).unwrap();
        assert!(r.activity_problems.iter().any(|p| p.contains("isn't signed")), "{:?}", r.activity_problems);
        assert_eq!(reads_of(&a, "dev/one"), 0);
    }

    // Attack: a month's file replayed under another month's name (so old reads look recent, or count
    // twice). Defense: each block names its month, so the copy is left out.
    #[test]
    fn a_file_replayed_under_another_month_is_left_out() {
        let (a, b, f, data, _) = two_blocks();
        sync(&b).unwrap();
        assert_eq!(reads_of(&b, "dev/one"), 1);
        let other = month_of(Utc::now() - Duration::days(31));
        fs::write(file_of(&f, &a, &other), &data).unwrap();
        let r = sync(&b).unwrap();
        assert!(r.activity_problems.iter().any(|p| p.contains("belongs to another file")), "{:?}", r.activity_problems);
        assert_eq!(reads_of(&b, "dev/one"), 1, "not counted twice");
    }

    // Attack: a file cut short in its last block, or with junk lengths. Defense: the whole blocks
    // before it are read, the rest is reported, nothing panics.
    #[test]
    fn a_cut_or_junk_file_reads_its_whole_blocks_only() {
        let (a, b, f, data, spans) = two_blocks();
        let path = file_of(&f, &a, &month_of(Utc::now()));
        fs::write(&path, &data[..spans[1].1 - 10]).unwrap();
        let r = sync(&b).unwrap();
        assert!(r.activity_problems.iter().any(|p| p.contains("cut short")), "{:?}", r.activity_problems);
        assert_eq!(reads_of(&b, "dev/one"), 1);
        assert_eq!(reads_of(&b, "dev/two"), 0);
        let mut junk = data[..spans[1].0].to_vec();
        junk.extend_from_slice(&u32::MAX.to_be_bytes());
        fs::write(&path, &junk).unwrap();
        let r = sync(&b).unwrap();
        assert!(r.errors.is_empty(), "{:?}", r.errors);
        for bad in [Vec::new(), b"KLAC".to_vec(), b"KLAC\x09".to_vec(), vec![0u8; 100]] {
            assert!(verify_blocks(&bad, "x", "v", "d", "m").0.is_empty());
        }
    }
}
