//! The phone's Activity: what happened on this phone (its own audit log), and on your other synced
//! devices (what they shared, as the last sync read it; see keylo_core::sync::activity). Names only,
//! never values. Plus alerts about the other devices, and the setting that keeps this phone's
//! activity to itself.

use keylo_core::config::KeyloConfig;
use keylo_core::sync::activity;
use serde_json::Value;

use crate::{ensure_unlocked, KeyloError, Result, Vault};

/// One entry in the Activity list.
#[derive(Debug, Clone, uniffi::Record)]
pub struct ActivityEntry {
    /// RFC 3339, with the offset of the device that wrote it.
    pub time: String,
    /// "use" (a secret was read or used) or "change" (the vault was changed).
    pub kind: String,
    /// What happened, in a line: "get: dev/api — you (app)".
    pub text: String,
    /// The secrets it names.
    pub secrets: Vec<String>,
    /// The device it happened on; None for this phone.
    pub device: Option<String>,
    /// That device was removed from sync since (its entries stay).
    pub device_removed: bool,
}

/// Something unusual on another device this week.
#[derive(Debug, Clone, uniffi::Record)]
pub struct ActivityAlert {
    pub device: String,
    /// "burst" or "hours".
    pub kind: String,
    pub at: String,
    pub message: String,
}

fn time_of(v: &Value) -> Option<chrono::DateTime<chrono::FixedOffset>> {
    chrono::DateTime::parse_from_rfc3339(v.get("time")?.as_str()?).ok()
}

fn entry(v: &Value, device: Option<String>, removed: bool) -> ActivityEntry {
    let change = keylo_core::changes::is_change(v);
    ActivityEntry {
        time: v.get("time").and_then(Value::as_str).unwrap_or("").to_string(),
        kind: if change { "change" } else { "use" }.into(),
        text: keylo_core::changes::describe(v).trim_start_matches("change").trim_start_matches("use").trim().to_string(),
        secrets: v.get("secrets").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str).map(str::to_string).collect(),
        device,
        device_removed: removed,
    }
}

#[uniffi::export]
impl Vault {
    /// The newest `limit` entries (at most 2000), newest first: this phone's, and with `all_devices`
    /// the other synced devices' too.
    pub fn activity(&self, limit: u32, all_devices: bool) -> Result<Vec<ActivityEntry>> {
        ensure_unlocked()?;
        let limit = limit.clamp(1, 2000) as usize;
        let text = std::fs::read_to_string(keylo_core::access::audit_path_in(&self.dir)).unwrap_or_default();
        let mut out: Vec<(Option<chrono::DateTime<chrono::FixedOffset>>, ActivityEntry)> = text
            .lines()
            .rev()
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .take(limit)
            .map(|v| (time_of(&v), entry(&v, None, false)))
            .collect();
        if all_devices {
            // Only as far back as this phone's own list goes, when that was cut short.
            let from = if out.len() >= limit { out.last().and_then(|(t, _)| *t) } else { None };
            for e in activity::shared_entries(&self.dir, limit) {
                let t = time_of(&e.entry);
                if from.is_some_and(|f| t.is_none_or(|t| t < f)) {
                    continue;
                }
                out.push((t, entry(&e.entry, Some(e.device_name), e.removed)));
            }
            out.sort_by(|a, b| b.0.cmp(&a.0));
            out.truncate(limit);
        }
        Ok(out.into_iter().map(|(_, e)| e).collect())
    }

    /// Whether any other synced device shared activity with this phone (to offer "All devices").
    pub fn has_shared_activity(&self) -> bool {
        !activity::shared_entries(&self.dir, 1).is_empty()
    }

    /// Bursts of reads, and reads at unusual hours, on the other synced devices this week.
    pub fn activity_alerts(&self) -> Result<Vec<ActivityAlert>> {
        ensure_unlocked()?;
        Ok(activity::alerts(&self.dir, chrono::Utc::now())
            .into_iter()
            .map(|a| ActivityAlert { device: a.device_name, kind: a.kind, at: a.at.to_rfc3339(), message: a.message })
            .collect())
    }

    /// Whether this phone keeps its activity to itself (doesn't share it with your other devices).
    pub fn activity_local_only(&self) -> bool {
        KeyloConfig::load_from(&self.dir).map(|c| activity::local_only(&c)).unwrap_or(false)
    }

    /// Keeps this phone's activity to itself, or shares it again. Turning it on also takes what it
    /// already shared out of the sync folder, at the next sync.
    pub fn set_activity_local_only(&self, on: bool) -> Result<()> {
        ensure_unlocked()?;
        let mut config = KeyloConfig::load_from(&self.dir).unwrap_or_default();
        activity::set_local_only(&mut config, on);
        config.save_to(&self.dir).map_err(|e| KeyloError::Failed { message: format!("Couldn't save the setting: {e}") })
    }
}
