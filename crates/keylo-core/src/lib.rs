//! Keylo's OS-neutral core: the secret store format, secret types, settings, access keys, the
//! identity gate and the audit log.

pub mod access;
pub mod account_kind;
pub mod activity;
pub mod app_icons;
pub mod app_reads;
pub mod appearance;
pub mod last_used;
pub mod profile;
pub mod program_reads;
pub mod apps;
pub mod approval;
pub mod audit_chain;
pub mod backup;
pub mod binary;
pub mod browser;
pub mod caller;
pub mod categories;
pub mod changes;
pub mod category;
pub mod claude_code;
pub mod mcp_clients;
pub mod command;
pub mod config;
pub mod desktop_run;
pub mod diag;
pub mod doctor;
pub mod egress;
pub mod email_alias;
pub mod feedback;
/// Entry points for the fuzz targets in fuzz/ (not an API).
#[doc(hidden)]
pub mod fuzzing;
pub mod jsonrpc;
pub mod jwt;
pub mod error;
pub mod gate;
pub mod headless;
pub mod headless_ssh;
pub mod history;
pub mod icons;
pub mod import;
pub mod inference;
pub mod kdbx;
pub mod kdbx_export;
pub mod leaked;
pub mod mcp_notes;
pub mod links;
pub mod mfa;
pub mod net;
pub mod migrate;
pub mod panic_plan;
pub mod password;
pub mod password_change;
pub mod paper;
pub mod password_health;
pub mod passkey;
pub mod panic;
pub mod paths;
pub mod pem;
pub mod platform;
pub mod posture;
pub mod pm_export;
pub mod sandbox;
pub mod sandbox_appcontainer;
pub mod policy;
pub mod sandbox_landlock;
pub mod sandbox_lock;
pub mod sandbox_profiles;
pub mod sandbox_sweep;
pub mod cxf;
pub mod custom_fields;
pub mod onepux;
pub mod pm_formats;
pub mod pm_import;
pub mod redactor;
pub mod refs;
pub mod related;
pub mod relocate;
pub mod search;
pub mod secrets;
pub mod services;
pub mod site_icon;
pub mod sites;
pub mod ssh_agent;
pub mod store;
pub mod sync;
pub mod tags;
pub mod totp;
pub mod two_factor;
pub mod types;
pub mod updates;
pub mod vault_marker;
pub mod version;
pub mod visibility;

pub use error::{Error, Result};

/// Case-insensitive equality (ordinal; enough for names and categories).
pub fn eq_ic(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b) || a.to_lowercase() == b.to_lowercase()
}

/// Case-insensitive substring test.
pub fn contains_ic(haystack: &str, needle: &str) -> bool {
    haystack.to_lowercase().contains(&needle.to_lowercase())
}

#[cfg(test)]
pub(crate) mod testing;
#[cfg(test)]
mod bad_actor;
