//! Security posture: a 0–100 score and advisory findings for how this install is configured, plus the
//! in-repo security help topics. Advice, not a verdict — Keylo's choices (OS-key vs passphrase, the
//! presence gate vs always-ask) are legitimate, so a lower score reflects a wider attack surface, not
//! a mistake. `keylo audit` and the desktop Security panel both read this; the help topics live in
//! `src/help/*.md` and are rendered per-OS by substituting `{{verifier}}` / `{{store}}` / `{{os}}`.

use std::path::Path;

use chrono::{DateTime, FixedOffset, Local};
use serde::Serialize;

use crate::access::{AccessKey, KeyScope};
use crate::config::{HelloMode, KeyloConfig};
use crate::eq_ic;

/// The PBKDF2 iteration count Keylo seals new passphrase vaults with; older vaults below it are flagged.
pub const CURRENT_PBKDF2_ITERATIONS: u64 = 600_000;

/// How a check reads. `Ord` so the most pressing (`Consider`) sorts first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum PostureLevel {
    /// A clear strength — nothing to change.
    Strong,
    /// A sound, common choice; a stronger option exists if the threat model calls for it.
    Reasonable,
    /// A deliberate tradeoff worth a look — it widens the attack surface.
    Consider,
}

/// One advisory finding. `help_topic` names the help topic (`src/help`) that goes deeper.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PostureCheck {
    pub id: String,
    pub title: String,
    pub level: PostureLevel,
    pub finding: String,
    pub tradeoff: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub suggestion: Option<String>,
    pub help_topic: String,
    /// The points the score would gain if this check were a clear strength (0 when it is one).
    pub points: u8,
}

/// A posture read of one install: a 0–100 score, a band, and the checks behind it.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PostureReport {
    pub score: u8,
    pub band: String,
    pub checks: Vec<PostureCheck>,
}

pub fn band_for(score: u8) -> &'static str {
    match score {
        80..=100 => "Hardened",
        55..=79 => "Balanced",
        _ => "Minimal",
    }
}

/// How the active vault is sealed at rest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreBackend {
    /// A key held by the OS keystore (Windows DPAPI, macOS Keychain, Linux keyring) seals `keylo.db`.
    OsSealed,
    /// A passphrase-wrapped file vault (`vault.json`) — the passphrase is the seal, no OS key under it.
    Passphrase,
}

/// Everything the scorer reads that isn't in [`KeyloConfig`], as a platform-neutral snapshot so
/// [`evaluate`] stays pure and testable. Build it from the live install with [`PostureEnv::detect`],
/// or by hand in tests.
#[derive(Debug, Clone)]
pub struct PostureEnv {
    pub platform_name: String,
    pub verifier_name: String,
    pub store_name: String,
    /// The richer store status line (unlocked/locked, path) for display, when the platform has one.
    pub store_detail: Option<String>,
    pub backend: StoreBackend,
    /// A master passphrase (Argon2id) wraps the OS-sealed vault key. Meaningful only for `OsSealed`.
    pub has_master_passphrase: bool,
    /// The vault also opens with the biometric unlock (Windows Hello / Touch ID), whose key comes from
    /// a classical public-key operation in the TPM / Secure Enclave. Drives the quantum-readiness check.
    pub biometric_unlock: bool,
    /// That unlock also needs a secret sealed to this device's TPM (symmetric, so a future quantum
    /// computer gains nothing from a copied disk). Set by the caller after [`PostureEnv::detect`].
    pub biometric_unlock_chip_bound: bool,
    /// The vault has an emergency code: a printed code that opens it when the passphrase is forgotten.
    /// Meaningful only with a master passphrase. Set by the caller after [`PostureEnv::detect`]
    /// (`keylo_platform::vault_has_emergency_code()`).
    pub emergency_code: bool,
    /// The passphrase vault's PBKDF2 iteration count, when there is one.
    pub vault_kdf_iterations: Option<u64>,
    pub passphrase_in_env: bool,
    pub data_dir_relocated: bool,
    pub vault_cache_minutes: Option<i64>,
    pub headless_published: usize,
    pub headless_keep_in_sync: usize,
    pub sync_enabled: bool,
    /// How many secrets there are, and how many have neither an egress nor a command allowlist (so an
    /// agent with run access could send them anywhere or hand them to any command). Drives the agent-
    /// exposure check. Zero when the store can't be read (e.g. locked).
    pub secrets_total: usize,
    pub secrets_unrestricted: usize,
    pub now: DateTime<FixedOffset>,
}

impl PostureEnv {
    /// Reads the current install. `has_master_passphrase`, `biometric_unlock` and `store_detail` come
    /// from the platform crate (`keylo_platform::vault_has_passphrase()` / `vault_has_hello()` /
    /// `store_status()`); everything else is read here from the data folder and the environment.
    pub fn detect(data_dir: &Path, has_master_passphrase: bool, biometric_unlock: bool, store_detail: Option<String>) -> Self {
        let p = crate::platform::current();

        // The passphrase vault: vault.db (Argon2id), or an earlier version's vault.json (PBKDF2, whose
        // iteration count is worth checking) not moved in yet.
        let legacy_vault = data_dir.join("vault.json");
        let backend = if data_dir.join("vault.db").exists() || legacy_vault.exists() { StoreBackend::Passphrase } else { StoreBackend::OsSealed };
        let vault_kdf_iterations = match backend {
            StoreBackend::Passphrase => read_kdf_iterations(&legacy_vault),
            StoreBackend::OsSealed => None,
        };

        let plan = crate::headless::HeadlessPlan::in_dir(data_dir);
        let headless_published = plan.entries().iter().filter(|e| !e.published_hash.is_empty()).count();
        let headless_keep_in_sync = plan.entries().iter().filter(|e| e.keep_in_sync && !e.published_hash.is_empty()).count();

        // Best-effort: a locked or unreadable store just reports no exposure (0/0).
        let secrets = crate::store::SecretStore::default().list().unwrap_or_default();
        let secrets_total = secrets.len();
        let secrets_unrestricted = secrets.iter().filter(|s| s.egress.is_empty() && s.commands.is_empty()).count();

        PostureEnv {
            platform_name: p.name().to_string(),
            verifier_name: p.verifier_name().to_string(),
            store_name: p.store_name().to_string(),
            store_detail,
            backend,
            has_master_passphrase,
            biometric_unlock,
            biometric_unlock_chip_bound: false,
            emergency_code: false,
            vault_kdf_iterations,
            passphrase_in_env: env_set("KEYLO_PASSPHRASE") || env_set("KEYLO_PASSPHRASE_FILE"),
            data_dir_relocated: env_set("KEYLO_HOME"),
            vault_cache_minutes: std::env::var("KEYLO_VAULT_CACHE_MINUTES").ok().and_then(|v| v.trim().parse().ok()),
            headless_published,
            headless_keep_in_sync,
            sync_enabled: data_dir.join("sync.json").exists(),
            secrets_total,
            secrets_unrestricted,
            now: Local::now().fixed_offset(),
        }
    }
}

fn env_set(name: &str) -> bool {
    std::env::var(name).is_ok_and(|v| !v.trim().is_empty())
}

fn read_kdf_iterations(path: &Path) -> Option<u64> {
    let text = std::fs::read_to_string(path).ok()?;
    let v: serde_json::Value = serde_json::from_str(text.trim_start_matches('\u{feff}')).ok()?;
    v.get("kdf")?.get("iterations")?.as_u64()
}

// ---------------------------------------------------------------------------- scoring

/// Grades an install, advisory. Each applicable check has a weight; the score is the weighted share
/// that are a clear strength, so a deliberate `Consider` lowers it without failing. Checks that don't
/// apply to a platform or setup are left out of both the score and the list.
pub fn evaluate(config: &KeyloConfig, env: &PostureEnv) -> PostureReport {
    let mut checks: Vec<(PostureCheck, f64)> = Vec::new();

    checks.push(presence_gate(config, env));
    if let Some(c) = session_window(config) {
        checks.push(c);
    }
    if let Some(c) = program_reads(config) {
        checks.push(c);
    }
    checks.push(at_rest(env));
    if let Some(c) = master_passphrase(env) {
        checks.push(c);
    }
    if let Some(c) = emergency_code(env) {
        checks.push(c);
    }
    checks.push(access_keys(config, env));
    if let Some(c) = agent_exposure(config, env) {
        checks.push(c);
    }
    if let Some(c) = ambient_unlock(config, env) {
        checks.push(c);
    }
    checks.push(clipboard(config));
    checks.push(audit_retention(config));
    if let Some(c) = environment(env) {
        checks.push(c);
    }
    if let Some(c) = production_guard(config) {
        checks.push(c);
    }
    if let Some(c) = headless(env) {
        checks.push(c);
    }
    if let Some(c) = sync(env) {
        checks.push(c);
    }
    checks.push(screen_lock());
    checks.push(quantum_readiness(env));

    let total: f64 = checks.iter().map(|(_, w)| w).sum();
    let penalty: f64 = checks.iter().map(|(c, w)| w * penalty_factor(c.level)).sum();
    let score = if total <= 0.0 { 100 } else { (100.0 * (1.0 - penalty / total)).round() as i64 };
    let score = score.clamp(0, 100) as u8;
    for (c, w) in checks.iter_mut() {
        c.points = if total <= 0.0 { 0 } else { (100.0 * *w * penalty_factor(c.level) / total).round().clamp(0.0, 100.0) as u8 };
    }

    // Most pressing first, heavier checks ahead of lighter.
    checks.sort_by(|a, b| b.0.level.cmp(&a.0.level).then(b.1.total_cmp(&a.1)));

    PostureReport {
        score,
        band: band_for(score).to_string(),
        checks: checks.into_iter().map(|(c, _)| c).collect(),
    }
}

fn penalty_factor(level: PostureLevel) -> f64 {
    match level {
        PostureLevel::Strong => 0.0,
        PostureLevel::Reasonable => 0.4,
        PostureLevel::Consider => 1.0,
    }
}

#[allow(clippy::too_many_arguments)]
fn check(
    id: &str,
    title: &str,
    level: PostureLevel,
    finding: String,
    tradeoff: &str,
    suggestion: Option<String>,
    help_topic: &str,
    weight: f64,
) -> (PostureCheck, f64) {
    (
        PostureCheck {
            id: id.to_string(),
            title: title.to_string(),
            level,
            finding,
            tradeoff: tradeoff.to_string(),
            suggestion,
            help_topic: help_topic.to_string(),
            points: 0,
        },
        weight,
    )
}

fn presence_gate(config: &KeyloConfig, env: &PostureEnv) -> (PostureCheck, f64) {
    let v = &env.verifier_name;
    match config.hello {
        HelloMode::Always => check(
            "presence-gate", "Presence gate", PostureLevel::Strong,
            format!("{v} is required on every value access."),
            "Maximum assurance: every reveal, copy or run needs a fresh presence check.",
            None, "presence-gate", 22.0,
        ),
        HelloMode::Session => check(
            "presence-gate", "Presence gate", PostureLevel::Strong,
            format!("{v} unlocks a session, then trusts it for {} min.", config.session_minutes),
            "A balance of safety and convenience — the recommended default. See also the session window.",
            None, "presence-gate", 22.0,
        ),
        HelloMode::Never => check(
            "presence-gate", "Presence gate", PostureLevel::Consider,
            format!("No {v} prompt (hello = never)."),
            "Secrets are protected only by your OS login; any process running as you can use them with no approval.",
            Some("Turn the presence gate on: keylo config hello session".to_string()),
            "presence-gate", 22.0,
        ),
    }
}

fn session_window(config: &KeyloConfig) -> Option<(PostureCheck, f64)> {
    if config.hello != HelloMode::Session {
        return None; // only a session has a window
    }
    let m = config.session_minutes;
    let (level, tradeoff, suggestion) = if m <= 15 {
        (PostureLevel::Strong, "A short window: a walk-up or an in-session process has little time to reuse the unlock.", None)
    } else if m <= 60 {
        (PostureLevel::Reasonable, "A moderate window. Shorten it on a shared or higher-risk machine.", None)
    } else {
        (
            PostureLevel::Consider,
            "Anything running as you can use secrets without re-auth for the whole window after one unlock.",
            Some("Shorten the window: keylo config session-minutes 15".to_string()),
        )
    };
    Some(check("session-window", "Session window", level, format!("One unlock lasts {m} min."), tradeoff, suggestion, "presence-gate", 9.0))
}

/// Only when it's on: off is the default, and isn't a strength of its own.
fn program_reads(config: &KeyloConfig) -> Option<(PostureCheck, f64)> {
    let m = crate::program_reads::minutes(config);
    if m == 0 || config.hello != HelloMode::Session {
        return None;
    }
    Some(check(
        "program-reads", "Remembered programs", PostureLevel::Consider,
        format!("An approval is remembered for a program for {m} min."),
        "Another program running as you could pose as the approved one and use the same secrets in that time.",
        Some("Start the app from Keylo instead, then turn this off: keylo config program-read-minutes 0".to_string()),
        "presence-gate", 6.0,
    ))
}

fn at_rest(env: &PostureEnv) -> (PostureCheck, f64) {
    match env.backend {
        StoreBackend::Passphrase => {
            if let Some(iters) = env.vault_kdf_iterations {
                if iters < CURRENT_PBKDF2_ITERATIONS {
                    return check(
                        "at-rest", "At-rest protection", PostureLevel::Consider,
                        format!("Sealed by {} ({} PBKDF2 iterations).", env.store_name, thousands(iters)),
                        "Below the current baseline, so a stolen vault is cheaper to brute-force.",
                        Some("Re-save a secret or change the passphrase to re-wrap the vault at full strength.".to_string()),
                        "at-rest", 12.0,
                    );
                }
            }
            check(
                "at-rest", "At-rest protection", PostureLevel::Reasonable,
                format!("Sealed by {} (AES-256-GCM under a passphrase).", env.store_name),
                "Portable and headless-friendly, but at-rest safety rides on the passphrase — it alone unlocks the vault, with no OS key underneath.",
                None, "at-rest", 12.0,
            )
        }
        StoreBackend::OsSealed => check(
            "at-rest", "At-rest protection", PostureLevel::Strong,
            format!("Sealed by {}, tied to your OS login.", env.store_name),
            "The sealing key never leaves the OS keystore, so a cold stolen disk can't open the vault without your account.",
            None, "at-rest", 12.0,
        ),
    }
}

fn master_passphrase(env: &PostureEnv) -> Option<(PostureCheck, f64)> {
    if env.backend != StoreBackend::OsSealed {
        return None; // a passphrase vault's passphrase IS the seal — covered by at-rest
    }
    Some(if env.has_master_passphrase {
        check(
            "master-passphrase", "Master passphrase", PostureLevel::Strong,
            "A master passphrase (Argon2id) wraps the vault key on top of your OS login.".to_string(),
            "Two factors at rest: a stolen, still-logged-in machine or a cloned disk still needs the passphrase.",
            None, "at-rest", 14.0,
        )
    } else {
        check(
            "master-passphrase", "Master passphrase", PostureLevel::Reasonable,
            "No master passphrase; the vault key is sealed by your OS login only.".to_string(),
            "Fine for a personal machine. Adding one is a second factor so a logged-in or copied disk still can't open the vault — at the cost of an unlock prompt and a passphrase you must not lose.",
            Some("Add one: keylo passphrase set".to_string()),
            "at-rest", 14.0,
        )
    })
}

/// With a master passphrase: whether there's an emergency code, the way back in when the passphrase
/// is forgotten and the biometric unlock is gone too. A light nudge (Reasonable, not Consider): it's
/// optional, and it's a paper to keep safe as well as a way back in.
fn emergency_code(env: &PostureEnv) -> Option<(PostureCheck, f64)> {
    if env.backend != StoreBackend::OsSealed || !env.has_master_passphrase {
        return None;
    }
    Some(if env.emergency_code {
        check(
            "emergency-code", "Emergency code", PostureLevel::Strong,
            "You have an emergency code: it opens the vault if you forget the master passphrase.".to_string(),
            "It works once, on this computer, and only with your OS sign-in. Keep the paper locked away from the computer: with it, someone signed in as you can open the vault.",
            None, "at-rest", 3.0,
        )
    } else {
        check(
            "emergency-code", "Emergency code", PostureLevel::Reasonable,
            "No emergency code.".to_string(),
            &format!(
                "If you forget the master passphrase and {} unlock stops working too, only sync or a backup gets your secrets back. An emergency code is a printed way back in; it's optional.",
                env.verifier_name
            ),
            Some("Make one in Settings → Passphrase & unlock → Emergency code, and print it.".to_string()),
            "at-rest", 3.0,
        )
    })
}

fn access_keys(config: &KeyloConfig, env: &PostureEnv) -> (PostureCheck, f64) {
    let active: Vec<&AccessKey> = config.access_keys.iter().filter(|k| !k.is_expired(env.now)).collect();
    if active.is_empty() {
        return check(
            "access-keys", "Agent access keys", PostureLevel::Strong,
            "No access keys.".to_string(),
            "No tool or agent can use a secret without a presence check. Keys are run-only even when present (they never read values).",
            None, "agent-access", 18.0,
        );
    }

    let broad: Vec<&str> = active.iter().filter(|k| k.scope == KeyScope::All).map(|k| k.name.as_str()).collect();
    let never: Vec<&str> = active.iter().filter(|k| k.expires.is_none()).map(|k| k.name.as_str()).collect();

    if !broad.is_empty() {
        return check(
            "access-keys", "Agent access keys", PostureLevel::Consider,
            format!("{}; {} can run every secret (scope: all).", count(active.len(), "access key"), join(&broad)),
            "A broad key means a compromised agent could run any secret without prompting. Scope keys to what each tool needs.",
            Some("Re-create scoped: keylo keys create <name> --category <c>... --expires-days 30".to_string()),
            "agent-access", 18.0,
        );
    }
    if !never.is_empty() {
        return check(
            "access-keys", "Agent access keys", PostureLevel::Reasonable,
            format!("{}; {} never expire.", count(active.len(), "access key"), join(&never)),
            "Scoped, but an un-expiring key lingers if a tool is retired. An expiry bounds the exposure.",
            Some("Set an expiry when creating: keylo keys create <name> ... --expires-days 30".to_string()),
            "agent-access", 18.0,
        );
    }
    check(
        "access-keys", "Agent access keys", PostureLevel::Strong,
        format!("{}, all scoped and time-limited.", count(active.len(), "access key")),
        "Each key covers only named categories/secrets and expires, so agent access is least-privilege and bounded.",
        None, "agent-access", 18.0,
    )
}

fn clipboard(config: &KeyloConfig) -> (PostureCheck, f64) {
    let s = config.clipboard_seconds;
    let (level, tradeoff, suggestion) = if s <= 30 {
        (PostureLevel::Strong, "A copied secret is wiped quickly, limiting the window another app can read the clipboard.", None)
    } else if s <= 90 {
        (PostureLevel::Reasonable, "A moderate window before the clipboard clears.", None)
    } else {
        (PostureLevel::Consider, "A copied secret lingers on the clipboard where other apps can read it.", Some("Clear sooner: keylo config clipboard-seconds 30".to_string()))
    };
    check("clipboard", "Clipboard auto-clear", level, format!("Copied values clear after {s}s."), tradeoff, suggestion, "attack-vectors", 7.0)
}

fn audit_retention(config: &KeyloConfig) -> (PostureCheck, f64) {
    let d = config.audit_retention_days;
    let tradeoff = "The audit log records every use of a secret and every change to the vault (names only, never values); it isn't a full keystroke trail.";
    let (level, finding, suggestion) = if d == 0 {
        (PostureLevel::Strong, "Audit log kept forever.".to_string(), None)
    } else if d >= 90 {
        (PostureLevel::Strong, format!("Audit log kept {d} days."), None)
    } else if d >= 30 {
        (PostureLevel::Reasonable, format!("Audit log kept {d} days."), None)
    } else {
        (PostureLevel::Consider, format!("Audit log kept only {d} days."), Some("Keep more history for investigations: keylo config audit-days 90".to_string()))
    };
    check("audit-log", "Audit retention", level, finding, tradeoff, suggestion, "overview", 6.0)
}

fn environment(env: &PostureEnv) -> Option<(PostureCheck, f64)> {
    let long_cache = env.vault_cache_minutes.is_some_and(|m| m > 60);
    if !env.passphrase_in_env && !long_cache && !env.data_dir_relocated {
        return None;
    }

    let mut notes: Vec<String> = Vec::new();
    let mut level = PostureLevel::Strong;
    let mut suggestion = None;

    if env.passphrase_in_env {
        notes.push("the vault passphrase is in the environment (auto-unlock)".to_string());
        level = PostureLevel::Consider;
        suggestion = Some("For interactive use, unset KEYLO_PASSPHRASE / KEYLO_PASSPHRASE_FILE and let Keylo prompt.".to_string());
    }
    if long_cache {
        notes.push(format!("the unlocked vault key is cached for {} min (KEYLO_VAULT_CACHE_MINUTES)", env.vault_cache_minutes.unwrap()));
        if level < PostureLevel::Reasonable {
            level = PostureLevel::Reasonable;
        }
    }
    if env.data_dir_relocated {
        notes.push("the data directory is relocated (KEYLO_HOME)".to_string());
    }

    let tradeoff = if env.passphrase_in_env {
        "Auto-unlock trades the passphrase prompt for convenience — fine for CI, weaker interactively, since any process sharing the environment can read it."
    } else {
        "These settings change how the vault unlocks or where data lives; keep them intentional."
    };
    Some(check("environment", "Environment exposure", level, format!("Environment: {}.", notes.join("; ")), tradeoff, suggestion, "exposure", 10.0))
}

fn production_guard(config: &KeyloConfig) -> Option<(PostureCheck, f64)> {
    let mut any = false;
    let mut unguarded: Vec<String> = Vec::new();
    for settings in config.providers.values() {
        for (k, v) in settings {
            let Some(name) = k.strip_prefix("env:") else { continue };
            if name.is_empty() {
                continue;
            }
            any = true;
            let always_ask = v.split('|').nth(2).is_some_and(|s| s.trim() == "ask");
            if looks_like_production(name) && !always_ask && !unguarded.iter().any(|u| eq_ic(u, name)) {
                unguarded.push(name.to_string());
            }
        }
    }
    if !any {
        return None; // no per-environment links configured
    }
    Some(if unguarded.is_empty() {
        check(
            "prod-guard", "Production guard", PostureLevel::Strong,
            "Production-named environments require a prompt (always-ask).".to_string(),
            "Even a broad access key can't release production secrets without a presence check.",
            None, "agent-access", 9.0,
        )
    } else {
        let names: Vec<&str> = unguarded.iter().map(|s| s.as_str()).collect();
        check(
            "prod-guard", "Production guard", PostureLevel::Consider,
            format!("{} isn't set to always-ask.", join(&names)),
            "A production-named environment that isn't always-ask can have its live secrets released to a tool by a covering key, with no prompt.",
            Some("Require a prompt: keylo provider env <provider> set <env> <profile> <region> --ask".to_string()),
            "agent-access", 9.0,
        )
    })
}

fn headless(env: &PostureEnv) -> Option<(PostureCheck, f64)> {
    if env.headless_published == 0 {
        return None;
    }
    Some(if env.headless_keep_in_sync > 0 {
        check(
            "headless", "Headless access", PostureLevel::Consider,
            format!("{} auto-sync to the headless vault.", count(env.headless_keep_in_sync, "secret")),
            "Auto-sync holds the headless passphrase for the session and keeps a second copy of those secrets on the headless box — both are exposed while it runs.",
            None, "exposure", 9.0,
        )
    } else {
        check(
            "headless", "Headless access", PostureLevel::Reasonable,
            format!("{} published to the headless vault for SSH/remote use.", count(env.headless_published, "secret")),
            "A copy lives outside your primary vault, on a box whose disk is part of your attack surface; re-published only on demand.",
            None, "exposure", 9.0,
        )
    })
}

fn sync(env: &PostureEnv) -> Option<(PostureCheck, f64)> {
    if !env.sync_enabled {
        return None;
    }
    Some(check(
        "sync", "Device sync", PostureLevel::Strong,
        "Your vault syncs through a shared folder.".to_string(),
        "End-to-end encrypted: per-device files are sealed with a 256-bit key that never leaves your devices. Security rests on that key and the join code staying secret; settings and access keys don't sync.",
        None, "exposure", 5.0,
    ))
}

fn screen_lock() -> (PostureCheck, f64) {
    check(
        "screen-lock", "Screen lock", PostureLevel::Strong,
        "Keylo locks when your OS screen locks.".to_string(),
        "Walking away re-locks Keylo automatically, so an unlocked session doesn't outlive your presence. This is always on.",
        None, "presence-gate", 4.0,
    )
}

/// Which protections would hold against a future quantum computer. Symmetric 256-bit keys (the vault,
/// backups, sync) and hybrid post-quantum HTTPS (X25519MLKEM768, see `crate::net`) do; classical
/// public-key steps don't. Of those, only the biometric unlock is a choice the user makes, so it alone
/// moves the level: its key comes from an RSA signature (Windows Hello) or a P-256 key agreement
/// (Touch ID), so a disk copied today plus the OS login could be opened by a quantum computer later
/// without the passphrase. Update signing (Ed25519) is named, not scored: forging an update needs a
/// quantum computer at the time of the attack, and nothing the user sets changes it.
fn quantum_readiness(env: &PostureEnv) -> (PostureCheck, f64) {
    const RESISTANT: &str = "Vault encryption, backups and sync use 256-bit symmetric keys (AES-256-GCM), and Keylo's own HTTPS offers the hybrid post-quantum key exchange X25519MLKEM768, used whenever the server supports it.";
    const NOT_YET: &str = "Update signatures are still classical (Ed25519); a forged update would need a quantum computer at the time of the attack, and a hybrid signature is planned before that's practical.";
    let v = &env.verifier_name;
    if env.biometric_unlock && !env.biometric_unlock_chip_bound {
        check(
            "quantum", "Quantum readiness", PostureLevel::Reasonable,
            format!("{v} unlock derives its key from classical public-key cryptography; the rest is quantum-resistant."),
            &format!(
                "A copy of this disk taken today, together with your {} login, could let a future quantum computer open the vault without your master passphrase. {RESISTANT} {NOT_YET}",
                env.platform_name
            ),
            Some(format!("If recorded-now, broken-later attacks are in your threat model, turn off Unlock with {v} in Settings and unlock with the passphrase.")),
            "quantum", 5.0,
        )
    } else {
        check(
            "quantum", "Quantum readiness", PostureLevel::Strong,
            "Your vault, backups, sync and Keylo's HTTPS are quantum-resistant.".to_string(),
            &if env.biometric_unlock {
                format!("{v} unlock also needs a secret sealed to this PC's TPM with a symmetric key, so a copy of the disk can't be opened that way, even by a future quantum computer. {RESISTANT} {NOT_YET}")
            } else {
                format!("{RESISTANT} {NOT_YET}")
            },
            None, "quantum", 5.0,
        )
    }
}

/// Agent exposure: once there's a usable access key (an agent can run secrets without a prompt), how
/// many secrets have no egress or command limit, so an agent could send them anywhere or hand them to
/// any command. A gentle nudge — Reasonable, not Consider — toward limiting the sensitive ones.
fn agent_exposure(config: &KeyloConfig, env: &PostureEnv) -> Option<(PostureCheck, f64)> {
    let has_key = config.access_keys.iter().any(|k| !k.is_expired(env.now));
    if !has_key || env.secrets_total == 0 {
        return None;
    }
    Some(if env.secrets_unrestricted == 0 {
        check(
            "agent-exposure", "Agent exposure", PostureLevel::Strong,
            "Every secret limits where it can go and which commands can use it.".to_string(),
            "An agent with an access key can only use each secret within its API (egress) and command allowlists.",
            None, "command-isolation", 8.0,
        )
    } else {
        check(
            "agent-exposure", "Agent exposure", PostureLevel::Reasonable,
            format!("{} of {} secrets have no API or command limit.", env.secrets_unrestricted, env.secrets_total),
            "An agent with run access can send an unrestricted secret to any site (call_with_secrets) or hand it to any command (run_with_secrets). A limit denies before the value is read.",
            Some("Add API control (egress) or Command control to the sensitive ones — open a secret and use its access tabs, or `keylo set NAME --allow … / --allow-command …`.".to_string()),
            "command-isolation", 8.0,
        )
    })
}

/// When you run agents (you hold a usable access key), a standing unlock is a distinct risk from the
/// walk-up one the presence gate covers: a co-resident process you launched shares your identity, so
/// while the vault is unlocked it can *use* secrets without the key's leash. Reveal and bulk export
/// are already fresh-gated and off the CLI, so this is specifically about the use path. `Always` means
/// no standing unlock to ride; a session window or `never` leaves one open.
fn ambient_unlock(config: &KeyloConfig, env: &PostureEnv) -> Option<(PostureCheck, f64)> {
    let has_key = config.access_keys.iter().any(|k| !k.is_expired(env.now));
    if !has_key {
        return None;
    }
    Some(match config.hello {
        HelloMode::Always => check(
            "ambient-unlock", "Ambient use", PostureLevel::Strong,
            "No standing unlock: every use re-checks your presence.".to_string(),
            "A process you launch can't ride an open unlock to use secrets without its own access key.",
            None, "attack-vectors", 6.0,
        ),
        HelloMode::Session => check(
            "ambient-unlock", "Ambient use", PostureLevel::Reasonable,
            format!("A session unlock stays open for {} min.", config.session_minutes),
            "While unlocked, any process you run — including an agent — can use secrets without presenting a key, so a key's command/egress limits don't apply to it. Reveal and export are still fresh-gated.",
            Some("For agent work, prefer no standing unlock: keylo config hello always. Keep agents on their own scoped key via the MCP server.".to_string()),
            "attack-vectors", 6.0,
        ),
        HelloMode::Never => check(
            "ambient-unlock", "Ambient use", PostureLevel::Consider,
            "No presence gate (hello = never).".to_string(),
            "Any process running as you can use secrets freely, with no key and no prompt — the least safe way to run agents.",
            Some("Turn the gate on: keylo config hello always.".to_string()),
            "attack-vectors", 6.0,
        ),
    })
}

// ---------------------------------------------------------------------------- help topics

/// The security help topics, authored in `src/help/*.md` and rendered per-OS.
pub const HELP_TOPICS: &[&str] = &["overview", "at-rest", "presence-gate", "agent-access", "command-isolation", "exposure", "attack-vectors", "quantum"];

/// The raw markdown of a help topic (tokens not yet substituted), or `None` for an unknown slug.
pub fn help_topic(slug: &str) -> Option<&'static str> {
    Some(match slug {
        "overview" => include_str!("help/overview.md"),
        "at-rest" => include_str!("help/at-rest.md"),
        "presence-gate" => include_str!("help/presence-gate.md"),
        "agent-access" => include_str!("help/agent-access.md"),
        "command-isolation" => include_str!("help/command-isolation.md"),
        "exposure" => include_str!("help/exposure.md"),
        "attack-vectors" => include_str!("help/attack-vectors.md"),
        "quantum" => include_str!("help/quantum.md"),
        _ => return None,
    })
}

/// A help topic's markdown with `{{verifier}}` / `{{store}}` / `{{os}}` resolved to this OS.
pub fn render_help(slug: &str, env: &PostureEnv) -> Option<String> {
    help_topic(slug).map(|t| {
        t.replace("{{verifier}}", &env.verifier_name)
            .replace("{{store}}", &env.store_name)
            .replace("{{os}}", &env.platform_name)
    })
}

// ---------------------------------------------------------------------------- helpers

fn looks_like_production(name: &str) -> bool {
    eq_ic(name, "prod") || eq_ic(name, "production") || eq_ic(name, "prd") || name.to_lowercase().starts_with("prod-")
}

fn count(n: usize, noun: &str) -> String {
    format!("{n} {noun}{}", if n == 1 { "" } else { "s" })
}

fn join(names: &[&str]) -> String {
    match names {
        [] => String::new(),
        [a] => format!("'{a}'"),
        [a, b] => format!("'{a}' and '{b}'"),
        [rest @ .., last] => format!("'{}' and '{last}'", rest.join("', '")),
    }
}

fn thousands(n: u64) -> String {
    let s = n.to_string();
    let bytes = s.as_bytes();
    let mut out = String::new();
    for (i, b) in bytes.iter().enumerate() {
        if i > 0 && (bytes.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(*b as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::access;

    fn hardened_config() -> KeyloConfig {
        let mut c = KeyloConfig::default();
        c.hello = HelloMode::Always;
        c.session_minutes = 15;
        c.clipboard_seconds = 30;
        c.audit_retention_days = 90;
        c
    }

    fn hardened_env() -> PostureEnv {
        PostureEnv {
            platform_name: "Windows".to_string(),
            verifier_name: "Windows Hello".to_string(),
            store_name: "Keylo's vault".to_string(),
            store_detail: None,
            backend: StoreBackend::OsSealed,
            has_master_passphrase: true,
            biometric_unlock: false,
            biometric_unlock_chip_bound: false,
            emergency_code: true,
            vault_kdf_iterations: None,
            passphrase_in_env: false,
            data_dir_relocated: false,
            vault_cache_minutes: None,
            headless_published: 0,
            headless_keep_in_sync: 0,
            sync_enabled: false,
            secrets_total: 0,
            secrets_unrestricted: 0,
            now: Local::now().fixed_offset(),
        }
    }

    fn find<'a>(report: &'a PostureReport, id: &str) -> &'a PostureCheck {
        report.checks.iter().find(|c| c.id == id).unwrap_or_else(|| panic!("no check '{id}'"))
    }
    fn has(report: &PostureReport, id: &str) -> bool {
        report.checks.iter().any(|c| c.id == id)
    }

    #[test]
    fn agent_exposure_nudges_only_when_a_key_can_run_unrestricted_secrets() {
        let (key, _) = crate::access::create("agents", None);
        let mut config = hardened_config();
        config.access_keys.push(key);
        let mut env = hardened_env();

        // A usable key plus unrestricted secrets → a gentle (Reasonable) nudge naming the count.
        env.secrets_total = 5;
        env.secrets_unrestricted = 3;
        let report = evaluate(&config, &env);
        let c = find(&report, "agent-exposure");
        assert_eq!(c.level, PostureLevel::Reasonable);
        assert!(c.finding.contains("3 of 5"), "{}", c.finding);

        // Every secret limited → Strong, no penalty.
        env.secrets_unrestricted = 0;
        assert_eq!(find(&evaluate(&config, &env), "agent-exposure").level, PostureLevel::Strong);

        // No usable key → the check doesn't apply (agents can't run without a prompt).
        config.access_keys.clear();
        env.secrets_unrestricted = 3;
        assert!(!has(&evaluate(&config, &env), "agent-exposure"));
    }

    #[test]
    fn ambient_unlock_flags_a_standing_unlock_only_when_a_key_exists() {
        let (key, _) = crate::access::create("agents", None);
        let mut config = hardened_config(); // hello = always
        let env = hardened_env();

        // No key → not applicable.
        assert!(!has(&evaluate(&config, &env), "ambient-unlock"));

        // With a key, hello = always → no standing unlock to ride (Strong).
        config.access_keys.push(key);
        assert_eq!(find(&evaluate(&config, &env), "ambient-unlock").level, PostureLevel::Strong);

        // A session window → a co-resident process can ride it (Reasonable).
        config.hello = HelloMode::Session;
        assert_eq!(find(&evaluate(&config, &env), "ambient-unlock").level, PostureLevel::Reasonable);

        // No gate at all → weakest (Consider).
        config.hello = HelloMode::Never;
        assert_eq!(find(&evaluate(&config, &env), "ambient-unlock").level, PostureLevel::Consider);
    }

    #[test]
    fn a_locked_down_install_scores_at_the_top() {
        let report = evaluate(&hardened_config(), &hardened_env());
        assert_eq!(report.score, 100);
        assert_eq!(report.band, "Hardened");
        assert!(report.checks.iter().all(|c| c.level == PostureLevel::Strong));
        assert!(report.checks.iter().all(|c| c.points == 0), "a strength has nothing to gain");
    }

    #[test]
    fn presence_gate_never_is_flagged_and_lowers_the_score() {
        let mut config = hardened_config();
        config.hello = HelloMode::Never;
        let report = evaluate(&config, &hardened_env());
        assert_eq!(find(&report, "presence-gate").level, PostureLevel::Consider);
        assert!(report.score < 80, "score was {}", report.score);
        // Fixing it is worth exactly what it cost.
        assert_eq!(find(&report, "presence-gate").points, 100 - report.score);
    }

    #[test]
    fn session_window_only_applies_in_session_mode() {
        assert!(!has(&evaluate(&hardened_config(), &hardened_env()), "session-window"));
        let mut config = hardened_config();
        config.hello = HelloMode::Session;
        config.session_minutes = 240;
        assert_eq!(find(&evaluate(&config, &hardened_env()), "session-window").level, PostureLevel::Consider);
    }

    #[test]
    fn master_passphrase_absent_is_a_reasonable_note_and_present_is_strong() {
        let mut env = hardened_env();
        env.has_master_passphrase = false;
        assert_eq!(find(&evaluate(&hardened_config(), &env), "master-passphrase").level, PostureLevel::Reasonable);
        env.has_master_passphrase = true;
        assert_eq!(find(&evaluate(&hardened_config(), &env), "master-passphrase").level, PostureLevel::Strong);
    }

    #[test]
    fn a_missing_emergency_code_is_a_light_note_only_with_a_master_passphrase() {
        let mut env = hardened_env();
        assert_eq!(find(&evaluate(&hardened_config(), &env), "emergency-code").level, PostureLevel::Strong);
        env.emergency_code = false;
        let report = evaluate(&hardened_config(), &env);
        assert_eq!(find(&report, "emergency-code").level, PostureLevel::Reasonable);
        assert!(find(&report, "emergency-code").suggestion.as_deref().unwrap_or("").contains("Settings"));
        // Without a passphrase there's nothing for a code to stand in for.
        env.has_master_passphrase = false;
        assert!(!has(&evaluate(&hardened_config(), &env), "emergency-code"));
    }

    #[test]
    fn a_passphrase_vault_has_no_master_passphrase_check_and_flags_a_low_kdf() {
        let mut env = hardened_env();
        env.backend = StoreBackend::Passphrase;
        env.store_name = "Keylo's encrypted vault".to_string();
        env.vault_kdf_iterations = Some(100_000);
        let report = evaluate(&hardened_config(), &env);
        assert!(!has(&report, "master-passphrase"));
        assert_eq!(find(&report, "at-rest").level, PostureLevel::Consider);

        env.vault_kdf_iterations = Some(CURRENT_PBKDF2_ITERATIONS);
        assert_eq!(find(&evaluate(&hardened_config(), &env), "at-rest").level, PostureLevel::Reasonable);
    }

    #[test]
    fn a_broad_access_key_is_a_consider_and_names_it() {
        let (mut key, _) = access::create("agents", None);
        key.scope = KeyScope::All;
        let mut config = hardened_config();
        config.access_keys = vec![key];
        let report = evaluate(&config, &hardened_env());
        let check = find(&report, "access-keys");
        assert_eq!(check.level, PostureLevel::Consider);
        assert!(check.finding.contains("agents"));
    }

    #[test]
    fn expired_keys_are_ignored() {
        let (mut key, _) = access::create("old", Some(-1));
        key.scope = KeyScope::All;
        let mut config = hardened_config();
        config.access_keys = vec![key];
        let report = evaluate(&config, &hardened_env());
        let check = find(&report, "access-keys");
        assert_eq!(check.level, PostureLevel::Strong);
        assert!(check.finding.contains("No access keys"));
    }

    #[test]
    fn headless_publish_and_auto_sync_are_distinguished() {
        let mut env = hardened_env();
        env.headless_published = 3;
        assert_eq!(find(&evaluate(&hardened_config(), &env), "headless").level, PostureLevel::Reasonable);
        env.headless_keep_in_sync = 2;
        assert_eq!(find(&evaluate(&hardened_config(), &env), "headless").level, PostureLevel::Consider);

        let none = hardened_env();
        assert!(!has(&evaluate(&hardened_config(), &none), "headless"));
    }

    #[test]
    fn sync_shows_as_a_strength_when_enabled() {
        let mut env = hardened_env();
        env.sync_enabled = true;
        assert_eq!(find(&evaluate(&hardened_config(), &env), "sync").level, PostureLevel::Strong);
        assert!(!has(&evaluate(&hardened_config(), &hardened_env()), "sync"));
    }

    #[test]
    fn quantum_readiness_is_strong_unless_the_biometric_unlock_is_on() {
        let mut env = hardened_env();
        let c = find(&evaluate(&hardened_config(), &env), "quantum").clone();
        assert_eq!(c.level, PostureLevel::Strong);
        // Honest about what isn't covered yet, even when strong.
        assert!(c.tradeoff.contains("Ed25519"), "{}", c.tradeoff);
        assert!(c.suggestion.is_none());

        env.biometric_unlock = true;
        let report = evaluate(&hardened_config(), &env);
        let c = find(&report, "quantum");
        assert_eq!(c.level, PostureLevel::Reasonable);
        assert!(c.finding.contains("Windows Hello"), "{}", c.finding);
        assert!(c.tradeoff.contains("Windows login"), "{}", c.tradeoff);
        assert!(c.suggestion.as_deref().is_some_and(|s| s.contains("Unlock with Windows Hello")));
        assert!(report.score < 100, "score was {}", report.score);

        // Bound to the TPM: a copied disk isn't enough, so it's strong again.
        env.biometric_unlock_chip_bound = true;
        let c = find(&evaluate(&hardened_config(), &env), "quantum").clone();
        assert_eq!(c.level, PostureLevel::Strong);
        assert!(c.tradeoff.contains("TPM"), "{}", c.tradeoff);
    }

    #[test]
    fn a_passphrase_in_the_environment_is_flagged() {
        let mut env = hardened_env();
        env.passphrase_in_env = true;
        assert_eq!(find(&evaluate(&hardened_config(), &env), "environment").level, PostureLevel::Consider);
        assert!(!has(&evaluate(&hardened_config(), &hardened_env()), "environment"));
    }

    #[test]
    fn a_production_environment_without_always_ask_is_flagged() {
        let mut config = hardened_config();
        let mut aws = std::collections::BTreeMap::new();
        aws.insert("env:prod".to_string(), "prod-profile|us-east-1|".to_string());
        config.providers.insert("aws".to_string(), aws);
        let report = evaluate(&config, &hardened_env());
        let check = find(&report, "prod-guard");
        assert_eq!(check.level, PostureLevel::Consider);
        assert!(check.finding.contains("prod"));
    }

    #[test]
    fn a_production_environment_set_to_always_ask_is_a_strength() {
        let mut config = hardened_config();
        let mut aws = std::collections::BTreeMap::new();
        aws.insert("env:prod".to_string(), "prod-profile|us-east-1|ask".to_string());
        config.providers.insert("aws".to_string(), aws);
        assert_eq!(find(&evaluate(&config, &hardened_env()), "prod-guard").level, PostureLevel::Strong);
    }

    #[test]
    fn prod_guard_absent_without_environments() {
        assert!(!has(&evaluate(&hardened_config(), &hardened_env()), "prod-guard"));
    }

    #[test]
    fn checks_are_ordered_most_pressing_first() {
        let mut config = hardened_config();
        config.hello = HelloMode::Never;
        let report = evaluate(&config, &hardened_env());
        let levels: Vec<PostureLevel> = report.checks.iter().map(|c| c.level).collect();
        let mut sorted = levels.clone();
        sorted.sort_by(|a, b| b.cmp(a));
        assert_eq!(levels, sorted);
        assert_eq!(report.checks[0].level, PostureLevel::Consider);
    }

    #[test]
    fn band_thresholds_follow_the_score() {
        assert_eq!(band_for(100), "Hardened");
        assert_eq!(band_for(80), "Hardened");
        assert_eq!(band_for(79), "Balanced");
        assert_eq!(band_for(55), "Balanced");
        assert_eq!(band_for(54), "Minimal");
    }

    #[test]
    fn help_renders_and_substitutes_os_tokens() {
        let env = hardened_env();
        let text = render_help("presence-gate", &env).expect("topic exists");
        assert!(text.contains("Windows Hello"));
        assert!(!text.contains("{{verifier}}"));
        assert!(render_help("nope", &env).is_none());
        for slug in HELP_TOPICS {
            assert!(help_topic(slug).is_some(), "{slug} missing");
        }
    }

    #[test]
    fn thousands_groups_digits() {
        assert_eq!(thousands(600_000), "600,000");
        assert_eq!(thousands(100_000), "100,000");
        assert_eq!(thousands(42), "42");
    }
}
