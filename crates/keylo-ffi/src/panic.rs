//! The panic plan on the phone: when an email account, a password, a device or the whole vault may
//! have been exposed, the passwords to change in order, then the keys to replace (see
//! keylo_core::panic_plan). The desktop's other panic steps (cutting off agents' keys, a new
//! passphrase when it locks) are about the computer, so they aren't here.
//!
//! Passwords are read only to compare them, in memory; none leaves the core. Progress (what was
//! exposed, and what's done) is kept in this phone's data folder, with nothing secret in it.

use std::collections::BTreeMap;

use chrono::Utc;
use keylo_core::account_kind::{AccountKind, AccountSettings, KindSource};
use keylo_core::panic_plan::{self, Exposure, Inputs, Plan, Progress};

use crate::{ensure_unlocked, KeyloError, Result, Vault};

/// One account whose password to change.
#[derive(uniffi::Record, Clone, Debug)]
pub struct PanicAccount {
    pub name: String,
    /// The kind's id ("email", "bank"…) and label ("Email", "Banking"…).
    pub kind: String,
    pub kind_label: String,
    /// The person picked the kind (rather than Keylo working it out).
    pub kind_chosen: bool,
    /// Why it's on the plan, a sentence each.
    pub why: Vec<String>,
    /// Where to change its password, when Keylo knows (https only).
    pub change_url: Option<String>,
    pub done: bool,
}

/// A key to replace where it was issued.
#[derive(uniffi::Record, Clone, Debug)]
pub struct PanicKey {
    pub name: String,
    pub kind_label: String,
    pub why: Vec<String>,
    pub done: bool,
}

/// The ranked plan.
#[derive(uniffi::Record, Clone, Debug)]
pub struct PanicPlanView {
    /// "email", "password", "device" or "vault".
    pub exposure: String,
    /// The email address or the secret's name, for an email or a password.
    pub value: Option<String>,
    pub accounts: Vec<PanicAccount>,
    pub keys: Vec<PanicKey>,
    pub done: u32,
    pub total: u32,
    /// When the plan was started (RFC 3339); none for a preview.
    pub started: Option<String>,
}

/// A kind of account to choose from.
#[derive(uniffi::Record, Clone, Debug)]
pub struct PanicKind {
    pub id: String,
    pub label: String,
}

fn exposure(kind: &str, value: Option<String>) -> Result<Exposure> {
    let value = value.map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
    let need = |v: Option<String>, what: &str| v.ok_or_else(|| KeyloError::Failed { message: format!("Say which {what} was exposed.") });
    Ok(match kind {
        "email" => Exposure::Email(need(value, "email address")?),
        "password" => Exposure::Password(need(value, "secret's password")?),
        "device" => Exposure::Device,
        "vault" => Exposure::Vault,
        other => return Err(KeyloError::Failed { message: format!("Unknown exposure: {other}") }),
    })
}

fn view(plan: &Plan, started: Option<&Progress>) -> PanicPlanView {
    let words = |r: &[panic_plan::Reason]| r.iter().map(|r| r.describe()).collect::<Vec<_>>();
    let (kind, value) = match &plan.exposure {
        Exposure::Email(e) => ("email", Some(e.clone())),
        Exposure::Password(p) => ("password", Some(p.clone())),
        Exposure::Device => ("device", None),
        Exposure::Vault => ("vault", None),
    };
    let (done, total) = plan.progress();
    PanicPlanView {
        exposure: kind.into(),
        value,
        accounts: plan
            .accounts
            .iter()
            .map(|a| PanicAccount {
                name: a.name.clone(),
                kind: a.kind.id().into(),
                kind_label: a.kind.label().into(),
                kind_chosen: a.kind_source == KindSource::Chosen,
                why: words(&a.reasons),
                change_url: a.change_url.clone().filter(|u| u.starts_with("https://")),
                done: a.done,
            })
            .collect(),
        keys: plan.keys.iter().map(|k| PanicKey { name: k.name.clone(), kind_label: k.kind.label().into(), why: words(&k.reasons), done: k.done }).collect(),
        done: done as u32,
        total: total as u32,
        started: started.map(|p| p.created.to_rfc3339()),
    }
}

impl Vault {
    fn rank(&self, exposure: &Exposure, progress: Option<&Progress>) -> Result<PanicPlanView> {
        let secrets = self.store.list()?;
        let types = self.catalog().all()?;
        let settings = AccountSettings::load(&self.dir);
        let changed = BTreeMap::new();
        let inputs = Inputs { secrets: &secrets, settings: &settings, types: &types, password_changed: &changed, progress, now: Utc::now() };
        let mut read = panic_plan::store_passwords(&self.store, &types);
        let plan = panic_plan::build(exposure, &inputs, &mut read)?;
        Ok(view(&plan, progress))
    }
}

#[uniffi::export]
impl Vault {
    /// The plan under way, with its done marks; none when no plan is started.
    pub fn panic_plan(&self) -> Result<Option<PanicPlanView>> {
        ensure_unlocked()?;
        match panic_plan::load(&self.dir) {
            Some(p) => self.rank(&p.exposure.clone(), Some(&p)).map(Some),
            None => Ok(None),
        }
    }

    /// What the plan would be, without saving anything. `kind` is "email", "password", "device"
    /// or "vault"; `value` the address or the secret's name for the first two.
    pub fn panic_preview(&self, kind: String, value: Option<String>) -> Result<PanicPlanView> {
        ensure_unlocked()?;
        self.rank(&exposure(&kind, value)?, None)
    }

    /// Starts a plan (replacing an earlier one and its marks) and returns it.
    pub fn panic_start(&self, kind: String, value: Option<String>) -> Result<PanicPlanView> {
        ensure_unlocked()?;
        let p = panic_plan::start(&self.dir, exposure(&kind, value)?)?;
        self.rank(&p.exposure.clone(), Some(&p))
    }

    /// Checks a secret off the plan, or back on.
    pub fn panic_mark(&self, name: String, done: bool) -> Result<()> {
        ensure_unlocked()?;
        panic_plan::set_done(&self.dir, &name, done)?;
        Ok(())
    }

    /// Ends the plan.
    pub fn panic_finish(&self) -> Result<()> {
        ensure_unlocked()?;
        panic_plan::clear(&self.dir)?;
        Ok(())
    }

    /// Sets what kind of account a secret is (none: let Keylo work it out). It moves it in the plan.
    pub fn panic_set_kind(&self, name: String, kind: Option<String>) -> Result<()> {
        ensure_unlocked()?;
        let kind = match kind.as_deref().map(str::trim).filter(|k| !k.is_empty()) {
            Some(id) => Some(AccountKind::parse(id).ok_or_else(|| KeyloError::Failed { message: format!("Unknown kind: {id}") })?),
            None => None,
        };
        AccountSettings::load(&self.dir).set_kind(&name, kind)?;
        Ok(())
    }

    /// The kinds of account to choose from, most important first.
    pub fn panic_kinds(&self) -> Vec<PanicKind> {
        AccountKind::ALL.iter().map(|k| PanicKind { id: k.id().into(), label: k.label().into() }).collect()
    }

    /// The email addresses secrets sign in with, to offer for an email exposure.
    pub fn panic_emails(&self) -> Result<Vec<String>> {
        ensure_unlocked()?;
        let mut out: Vec<String> = self
            .store
            .list()?
            .into_iter()
            .filter_map(|s| s.username)
            .map(|u| u.trim().to_lowercase())
            .filter(|u| u.contains('@'))
            .collect();
        out.sort();
        out.dedup();
        Ok(out)
    }
}
