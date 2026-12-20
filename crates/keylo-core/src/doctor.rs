//! **Doctor**: finds secrets that are the same thing saved more than once, and look-alikes that are
//! different accounts. It matches on what a secret is, never on its name alone:
//!
//! - **Logins** (any type with a website and a username): the site's base domain (`www.github.com`
//!   and `github.com/login` are both `github.com`) plus the username, case and spaces ignored. The
//!   same password: **same** (safe to combine). Different passwords: **newer** (worth a look).
//! - **Other secrets** (API keys, tokens, notes…): the same value (and the same username, if any):
//!   **same**.
//! - **A saved copy of a link**: a secret saved in Keylo named like a link to another vault (its leaf
//!   name or the linked item's title). The link's value isn't read (that would open the other vault),
//!   so this is a name match, and only ever "worth a look".
//! - **Keep apart**: the same name in one folder, or on one site, but different accounts. Doctor
//!   suggests clearer names ("Slack (acme)").
//!
//! Values are compared by SHA-256 in memory, in this module, and never leave it: a group says only
//! "Same", "Different" or when each was last changed.
//!
//! **Combining** ([`merge`]) keeps one secret, copies over fields only the others have (a one-time
//! code, notes, allowlists), keeps the others' differing passwords in the keeper's earlier values
//! ([`crate::history`]), points every reference (access keys, apps, the headless set, sandbox
//! profiles, pins) at the keeper, then deletes the others. It's one entry in the audit log.
//!
//! "Not duplicates" is remembered in `doctor.json` in the data folder, by the set of names.
//!
//! [`Matcher`] is the same matching, for import ([`crate::pm_import`]) to check each row against the
//! vault before anything is written.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};

use chrono::{DateTime, FixedOffset, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::access::KeyScope;
use crate::activity::Activity;
use crate::config::KeyloConfig;
use crate::headless::HeadlessPlan;
use crate::secrets::{SecretDraft, SecretInfo};
use crate::store::SecretStore;
use crate::types::{self, FieldKind, SecretTypeCatalog, SecretTypeDefinition};
use crate::{bail, eq_ic, Error, Result};

/// The file "Not duplicates" choices are kept in, in the data folder.
pub const DISMISSED_FILE: &str = "doctor.json";
/// The audit log's operation for combining secrets.
pub const AUDIT_OPERATION: &str = "merge";

/// What kind of match a group is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Kind {
    /// Same login with the same password, or the same value: nothing is lost by combining.
    Same,
    /// Same login (site and username), different passwords.
    Newer,
    /// A secret saved in Keylo that looks like a copy of a linked one.
    LinkCopy,
    /// Look alike (same name, or same site) but different accounts.
    Apart,
}

impl Kind {
    /// The Doctor page's section: "safe", "check" or "apart".
    pub fn section(self) -> &'static str {
        match self {
            Kind::Same => "safe",
            Kind::Newer | Kind::LinkCopy => "check",
            Kind::Apart => "apart",
        }
    }
}

/// One secret in a group (no values).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Member {
    pub name: String,
    pub leaf: String,
    pub folder: Option<String>,
    #[serde(rename = "type")]
    pub type_id: Option<String>,
    /// The type's name ("Login"), "Link" or "Secret".
    pub type_name: String,
    /// The site as saved (host only), for logins.
    pub site: Option<String>,
    pub username: Option<String>,
    pub linked: bool,
    /// When it was last saved.
    pub changed: DateTime<Utc>,
    pub last_used: Option<DateTime<FixedOffset>>,
    /// Uses on record lately (a guide).
    pub uses: usize,
    /// How many rules name it: access-key, app, headless and sandbox grants, plus its own allowlists.
    pub rules: usize,
    pub icon: Option<String>,
    pub color: Option<String>,
}

/// A line of the side-by-side comparison: one value per member, in member order.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CompareRow {
    pub label: String,
    pub values: Vec<String>,
    pub differs: bool,
    /// The field this row shows, when combining can take it from any of them ("username",
    /// "password"): the person picks whose value the kept secret gets.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
}

/// Something that uses one or more of a group's secrets.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct User {
    /// "key" (an access key: an agent or tool), "app", "headless" or "sandbox".
    pub kind: String,
    pub id: String,
    pub name: String,
    /// Members it names directly (these follow the keeper when combined).
    pub direct: Vec<String>,
    /// Members it reaches through a folder grant (or all secrets).
    pub through_folder: Vec<String>,
}

/// A rename Doctor suggests (keep-apart groups).
#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct SuggestedName {
    pub from: String,
    pub to: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Group {
    /// Stable for the same set of secrets: their lowercase names, sorted, one per line.
    pub id: String,
    pub kind: Kind,
    pub section: String,
    pub members: Vec<Member>,
    /// The suggested one to keep: the link for a link copy, else one whose name doesn't say it's a copy
    /// ([`named_like_a_copy`]), then the one with the most rules, then the most used, then the most recently used, then the most recently changed.
    pub keeper: String,
    /// One line: why they matched.
    pub why: String,
    /// A few plain sentences with the details.
    pub detail: String,
    pub rows: Vec<CompareRow>,
    pub users: Vec<User>,
    /// Keep-apart groups: clearer names.
    pub renames: Vec<SuggestedName>,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Report {
    pub groups: Vec<Group>,
    pub safe: usize,
    pub check: usize,
    pub apart: usize,
    /// Secrets that would go if every safe and worth-a-look group were combined.
    pub extra: usize,
    /// How many secrets were checked.
    pub checked: usize,
    /// Groups hidden because you said they're not duplicates.
    pub dismissed: usize,
    /// Logins and Passwords with no website, which autofill never offers ([`websites`]).
    pub no_website: Vec<NoWebsite>,
    /// Important logins that keep their 2FA code next to their password ([`crate::two_factor`]).
    pub codes_beside: Vec<crate::two_factor::CodeBeside>,
    pub checked_at: DateTime<Utc>,
}

// ---------------------------------------------------------------------------- matching

/// The base (registrable) domain of a web address: `https://www.github.com/login` → `github.com`,
/// `acme.slack.com` → `slack.com`. An IP address or a name with no public suffix stays as it is.
pub fn site_key(url: &str) -> Option<String> {
    Some(crate::sites::site_of(&host_of(url)?))
}

/// The host of a web address, lowercase, without "www.", a port or credentials.
pub fn host_of(url: &str) -> Option<String> {
    let first = types::addresses(url).into_iter().next()?;
    let rest = first.split_once("://").map(|(_, r)| r).unwrap_or(first);
    let host = rest.split(['/', '?', '#']).next()?.rsplit('@').next()?;
    let host = if host.starts_with('[') { host } else { host.split(':').next()? };
    let host = host.trim().trim_end_matches('.').to_lowercase();
    let host = host.strip_prefix("www.").unwrap_or(&host).to_string();
    (!host.is_empty()).then_some(host)
}

/// A username as compared: trimmed, lowercase.
pub fn user_key(username: Option<&str>) -> String {
    username.map(|u| u.trim().to_lowercase()).unwrap_or_default()
}

/// A value's digest, for comparing in memory.
pub fn digest(value: &[u8]) -> [u8; 32] {
    Sha256::digest(value).into()
}

/// What Doctor knows about one secret.
struct Facts {
    info: SecretInfo,
    type_def: Option<SecretTypeDefinition>,
    /// (base domain, username) for a login.
    login: Option<(String, String)>,
    host: Option<String>,
    /// The password (or main secret value)'s digest.
    hash: Option<[u8; 32]>,
    has_codes: bool,
    linked: bool,
    link_title: Option<String>,
}

fn url_field(t: &SecretTypeDefinition, info: &SecretInfo) -> Option<String> {
    t.fields.iter().filter(|f| f.kind == FieldKind::Url).find_map(|f| info.fields.get(&f.id).cloned())
}

/// The value Doctor compares: the first password field, else the main field if it's secret; a plain
/// secret's whole value.
fn compared_value(t: Option<&SecretTypeDefinition>, info: &SecretInfo, value: &[u8]) -> Option<String> {
    match t {
        None => Some(String::from_utf8_lossy(value).to_string()).filter(|v| !v.is_empty()),
        Some(t) => {
            let fields = types::read_fields(t, info, value, false);
            let pick = t
                .fields
                .iter()
                .find(|f| f.kind == FieldKind::Password && fields.get(&f.id).is_some_and(|v| !v.is_empty()))
                .or_else(|| t.primary().filter(|p| p.is_secret()));
            pick.and_then(|f| fields.get(&f.id).cloned()).filter(|v| !v.is_empty())
        }
    }
}

fn gather(store: &SecretStore, types: &SecretTypeCatalog) -> Result<Vec<Facts>> {
    let all_types = types.all()?;
    let mut out = Vec::new();
    for info in store.list()? {
        let linked = crate::links::is_linked(&info);
        let type_def = info.type_id.as_deref().and_then(|id| all_types.iter().find(|t| t.id.eq_ignore_ascii_case(id))).cloned();
        let url = type_def.as_ref().and_then(|t| url_field(t, &info));
        let host = url.as_deref().and_then(host_of);
        let login = url.as_deref().and_then(site_key).map(|site| (site, user_key(info.username.as_deref())));
        let has_codes = type_def
            .as_ref()
            .is_some_and(|t| t.fields.iter().any(|f| f.kind == FieldKind::Totp && info.fields.get(&f.id).map(String::as_str) == Some(types::TOTP_MARKER)));
        let link_title = if linked { crate::links::read(&info).map(|l| l.title).filter(|t| !t.trim().is_empty()) } else { None };
        let hash = if linked {
            None
        } else {
            match store.get(&info.name) {
                Ok(secret) => compared_value(type_def.as_ref(), &info, &secret.value).map(|v| digest(v.as_bytes())),
                Err(_) => None,
            }
        };
        out.push(Facts { info, type_def, login: if linked { None } else { login }, host, hash, has_codes, linked, link_title });
    }
    Ok(out)
}

/// A name as it reads for "is it the same name": lowercase, without a trailing number ("Slack (2)",
/// "slack 2" and "Slack" all read "slack"). A word in parentheses stays: "Slack (acme)" is already
/// clear.
fn base_name(leaf: &str) -> String {
    let mut s = leaf.trim().to_lowercase();
    loop {
        let before = s.clone();
        if let Some(inner) = s.strip_suffix(')').and_then(|x| x.rsplit_once(" (")).map(|(_, n)| n.to_string()) {
            if !inner.is_empty() && inner.chars().all(|c| c.is_ascii_digit()) {
                s.truncate(s.len() - inner.len() - 3);
            }
        }
        if let Some((head, tail)) = s.rsplit_once(' ') {
            if !tail.is_empty() && tail.chars().all(|c| c.is_ascii_digit()) {
                s = head.to_string();
            }
        }
        s = s.trim().to_string();
        if s == before {
            return s;
        }
    }
}

// ---------------------------------------------------------------------------- the scan

/// Checks the whole vault. Reads every value (in memory, to compare), so the caller must have proven
/// presence. `dir` is the data folder (rules, uses, dismissals).
pub fn scan(store: &SecretStore, types: &SecretTypeCatalog, dir: &Path) -> Result<Report> {
    let facts = gather(store, types)?;
    let config = KeyloConfig::load_from(dir).unwrap_or_default();
    let usage = Activity::in_dir(dir).usage();
    let dismissed = load_dismissed(dir);
    let mut grouped: HashSet<usize> = HashSet::new();
    let mut raw: Vec<(Kind, Vec<usize>)> = Vec::new();

    // Logins: base domain + username.
    let mut by_login: BTreeMap<(String, String), Vec<usize>> = BTreeMap::new();
    for (i, f) in facts.iter().enumerate() {
        if let Some(k) = &f.login {
            by_login.entry(k.clone()).or_default().push(i);
        }
    }
    // A login saved without a username, on a site where just one account has one, is most likely
    // that account: it's matched with it (and its fields can be combined into it).
    let blanks: Vec<(String, String)> = by_login.keys().filter(|(_, u)| u.is_empty()).cloned().collect();
    for blank in blanks {
        let named: Vec<(String, String)> = by_login.keys().filter(|(site, u)| *site == blank.0 && !u.is_empty()).cloned().collect();
        if let [only] = named.as_slice() {
            let ix = by_login.remove(&blank).unwrap_or_default();
            by_login.entry(only.clone()).or_default().extend(ix);
        }
    }
    for (_, ix) in by_login.into_iter().filter(|(_, v)| v.len() > 1) {
        let first = facts[ix[0]].hash;
        let same = first.is_some() && ix.iter().all(|&i| facts[i].hash == first);
        grouped.extend(ix.iter().copied());
        raw.push((if same { Kind::Same } else { Kind::Newer }, ix));
    }

    // Everything else: the same value (and username).
    let mut by_value: BTreeMap<([u8; 32], String), Vec<usize>> = BTreeMap::new();
    for (i, f) in facts.iter().enumerate() {
        if f.login.is_some() || f.linked {
            continue;
        }
        if let Some(h) = f.hash {
            by_value.entry((h, user_key(f.info.username.as_deref()))).or_default().push(i);
        }
    }
    for (_, ix) in by_value.into_iter().filter(|(_, v)| v.len() > 1) {
        grouped.extend(ix.iter().copied());
        raw.push((Kind::Same, ix));
    }

    // A saved copy of a link: named like it (its leaf, or the linked item's title).
    for (li, link) in facts.iter().enumerate().filter(|(_, f)| f.linked) {
        let names: Vec<String> = [Some(crate::category::leaf(&link.info.name).to_string()), link.link_title.clone()]
            .into_iter()
            .flatten()
            .map(|n| base_name(&n))
            .collect();
        for (si, saved) in facts.iter().enumerate() {
            if saved.linked || grouped.contains(&si) {
                continue;
            }
            if names.iter().any(|n| *n == base_name(crate::category::leaf(&saved.info.name))) {
                grouped.insert(si);
                raw.push((Kind::LinkCopy, vec![si, li]));
                break;
            }
        }
    }

    // Keep apart: the same name in one folder or on one site, different accounts.
    let mut by_name: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (i, f) in facts.iter().enumerate() {
        by_name.entry(base_name(crate::category::leaf(&f.info.name))).or_default().push(i);
    }
    for (_, ix) in by_name.into_iter().filter(|(n, v)| v.len() > 1 && !n.is_empty()) {
        // Within the bucket, link those in one folder or on one site.
        let mut seen: HashSet<usize> = HashSet::new();
        for &a in &ix {
            if seen.contains(&a) {
                continue;
            }
            let together: Vec<usize> = ix
                .iter()
                .copied()
                .filter(|&b| {
                    let (fa, fb) = (&facts[a], &facts[b]);
                    let same_folder = match (&fa.info.category, &fb.info.category) {
                        (Some(x), Some(y)) => eq_ic(x, y),
                        (None, None) => true,
                        _ => false,
                    };
                    let same_site = matches!((&fa.login, &fb.login), (Some(x), Some(y)) if x.0 == y.0);
                    a == b || same_folder || same_site
                })
                .collect();
            if together.len() < 2 {
                continue;
            }
            // Already one duplicate group: not "different accounts".
            if raw.iter().any(|(_, g)| together.iter().all(|i| g.contains(i))) {
                continue;
            }
            seen.extend(together.iter().copied());
            raw.push((Kind::Apart, together));
        }
    }

    let mut report = Report { checked: facts.len(), checked_at: Utc::now(), ..Default::default() };
    {
        let infos: Vec<SecretInfo> = facts.iter().map(|f| f.info.clone()).collect();
        report.no_website = websites::no_website(&infos, &types.all()?);
    }
    report.codes_beside = crate::two_factor::beside_passwords(store, types, dir)?;
    for (kind, ix) in raw {
        let id = group_id(ix.iter().map(|&i| facts[i].info.name.as_str()));
        if dismissed.contains(&id) {
            report.dismissed += 1;
            continue;
        }
        let g = build_group(kind, id, &ix, &facts, &config, &usage, dir);
        match g.kind.section() {
            "safe" => report.safe += 1,
            "check" => report.check += 1,
            _ => report.apart += 1,
        }
        if g.kind != Kind::Apart {
            report.extra += g.members.len() - 1;
        }
        report.groups.push(g);
    }
    let order = |k: Kind| match k {
        Kind::Same => 0,
        Kind::Newer => 1,
        Kind::LinkCopy => 2,
        Kind::Apart => 3,
    };
    report.groups.sort_by(|a, b| order(a.kind).cmp(&order(b.kind)).then_with(|| a.id.cmp(&b.id)));
    Ok(report)
}

/// A group for secrets the person picked themselves (from a list), compared side by side like the
/// ones `scan` finds, so they can be combined the same way. Errors when fewer than two of `names`
/// exist.
pub fn group_of(store: &SecretStore, types: &SecretTypeCatalog, dir: &Path, names: &[String]) -> Result<Group> {
    let facts = gather(store, types)?;
    let mut ix: Vec<usize> = Vec::new();
    for n in names {
        match facts.iter().position(|f| eq_ic(&f.info.name, n)) {
            Some(i) if !ix.contains(&i) => ix.push(i),
            Some(_) => {}
            None => bail!("'{n}' isn't in the vault any more."),
        }
    }
    if ix.len() < 2 {
        bail!("Choose at least two secrets to combine.");
    }
    let links = ix.iter().filter(|&&i| facts[i].linked).count();
    let first = facts[ix[0]].hash;
    let kind = if links == 1 {
        Kind::LinkCopy
    } else if first.is_some() && ix.iter().all(|&i| facts[i].hash == first) {
        Kind::Same
    } else {
        Kind::Newer
    };
    let config = KeyloConfig::load_from(dir).unwrap_or_default();
    let usage = Activity::in_dir(dir).usage();
    let id = group_id(ix.iter().map(|&i| facts[i].info.name.as_str()));
    let mut g = build_group(kind, id, &ix, &facts, &config, &usage, dir);
    let one_type = ix.windows(2).all(|w| facts[w[0]].info.type_id == facts[w[1]].info.type_id);
    g.why = "You chose these to combine.".into();
    g.detail = if one_type {
        "Pick the one to keep. The others are combined into it and deleted.".into()
    } else {
        "They're different types. Only fields both types have are copied; the others' main value goes into the kept one's earlier values. Check the preview before you combine.".into()
    };
    Ok(g)
}

/// The id of a set of names: lowercase, sorted, one per line.
pub fn group_id<'a>(names: impl Iterator<Item = &'a str>) -> String {
    let mut v: Vec<String> = names.map(|n| n.trim().to_lowercase()).collect();
    v.sort();
    v.dedup();
    v.join("\n")
}

fn type_name(f: &Facts) -> String {
    if f.linked {
        "Link".into()
    } else {
        f.type_def.as_ref().map(|t| t.name.clone()).unwrap_or_else(|| "Secret".into())
    }
}

fn day(t: DateTime<Utc>) -> String {
    t.format("%b %-d, %Y").to_string()
}

fn users_of(names: &[&SecretInfo], config: &KeyloConfig, dir: &Path) -> Vec<User> {
    let mut users = Vec::new();
    let mut add = |kind: &str, id: &str, name: &str, scope: KeyScope, secrets: &[String], categories: &[String]| {
        let direct: Vec<String> = names.iter().filter(|s| secrets.iter().any(|x| eq_ic(x, &s.name))).map(|s| s.name.clone()).collect();
        let through: Vec<String> = names
            .iter()
            .filter(|s| !direct.contains(&s.name))
            .filter(|s| scope == KeyScope::All || categories.iter().any(|c| crate::category::is_under(&s.name, c)))
            .map(|s| s.name.clone())
            .collect();
        if !direct.is_empty() || !through.is_empty() {
            users.push(User { kind: kind.into(), id: id.into(), name: name.into(), direct, through_folder: through });
        }
    };
    for k in &config.access_keys {
        add("key", &k.id, &k.name, k.scope, &k.secrets, &k.categories);
    }
    for a in &config.apps {
        add("app", &a.id, &a.name, a.scope, &a.secrets, &a.categories);
    }
    let headless: Vec<String> = HeadlessPlan::in_dir(dir).names();
    add("headless", "headless", "Headless vault", KeyScope::Selected, &headless, &[]);
    for p in crate::sandbox_profiles::load_from(dir) {
        add("sandbox", &p.name, &p.name, KeyScope::Selected, &p.secrets, &p.categories);
    }
    users
}

fn build_group(
    kind: Kind,
    id: String,
    ix: &[usize],
    facts: &[Facts],
    config: &KeyloConfig,
    usage: &HashMap<String, (usize, DateTime<FixedOffset>)>,
    dir: &Path,
) -> Group {
    let fs: Vec<&Facts> = ix.iter().map(|&i| &facts[i]).collect();
    let infos: Vec<&SecretInfo> = fs.iter().map(|f| &f.info).collect();
    let users = users_of(&infos, config, dir);
    let members: Vec<Member> = fs
        .iter()
        .map(|f| {
            let u = usage.get(&f.info.name.to_lowercase());
            let refs = users.iter().filter(|x| x.direct.contains(&f.info.name) || x.through_folder.contains(&f.info.name)).count();
            let own = usize::from(!f.info.egress.is_empty()) + usize::from(!f.info.commands.is_empty());
            Member {
                name: f.info.name.clone(),
                leaf: crate::category::leaf(&f.info.name).to_string(),
                folder: f.info.category.clone(),
                type_id: f.info.type_id.clone(),
                type_name: type_name(f),
                site: f.host.clone(),
                username: f.info.username.clone(),
                linked: f.linked,
                changed: f.info.updated_at,
                last_used: u.map(|x| x.1),
                uses: u.map(|x| x.0).unwrap_or(0),
                rules: refs + own,
                icon: f.info.icon.clone(),
                color: f.info.color.clone(),
            }
        })
        .collect();

    let keeper = members
        .iter()
        .max_by(|a, b| {
            let link = |m: &Member| kind == Kind::LinkCopy && m.linked;
            // A name that says it's a copy ("wifi-guest-copy", "netflix (2)") goes, the original stays.
            let original = |m: &Member| !named_like_a_copy(&m.name);
            link(a)
                .cmp(&link(b))
                .then(original(a).cmp(&original(b)))
                .then(a.rules.cmp(&b.rules))
                .then(a.uses.cmp(&b.uses))
                .then(a.last_used.cmp(&b.last_used))
                .then(a.changed.cmp(&b.changed))
                // Earlier in the list wins a full tie (max_by keeps the last).
                .then(std::cmp::Ordering::Greater)
        })
        .map(|m| m.name.clone())
        .unwrap_or_default();

    let mut rows = compare_rows(kind, &fs, &members);
    // When they're all one type (and none is a link), Username and Password can be picked per row.
    let one_type = fs.iter().all(|f| !f.linked && f.type_def.is_some())
        && fs.windows(2).all(|w| w[0].type_def.as_ref().map(|t| &t.id) == w[1].type_def.as_ref().map(|t| &t.id));
    if let (true, Some(t)) = (one_type, fs.first().and_then(|f| f.type_def.as_ref())) {
        for row in rows.iter_mut().filter(|r| r.differs) {
            row.field = match row.label.as_str() {
                "Username" => t.fields.iter().find(|f| f.kind == FieldKind::Username).map(|f| f.id.clone()),
                "Password" | "Value" => t.primary().map(|f| f.id.clone()),
                _ => None,
            };
        }
    }
    let (mut why, mut detail) = explain(kind, &fs, &members);
    let blank: Vec<&str> = fs.iter().filter(|f| f.login.as_ref().is_some_and(|l| l.1.is_empty())).map(|f| f.info.name.as_str()).collect();
    if matches!(kind, Kind::Same | Kind::Newer) && !blank.is_empty() && blank.len() < fs.len() {
        why = format!("Same site. {} has no username saved, so it's most likely the same account.", blank.join(", "));
        detail = format!("{} has no username, and it's the only account Keylo has for this site. {detail}", blank.join(", "));
    }
    let renames = if kind == Kind::Apart { suggest_names(&fs, &HashSet::new()) } else { Vec::new() };
    Group { id, kind, section: kind.section().into(), members, keeper, why, detail, rows, users, renames }
}

fn compare_rows(kind: Kind, fs: &[&Facts], members: &[Member]) -> Vec<CompareRow> {
    let mut rows = Vec::new();
    let mut row = |label: &str, values: Vec<String>, compare: bool| {
        let differs = compare && values.windows(2).any(|w| w[0] != w[1]);
        rows.push(CompareRow { label: label.into(), values, differs, field: None });
    };
    row("Folder", members.iter().map(|m| m.folder.clone().map(|f| format!("{f}/")).unwrap_or_else(|| "Top level".into())).collect(), true);
    row("Kind", members.iter().map(|m| m.type_name.clone()).collect(), true);
    if fs.iter().any(|f| f.host.is_some()) {
        row("Site", fs.iter().map(|f| f.host.clone().unwrap_or_else(|| "None".into())).collect(), true);
    }
    if fs.iter().any(|f| f.info.username.is_some()) {
        row("Username", fs.iter().map(|f| f.info.username.clone().unwrap_or_else(|| "None".into())).collect(), true);
    }
    let label = if fs.iter().any(|f| f.login.is_some()) { "Password" } else { "Value" };
    let first = fs[0].hash;
    let all_same = first.is_some() && fs.iter().all(|f| f.hash == first);
    let values: Vec<String> = fs
        .iter()
        .map(|f| {
            if f.linked {
                "Read live".into()
            } else if all_same {
                "Same".into()
            } else if kind == Kind::Apart {
                "Different".into()
            } else {
                format!("Changed {}", day(f.info.updated_at))
            }
        })
        .collect();
    let differs = !all_same;
    rows.push(CompareRow { label: label.into(), values, differs, field: None });
    let mut row = |label: &str, values: Vec<String>| {
        let differs = values.windows(2).any(|w| w[0] != w[1]);
        rows.push(CompareRow { label: label.into(), values, differs, field: None });
    };
    if fs.iter().any(|f| f.type_def.as_ref().is_some_and(|t| t.fields.iter().any(|x| x.kind == FieldKind::Totp))) {
        row("2FA codes", fs.iter().map(|f| if f.has_codes { "Set up".into() } else { "None".into() }).collect());
    }
    if fs.iter().any(|f| f.info.notes.is_some()) {
        row("Notes", fs.iter().map(|f| if f.info.notes.is_some() { "Yes".into() } else { "None".into() }).collect());
    }
    if fs.iter().any(|f| !f.info.egress.is_empty()) {
        row("Site rules", fs.iter().map(|f| if f.info.egress.is_empty() { "None".into() } else { f.info.egress.join(", ") }).collect());
    }
    row("Rules that use it", members.iter().map(|m| if m.rules == 0 { "None".into() } else { m.rules.to_string() }).collect());
    row(
        "Last used",
        members.iter().map(|m| m.last_used.map(|t| day(t.with_timezone(&Utc))).unwrap_or_else(|| "Not lately".into())).collect(),
    );
    rows
}

fn list_names(members: &[Member]) -> String {
    let names: Vec<&str> = members.iter().map(|m| m.name.as_str()).collect();
    match names.len() {
        0 => String::new(),
        1 => names[0].into(),
        2 => format!("{} and {}", names[0], names[1]),
        _ => format!("{} and {}", names[..names.len() - 1].join(", "), names[names.len() - 1]),
    }
}

fn explain(kind: Kind, fs: &[&Facts], members: &[Member]) -> (String, String) {
    // The account's own username, when one of them was saved without it.
    let login = fs.iter().filter_map(|f| f.login.clone()).max_by_key(|l| !l.1.is_empty());
    let who = |l: &(String, String)| if l.1.is_empty() { l.0.clone() } else { format!("{} as {}", l.0, l.1) };
    match kind {
        Kind::Same => match &login {
            Some(l) => (
                "Same site and username, same password.".into(),
                format!("They're all logins for {}, with the same password. Combining keeps it and deletes the extra names.", who(l)),
            ),
            None => (
                format!("The same value, saved {} times.", members.len()),
                "The values are identical (Keylo compared them without showing them). Combining keeps the value and deletes the extra names.".into(),
            ),
        },
        Kind::Newer => {
            let mut by_change: Vec<&Member> = members.iter().collect();
            by_change.sort_by(|a, b| b.changed.cmp(&a.changed));
            let newest = by_change[0];
            let used = members.iter().filter(|m| m.last_used.is_some()).max_by_key(|m| m.last_used);
            let mut detail = format!(
                "They all sign in to {}, but their passwords differ. {} was changed most recently ({}).",
                login.as_ref().map(who).unwrap_or_default(),
                newest.name,
                day(newest.changed)
            );
            for m in &by_change[1..] {
                detail.push_str(&format!(" {} was last changed {}.", m.name, day(m.changed)));
            }
            if let Some(u) = used {
                detail.push_str(&format!(" {} was used most recently.", u.name));
            }
            ("Same site and username, different passwords. One may be out of date.".into(), detail)
        }
        Kind::LinkCopy => {
            let link = members.iter().find(|m| m.linked).map(|m| m.name.clone()).unwrap_or_default();
            let saved = members.iter().find(|m| !m.linked).map(|m| m.name.clone()).unwrap_or_default();
            (
                "A copy saved in Keylo of a secret you also link to.".into(),
                format!(
                    "{saved} is saved in Keylo, and {link} reads a secret with the same name live from another vault. They're matched by name only (Keylo doesn't open the other vault to compare), so check before combining."
                ),
            )
        }
        Kind::Apart => {
            let sites: HashSet<&str> = fs.iter().filter_map(|f| f.login.as_ref().map(|l| l.0.as_str())).collect();
            let why = if sites.len() == 1 { "Same site, but different accounts." } else { "Same name, but different secrets." };
            (
                why.into(),
                format!(
                    "{} look alike but aren't the same account. Clearer names make them easy to tell apart, and stop an import from mixing them up.",
                    list_names(members)
                ),
            )
        }
    }
}

/// Clearer names for look-alikes: "Slack (acme)" from the site's subdomain when the sites differ,
/// else the username (the part before "@" when that's enough), else a number. Each stays in its
/// folder, and none is a name already `taken`.
fn suggest_names(fs: &[&Facts], taken: &HashSet<String>) -> Vec<SuggestedName> {
    let base = {
        let leaf = crate::category::leaf(&fs[0].info.name).trim();
        let lower = base_name(leaf);
        // Keep the original spelling of the shared part.
        leaf.get(..lower.len()).filter(|p| p.to_lowercase() == lower).unwrap_or(leaf).trim().to_string()
    };
    let distinct = |tags: &[Option<String>]| {
        let set: HashSet<String> = tags.iter().flatten().map(|t| t.to_lowercase()).collect();
        tags.iter().all(Option::is_some) && set.len() == tags.len()
    };
    let subdomains: Vec<Option<String>> = fs
        .iter()
        .map(|f| {
            let host = f.host.clone()?;
            let site = f.login.as_ref()?.0.clone();
            host.strip_suffix(&format!(".{site}")).map(|s| s.rsplit('.').next().unwrap_or(s).to_string())
        })
        .collect();
    let locals: Vec<Option<String>> =
        fs.iter().map(|f| f.info.username.as_deref().map(|u| u.split('@').next().unwrap_or(u).trim().to_string()).filter(|u| !u.is_empty())).collect();
    let users: Vec<Option<String>> = fs.iter().map(|f| f.info.username.clone().filter(|u| !u.trim().is_empty())).collect();
    let tags: Vec<String> = if distinct(&subdomains) {
        subdomains.into_iter().flatten().collect()
    } else if distinct(&locals) {
        locals.into_iter().flatten().collect()
    } else if distinct(&users) {
        users.into_iter().flatten().collect()
    } else {
        (1..=fs.len()).map(|i| i.to_string()).collect()
    };
    let mut used: HashSet<String> = taken.clone();
    let mut out = Vec::new();
    for (f, tag) in fs.iter().zip(tags) {
        let tag: String = tag.chars().filter(|c| *c != '*' && *c != '/' && !c.is_control()).take(40).collect();
        let leaf = format!("{base} ({tag})");
        let mut to = match &f.info.category {
            Some(c) => format!("{c}/{leaf}"),
            None => leaf.clone(),
        };
        let mut n = 2;
        while used.contains(&to.to_lowercase()) {
            to = match &f.info.category {
                Some(c) => format!("{c}/{leaf} {n}"),
                None => format!("{leaf} {n}"),
            };
            n += 1;
        }
        used.insert(to.to_lowercase());
        if to != f.info.name {
            out.push(SuggestedName { from: f.info.name.clone(), to });
        }
    }
    out
}

// ---------------------------------------------------------------------------- not duplicates

#[derive(Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Dismissed {
    #[serde(default)]
    not_duplicates: Vec<String>,
}

fn dismissed_path(dir: &Path) -> PathBuf {
    dir.join(DISMISSED_FILE)
}

fn load_dismissed(dir: &Path) -> HashSet<String> {
    std::fs::read_to_string(dismissed_path(dir))
        .ok()
        .and_then(|t| serde_json::from_str::<Dismissed>(t.trim_start_matches('\u{feff}')).ok())
        .map(|d| d.not_duplicates.into_iter().collect())
        .unwrap_or_default()
}

/// Remembers that these secrets aren't duplicates (or are different accounts to leave as they
/// are): the group isn't suggested again while it's the same set of secrets.
pub fn dismiss(dir: &Path, names: &[String]) -> Result<()> {
    if names.len() < 2 {
        bail!("Choose at least two secrets.");
    }
    let id = group_id(names.iter().map(String::as_str));
    let mut all: Vec<String> = load_dismissed(dir).into_iter().collect();
    if !all.contains(&id) {
        all.push(id);
    }
    all.sort();
    std::fs::create_dir_all(dir)?;
    let path = dismissed_path(dir);
    let temp = path.with_extension("json.tmp");
    std::fs::write(&temp, serde_json::to_string_pretty(&Dismissed { not_duplicates: all }).unwrap())?;
    std::fs::rename(&temp, &path)?;
    crate::changes::record(dir, crate::changes::Change::new("doctor-dismiss").secrets(names));
    Ok(())
}

// ---------------------------------------------------------------------------- combining

/// What combining did.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MergeOutcome {
    pub keeper: String,
    pub removed: Vec<String>,
    /// Field labels copied into the keeper ("One-time code", "Notes").
    pub copied: Vec<String>,
    /// Earlier passwords kept in the keeper's history.
    pub kept_in_history: usize,
    /// References (grants, headless, sandbox profiles, pins) now pointing at the keeper.
    pub references: usize,
    pub warnings: Vec<String>,
}

/// Whether combining `others` into a keeper changes signed policy (grants or sandbox profiles that
/// name them, or their own allowlists), so it needs an approval first.
pub fn merge_needs_approval(dir: &Path, others: &[String]) -> bool {
    let config = KeyloConfig::load_from(dir).unwrap_or_default();
    let named = |list: &[String]| list.iter().any(|s| others.iter().any(|o| eq_ic(o, s)));
    config.access_keys.iter().any(|k| named(&k.secrets))
        || config.apps.iter().any(|a| named(&a.secrets))
        || crate::sandbox_profiles::load_from(dir).iter().any(|p| named(&p.secrets))
        || others.iter().any(|o| crate::policy::secret_policies_in(dir).0.contains_key(&o.to_lowercase()))
}

/// What combining would write: worked out in full before anything changes, for [`merge`] and for
/// [`merge_preview`].
struct Plan {
    kept: crate::secrets::Secret,
    keeper: String,
    keeper_linked: bool,
    kt: Option<SecretTypeDefinition>,
    gone: Vec<crate::secrets::Secret>,
    fields: BTreeMap<String, String>,
    notes: Option<String>,
    egress: Vec<String>,
    commands: Vec<String>,
    visibility: Option<String>,
    history: Vec<crate::history::Entry>,
    changed: bool,
    outcome: MergeOutcome,
}

fn plan(store: &SecretStore, types: &SecretTypeCatalog, dir: &Path, keeper: &str, others: &[String], choices: &Choices) -> Result<Plan> {
    let mut seen: Vec<String> = vec![keeper.trim().to_lowercase()];
    let others: Vec<String> = others
        .iter()
        .map(|o| o.trim().to_string())
        .filter(|o| {
            let fresh = !seen.contains(&o.to_lowercase());
            seen.push(o.to_lowercase());
            fresh
        })
        .collect();
    if others.is_empty() {
        bail!("Choose at least one other secret to combine into '{keeper}'.");
    }
    let all_types = types.all()?;
    let find_type = |info: &SecretInfo| info.type_id.as_deref().and_then(|id| all_types.iter().find(|t| t.id.eq_ignore_ascii_case(id))).cloned();
    let kept = store.get(keeper)?;
    let keeper = kept.info.name.clone();
    let keeper_linked = crate::links::is_linked(&kept.info);
    let kt = find_type(&kept.info);
    let mut gone = Vec::new();
    for o in &others {
        gone.push(store.get(o)?);
    }

    let mut outcome = MergeOutcome { keeper: keeper.clone(), ..Default::default() };
    let mut history: Vec<crate::history::Entry> = Vec::new();
    let mut fields: BTreeMap<String, String> = match &kt {
        Some(t) if !keeper_linked => types::read_fields(t, &kept.info, &kept.value, false),
        _ => BTreeMap::new(),
    };
    let mut notes = kept.info.notes.clone();
    let mut egress = kept.info.egress.clone();
    let mut commands = kept.info.commands.clone();
    let mut visibility = kept.info.visibility.clone();
    let mut changed = false;
    // With "Keep 2FA codes separate" on, a code isn't copied into a login with a password.
    let separate = crate::two_factor::keep_separate_in(dir);
    let copy = |label: &str, outcome: &mut MergeOutcome| {
        if !outcome.copied.iter().any(|c| c == label) {
            outcome.copied.push(label.to_string());
        }
    };

    for o in &gone {
        if crate::links::is_linked(&o.info) || keeper_linked {
            continue; // a link's value lives in another vault: nothing to copy either way
        }
        let ot = find_type(&o.info);
        match (&kt, &ot) {
            (Some(k), Some(t)) => {
                let theirs = types::read_fields(t, &o.info, &o.value, false);
                if k.id.eq_ignore_ascii_case(&t.id) {
                    for f in &k.fields {
                        let Some(v) = theirs.get(&f.id).filter(|v| !v.is_empty()) else { continue };
                        // Websites add up: the keeper lists every address any of them was used on.
                        if f.kind == FieldKind::Url {
                            if let Some(mine) = fields.get(&f.id).filter(|m| !m.is_empty()) {
                                let mut list: Vec<String> = types::addresses(mine).into_iter().map(str::to_string).collect();
                                let before = list.len();
                                for a in types::addresses(v) {
                                    if !list.iter().any(|x| eq_ic(x, a)) {
                                        list.push(a.to_string());
                                    }
                                }
                                if list.len() > before {
                                    fields.insert(f.id.clone(), list.join("\n"));
                                    copy(&f.label, &mut outcome);
                                    changed = true;
                                }
                                continue;
                            }
                        }
                        match fields.get(&f.id).filter(|m| !m.is_empty()) {
                            None if separate && f.kind == FieldKind::Totp && k.fields.iter().any(|p| p.kind == FieldKind::Password) => {
                                outcome.warnings.push(format!(
                                    "Left out the 2FA code of '{}': Keylo is set to keep 2FA codes separate.",
                                    o.info.name
                                ));
                            }
                            None => {
                                fields.insert(f.id.clone(), v.clone());
                                copy(&f.label, &mut outcome);
                                changed = true;
                            }
                            Some(mine) if mine != v && f.is_secret() => history.push(crate::history::Entry {
                                field: f.id.clone(),
                                value: v.clone(),
                                saved: o.info.updated_at,
                                from: Some(o.info.name.clone()),
                            }),
                            _ => {}
                        }
                    }
                } else if let (Some(p), Some(v)) = (k.primary(), compared_value(Some(t), &o.info, &o.value)) {
                    if fields.get(&p.id).is_none_or(|m| *m != v) {
                        history.push(crate::history::Entry { field: p.id.clone(), value: v, saved: o.info.updated_at, from: Some(o.info.name.clone()) });
                    }
                }
            }
            (Some(k), None) => {
                let v = String::from_utf8_lossy(&o.value).to_string();
                if let Some(p) = k.primary() {
                    if fields.get(&p.id).is_none_or(|m| *m != v) && !v.is_empty() {
                        history.push(crate::history::Entry { field: p.id.clone(), value: v, saved: o.info.updated_at, from: Some(o.info.name.clone()) });
                    }
                }
            }
            (None, _) => {
                let theirs = compared_value(ot.as_ref(), &o.info, &o.value).unwrap_or_default();
                if theirs.as_bytes() != &kept.value[..] {
                    bail!(
                        "'{}' holds a different value, and '{keeper}' is a plain secret that can't keep earlier values. Keep '{}' instead, or combine them by hand.",
                        o.info.name,
                        o.info.name
                    );
                }
            }
        }
        // Notes add up too: differing notes are kept under the keeper's, marked with where they came from.
        match (notes.as_deref().map(str::trim).filter(|n| !n.is_empty()), o.info.notes.as_deref().map(str::trim).filter(|n| !n.is_empty())) {
            (None, Some(_)) => {
                notes = o.info.notes.clone();
                copy("Notes", &mut outcome);
                changed = true;
            }
            (Some(mine), Some(theirs)) if !mine.contains(theirs) => {
                notes = Some(format!("{mine}\n\nFrom '{}':\n{theirs}", o.info.name));
                copy("Notes", &mut outcome);
                changed = true;
            }
            _ => {}
        }
        if egress.is_empty() && !o.info.egress.is_empty() && !o.info.policy_tampered {
            egress = o.info.egress.clone();
            copy("Site rules", &mut outcome);
            changed = true;
        }
        if commands.is_empty() && !o.info.commands.is_empty() && !o.info.policy_tampered {
            commands = o.info.commands.clone();
            copy("Command rules", &mut outcome);
            changed = true;
        }
        // App-only wins: combining never makes a secret easier for agents to reach.
        if o.info.visibility.as_deref() == Some(crate::visibility::APP) && visibility.as_deref() != Some(crate::visibility::APP) {
            visibility = Some(crate::visibility::APP.to_string());
            changed = true;
        }
    }

    // Values the person picked from another secret ("use this username"): the keeper takes it, and a
    // secret value it replaces is kept in its earlier values instead.
    if let (Some(t), false) = (&kt, keeper_linked) {
        for (field, from) in choices {
            if eq_ic(from, &keeper) {
                continue;
            }
            let Some(f) = t.field(field) else { bail!("'{}' has no field '{field}'.", t.name) };
            let Some(o) = gone.iter().find(|o| eq_ic(&o.info.name, from)) else { bail!("'{from}' isn't one of the secrets being combined.") };
            let ot = find_type(&o.info);
            let Some(ot) = ot.filter(|ot| ot.id.eq_ignore_ascii_case(&t.id)) else { bail!("'{from}' is a different type, so its {} can't be used.", f.label) };
            let theirs = types::read_fields(&ot, &o.info, &o.value, false).remove(&f.id).unwrap_or_default();
            let mine = fields.get(&f.id).cloned().unwrap_or_default();
            if theirs == mine {
                continue;
            }
            history.retain(|h| !(h.field == f.id && h.from.as_deref().is_some_and(|n| eq_ic(n, from)) && h.value == theirs));
            if f.is_secret() && !mine.is_empty() {
                history.push(crate::history::Entry { field: f.id.clone(), value: mine, saved: kept.info.updated_at, from: Some(keeper.clone()) });
            }
            if theirs.is_empty() {
                fields.remove(&f.id);
            } else {
                fields.insert(f.id.clone(), theirs);
            }
            copy(&f.label, &mut outcome);
            changed = true;
        }
    }

    Ok(Plan { kept, keeper, keeper_linked, kt, gone, fields, notes, egress, commands, visibility, history, changed, outcome })
}

/// Per field id, the secret whose value the kept one takes ("username" → "web/github").
pub type Choices = BTreeMap<String, String>;

/// What combining would leave, without changing anything: the keeper's fields afterwards (secret
/// ones only named, never shown), its notes, and what was copied or kept from the others.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MergePreview {
    pub keeper: String,
    pub removed: Vec<String>,
    /// The keeper's fields afterwards, in the type's order.
    pub fields: Vec<PreviewField>,
    pub notes: Option<String>,
    /// Field labels that come from the others.
    pub copied: Vec<String>,
    /// The others' differing passwords that become the keeper's earlier passwords: where each is from.
    pub earlier_from: Vec<String>,
    pub site_rules: Vec<String>,
    pub command_rules: Vec<String>,
    pub app_only: bool,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PreviewField {
    pub label: String,
    /// The value for a field that isn't secret (a username, websites one per line); None for a secret one.
    pub value: Option<String>,
    pub secret: bool,
    /// It changes: copied or added to from the others.
    pub changed: bool,
}

/// Works out what [`merge`] would do, and changes nothing.
pub fn merge_preview(store: &SecretStore, types: &SecretTypeCatalog, dir: &Path, keeper: &str, others: &[String], choices: &Choices) -> Result<MergePreview> {
    let p = plan(store, types, dir, keeper, others, choices)?;
    let before: BTreeMap<String, String> = match &p.kt {
        Some(t) if !p.keeper_linked => types::read_fields(t, &p.kept.info, &p.kept.value, false),
        _ => BTreeMap::new(),
    };
    let fields = match &p.kt {
        Some(t) if !p.keeper_linked => t
            .fields
            .iter()
            .filter_map(|f| {
                let v = p.fields.get(&f.id).filter(|v| !v.is_empty())?;
                Some(PreviewField {
                    label: f.label.clone(),
                    value: (!f.is_secret()).then(|| v.clone()),
                    secret: f.is_secret(),
                    changed: before.get(&f.id) != Some(v),
                })
            })
            .collect(),
        _ => Vec::new(),
    };
    Ok(MergePreview {
        keeper: p.keeper,
        removed: p.gone.iter().map(|g| g.info.name.clone()).collect(),
        fields,
        notes: p.notes,
        copied: p.outcome.copied,
        earlier_from: p.history.iter().filter_map(|h| h.from.clone()).collect(),
        site_rules: p.egress,
        command_rules: p.commands,
        app_only: p.visibility.as_deref() == Some(crate::visibility::APP),
        warnings: p.outcome.warnings,
    })
}

/// Combines `others` into `keeper` (see the module docs). Asks for the approval signed changes need
/// when it isn't live already. Stops before changing anything if a secret is missing, or if a
/// differing value couldn't be kept (a plain secret has no history).
pub fn merge(store: &SecretStore, types: &SecretTypeCatalog, dir: &Path, keeper: &str, others: &[String], choices: &Choices) -> Result<MergeOutcome> {
    let Plan { kept, keeper, keeper_linked, kt, gone, fields, notes, egress, commands, visibility, mut history, changed, mut outcome } =
        plan(store, types, dir, keeper, others, choices)?;
    let others: Vec<String> = gone.iter().map(|g| g.info.name.clone()).collect();
    if crate::policy::enabled_in(dir) && merge_needs_approval(dir, &others) {
        crate::policy::ensure_approved(&format!("combining {} secret{} into '{keeper}'", others.len(), if others.len() == 1 { "" } else { "s" }))?;
    }

    let _batch = crate::changes::Batch::begin(dir, AUDIT_OPERATION);
    if changed || !history.is_empty() {
        let mut draft = match &kt {
            Some(t) if !keeper_linked => types::typed_draft(t, &keeper, &fields, kept.info.category.clone(), notes.clone(), kept.info.icon.clone(), kept.info.color.clone())?,
            _ => {
                let mut d = SecretDraft::from_secret(&kept);
                d.notes = notes.clone();
                d
            }
        };
        // Rules changed outside Keylo stay as they are (denied) rather than be signed by a combine.
        if !kept.info.policy_tampered {
            draft.egress = Some(egress);
            draft.commands = Some(commands);
            draft.visibility = Some(visibility.unwrap_or_default());
        } else {
            (draft.egress, draft.commands, draft.visibility) = (None, None, None);
        }
        if !history.is_empty() {
            outcome.kept_in_history = history.len();
            history.extend(crate::history::read(&kept.value));
            draft.value = crate::history::push(&draft.value, history).ok_or_else(|| Error::msg(format!("'{keeper}' can't keep earlier values.")))?;
        }
        store.save(&draft, Some(&keeper))?;
    }

    let pairs: Vec<(String, String)> = gone.iter().map(|o| (o.info.name.clone(), keeper.clone())).collect();
    let (refs, warnings) = crate::relocate::repoint(dir, &pairs);
    outcome.references = refs.grants + refs.headless + refs.sandbox_entries + refs.pins;
    outcome.warnings.extend(warnings);
    for o in &gone {
        store.delete(&o.info.name)?;
        outcome.removed.push(o.info.name.clone());
    }
    let mut names = vec![keeper.clone()];
    names.extend(outcome.removed.iter().cloned());
    crate::changes::record(dir, crate::changes::Change::new(AUDIT_OPERATION).secrets(&names));
    Ok(outcome)
}

// ---------------------------------------------------------------------------- import

/// A secret already in the vault that an import row may match.
#[derive(Debug, Clone)]
pub struct Known {
    pub name: String,
    pub hash: Option<[u8; 32]>,
    pub changed: DateTime<Utc>,
    pub has_codes: bool,
}

/// The vault, indexed the way Doctor matches, for checking import rows before anything is written.
pub struct Matcher {
    logins: HashMap<(String, String), Vec<Known>>,
    values: HashMap<([u8; 32], String), Vec<String>>,
    names: HashSet<String>,
}

impl Matcher {
    /// Reads every value in the vault (in memory, to compare).
    pub fn build(store: &SecretStore, types: &SecretTypeCatalog) -> Result<Matcher> {
        let mut m = Matcher { logins: HashMap::new(), values: HashMap::new(), names: HashSet::new() };
        for f in gather(store, types)? {
            m.names.insert(f.info.name.to_lowercase());
            let known = Known { name: f.info.name.clone(), hash: f.hash, changed: f.info.updated_at, has_codes: f.has_codes };
            if let Some(k) = f.login {
                m.logins.entry(k).or_default().push(known);
            } else if let Some(h) = f.hash {
                m.values.entry((h, user_key(f.info.username.as_deref()))).or_default().push(f.info.name.clone());
            }
        }
        for v in m.logins.values_mut() {
            v.sort_by(|a, b| b.changed.cmp(&a.changed));
        }
        Ok(m)
    }

    /// Logins in the vault for this site (base domain) and username, most recently changed first.
    pub fn login(&self, url: &str, username: &str) -> &[Known] {
        site_key(url).and_then(|s| self.logins.get(&(s, user_key(Some(username))))).map(Vec::as_slice).unwrap_or(&[])
    }

    /// Secrets (not logins with a site) holding this value, with this username.
    pub fn value(&self, value: &[u8], username: &str) -> &[String] {
        self.values.get(&(digest(value), user_key(Some(username)))).map(Vec::as_slice).unwrap_or(&[])
    }

    /// Whether a secret has this full name (case-insensitive).
    pub fn taken(&self, name: &str) -> bool {
        self.names.contains(&name.to_lowercase())
    }

    /// Notes a name as used by this import.
    pub fn reserve(&mut self, name: &str) {
        self.names.insert(name.to_lowercase());
    }
}

pub mod websites;
pub use websites::{add_website, add_websites, no_website, NoWebsite};

/// Whether a secret's name says it's a copy of another: its last part ends in "copy" ("wifi-guest-copy",
/// "Netflix copy", "copy of netflix"), "(conflict …)", or a number in brackets ("netflix (2)").
pub fn named_like_a_copy(name: &str) -> bool {
    let leaf = name.rsplit('/').next().unwrap_or(name).trim().to_lowercase();
    let words: Vec<&str> = leaf.split(|c: char| !c.is_alphanumeric()).filter(|w| !w.is_empty()).collect();
    let numbered = leaf.ends_with(')') && leaf.rfind('(').is_some_and(|i| leaf[i + 1..leaf.len() - 1].chars().all(|c| c.is_ascii_digit()) && i + 2 < leaf.len());
    words.last().is_some_and(|w| *w == "copy") || words.first().is_some_and(|w| *w == "copy") && words.get(1) == Some(&"of") || leaf.contains("(conflict") || numbered
}

#[cfg(test)]
mod tests;
