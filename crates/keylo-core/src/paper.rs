//! Paper export: the secrets someone picks, laid out to print and keep somewhere safe (a home safe,
//! a lawyer's file), for when every device is lost.
//!
//! [`candidates`] lists what could go on the sheet without reading any value: pinned secrets and
//! important accounts (email, bank, …: [`crate::password_health::IMPORTANT_FROM_WEIGHT`]) come
//! first and start selected. [`collect`] reads the chosen ones; the app builds the printable page from
//! them and hands it to the system print dialog, so Keylo writes no file. Both callers must prove
//! presence first (Windows Hello, Touch ID, Face ID): the sheet holds the values in plain text.
//!
//! Every field a secret's type has goes on the sheet except photos, so a login prints its website,
//! username, password and one-time code setup key, and a Wi-Fi network or card prints its own
//! fields. Notes come last: that's where people keep recovery codes.
//!
//! Passkeys never go on paper: nobody can type a passkey back in, and the page would carry its
//! private key. The account's recovery codes (a note) are what to print for it.

use serde::Serialize;
use zeroize::Zeroize;

use crate::account_kind::{self, AccountSettings};
#[cfg(doc)]
use crate::activity::Activity;
use crate::password_health::IMPORTANT_FROM_WEIGHT;
use crate::refs::is_linked;
use crate::secrets::SecretInfo;
use crate::store::SecretStore;
use crate::types::{decode_text, read_fields, FieldKind, SecretTypeCatalog, SecretTypeDefinition};
use crate::Result;

/// A secret that could go on the sheet. Holds no values.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PaperCandidate {
    pub name: String,
    /// The type's name ("Login", "Wi-Fi network"), or "Secret" for an untyped one.
    pub type_label: String,
    pub website: Option<String>,
    pub pinned: bool,
    /// An important account (email, bank, …) not marked "Not important".
    pub important: bool,
    /// Selected when the paper export opens: pinned or important.
    pub suggested: bool,
}

/// One line on the sheet.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PaperField {
    pub label: String,
    pub value: String,
    /// A password, key or code: printed in a typewriter font so 0/O and 1/l/I can be told apart.
    pub secret: bool,
}

impl Drop for PaperField {
    fn drop(&mut self) {
        self.value.zeroize();
    }
}

/// One secret on the sheet.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PaperEntry {
    pub name: String,
    pub type_label: String,
    pub fields: Vec<PaperField>,
}

/// A secret that couldn't go on the sheet, and why.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PaperSkip {
    pub name: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PaperSheet {
    pub entries: Vec<PaperEntry>,
    pub skipped: Vec<PaperSkip>,
}

/// Every secret that could be printed, suggested ones first, then by name. Linked secrets (kept in
/// another vault) are left out. Reads no values.
/// `pins` are the pinned secrets' names (the desktop's [`Activity::pins`], the phone's own list).
pub fn candidates(store: &SecretStore, types: &SecretTypeCatalog, settings: &AccountSettings, pins: &[String]) -> Result<Vec<PaperCandidate>> {
    let all_types = types.all()?;
    let mut out: Vec<PaperCandidate> = Vec::new();
    for info in store.list()? {
        if is_linked(&info) {
            continue;
        }
        let t = info.type_id.as_deref().and_then(|id| all_types.iter().find(|t| t.id.eq_ignore_ascii_case(id)));
        if t.is_some_and(|t| t.fields.iter().all(|f| f.kind == FieldKind::Image)) {
            continue; // photos only: nothing to print
        }
        if is_passkey(info.type_id.as_deref()) {
            continue;
        }
        let kind = account_kind::kind_of(&info, settings).kind;
        let important = !settings.is_not_important(&info.name) && kind.weight() >= IMPORTANT_FROM_WEIGHT;
        let pinned = pins.iter().any(|p| p.eq_ignore_ascii_case(&info.name));
        out.push(PaperCandidate {
            type_label: type_label(t),
            website: account_kind::website(&info),
            pinned,
            important,
            suggested: pinned || important,
            name: info.name,
        });
    }
    out.sort_by(|a, b| b.suggested.cmp(&a.suggested).then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase())));
    Ok(out)
}

/// Reads the chosen secrets for the sheet, in the order given. Names that aren't in the vault, linked
/// secrets and binary files are skipped with a reason. The caller records the reads (each entry's
/// name) in its activity and audit log.
pub fn collect(names: &[String], store: &SecretStore, types: &SecretTypeCatalog) -> Result<PaperSheet> {
    let mut entries = Vec::new();
    let mut skipped = Vec::new();
    let mut seen: Vec<String> = Vec::new();
    for name in names {
        let name = name.trim();
        if name.is_empty() || seen.iter().any(|s| s.eq_ignore_ascii_case(name)) {
            continue;
        }
        seen.push(name.to_string());
        let secret = match store.get(name) {
            Ok(s) => s,
            Err(_) => {
                skipped.push(PaperSkip { name: name.into(), reason: "Not in the vault".into() });
                continue;
            }
        };
        if is_linked(&secret.info) {
            skipped.push(PaperSkip { name: secret.info.name.clone(), reason: "Linked to another vault; print it from there".into() });
            continue;
        }
        if is_passkey(secret.info.type_id.as_deref()) {
            skipped.push(PaperSkip { name: secret.info.name.clone(), reason: PASSKEY_SKIP.into() });
            continue;
        }
        let t = types.find(secret.info.type_id.as_deref())?;
        match entry_for(&secret.info, t.as_ref(), &secret.value) {
            Ok(entry) => entries.push(entry),
            Err(reason) => skipped.push(PaperSkip { name: secret.info.name.clone(), reason }),
        }
    }
    Ok(PaperSheet { entries, skipped })
}

/// Why a passkey isn't on the sheet.
pub const PASSKEY_SKIP: &str = "Passkeys aren't printed: keep the account's recovery codes instead";

fn is_passkey(type_id: Option<&str>) -> bool {
    type_id.is_some_and(|id| id.eq_ignore_ascii_case(crate::passkey::TYPE_ID))
}

fn type_label(t: Option<&SecretTypeDefinition>) -> String {
    t.map(|t| t.name.clone()).unwrap_or_else(|| "Secret".into())
}

fn field(label: &str, value: &str, secret: bool) -> PaperField {
    PaperField { label: label.into(), value: value.trim_end().into(), secret }
}

/// How a secret reads on paper, or why it can't go there.
fn entry_for(info: &SecretInfo, t: Option<&SecretTypeDefinition>, value: &[u8]) -> std::result::Result<PaperEntry, String> {
    let mut fields = Vec::new();
    match t {
        None => {
            // A plain secret: its user name (if any) and its value.
            let mut text = decode_text(value).ok_or("A binary file, not text: keep it in a Keylo backup instead")?;
            if let Some(u) = info.username.as_deref().filter(|u| !u.trim().is_empty()) {
                fields.push(field("Username", u, false));
            }
            if !text.trim().is_empty() {
                fields.push(field("Value", &text, true));
            }
            text.zeroize();
        }
        Some(t) => {
            let mut values = read_fields(t, info, value, false);
            for f in &t.fields {
                if f.kind == FieldKind::Image {
                    continue; // photos stay in Keylo
                }
                let Some(v) = values.get(&f.id).filter(|v| !v.trim().is_empty()) else { continue };
                let label = if f.kind == FieldKind::Totp { "One-time code setup key" } else { f.label.as_str() };
                fields.push(field(label, v, f.is_secret()));
            }
            for v in values.values_mut() {
                v.zeroize();
            }
            // Its custom fields, after its type's: a hidden one marked secret, like a password.
            for c in crate::custom_fields::read(value) {
                if !c.value.trim().is_empty() {
                    fields.push(field(&c.name, &c.value, c.hidden));
                }
            }
        }
    }
    if let Some(notes) = info.notes.as_deref().filter(|n| !n.trim().is_empty()) {
        fields.push(field("Notes", notes, false));
    }
    if fields.is_empty() {
        return Err("Nothing to print".into());
    }
    Ok(PaperEntry { name: info.name.clone(), type_label: type_label(t), fields })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secrets::SecretDraft;
    use crate::testing;
    use zeroize::Zeroizing;

    fn json(v: serde_json::Value) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(serde_json::to_vec(&v).unwrap())
    }

    #[test]
    fn a_login_prints_its_essentials_and_notes() {
        let dir = testing::setup();
        let store = SecretStore::new(Some(&dir), Some(&testing::prefix()));
        let draft = SecretDraft {
            name: "Email/Personal".into(),
            type_id: Some("login".into()),
            username: Some("alex@example.com".into()),
            notes: Some("Recovery codes: 1111 2222".into()),
            fields: [("url".to_string(), "https://mail.example.com".to_string())].into_iter().collect(),
            value: crate::custom_fields::set(
                &json(serde_json::json!({"password": "Sample-Pass-1", "totp": "JBSWY3DPEHPK3PXP"})),
                &[crate::custom_fields::CustomField::new("Member id", "sample-1", false), crate::custom_fields::CustomField::new("PIN", "sample-2", true)],
            )
            .unwrap(),
            ..Default::default()
        };
        store.save(&draft, None).unwrap();
        let types = SecretTypeCatalog::in_dir(&dir);
        let sheet = collect(&["Email/Personal".into()], &store, &types).unwrap();
        assert!(sheet.skipped.is_empty(), "{:?}", sheet.skipped);
        let e = &sheet.entries[0];
        let get = |l: &str| e.fields.iter().find(|f| f.label == l).map(|f| (f.value.as_str(), f.secret));
        assert_eq!(get("Username"), Some(("alex@example.com", false)));
        assert_eq!(get("Password"), Some(("Sample-Pass-1", true)));
        assert_eq!(get("One-time code setup key"), Some(("JBSWY3DPEHPK3PXP", true)));
        assert_eq!(get("Member id"), Some(("sample-1", false)));
        assert_eq!(get("PIN"), Some(("sample-2", true)));
        assert_eq!(e.fields.last().map(|f| f.label.as_str()), Some("Notes"));
        assert!(e.fields.iter().any(|f| f.value == "https://mail.example.com"));
    }

    #[test]
    fn a_plain_secret_prints_its_value_and_unknown_names_are_skipped() {
        let dir = testing::setup();
        let store = SecretStore::new(Some(&dir), Some(&testing::prefix()));
        store.save(&SecretDraft { name: "pin".into(), value: Zeroizing::new(b"1234".to_vec()), ..Default::default() }, None).unwrap();
        store.save(&SecretDraft { name: "blob".into(), value: Zeroizing::new(vec![0xff, 0xfe, 0x00]), ..Default::default() }, None).unwrap();
        let types = SecretTypeCatalog::in_dir(&dir);
        let names = ["pin".to_string(), "PIN".into(), "blob".into(), "missing".into()];
        let sheet = collect(&names, &store, &types).unwrap();
        assert_eq!(sheet.entries.len(), 1, "a name given twice prints once");
        assert_eq!(sheet.entries[0].fields[0].value, "1234");
        let skipped: Vec<&str> = sheet.skipped.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(skipped, ["blob", "missing"]);
    }

    #[test]
    fn pinned_and_important_come_first_and_ticked() {
        let dir = testing::setup();
        let store = SecretStore::new(Some(&dir), Some(&testing::prefix()));
        for (name, url) in [("aaa notes", ""), ("bank", "https://www.chase.com"), ("zzz pinned", "")] {
            let draft = SecretDraft {
                name: name.into(),
                type_id: Some("login".into()),
                fields: if url.is_empty() { Default::default() } else { [("url".to_string(), url.to_string())].into_iter().collect() },
                value: json(serde_json::json!({"password": "x"})),
                ..Default::default()
            };
            store.save(&draft, None).unwrap();
        }
        let types = SecretTypeCatalog::in_dir(&dir);
        let list = candidates(&store, &types, &AccountSettings::empty(), &["ZZZ Pinned".to_string()]).unwrap();
        let order: Vec<(&str, bool)> = list.iter().map(|c| (c.name.as_str(), c.suggested)).collect();
        assert_eq!(order, [("bank", true), ("zzz pinned", true), ("aaa notes", false)]);
    }

    #[test]
    fn passkeys_never_go_on_paper() {
        let dir = testing::setup();
        let store = SecretStore::new(Some(&dir), Some(&testing::prefix()));
        let passkey = SecretDraft { name: "Passkeys/example.com".into(), type_id: Some("passkey".into()), value: json(serde_json::json!({"private_key": "sample"})), ..Default::default() };
        store.save(&passkey, None).unwrap();
        store.save(&SecretDraft { name: "pin".into(), value: Zeroizing::new(b"1234".to_vec()), ..Default::default() }, None).unwrap();
        let types = SecretTypeCatalog::in_dir(&dir);
        let list = candidates(&store, &types, &AccountSettings::empty(), &["Passkeys/example.com".to_string()]).unwrap();
        assert_eq!(list.iter().map(|c| c.name.as_str()).collect::<Vec<_>>(), ["pin"], "not offered, even pinned");
        let sheet = collect(&["Passkeys/example.com".into(), "pin".into()], &store, &types).unwrap();
        assert_eq!(sheet.entries.len(), 1);
        assert_eq!(sheet.skipped.iter().map(|s| (s.name.as_str(), s.reason.as_str())).collect::<Vec<_>>(), [("Passkeys/example.com", PASSKEY_SKIP)]);
    }
}
