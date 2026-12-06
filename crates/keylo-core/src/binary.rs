//! Secrets whose value is bytes rather than text: keystores, .p12/.pfx bundles, DER certificates,
//! any non-UTF-8 file. They are stored exactly as given and never shown as text; the app saves them
//! to a file and replaces them from one, the CLI uses `--file` / `--out`.
//!
//! A value is binary when it isn't valid UTF-8 or holds a NUL byte (no text editor or terminal shows
//! those faithfully). [`kind`] names common formats from their first bytes only, never parsing them.

use std::collections::BTreeMap;

use zeroize::Zeroizing;

use crate::secrets::{Secret, SecretDraft};
use crate::types::{self, SecretTypeDefinition};
use crate::{bail, Result};

/// Text files at most this large go into the editor as text; larger ones are kept as a file.
pub const MAX_EDITABLE_TEXT: usize = 256 * 1024;

/// The label for a binary value of no recognised format.
pub const GENERIC: &str = "Binary";

/// Whether the bytes are text (valid UTF-8, no NUL), i.e. safe to show and edit as a string.
pub fn is_text(value: &[u8]) -> bool {
    !value.contains(&0) && std::str::from_utf8(value).is_ok()
}

/// What a binary value is, from its first bytes: "PKCS#12", "Java keystore"… or [`GENERIC`].
/// None for text.
pub fn describe(value: &[u8]) -> Option<&'static str> {
    (!value.is_empty() && !is_text(value)).then(|| kind(value).unwrap_or(GENERIC))
}

/// A recognised format by its magic bytes, or None. Cheap: looks at the first few bytes only.
pub fn kind(value: &[u8]) -> Option<&'static str> {
    let starts = |p: &[u8]| value.starts_with(p);
    if starts(&[0xFE, 0xED, 0xFE, 0xED]) {
        return Some("Java keystore");
    }
    if starts(&[0xCE, 0xCE, 0xCE, 0xCE]) {
        return Some("Java keystore (JCEKS)");
    }
    if starts(b"PK\x03\x04") || starts(b"PK\x05\x06") {
        return Some("Zip archive");
    }
    if starts(&[0x1F, 0x8B]) {
        return Some("Gzip archive");
    }
    if starts(b"%PDF") {
        return Some("PDF");
    }
    if starts(b"\x89PNG") {
        return Some("PNG image");
    }
    if starts(&[0xFF, 0xD8, 0xFF]) {
        return Some("JPEG image");
    }
    if starts(b"GIF87a") || starts(b"GIF89a") {
        return Some("GIF image");
    }
    if starts(b"RIFF") && value.get(8..12) == Some(b"WEBP") {
        return Some("WebP image");
    }
    der_kind(value)
}

/// DER (ASN.1): an outer SEQUENCE, then what the first element looks like.
fn der_kind(value: &[u8]) -> Option<&'static str> {
    if value.first() != Some(&0x30) {
        return None;
    }
    // The outer length: short form, long form of 1–3 bytes, or indefinite (BER, used by some PFX).
    let body = match *value.get(1)? {
        n if n < 0x80 => 2,
        0x80 => 2,
        0x81 => 3,
        0x82 => 4,
        0x83 => 5,
        _ => return None,
    };
    match value.get(body..body + 3)? {
        // PFX ::= SEQUENCE { version INTEGER {v3(3)}, … }
        [0x02, 0x01, 0x03] => Some("PKCS#12"),
        // PKCS#1 / PKCS#8 / SEC1 private keys start with a small version number.
        [0x02, 0x01, 0x00] | [0x02, 0x01, 0x01] => Some("DER private key"),
        // Certificate ::= SEQUENCE { tbsCertificate SEQUENCE, … } (also CSRs and public keys).
        [0x30, ..] => Some("DER certificate"),
        _ => None,
    }
}

/// A file extension for saving a value of this kind ("" when there's no usual one).
pub fn extension(kind: Option<&str>) -> &'static str {
    match kind {
        Some("PKCS#12") => "p12",
        Some("Java keystore") => "jks",
        Some("Java keystore (JCEKS)") => "jceks",
        Some("DER certificate") => "der",
        Some("DER private key") => "der",
        Some("Zip archive") => "zip",
        Some("Gzip archive") => "gz",
        Some("PDF") => "pdf",
        Some("PNG image") => "png",
        Some("JPEG image") => "jpg",
        Some("GIF image") => "gif",
        Some("WebP image") => "webp",
        Some(_) => "bin",
        None => "",
    }
}

/// Files whose name says they hold key material: never previewed, whatever their bytes look like.
const NEVER_PREVIEW: &[&str] = &[
    "pem", "key", "crt", "cer", "der", "csr", "p7b", "p7c", "p8", "pk8", "p12", "pfx", "jks", "jceks", "keystore", "bks",
    "ppk", "pub", "asc", "gpg", "pgp", "kdbx", "ovpn", "kube", "kubeconfig",
];

/// Types whose values are keys or certificates: never previewed.
const NEVER_PREVIEW_TYPES: &[&str] = &["ssh_key", "api_key", "certificate", "crypto_wallet"];

/// The MIME type to show a value as, when Keylo may preview it in its window: a photo (PNG, JPEG,
/// GIF, WebP) or a PDF, judged from the bytes themselves. Never anything else, and never a secret
/// whose name or type says it's a key or certificate (`server.pem`, an SSH key): key material is
/// only ever saved to a file, never drawn on screen.
pub fn preview_mime(value: &[u8], name: &str, type_id: Option<&str>) -> Option<&'static str> {
    let leaf = name.rsplit('/').next().unwrap_or(name).to_ascii_lowercase();
    let ext = leaf.rsplit_once('.').map(|(_, e)| e).unwrap_or("");
    if NEVER_PREVIEW.contains(&ext) || leaf.starts_with("id_") || type_id.is_some_and(|t| NEVER_PREVIEW_TYPES.contains(&t)) {
        return None;
    }
    match kind(value)? {
        "PNG image" => Some("image/png"),
        "JPEG image" => Some("image/jpeg"),
        "GIF image" => Some("image/gif"),
        "WebP image" => Some("image/webp"),
        "PDF" => Some("application/pdf"),
        _ => None,
    }
}

/// Whether a value of this kind (as [`describe`] names it) can be previewed, for the window to offer
/// Preview. [`preview_mime`] decides for certain, from the bytes and the name.
pub fn previewable_kind(kind: &str) -> bool {
    matches!(kind, "PNG image" | "JPEG image" | "GIF image" | "WebP image" | "PDF")
}

/// Whether a typed secret's stored value is raw bytes standing in for its main field (not the JSON
/// object of its secret fields, and not text).
pub fn is_raw_binary_main(value: &[u8]) -> bool {
    !is_text(value) && serde_json::from_slice::<BTreeMap<String, String>>(value).is_err()
}

/// A plain secret's value for a save: the file's bytes when one was chosen, else the typed text,
/// else (editing) the stored value. An empty text keeps the stored value too, so an edit that never
/// touched the value can't wipe or re-encode it.
pub fn plain_value(file: Option<Zeroizing<Vec<u8>>>, text: Option<&str>, stored: Option<Zeroizing<Vec<u8>>>) -> Result<Zeroizing<Vec<u8>>> {
    let value = match (file, text.filter(|t| !t.is_empty())) {
        (Some(bytes), _) => bytes,
        (None, Some(text)) => Zeroizing::new(text.as_bytes().to_vec()),
        (None, None) => stored.unwrap_or_default(),
    };
    if value.is_empty() {
        bail!("A value is required.");
    }
    Ok(value)
}

/// A typed secret's draft for a save, like [`types::typed_draft`], but a binary main value is kept as
/// the raw bytes: `file` (a chosen file; a text file goes into the main field as text instead), or,
/// when the main field was left empty, the stored value if that is raw bytes (`stored`). Such a
/// secret can't also have other secret fields: they live in a JSON object the bytes replace.
#[allow(clippy::too_many_arguments)]
pub fn typed_draft(
    t: &SecretTypeDefinition,
    name: &str,
    fields: &BTreeMap<String, String>,
    file: Option<Zeroizing<Vec<u8>>>,
    stored: Option<&[u8]>,
    category: Option<String>,
    notes: Option<String>,
    icon: Option<String>,
    color: Option<String>,
) -> Result<SecretDraft> {
    let primary = t.primary().map(|p| p.id.clone()).unwrap_or_default();
    let mut fields: BTreeMap<String, String> = fields.iter().filter(|(_, v)| !v.is_empty()).map(|(k, v)| (k.clone(), v.clone())).collect();
    let main_given = fields.keys().any(|k| crate::eq_ic(k, &primary));

    let raw: Option<Zeroizing<Vec<u8>>> = match file {
        Some(bytes) if is_text(&bytes) => {
            let text = std::str::from_utf8(&bytes).unwrap_or_default().to_string();
            fields.retain(|k, _| !crate::eq_ic(k, &primary));
            fields.insert(primary.clone(), text);
            None
        }
        Some(bytes) => Some(bytes),
        None if !main_given => stored.filter(|s| is_raw_binary_main(s)).map(|s| Zeroizing::new(s.to_vec())),
        None => None,
    };
    let Some(raw) = raw else {
        return types::typed_draft(t, name, &fields, category, notes, icon, color);
    };
    if raw.is_empty() {
        bail!("A value is required.");
    }
    let secret_fields: Vec<&str> =
        t.fields.iter().filter(|f| f.is_secret() && fields.keys().any(|k| crate::eq_ic(k, &f.id))).map(|f| f.label.as_str()).collect();
    if !secret_fields.is_empty() {
        bail!("'{name}' holds a file as its main value, so it can't also store {}. Clear them, or keep the file in a secret of its own.", secret_fields.join(", "));
    }
    let mut draft = types::typed_draft(t, name, &fields, category, notes, icon, color)?;
    draft.value = raw;
    Ok(draft)
}

/// The bytes "Save to file" writes: the stored value of a plain secret or a typed one holding raw
/// bytes, otherwise the typed secret's main field as text. None when there's nothing to write.
pub fn main_bytes(t: Option<&SecretTypeDefinition>, secret: &Secret) -> Option<Zeroizing<Vec<u8>>> {
    match t {
        None => Some(secret.value.clone()),
        Some(_) if is_raw_binary_main(&secret.value) => Some(secret.value.clone()),
        Some(t) => types::main_value(Some(t), secret).filter(|v| !v.is_empty()).map(|v| Zeroizing::new(v.into_bytes())),
    }
}

/// A secret re-saved with its main value replaced by a file's bytes, everything else kept (its rules
/// too: the draft leaves them as stored).
pub fn replace_main(t: Option<&SecretTypeDefinition>, secret: &Secret, file: Zeroizing<Vec<u8>>) -> Result<SecretDraft> {
    let i = &secret.info;
    let mut draft = match t {
        None => {
            let mut d = SecretDraft::from_secret(secret);
            d.value = plain_value(Some(file), None, None)?;
            d
        }
        Some(t) => {
            let mut fields = types::read_fields(t, i, &secret.value, false);
            if let Some(p) = t.primary() {
                fields.remove(&p.id);
            }
            // Other secret fields can't sit beside raw bytes; a text file keeps them.
            if !is_text(&file) {
                fields.retain(|k, _| t.field(k).is_some_and(|f| !f.is_secret()));
            }
            typed_draft(t, &i.name, &fields, Some(file), None, i.category.clone(), i.notes.clone(), i.icon.clone(), i.color.clone())?
        }
    };
    draft.egress = None;
    draft.commands = None;
    Ok(draft)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::SecretStore;
    use crate::testing;

    const P12: &[u8] = &[0x30, 0x82, 0x0A, 0x1B, 0x02, 0x01, 0x03, 0x30, 0x82, 0xFF, 0x00, 0x9C];
    const JKS: &[u8] = &[0xFE, 0xED, 0xFE, 0xED, 0x00, 0x00, 0x00, 0x02, 0xC3, 0x28];

    fn z(b: &[u8]) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(b.to_vec())
    }

    fn store() -> SecretStore {
        let dir = testing::setup();
        SecretStore::new(Some(&dir), Some(&testing::prefix()))
    }

    fn plain(name: &str, value: &[u8]) -> SecretDraft {
        SecretDraft { name: name.into(), value: z(value), ..Default::default() }
    }

    #[test]
    fn text_detection() {
        assert!(is_text(b"hello\nworld") && is_text("pässwörd".as_bytes()) && is_text(b"-----BEGIN CERTIFICATE-----\nMII"));
        assert!(!is_text(&[0xC3, 0x28]), "invalid UTF-8");
        assert!(!is_text(b"abc\0def"), "NUL");
        assert_eq!(describe(b"plain text"), None);
        assert_eq!(describe(P12), Some("PKCS#12"));
        assert_eq!(describe(JKS), Some("Java keystore"));
        assert_eq!(describe(&[0x00, 0xFF, 0x10]), Some(GENERIC));
        assert_eq!(kind(&[0x30, 0x82, 0x03, 0x00, 0x30, 0x82, 0x02, 0x00]), Some("DER certificate"));
        assert_eq!(kind(&[0x30, 0x82, 0x04, 0xA4, 0x02, 0x01, 0x00, 0x02]), Some("DER private key"));
        assert_eq!(kind(&[0x30, 0x80, 0x02, 0x01, 0x03]), Some("PKCS#12"));
        assert_eq!(kind(b"PK\x03\x04rest"), Some("Zip archive"));
        assert_eq!(extension(describe(P12)), "p12");
        assert_eq!(extension(None), "");
    }

    #[test]
    fn a_binary_secret_is_marked_and_keeps_its_bytes() {
        let store = store();
        let info = store.save(&plain("certs/client", P12), None).unwrap();
        assert_eq!(info.binary.as_deref(), Some("PKCS#12"));
        assert_eq!(&store.get("certs/client").unwrap().value[..], P12);
        // A text secret isn't marked.
        assert_eq!(store.save(&plain("token", b"abc"), None).unwrap().binary, None);
    }

    #[test]
    fn only_photos_and_pdfs_preview_and_never_keys() {
        let png = b"\x89PNG\r\n\x1a\n\0\0";
        let jpeg = [0xFF, 0xD8, 0xFF, 0xE0, 0, 0x10];
        let webp = b"RIFF\0\0\0\0WEBPVP8 ";
        assert_eq!(preview_mime(png, "docs/license-front", None), Some("image/png"));
        assert_eq!(preview_mime(&jpeg, "id/passport.jpg", Some("identity")), Some("image/jpeg"));
        assert_eq!(preview_mime(webp, "scan", None), Some("image/webp"));
        assert_eq!(preview_mime(b"%PDF-1.7\0", "lease.pdf", Some("document")), Some("application/pdf"));
        // Bytes that look like a photo don't get past a key's name or type.
        assert_eq!(preview_mime(png, "certs/server.pem", None), None);
        assert_eq!(preview_mime(png, "client.p12", None), None);
        assert_eq!(preview_mime(png, "id_ed25519", None), None);
        assert_eq!(preview_mime(png, "deploy", Some("ssh_key")), None);
        // Keys, keystores, archives and unknown bytes never preview.
        assert_eq!(preview_mime(&[0x30, 0x82, 0x01, 0x00, 0x02, 0x01, 0x00], "key", None), None);
        assert_eq!(preview_mime(&[0xFE, 0xED, 0xFE, 0xED], "store", None), None);
        assert_eq!(preview_mime(b"PK\x03\x04", "bundle", None), None);
        assert_eq!(preview_mime(&[0, 1, 2, 3], "blob", None), None);
        assert!(previewable_kind("JPEG image") && !previewable_kind("DER private key"));
    }

    #[test]
    fn a_metadata_only_edit_keeps_the_bytes() {
        let store = store();
        store.save(&plain("certs/client", P12), None).unwrap();
        let stored = store.get("certs/client").unwrap().value;
        // The editor sends no value (or an empty one) for a binary secret.
        for text in [None, Some("")] {
            let value = plain_value(None, text, Some(stored.clone())).unwrap();
            let draft = SecretDraft { name: "client".into(), category: Some("prod".into()), notes: Some("renewed".into()), username: Some("svc".into()), value, ..Default::default() };
            let name = store.list().unwrap().into_iter().find(|s| s.name.ends_with("client")).unwrap().name;
            let saved = store.save(&draft, Some(&name)).unwrap();
            assert_eq!(saved.name, "prod/client", "renamed (moved) along the way");
            assert_eq!(saved.binary.as_deref(), Some("PKCS#12"));
            assert_eq!(&store.get(&saved.name).unwrap().value[..], P12);
        }
        assert!(plain_value(None, None, None).is_err(), "a new secret needs a value");
    }

    #[test]
    fn restyling_keeps_the_binary_mark() {
        let store = store();
        store.save(&plain("ks", JKS), None).unwrap();
        let info = store.update_details("ks", None, Some("Key24"), Some("#112233")).unwrap();
        assert_eq!(info.binary.as_deref(), Some("Java keystore"));
    }

    #[test]
    fn replacing_from_a_file() {
        let store = store();
        store.save(&plain("ks", b"old text"), None).unwrap();
        let secret = store.get("ks").unwrap();
        let saved = store.save(&replace_main(None, &secret, z(JKS)).unwrap(), Some("ks")).unwrap();
        assert_eq!((saved.binary.as_deref(), &store.get("ks").unwrap().value[..]), (Some("Java keystore"), JKS));
        // And back to text: the mark goes.
        let secret = store.get("ks").unwrap();
        let saved = store.save(&replace_main(None, &secret, z(b"new text")).unwrap(), Some("ks")).unwrap();
        assert_eq!(saved.binary, None);
        assert_eq!(&store.get("ks").unwrap().value[..], b"new text");
        // A new value from a file wins over typed text.
        assert_eq!(&plain_value(Some(z(P12)), Some("typed"), None).unwrap()[..], P12);
    }

    #[test]
    fn create_from_file_stores_the_exact_bytes() {
        let store = store();
        let mut bytes: Vec<u8> = (0..=255u8).cycle().take(SecretStore::max_inline_bytes() * 3).collect();
        bytes[0] = 0; // binary for sure
        let value = plain_value(Some(z(&bytes)), None, None).unwrap();
        let saved = store.save(&SecretDraft { name: "big.bin".into(), value, ..Default::default() }, None).unwrap();
        assert_eq!(saved.storage, crate::secrets::StorageKind::EncryptedFile, "large values go to file storage");
        assert_eq!(saved.binary.as_deref(), Some(GENERIC));
        assert_eq!(&store.get("big.bin").unwrap().value[..], &bytes[..]);
    }

    #[test]
    fn typed_secret_with_a_binary_main_value() {
        let store = store();
        let doc = types::built_in().into_iter().find(|t| t.id == "document").unwrap();
        let fields: BTreeMap<String, String> = [("file_name".to_string(), "client.p12".to_string())].into();
        // Created from a file: the bytes are the value, the other fields attributes.
        let draft = typed_draft(&doc, "client", &fields, Some(z(P12)), None, None, None, None, None).unwrap();
        let saved = store.save(&draft, None).unwrap();
        assert_eq!((saved.binary.as_deref(), saved.fields.get("file_name").map(String::as_str)), (Some("PKCS#12"), Some("client.p12")));
        let secret = store.get("client").unwrap();
        assert_eq!(&secret.value[..], P12);
        // Reading its fields doesn't fail; the main field is simply absent (not text).
        let read = types::read_fields(&doc, &secret.info, &secret.value, false);
        assert!(!read.contains_key("contents") && read["file_name"] == "client.p12");
        assert_eq!(&main_bytes(Some(&doc), &secret).unwrap()[..], P12);

        // Editing other fields (main left empty) keeps the bytes.
        let edited: BTreeMap<String, String> = [("file_name".to_string(), "renamed.p12".to_string()), ("contents".to_string(), String::new())].into();
        let draft = typed_draft(&doc, "client", &edited, None, Some(&secret.value), None, Some("n".into()), None, None).unwrap();
        store.save(&draft, Some("client")).unwrap();
        let secret = store.get("client").unwrap();
        assert_eq!((&secret.value[..], secret.info.fields["file_name"].as_str()), (P12, "renamed.p12"));

        // Typing a main value replaces the bytes with text.
        let typed: BTreeMap<String, String> = [("contents".to_string(), "now text".to_string())].into();
        let draft = typed_draft(&doc, "client", &typed, None, Some(&secret.value), None, None, None, None).unwrap();
        assert_eq!(types::read_fields(&doc, &secret.info, &draft.value, false)["contents"], "now text");

        // A text file goes into the main field as text.
        let draft = typed_draft(&doc, "client", &BTreeMap::new(), Some(z(b"pem text")), None, None, None, None, None).unwrap();
        assert_eq!(types::read_fields(&doc, &secret.info, &draft.value, false)["contents"], "pem text");

        // Raw bytes can't sit beside other secret fields.
        let login = types::built_in().into_iter().find(|t| t.id == "ssh_key").unwrap();
        let both: BTreeMap<String, String> = [("passphrase".to_string(), "pw".to_string())].into();
        assert!(typed_draft(&login, "k", &both, Some(z(P12)), None, None, None, None, None).is_err());
    }
}
