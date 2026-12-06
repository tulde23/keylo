//! Secrets as files: choosing a file for a secret's value (From file…, Replace from file…, a file
//! dropped on the editor), and saving a value to a file (Save to file…). Binary values (keystores,
//! .p12, DER certificates) only ever move this way: the bytes go between disk and the vault here, in
//! Rust, and never through the web view as text.
//!
//! A chosen file is *staged*: its bytes are held here under a token and the window gets only a
//! description (name, size, kind; the text itself for a small text file, which the editor shows as
//! today). Saving the secret hands the token back. Staged bytes are wiped when saved, replaced, or
//! the app locks.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use keylo_core::activity::Activity;
use keylo_core::binary;
use keylo_core::secrets::SecretInfo;
use keylo_core::store::{SecretStore, MAX_VALUE_BYTES};
use keylo_core::types::SecretTypeCatalog;
use keylo_core::{links, Error};
use serde::Serialize;
use tauri::{State, WebviewWindow};
use tauri_plugin_dialog::DialogExt;
use zeroize::Zeroizing;

use crate::commands::{ensure, err, require_unlocked, Res};
use crate::AppState;

/// At most this many files wait to be saved (the editor holds one; older ones are dropped).
const MAX_STAGED: usize = 4;

struct Staged {
    token: String,
    bytes: Zeroizing<Vec<u8>>,
}

static STAGED: Mutex<Vec<Staged>> = Mutex::new(Vec::new());

/// A staged file, as the window sees it.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StagedFile {
    token: String,
    /// The file's name ("client.p12").
    file_name: String,
    /// A secret name from it: the name without its extension ("client").
    suggested_name: String,
    size: usize,
    /// Its kind when binary ("PKCS#12", "Binary"); None for text.
    binary: Option<String>,
    /// The contents of a small text file, for the editor to show as text (stored as text, as typed).
    text: Option<String>,
}

fn stage(file_name: &str, bytes: Zeroizing<Vec<u8>>) -> Res<StagedFile> {
    if bytes.is_empty() {
        return Err(format!("'{file_name}' is empty."));
    }
    if bytes.len() > MAX_VALUE_BYTES {
        return Err(format!("'{file_name}' is larger than {} MB, the most a secret can hold.", MAX_VALUE_BYTES / (1024 * 1024)));
    }
    let kind = binary::describe(&bytes);
    let text = (kind.is_none() && bytes.len() <= binary::MAX_EDITABLE_TEXT).then(|| String::from_utf8_lossy(&bytes).into_owned());
    let token = format!("{:x}{:x}", std::process::id(), chrono::Utc::now().timestamp_nanos_opt().unwrap_or_default());
    let size = bytes.len();
    {
        let mut staged = STAGED.lock().unwrap();
        staged.push(Staged { token: token.clone(), bytes });
        let excess = staged.len().saturating_sub(MAX_STAGED);
        staged.drain(..excess);
    }
    let (stem, _) = keylo_core::inference::split_file_name(file_name);
    Ok(StagedFile {
        token,
        file_name: file_name.to_string(),
        suggested_name: if stem.trim().is_empty() { file_name.to_string() } else { stem },
        size,
        binary: kind.map(str::to_string),
        text,
    })
}

/// A staged file's bytes (a copy; they stay staged until the save succeeds).
pub fn get(token: &str) -> Option<Zeroizing<Vec<u8>>> {
    STAGED.lock().unwrap().iter().find(|s| s.token == token).map(|s| s.bytes.clone())
}

/// Drops a staged file (its bytes are wiped).
pub fn forget(token: &str) {
    STAGED.lock().unwrap().retain(|s| s.token != token);
}

/// Drops every staged file (on lock).
pub fn clear() {
    STAGED.lock().unwrap().clear();
}

fn file_name_of(path: &Path) -> String {
    path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "file".into())
}

fn read_file(path: &Path) -> Res<Zeroizing<Vec<u8>>> {
    let name = file_name_of(path);
    let len = std::fs::metadata(path).map_err(|e| format!("Couldn't read '{name}': {e}"))?.len();
    if len > MAX_VALUE_BYTES as u64 {
        return Err(format!("'{name}' is larger than {} MB, the most a secret can hold.", MAX_VALUE_BYTES / (1024 * 1024)));
    }
    std::fs::read(path).map(Zeroizing::new).map_err(|e| format!("Couldn't read '{name}': {e}"))
}

fn pick(window: &WebviewWindow, title: &str) -> Option<PathBuf> {
    window.dialog().file().set_parent(window).set_title(title).blocking_pick_file().and_then(|p| p.into_path().ok())
}

/// Chooses a file for a secret's value (the editor's From file…); None when canceled.
#[tauri::command]
pub async fn pick_secret_file(window: WebviewWindow, state: State<'_, AppState>) -> Res<Option<StagedFile>> {
    require_unlocked(&state)?;
    let Some(path) = pick(&window, "Choose a file for the secret") else { return Ok(None) };
    let bytes = tauri::async_runtime::spawn_blocking({
        let path = path.clone();
        move || read_file(&path)
    })
    .await
    .map_err(|e| e.to_string())??;
    stage(&file_name_of(&path), bytes).map(Some)
}

/// A file dropped on the editor: its bytes arrive as the raw request body (not JSON), its name in the
/// `x-file-name` header (URI-encoded).
#[tauri::command]
pub async fn stage_secret_bytes(state: State<'_, AppState>, request: tauri::ipc::Request<'_>) -> Res<StagedFile> {
    require_unlocked(&state)?;
    let tauri::ipc::InvokeBody::Raw(bytes) = request.body() else {
        return Err("Expected the file's bytes.".into());
    };
    let bytes = Zeroizing::new(bytes.clone());
    let name = request
        .headers()
        .get("x-file-name")
        .and_then(|v| v.to_str().ok())
        .map(percent_decode)
        .filter(|n| !n.trim().is_empty())
        .unwrap_or_else(|| "file".into());
    // Only the last path segment, whatever the window sent.
    let name = name.rsplit(['/', '\\']).next().unwrap_or("file").to_string();
    stage(&name, bytes)
}

/// Decodes %XX escapes (encodeURIComponent's output); anything malformed is kept as is.
fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Some(v) = std::str::from_utf8(&b[i + 1..i + 3]).ok().and_then(|h| u8::from_str_radix(h, 16).ok()) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Drops a staged file the editor no longer wants (cleared, or the editor closed).
#[tauri::command]
pub async fn discard_staged_file(token: String) {
    forget(&token);
}

fn stored_secret(name: &str) -> Res<SecretInfo> {
    let info = SecretStore::default().find(name).map_err(err)?.ok_or_else(|| err(Error::NotFound(name.to_string())))?;
    if links::is_linked(&info) {
        return Err("A linked secret's value stays in its vault; it can't be saved to or replaced from a file here.".into());
    }
    Ok(info)
}

/// Saves a secret's main value to a file the user picks: the exact bytes of a binary value, or the
/// text. It's an explicit reveal, so it asks for the identity check like Show and Copy, and it's
/// audited like `keylo get --out`. Returns the path written, or None when canceled.
#[tauri::command]
pub async fn export_secret_to_file(window: WebviewWindow, state: State<'_, AppState>, name: String) -> Res<Option<String>> {
    require_unlocked(&state)?;
    let info = stored_secret(&name)?;
    let leaf = keylo_core::category::leaf(&info.name).to_string();
    let ext = binary::extension(info.binary.as_deref());
    let has_ext = !ext.is_empty() && leaf.to_lowercase().ends_with(&format!(".{ext}"));
    let default_name = if ext.is_empty() || has_ext || leaf.contains('.') { leaf } else { format!("{leaf}.{ext}") };
    let Some(path) = window
        .dialog()
        .file()
        .set_parent(&window)
        .set_title(format!("Save '{name}' to a file"))
        .set_file_name(default_name)
        .blocking_save_file()
        .and_then(|p| p.into_path().ok())
    else {
        return Ok(None);
    };

    ensure(&window, &state, &format!("Keylo: save '{name}' to a file"), true).await?;
    tauri::async_runtime::spawn_blocking({
        let name = name.clone();
        let path = path.clone();
        move || -> Res<()> {
            let store = SecretStore::default();
            let secret = store.get(&name).map_err(err)?;
            let t = SecretTypeCatalog::default().find(secret.info.type_id.as_deref()).map_err(err)?;
            let bytes = binary::main_bytes(t.as_ref(), &secret).ok_or_else(|| format!("'{name}' has no value to save."))?;
            std::fs::write(&path, &*bytes).map_err(|e| format!("Couldn't write {}: {e}", path.display()))
        }
    })
    .await
    .map_err(|e| e.to_string())??;
    let _ = Activity::default().record_use(&name, "saved to a file");
    let _ = keylo_core::access::audit("get", std::slice::from_ref(&name), None, "you (app)");
    Ok(Some(path.display().to_string()))
}

/// A photo or PDF to show in the window.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Preview {
    /// "image/png", "application/pdf"…
    mime: String,
    /// The bytes, base64.
    data: String,
}

/// Shows a secret's file in the window: photos (PNG, JPEG, GIF, WebP) and PDFs only, judged from the
/// bytes, and never anything named or typed as a key or certificate (see
/// [`binary::preview_mime`]). It's a reveal, so it asks for the identity check like Show, and it's
/// audited the same way.
#[tauri::command]
pub async fn preview_secret(window: WebviewWindow, state: State<'_, AppState>, name: String) -> Res<Preview> {
    require_unlocked(&state)?;
    stored_secret(&name)?;
    ensure(&window, &state, &format!("Keylo: show '{name}'"), true).await?;
    let preview = tauri::async_runtime::spawn_blocking({
        let name = name.clone();
        move || -> Res<Preview> {
            use base64::Engine;
            let store = SecretStore::default();
            let secret = store.get(&name).map_err(err)?;
            let t = SecretTypeCatalog::default().find(secret.info.type_id.as_deref()).map_err(err)?;
            let bytes = binary::main_bytes(t.as_ref(), &secret).ok_or_else(|| format!("'{name}' has no file to show."))?;
            let mime = binary::preview_mime(&bytes, &secret.info.name, secret.info.type_id.as_deref())
                .ok_or_else(|| format!("Keylo only shows photos and PDFs. Use Save to file to open '{name}'."))?;
            Ok(Preview { mime: mime.to_string(), data: base64::engine::general_purpose::STANDARD.encode(&*bytes) })
        }
    })
    .await
    .map_err(|e| e.to_string())??;
    let _ = Activity::default().record_use(&name, "viewed");
    let _ = keylo_core::access::audit("get", std::slice::from_ref(&name), None, "you (app)");
    Ok(preview)
}

/// Replaces a secret's main value with a file the user picks, keeping everything else. Returns the
/// saved secret, or None when canceled.
#[tauri::command]
pub async fn replace_secret_from_file(window: WebviewWindow, state: State<'_, AppState>, name: String) -> Res<Option<SecretInfo>> {
    require_unlocked(&state)?;
    stored_secret(&name)?;
    let Some(path) = pick(&window, &format!("Replace '{name}' from a file")) else { return Ok(None) };
    ensure(&window, &state, "Unlock Keylo", false).await?;
    tauri::async_runtime::spawn_blocking(move || -> Res<Option<SecretInfo>> {
        let file = read_file(&path)?;
        if file.is_empty() {
            return Err(format!("'{}' is empty.", file_name_of(&path)));
        }
        let store = SecretStore::default();
        let secret = store.get(&name).map_err(err)?;
        let t = SecretTypeCatalog::default().find(secret.info.type_id.as_deref()).map_err(err)?;
        let draft = binary::replace_main(t.as_ref(), &secret, file).map_err(err)?;
        store.save(&draft, Some(&secret.info.name)).map(Some).map_err(err)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dropped_file_names_decode() {
        assert_eq!(percent_decode("client%20cert.p12"), "client cert.p12");
        assert_eq!(percent_decode("caf%C3%A9.jks"), "café.jks");
        assert_eq!(percent_decode("bad%zz%4"), "bad%zz%4");
    }

    #[test]
    fn a_staged_file_is_described_not_sent() {
        let p12 = Zeroizing::new(vec![0x30, 0x82, 0x01, 0x00, 0x02, 0x01, 0x03, 0xFF]);
        let staged = stage("client.p12", p12.clone()).unwrap();
        assert_eq!((staged.binary.as_deref(), staged.text.is_none(), staged.suggested_name.as_str(), staged.size), (Some("PKCS#12"), true, "client", 8));
        assert_eq!(&get(&staged.token).unwrap()[..], &p12[..]);
        forget(&staged.token);
        assert!(get(&staged.token).is_none());
        // A small text file comes back as text.
        let text = stage("token.txt", Zeroizing::new(b"abc".to_vec())).unwrap();
        assert_eq!((text.binary, text.text.as_deref()), (None, Some("abc")));
        assert!(stage("empty", Zeroizing::new(Vec::new())).is_err());
    }
}
