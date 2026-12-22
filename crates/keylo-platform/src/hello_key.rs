//! Windows Hello as a key source via the NGC / Windows-Hello-for-Business container
//! ([`KeyCredentialManager`]), not WebAuthn. `RequestCreateAsync` makes a TPM-backed key that only a
//! Hello gesture can use; signing a fixed challenge with it is deterministic (RSA PKCS#1), so the
//! signature is a stable secret that wraps the vault key. The private key never leaves the TPM and
//! can't be used without the gesture, so the wrap can't be undone at rest.
//!
//! This is the path that works for an unpackaged desktop app: the WebAuthn passkey UI never offers
//! "This Windows device" to our process, but KeyCredentialManager talks to the local Hello container
//! directly (PIN or biometric, no passkey chooser, no phone).

use hkdf::Hkdf;
use keylo_core::{bail, Error, Result};
use sha2::Sha256;
use windows::core::HSTRING;
use windows::Security::Credentials::{
    KeyCredential, KeyCredentialCreationOption, KeyCredentialManager, KeyCredentialStatus,
};
use windows::Storage::Streams::{DataReader, DataWriter, IBuffer};

/// The name of Keylo's Hello-protected key in the user's NGC container. Stable forever: recreating it
/// changes the signature and would orphan anything it wrapped.
const KEY_NAME: &str = "keylo-vault-hello-key";
/// A fixed challenge. The signature over it is the secret; it's constant so the secret is stable.
const CHALLENGE: &[u8] = b"keylo-vault-unlock:v1";
/// HKDF context separating this secret from any other use of the signature.
const HKDF_INFO: &[u8] = b"keylo-hello-key:v1";
/// The same, with the TPM-held secret as the HKDF salt (see [`kek`]).
const HKDF_INFO_V2: &[u8] = b"keylo-hello-key:v2";

/// Turns a Windows error into Keylo's, keeping the message.
fn w<T>(r: windows::core::Result<T>) -> Result<T> {
    r.map_err(|e| Error::msg(e.message().to_string()))
}

/// Whether this machine has Windows Hello set up so a Hello-protected key can be made.
pub fn available() -> bool {
    (|| -> windows::core::Result<bool> { KeyCredentialManager::IsSupportedAsync()?.join() })().unwrap_or(false)
}

fn ibuffer(bytes: &[u8]) -> windows::core::Result<IBuffer> {
    let writer = DataWriter::new()?;
    writer.WriteBytes(bytes)?;
    writer.DetachBuffer()
}

fn buffer_bytes(buf: &IBuffer) -> windows::core::Result<Vec<u8>> {
    let len = buf.Length()? as usize;
    let reader = DataReader::FromBuffer(buf)?;
    let mut out = vec![0u8; len];
    reader.ReadBytes(&mut out)?;
    Ok(out)
}

/// Opens Keylo's Hello key, creating it (one Hello gesture) the first time.
fn open_or_create() -> Result<KeyCredential> {
    let name = HSTRING::from(KEY_NAME);
    let opened = w(w(KeyCredentialManager::OpenAsync(&name))?.join())?;
    match w(opened.Status())? {
        KeyCredentialStatus::Success => w(opened.Credential()),
        KeyCredentialStatus::NotFound => {
            let created = w(w(KeyCredentialManager::RequestCreateAsync(
                &name,
                KeyCredentialCreationOption::FailIfExists,
            ))?
            .join())?;
            match w(created.Status())? {
                KeyCredentialStatus::Success => w(created.Credential()),
                KeyCredentialStatus::UserCanceled => bail!("Windows Hello was cancelled."),
                KeyCredentialStatus::UserPrefersPassword => {
                    bail!("Windows Hello isn't set up for this account (choose a PIN in Sign-in options).")
                }
                s => bail!("Couldn't create the Windows Hello key (status {:?}).", s),
            }
        }
        KeyCredentialStatus::UserCanceled => bail!("Windows Hello was cancelled."),
        s => bail!("Couldn't open the Windows Hello key (status {:?}).", s),
    }
}

/// Keeps Windows Hello's dialog in front while a [`KeyCredential`] request is pending.
///
/// Unlike UserConsentVerifier (which takes an owner window), KeyCredentialManager can't be given a
/// window by a desktop app: Windows shows its dialog as a separate top-level window ("Credential
/// Dialog Xaml Host", from the credential UI broker). It can open behind the window that asked, or
/// without focus, and the user is left looking at an app that seems to be waiting for nothing. While
/// the request is pending this lets that dialog take the foreground and brings it forward once it
/// appears (the approach Bitwarden's and KeePassWinHello's Hello integrations take). It only finds
/// and focuses a window: nothing is injected or hooked. Stops when dropped.
pub(crate) struct HelloInFront {
    done: std::sync::Arc<std::sync::atomic::AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl HelloInFront {
    pub(crate) fn start() -> Self {
        use std::sync::atomic::{AtomicBool, Ordering};
        use windows::core::w;
        use windows::Win32::Foundation::HWND;
        use windows::Win32::UI::WindowsAndMessaging::{
            AllowSetForegroundWindow, FindWindowW, GetForegroundWindow, ASFW_ANY,
        };
        // We usually have the foreground (the user just clicked Allow): pass the right to take it on
        // to the broker's process.
        unsafe {
            let _ = AllowSetForegroundWindow(ASFW_ANY);
        }
        let done = std::sync::Arc::new(AtomicBool::new(false));
        let stop = done.clone();
        let thread = std::thread::spawn(move || {
            // Up to 30 s for the dialog to appear; then a few tries to bring it forward. Once it's in
            // front we leave it be: the user may click elsewhere on purpose.
            let mut tries = 0;
            for _ in 0..300 {
                if stop.load(Ordering::Relaxed) {
                    return;
                }
                let dialog: Option<HWND> = unsafe { FindWindowW(w!("Credential Dialog Xaml Host"), windows::core::PCWSTR::null()) }.ok().filter(|h| !h.is_invalid());
                if let Some(dialog) = dialog {
                    if unsafe { GetForegroundWindow() } == dialog {
                        return;
                    }
                    bring_forward(dialog);
                    tries += 1;
                    if tries >= 20 {
                        return;
                    }
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
        });
        HelloInFront { done, thread: Some(thread) }
    }
}

/// Brings Hello's dialog to the front, even when Keylo isn't the foreground app.
///
/// Windows lets only the foreground app move another window in front; anyone else's
/// SetForegroundWindow just flashes the taskbar. That's the usual case for the CLI: a build tool or
/// an editor launched `keylo` in the background, and the dialog opened behind that app's window. So
/// when the plain call doesn't take, this attaches our thread's input to the foreground window's
/// thread for the moment of the call, which Windows treats as that app handing over the foreground,
/// then detaches. The common way to do this (Bitwarden and KeePassWinHello do the same for Hello).
pub(crate) fn bring_forward(dialog: windows::Win32::Foundation::HWND) {
    use windows::Win32::System::Threading::{AttachThreadInput, GetCurrentThreadId};
    use windows::Win32::UI::WindowsAndMessaging::{BringWindowToTop, GetForegroundWindow, GetWindowThreadProcessId, SetForegroundWindow, ShowWindow, SW_SHOW};
    unsafe {
        let _ = BringWindowToTop(dialog);
        if SetForegroundWindow(dialog).as_bool() && GetForegroundWindow() == dialog {
            return;
        }
        let front = GetForegroundWindow();
        let theirs = if front.is_invalid() { 0 } else { GetWindowThreadProcessId(front, None) };
        let ours = GetCurrentThreadId();
        let attached = theirs != 0 && theirs != ours && AttachThreadInput(ours, theirs, true).as_bool();
        let _ = ShowWindow(dialog, SW_SHOW);
        let _ = BringWindowToTop(dialog);
        let _ = SetForegroundWindow(dialog);
        if attached {
            let _ = AttachThreadInput(ours, theirs, false);
        }
    }
}

impl Drop for HelloInFront {
    fn drop(&mut self) {
        self.done.store(true, std::sync::atomic::Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// How a signature through the key storage provider went (see [`ngc_sign`]).
enum Ngc {
    Signed(Vec<u8>),
    Cancelled,
    Failed,
}

/// Signs `data` with the Hello key `cred` (named `name`) through Windows' key storage provider
/// (NCrypt's "Microsoft Passport Key Storage Provider") instead of `RequestSignAsync`, so Windows
/// Hello's dialog shows `text` (NCRYPT_USE_CONTEXT_PROPERTY) over `owner`, where WinRT's call shows
/// only "Making sure it's you". It's the same key and the same signature (RSA PKCS#1 v1.5 over
/// SHA-256, deterministic: the bytes are identical, so the vault's unlock key doesn't change).
///
/// The key is found by name and then checked against `cred`'s own public key; None when it can't be
/// found, opened or matched (the caller signs the WinRT way instead), so this can only ever add the
/// text, never use another key.
/// An NCrypt handle, freed when dropped.
struct NgcHandle(windows::Win32::Security::Cryptography::NCRYPT_HANDLE);

impl Drop for NgcHandle {
    fn drop(&mut self) {
        if self.0 .0 != 0 {
            let _ = unsafe { windows::Win32::Security::Cryptography::NCryptFreeObject(self.0) };
        }
    }
}

/// Keylo's Hello key, opened through the key storage provider (see [`ngc_sign`]).
struct NgcKey {
    key: NgcHandle,
    _provider: NgcHandle,
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

/// Finds the Hello key `cred` (named `name`) in the key storage provider: by name, then checked
/// against `cred`'s own public key. Shows nothing. None when it can't be found, opened or matched.
fn ngc_key(cred: &KeyCredential, name: &str) -> Option<NgcKey> {
    use windows::core::PCWSTR;
    use windows::Security::Cryptography::Core::CryptographicPublicKeyBlobType;
    use windows::Win32::Security::Cryptography::*;
    // The key as WinRT sees it, in the form NCrypt exports (BCRYPT_RSAKEY_BLOB).
    let expected = buffer_bytes(&cred.RetrievePublicKeyWithBlobType(CryptographicPublicKeyBlobType::BCryptPublicKey).ok()?).ok()?;
    unsafe {
        let mut prov = NCRYPT_PROV_HANDLE::default();
        NCryptOpenStorageProvider(&mut prov, MS_NGC_KEY_STORAGE_PROVIDER, 0).ok()?;
        let provider = NgcHandle(NCRYPT_HANDLE(prov.0));
        // Its full name is "<user SID>//<scope>//<name>": every key ending in "//<name>".
        let suffix = format!("//{name}");
        let mut names: Vec<Vec<u16>> = Vec::new();
        let mut state: *mut core::ffi::c_void = std::ptr::null_mut();
        loop {
            let mut kn: *mut NCryptKeyName = std::ptr::null_mut();
            if NCryptEnumKeys(prov, PCWSTR::null(), &mut kn, &mut state, NCRYPT_SILENT_FLAG).is_err() || kn.is_null() {
                break;
            }
            let n = (*kn).pszName.to_string().unwrap_or_default();
            let _ = NCryptFreeBuffer(kn as _);
            if n.ends_with(&suffix) {
                names.push(wide(&n));
            }
        }
        if !state.is_null() {
            let _ = NCryptFreeBuffer(state);
        }
        // The one whose public key is cred's.
        let mut found: Option<NgcHandle> = None;
        for n in &names {
            let mut key = NCRYPT_KEY_HANDLE::default();
            // Not silent: a key opened silently stays silent, and then can't show Hello's dialog to
            // sign. Opening it asks for nothing; only signing does.
            if NCryptOpenKey(prov, &mut key, PCWSTR(n.as_ptr()), CERT_KEY_SPEC(0), NCRYPT_FLAGS(0)).is_err() {
                continue;
            }
            let handle = NgcHandle(NCRYPT_HANDLE(key.0));
            let mut len = 0u32;
            if NCryptExportKey(key, None, BCRYPT_RSAPUBLIC_BLOB, None, None, &mut len, NCRYPT_SILENT_FLAG).is_err() {
                continue;
            }
            let mut blob = vec![0u8; len as usize];
            if NCryptExportKey(key, None, BCRYPT_RSAPUBLIC_BLOB, None, Some(&mut blob), &mut len, NCRYPT_SILENT_FLAG).is_err() {
                continue;
            }
            blob.truncate(len as usize);
            if blob == expected {
                found = Some(handle);
                break;
            }
        }
        Some(NgcKey { key: found?, _provider: provider })
    }
}

/// Signs `data` with `key` (from [`ngc_key`]): Windows Hello's dialog shows `text`, over `owner`.
fn ngc_sign(key: &NgcKey, data: &[u8], text: &str, owner: isize) -> Option<Ngc> {
    use sha2::Digest;
    use windows::Win32::Foundation::NTE_USER_CANCELLED;
    use windows::Win32::Security::Cryptography::*;
    let key = &key.key;
    unsafe {
        let k = NCRYPT_KEY_HANDLE(key.0 .0);
        if owner != 0 {
            let _ = NCryptSetProperty(key.0, NCRYPT_WINDOW_HANDLE_PROPERTY, &owner.to_ne_bytes(), NCRYPT_FLAGS(0));
        }
        let text = wide(text);
        let bytes = std::slice::from_raw_parts(text.as_ptr().cast::<u8>(), text.len() * 2);
        NCryptSetProperty(key.0, NCRYPT_USE_CONTEXT_PROPERTY, bytes, NCRYPT_FLAGS(0)).ok()?;

        let hash = sha2::Sha256::digest(data);
        let pad = BCRYPT_PKCS1_PADDING_INFO { pszAlgId: BCRYPT_SHA256_ALGORITHM };
        let pad = Some(&pad as *const BCRYPT_PKCS1_PADDING_INFO as *const core::ffi::c_void);
        let mut len = 0u32;
        // Sizing asks for nothing; only the signing itself shows Hello's dialog.
        NCryptSignHash(k, pad, &hash, None, &mut len, NCRYPT_PAD_PKCS1_FLAG).ok()?;
        let mut sig = vec![0u8; len as usize];
        Some(match NCryptSignHash(k, pad, &hash, Some(&mut sig), &mut len, NCRYPT_PAD_PKCS1_FLAG) {
            Ok(()) => {
                sig.truncate(len as usize);
                Ngc::Signed(sig)
            }
            Err(e) if e.code() == NTE_USER_CANCELLED => Ngc::Cancelled,
            Err(_) => Ngc::Failed,
        })
    }
}

/// Signs the fixed challenge with the Hello key (one gesture) and returns the raw signature bytes.
fn sign(cred: &KeyCredential, what: &str) -> Result<Vec<u8>> {
    // Hello's own dialog says what it's for where it can (see ngc_sign); Keylo's card says it otherwise,
    // and either way says how it went, a moment after (see on_hello_prompt).
    let ngc = ngc_key(cred, KEY_NAME);
    let mut notice = crate::HelloNoticeGuard::show(what, ngc.is_some());
    let _front = HelloInFront::start();
    match ngc.as_ref().and_then(|k| ngc_sign(k, CHALLENGE, &format!("Keylo: {what}"), 0)) {
        Some(Ngc::Signed(sig)) => {
            notice.confirmed();
            return Ok(sig);
        }
        Some(Ngc::Cancelled) => bail!("Windows Hello was cancelled."),
        // Anything else: the WinRT way below, without the text.
        Some(Ngc::Failed) | None => {}
    }
    let buf = w(ibuffer(CHALLENGE))?;
    let res = w(w(cred.RequestSignAsync(&buf))?.join())?;
    match w(res.Status())? {
        KeyCredentialStatus::Success => {
            notice.confirmed();
            w(buffer_bytes(&w(res.Result())?))
        }
        KeyCredentialStatus::UserCanceled => bail!("Windows Hello was cancelled."),
        s => bail!("Windows Hello signing failed (status {:?}).", s),
    }
}

/// The Hello gesture: signs the fixed challenge with Keylo's Hello key (created on first use). The
/// signature is stable for the life of that key; [`kek`] turns it into the unlock key.
pub fn gesture() -> Result<zeroize::Zeroizing<Vec<u8>>> {
    if !available() {
        bail!("Windows Hello isn't available on this machine.");
    }
    Ok(zeroize::Zeroizing::new(sign(&open_or_create()?, "Unlock Keylo")?))
}

/// The 32-byte key that wraps the vault key, from the Hello signature and, when the vault has one,
/// the TPM-held secret (tpm_secret.rs). Version 1 is the signature alone; version 2 mixes in the
/// TPM secret, so the signature by itself no longer opens the vault.
pub fn kek(signature: &[u8], tpm_secret: Option<&[u8]>) -> Result<zeroize::Zeroizing<[u8; 32]>> {
    let mut key = zeroize::Zeroizing::new([0u8; 32]);
    match tpm_secret {
        None => Hkdf::<Sha256>::new(None, signature).expand(HKDF_INFO, &mut key[..]),
        Some(s) => Hkdf::<Sha256>::new(Some(s), signature).expand(HKDF_INFO_V2, &mut key[..]),
    }
    .map_err(|_| Error::msg("HKDF failed."))?;
    Ok(key)
}

/// Creates/opens the Hello key, signs twice and checks the signature is deterministic (so it can wrap
/// the vault key). For `keylo __hello-selftest`. Leaves a Hello key named `keylo-vault-hello-key`.
pub fn selftest() -> Result<String> {
    if !available() {
        return Ok("Windows Hello (KeyCredentialManager) isn't supported here — no PIN/biometric is set up.".into());
    }
    let cred = match open_or_create() {
        Ok(c) => c,
        Err(e) => return Ok(format!("Couldn't get a Windows Hello key: {e}")),
    };
    let a = match sign(&cred, "Test Windows Hello for Keylo") {
        Ok(s) => s,
        Err(e) => return Ok(format!("Hello key created, but signing failed: {e}")),
    };
    let b = sign(&cred, "Test Windows Hello for Keylo (again)")?;
    if a != b {
        return Ok(format!(
            "Windows Hello signing is NOT deterministic ({}-byte signatures differed), so it can't be a stable key \
             source as-is (the key is likely ECDSA, not RSA).",
            a.len()
        ));
    }
    Ok(format!(
        "Windows Hello key WORKS: TPM-backed key '{KEY_NAME}', a gesture signs a {}-byte challenge and two signatures \
         match — a stable secret to wrap the vault key, no passphrase needed.",
        a.len()
    ))
}

// ---- the policy key ----
//
// A second Hello key, separate from the unlock key above: approving a policy change signs Keylo's
// short-lived policy certificate with it (see keylo_core::policy). Keeping it separate means signing
// policy can never produce the fixed-challenge signature that unwraps the vault.

/// The policy key's name in the NGC container.
const POLICY_KEY_NAME: &str = "keylo-policy-key";

/// Windows Hello as Keylo's [`keylo_core::platform::PresenceKey`].
pub struct PolicyKey {
    /// The public key, once read (it can't change while the key exists).
    public: std::sync::Mutex<Option<Vec<u8>>>,
}

pub static POLICY_KEY: PolicyKey = PolicyKey { public: std::sync::Mutex::new(None) };

fn open_policy(create: bool) -> Result<Option<KeyCredential>> {
    let name = HSTRING::from(POLICY_KEY_NAME);
    let opened = w(w(KeyCredentialManager::OpenAsync(&name))?.join())?;
    match w(opened.Status())? {
        KeyCredentialStatus::Success => Ok(Some(w(opened.Credential())?)),
        KeyCredentialStatus::NotFound if !create => Ok(None),
        KeyCredentialStatus::NotFound => {
            let created = w(w(KeyCredentialManager::RequestCreateAsync(&name, KeyCredentialCreationOption::FailIfExists))?.join())?;
            match w(created.Status())? {
                KeyCredentialStatus::Success => Ok(Some(w(created.Credential())?)),
                KeyCredentialStatus::UserCanceled => bail!("Windows Hello was cancelled."),
                KeyCredentialStatus::UserPrefersPassword => {
                    bail!("Windows Hello isn't set up for this account (choose a PIN in Sign-in options).")
                }
                s => bail!("Couldn't create the Windows Hello policy key (status {:?}).", s),
            }
        }
        s => bail!("Couldn't open the Windows Hello policy key (status {:?}).", s),
    }
}

fn public_of(cred: &KeyCredential) -> Result<Vec<u8>> {
    use windows::Security::Cryptography::Core::CryptographicPublicKeyBlobType;
    w(buffer_bytes(&w(cred.RetrievePublicKeyWithBlobType(CryptographicPublicKeyBlobType::Pkcs1RsaPublicKey))?))
}

impl keylo_core::platform::PresenceKey for PolicyKey {
    fn available(&self) -> bool {
        available()
    }

    fn algorithm(&self) -> keylo_core::platform::PresenceAlg {
        keylo_core::platform::PresenceAlg::RsaPkcs1Sha256
    }

    fn public_key(&self) -> Option<Vec<u8>> {
        let mut cached = self.public.lock().unwrap();
        if cached.is_none() {
            *cached = open_policy(false).ok().flatten().and_then(|c| public_of(&c).ok());
        }
        cached.clone()
    }

    fn exists(&self) -> bool {
        // Only "not found" means no key; any other failure to open it counts as present.
        self.public_key().is_some() || !matches!(open_policy(false), Ok(None))
    }

    fn sign(
        &self,
        owner: isize,
        message: &str,
        data: &[u8],
    ) -> std::result::Result<Vec<u8>, (keylo_core::platform::VerificationResult, Option<String>)> {
        use keylo_core::platform::VerificationResult as V;
        let cred = match open_policy(true) {
            Ok(Some(c)) => c,
            Ok(None) => return Err((V::Unavailable, None)),
            Err(e) if e.to_string().contains("cancelled") => return Err((V::Canceled, None)),
            Err(e) => return Err((V::Unavailable, Some(e.to_string()))),
        };
        // Hello's own dialog says what it's for where it can (see ngc_sign); Keylo's card (or the
        // terminal) says it otherwise, and the app says how it went, a moment after.
        let ngc = ngc_key(&cred, POLICY_KEY_NAME);
        let mut notice = (!message.is_empty()).then(|| crate::HelloNoticeGuard::show(message, ngc.is_some()));
        // Hello's dialog may have no owner window (see HelloInFront): make sure it's the one in front.
        let _front = HelloInFront::start();
        let text = if message.is_empty() { "Keylo: approve a change to Keylo's settings" } else { message };
        match ngc.as_ref().and_then(|k| ngc_sign(k, data, text, owner)) {
            Some(Ngc::Signed(sig)) => {
                if let Some(n) = notice.as_mut() {
                    n.confirmed();
                }
                *self.public.lock().unwrap() = public_of(&cred).ok();
                return Ok(sig);
            }
            Some(Ngc::Cancelled) => return Err((V::Canceled, None)),
            // Anything else: the WinRT way below, without the text.
            Some(Ngc::Failed) | None => {}
        }
        let run = || -> windows::core::Result<(KeyCredentialStatus, Option<Vec<u8>>)> {
            let res = cred.RequestSignAsync(&ibuffer(data)?)?.join()?;
            let status = res.Status()?;
            let bytes = if status == KeyCredentialStatus::Success { Some(buffer_bytes(&res.Result()?)?) } else { None };
            Ok((status, bytes))
        };
        match run() {
            Ok((KeyCredentialStatus::Success, Some(sig))) => {
                if let Some(n) = notice.as_mut() {
                    n.confirmed();
                }
                *self.public.lock().unwrap() = public_of(&cred).ok();
                Ok(sig)
            }
            Ok((KeyCredentialStatus::UserCanceled, _)) => Err((V::Canceled, None)),
            Ok((s, _)) => Err((V::Failed, Some(format!("status {s:?}")))),
            Err(e) => Err((V::Failed, Some(e.message().to_string()))),
        }
    }

    fn remove(&self) -> Result<()> {
        *self.public.lock().unwrap() = None;
        w(w(KeyCredentialManager::DeleteAsync(&HSTRING::from(POLICY_KEY_NAME)))?.join())
    }
}
