//! Security keys on Windows, through Windows' own WebAuthn API (webauthn.dll).
//!
//! Since Windows 10 1903 only an administrator can open a FIDO key's USB device directly; every other
//! app goes through this API, and Windows shows its own dialogs (choose the key, enter its PIN, touch
//! it). The hmac-secret output on an assertion (`pHmacSecretSaltValues` in the options, `pHmacSecret`
//! in the result) arrived in version 4 of the API (Windows 11 22H2); older versions can make the
//! credential but never return the output, so Keylo offers security keys only from version 4.
//!
//! Windows treats each salt Keylo passes as a WebAuthn PRF input: it sends the key
//! SHA-256("WebAuthn PRF" || 0x00 || input), the same salt [`super::ctap`] computes itself.
//!
//! webauthn.dll is loaded when first needed (from System32), not linked, so Keylo still starts on a
//! Windows without it.

use std::ffi::c_void;
use std::ptr::null_mut;
use std::sync::OnceLock;

use keylo_core::{bail, Error, Result};
use windows::core::{BOOL, HRESULT, PCSTR, PCWSTR};
use windows::Win32::Foundation::HWND;
use windows::Win32::Networking::WindowsWebServices::*;
use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32};
use windows::Win32::UI::WindowsAndMessaging::GetForegroundWindow;
use zeroize::Zeroizing;

use super::Authenticator;

/// The first version of the API that returns the hmac-secret output on an assertion.
const MIN_API: u32 = WEBAUTHN_API_VERSION_4;
/// How long Windows waits for the key (it shows its own Cancel button too).
const TIMEOUT_MS: u32 = 120_000;

// HRESULTs the API returns (winerror.h).
const NTE_USER_CANCELLED: i32 = 0x8009_0036_u32 as i32;
const NTE_EXISTS: i32 = 0x8009_000F_u32 as i32;
const NTE_NOT_FOUND: i32 = 0x8009_0011_u32 as i32;
const NTE_INVALID_PARAMETER: i32 = 0x8009_0027_u32 as i32;

/// What GetProcAddress returns.
type Farproc = unsafe extern "system" fn() -> isize;
type GetApiVersion = unsafe extern "system" fn() -> u32;
type MakeCredential = unsafe extern "system" fn(
    HWND,
    *const WEBAUTHN_RP_ENTITY_INFORMATION,
    *const WEBAUTHN_USER_ENTITY_INFORMATION,
    *const WEBAUTHN_COSE_CREDENTIAL_PARAMETERS,
    *const WEBAUTHN_CLIENT_DATA,
    *const WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS,
    *mut *mut WEBAUTHN_CREDENTIAL_ATTESTATION,
) -> HRESULT;
type GetAssertion = unsafe extern "system" fn(
    HWND,
    PCWSTR,
    *const WEBAUTHN_CLIENT_DATA,
    *const WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS,
    *mut *mut WEBAUTHN_ASSERTION,
) -> HRESULT;
type FreeAttestation = unsafe extern "system" fn(*mut WEBAUTHN_CREDENTIAL_ATTESTATION);
type FreeAssertion = unsafe extern "system" fn(*mut WEBAUTHN_ASSERTION);
type GetErrorName = unsafe extern "system" fn(HRESULT) -> PCWSTR;

/// webauthn.dll's functions, loaded once.
struct Api {
    version: u32,
    make_credential: MakeCredential,
    get_assertion: GetAssertion,
    free_attestation: FreeAttestation,
    free_assertion: FreeAssertion,
    error_name: GetErrorName,
}

fn api() -> Result<&'static Api> {
    static API: OnceLock<std::result::Result<Api, String>> = OnceLock::new();
    API.get_or_init(load).as_ref().map_err(|e| Error::msg(e.clone()))
}

fn load() -> std::result::Result<Api, String> {
    let missing = || "Windows' security key support (webauthn.dll) isn't on this PC.".to_string();
    // SAFETY: loads a system DLL from System32 only, and looks up documented exports whose
    // signatures are declared above to match webauthn.h.
    unsafe {
        let module = LoadLibraryExW(windows::core::w!("webauthn.dll"), None, LOAD_LIBRARY_SEARCH_SYSTEM32).map_err(|_| missing())?;
        let get = |name: &'static [u8]| GetProcAddress(module, PCSTR(name.as_ptr())).ok_or_else(missing);
        let version = std::mem::transmute::<Farproc, GetApiVersion>(get(b"WebAuthNGetApiVersionNumber\0")?);
        Ok(Api {
            version: version(),
            make_credential: std::mem::transmute::<Farproc, MakeCredential>(get(b"WebAuthNAuthenticatorMakeCredential\0")?),
            get_assertion: std::mem::transmute::<Farproc, GetAssertion>(get(b"WebAuthNAuthenticatorGetAssertion\0")?),
            free_attestation: std::mem::transmute::<Farproc, FreeAttestation>(get(b"WebAuthNFreeCredentialAttestation\0")?),
            free_assertion: std::mem::transmute::<Farproc, FreeAssertion>(get(b"WebAuthNFreeAssertion\0")?),
            error_name: std::mem::transmute::<Farproc, GetErrorName>(get(b"WebAuthNGetErrorName\0")?),
        })
    }
}

/// Whether this Windows can unlock with a security key: webauthn.dll is there, at version 4 or later.
pub(crate) fn check() -> Result<()> {
    let api = api()?;
    if api.version < MIN_API {
        bail!(
            "Unlocking with a security key needs Windows 11 version 22H2 or later (this PC's WebAuthn API is version {}; Keylo needs {MIN_API}).",
            api.version
        );
    }
    Ok(())
}

/// Windows' WebAuthn API, with its dialogs over `owner`.
pub(crate) struct WebAuthn {
    api: &'static Api,
    owner: isize,
}

impl WebAuthn {
    pub(crate) fn new(owner: isize) -> Result<Self> {
        check()?;
        Ok(WebAuthn { api: api()?, owner })
    }

    fn hwnd(&self) -> HWND {
        if self.owner != 0 {
            HWND(self.owner as *mut c_void)
        } else {
            // SAFETY: no arguments; returns the foreground window (or null, which the API accepts).
            unsafe { GetForegroundWindow() }
        }
    }

    /// A readable error for an HRESULT from the API.
    fn error(&self, hr: HRESULT, what: &str) -> Error {
        match hr.0 {
            // Windows reports a timeout, a "this key isn't registered" and Cancel all the same way.
            NTE_USER_CANCELLED => Error::msg(format!("The security key wasn't used ({what} was cancelled, timed out, or the key isn't one set up for this vault).")),
            NTE_EXISTS => Error::msg("That security key is already set up for this vault."),
            NTE_NOT_FOUND => Error::msg("That security key isn't set up for this vault."),
            NTE_INVALID_PARAMETER => Error::msg(format!("Windows refused the security key request ({what}).")),
            _ => {
                // SAFETY: returns a static string owned by webauthn.dll.
                let name = unsafe { (self.api.error_name)(hr).to_string() }.unwrap_or_default();
                Error::msg(format!("The security key didn't work ({what}: {name} {:#010x}).", hr.0 as u32))
            }
        }
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

/// Client data for the request. Nobody verifies it (Keylo uses only the hmac-secret output), but the
/// API hashes it into the request as a browser's would be.
fn client_data(kind: &str) -> Vec<u8> {
    use base64::Engine;
    let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(super::random::<32>());
    serde_json::json!({ "type": kind, "challenge": challenge, "origin": super::RP_ID, "crossOrigin": false }).to_string().into_bytes()
}

impl Authenticator for WebAuthn {
    fn make_credential(&self, rp_id: &str, user_id: &[u8], exclude: &[Vec<u8>], _pin: Option<&str>) -> Result<Vec<u8>> {
        // Windows asks for the PIN itself (and offers to set one on a key without).
        let rp_id = wide(rp_id);
        let rp_name = wide("Keylo");
        let rp = WEBAUTHN_RP_ENTITY_INFORMATION {
            dwVersion: WEBAUTHN_RP_ENTITY_INFORMATION_CURRENT_VERSION,
            pwszId: PCWSTR(rp_id.as_ptr()),
            pwszName: PCWSTR(rp_name.as_ptr()),
            pwszIcon: PCWSTR::null(),
        };
        let mut user_id = user_id.to_vec();
        let user_name = wide("Keylo vault");
        let display = wide("Unlock your Keylo vault");
        let user = WEBAUTHN_USER_ENTITY_INFORMATION {
            dwVersion: WEBAUTHN_USER_ENTITY_INFORMATION_CURRENT_VERSION,
            cbId: user_id.len() as u32,
            pbId: user_id.as_mut_ptr(),
            pwszName: PCWSTR(user_name.as_ptr()),
            pwszIcon: PCWSTR::null(),
            pwszDisplayName: PCWSTR(display.as_ptr()),
        };
        let mut algorithms = [WEBAUTHN_COSE_CREDENTIAL_PARAMETER {
            dwVersion: WEBAUTHN_COSE_CREDENTIAL_PARAMETER_CURRENT_VERSION,
            pwszCredentialType: WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY,
            lAlg: WEBAUTHN_COSE_ALGORITHM_ECDSA_P256_WITH_SHA256,
        }];
        let params = WEBAUTHN_COSE_CREDENTIAL_PARAMETERS { cCredentialParameters: 1, pCredentialParameters: algorithms.as_mut_ptr() };
        let mut json = client_data("webauthn.create");
        let client = WEBAUTHN_CLIENT_DATA {
            dwVersion: WEBAUTHN_CLIENT_DATA_CURRENT_VERSION,
            cbClientDataJSON: json.len() as u32,
            pbClientDataJSON: json.as_mut_ptr(),
            pwszHashAlgId: WEBAUTHN_HASH_ALGORITHM_SHA_256,
        };
        // hmac-secret on: the input is a BOOL.
        let mut hmac_secret = BOOL(1);
        let mut extensions = [WEBAUTHN_EXTENSION {
            pwszExtensionIdentifier: WEBAUTHN_EXTENSIONS_IDENTIFIER_HMAC_SECRET,
            cbExtension: std::mem::size_of::<BOOL>() as u32,
            pvExtension: (&mut hmac_secret as *mut BOOL).cast(),
        }];
        // The keys already set up, so the same key isn't added twice.
        let mut ids: Vec<Vec<u8>> = exclude.to_vec();
        let mut excluded: Vec<WEBAUTHN_CREDENTIAL_EX> = ids
            .iter_mut()
            .map(|id| WEBAUTHN_CREDENTIAL_EX {
                dwVersion: WEBAUTHN_CREDENTIAL_EX_CURRENT_VERSION,
                cbId: id.len() as u32,
                pbId: id.as_mut_ptr(),
                pwszCredentialType: WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY,
                dwTransports: 0,
            })
            .collect();
        let mut excluded_ptrs: Vec<*mut WEBAUTHN_CREDENTIAL_EX> = excluded.iter_mut().map(|c| c as *mut _).collect();
        let mut exclude_list = WEBAUTHN_CREDENTIAL_LIST { cCredentials: excluded_ptrs.len() as u32, ppCredentials: excluded_ptrs.as_mut_ptr() };
        let options = WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS {
            // Version 4: everything below is in it, and every API version Keylo uses (4+) takes it.
            dwVersion: WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS_VERSION_4,
            dwTimeoutMilliseconds: TIMEOUT_MS,
            Extensions: WEBAUTHN_EXTENSIONS { cExtensions: 1, pExtensions: extensions.as_mut_ptr() },
            // A security key, not Windows Hello on this PC.
            dwAuthenticatorAttachment: WEBAUTHN_AUTHENTICATOR_ATTACHMENT_CROSS_PLATFORM,
            bRequireResidentKey: BOOL(0),
            dwUserVerificationRequirement: WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED,
            dwAttestationConveyancePreference: WEBAUTHN_ATTESTATION_CONVEYANCE_PREFERENCE_NONE,
            pExcludeCredentialList: if exclude.is_empty() { null_mut() } else { &mut exclude_list },
            ..Default::default()
        };

        let mut attestation: *mut WEBAUTHN_CREDENTIAL_ATTESTATION = null_mut();
        // SAFETY: every pointer refers to a local that outlives the call; the result is freed below.
        let hr = unsafe { (self.api.make_credential)(self.hwnd(), &rp, &user, &params, &client, &options, &mut attestation) };
        if hr.is_err() || attestation.is_null() {
            return Err(self.error(hr, "adding the key"));
        }
        // SAFETY: a valid attestation from the API, read before it's freed.
        let result = unsafe {
            let a = &*attestation;
            let id = std::slice::from_raw_parts(a.pbCredentialId, a.cbCredentialId as usize).to_vec();
            let hmac_on = extension_bool(&a.Extensions, "hmac-secret");
            (self.api.free_attestation)(attestation);
            (id, hmac_on)
        };
        match result {
            (id, Some(true)) if !id.is_empty() => Ok(id),
            (_, _) => bail!("This security key can't unlock Keylo: it doesn't support the hmac-secret extension (FIDO2). Most YubiKeys from series 5 on, and other FIDO2 keys, do."),
        }
    }

    fn prf(&self, rp_id: &str, allow: &[(Vec<u8>, [u8; 32])], _pin: Option<&str>) -> Result<(Vec<u8>, Zeroizing<[u8; 32]>)> {
        let rp_id = wide(rp_id);
        let mut ids: Vec<Vec<u8>> = allow.iter().map(|(id, _)| id.clone()).collect();
        let mut inputs: Vec<[u8; 32]> = allow.iter().map(|(_, input)| *input).collect();
        let mut credentials: Vec<WEBAUTHN_CREDENTIAL> = ids
            .iter_mut()
            .map(|id| WEBAUTHN_CREDENTIAL {
                dwVersion: WEBAUTHN_CREDENTIAL_CURRENT_VERSION,
                cbId: id.len() as u32,
                pbId: id.as_mut_ptr(),
                pwszCredentialType: WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY,
            })
            .collect();
        let mut salts: Vec<WEBAUTHN_HMAC_SECRET_SALT> =
            inputs.iter_mut().map(|i| WEBAUTHN_HMAC_SECRET_SALT { cbFirst: 32, pbFirst: i.as_mut_ptr(), cbSecond: 0, pbSecond: null_mut() }).collect();
        let mut per_credential: Vec<WEBAUTHN_CRED_WITH_HMAC_SECRET_SALT> = ids
            .iter_mut()
            .zip(salts.iter_mut())
            .map(|(id, salt)| WEBAUTHN_CRED_WITH_HMAC_SECRET_SALT { cbCredID: id.len() as u32, pbCredID: id.as_mut_ptr(), pHmacSecretSalt: salt })
            .collect();
        let mut salt_values = WEBAUTHN_HMAC_SECRET_SALT_VALUES {
            pGlobalHmacSalt: null_mut(),
            cCredWithHmacSecretSaltList: per_credential.len() as u32,
            pCredWithHmacSecretSaltList: per_credential.as_mut_ptr(),
        };
        let mut json = client_data("webauthn.get");
        let client = WEBAUTHN_CLIENT_DATA {
            dwVersion: WEBAUTHN_CLIENT_DATA_CURRENT_VERSION,
            cbClientDataJSON: json.len() as u32,
            pbClientDataJSON: json.as_mut_ptr(),
            pwszHashAlgId: WEBAUTHN_HASH_ALGORITHM_SHA_256,
        };
        let options = WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS {
            // Version 6 adds pHmacSecretSaltValues (API version 4).
            dwVersion: WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS_VERSION_6,
            dwTimeoutMilliseconds: TIMEOUT_MS,
            CredentialList: WEBAUTHN_CREDENTIALS { cCredentials: credentials.len() as u32, pCredentials: credentials.as_mut_ptr() },
            dwAuthenticatorAttachment: WEBAUTHN_AUTHENTICATOR_ATTACHMENT_CROSS_PLATFORM,
            dwUserVerificationRequirement: WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED,
            // No WEBAUTHN_AUTHENTICATOR_HMAC_SECRET_VALUES_FLAG: the salts are PRF inputs.
            dwFlags: 0,
            pHmacSecretSaltValues: &mut salt_values,
            ..Default::default()
        };

        let mut assertion: *mut WEBAUTHN_ASSERTION = null_mut();
        // SAFETY: every pointer refers to a local that outlives the call; the result is freed below.
        let hr = unsafe { (self.api.get_assertion)(self.hwnd(), PCWSTR(rp_id.as_ptr()), &client, &options, &mut assertion) };
        if hr.is_err() || assertion.is_null() {
            return Err(self.error(hr, "unlocking"));
        }
        // SAFETY: a valid assertion from the API, read before it's freed. pHmacSecret exists from
        // WEBAUTHN_ASSERTION_VERSION_3 on.
        let result = unsafe {
            let a = &*assertion;
            let id = std::slice::from_raw_parts(a.Credential.pbId, a.Credential.cbId as usize).to_vec();
            let mut output = Zeroizing::new([0u8; 32]);
            let got = a.dwVersion >= WEBAUTHN_ASSERTION_VERSION_3 && !a.pHmacSecret.is_null() && {
                let s = &*a.pHmacSecret;
                s.cbFirst == 32 && !s.pbFirst.is_null() && {
                    output.copy_from_slice(std::slice::from_raw_parts(s.pbFirst, 32));
                    true
                }
            };
            (self.api.free_assertion)(assertion);
            (id, got, output)
        };
        match result {
            (id, true, output) => Ok((id, output)),
            _ => bail!("The security key didn't return its unlock secret (hmac-secret). Use your master passphrase."),
        }
    }
}

/// A BOOL extension output named `name`, if the result has one.
///
/// # Safety
/// `ext` must come from a result the API returned and that hasn't been freed.
unsafe fn extension_bool(ext: &WEBAUTHN_EXTENSIONS, name: &str) -> Option<bool> {
    if ext.pExtensions.is_null() {
        return None;
    }
    let all = std::slice::from_raw_parts(ext.pExtensions, ext.cExtensions as usize);
    all.iter().find_map(|e| {
        let id = e.pwszExtensionIdentifier.to_string().ok()?;
        (id == name && !e.pvExtension.is_null() && e.cbExtension as usize >= std::mem::size_of::<BOOL>())
            .then(|| (*(e.pvExtension as *const BOOL)).as_bool())
    })
}

// The API's constants keep their meaning between Windows releases; these document what Keylo relies on.
const _: () = assert!(WEBAUTHN_CTAP_ONE_HMAC_SECRET_LENGTH == 32);
const _: () = assert!(WEBAUTHN_API_VERSION_4 == 4);
