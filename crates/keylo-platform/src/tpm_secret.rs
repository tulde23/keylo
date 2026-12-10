//! A secret only this PC's TPM can read, mixed into the Windows Hello unlock key.
//!
//! The Hello key (hello_key.rs) signs a fixed challenge, and that signature wraps the vault key under
//! DPAPI. Someone with a copy of the disk and the user's DPAPI keys still can't get the signature
//! without the Hello gesture, but the signature is all that stands there. This adds a second
//! ingredient that can't leave the machine: a random 32-byte value encrypted to an RSA key held by
//! the TPM (the Microsoft Platform Crypto Provider). The encrypted value is stored in the vault; only
//! this TPM can decrypt it, so a disk image is useless without the physical chip.
//!
//! The RSA key is one per Windows user ([`KEY_NAME`]), created the first time and never deleted:
//! throwaway vaults (KEYLO_HOME) each encrypt their own value to it. Losing it (a cleared TPM, an
//! fTPM reset by a firmware update, a new motherboard) makes Hello unlock fail, and the master
//! passphrase opens the vault, as it does when the Hello key itself is lost.
//!
//! Decrypting needs no gesture and shows no UI. It adds protection against an offline copy, not
//! against code already running as the user (that code could ask the TPM too, as it could ask for
//! the Hello gesture).

use keylo_core::{bail, Error, Result};
use windows::core::{w, PCWSTR};
use windows::Win32::Security::Cryptography::{
    NCryptCreatePersistedKey, NCryptDecrypt, NCryptEncrypt, NCryptFinalizeKey, NCryptFreeObject, NCryptOpenKey,
    NCryptOpenStorageProvider, NCryptSetProperty, BCRYPT_OAEP_PADDING_INFO, BCRYPT_RSA_ALGORITHM, BCRYPT_SHA256_ALGORITHM,
    CERT_KEY_SPEC, MS_PLATFORM_CRYPTO_PROVIDER, NCRYPT_FLAGS, NCRYPT_HANDLE, NCRYPT_KEY_HANDLE, NCRYPT_LENGTH_PROPERTY,
    NCRYPT_PAD_OAEP_FLAG, NCRYPT_PROV_HANDLE, NCRYPT_SILENT_FLAG,
};
use windows::Win32::Foundation::NTE_BAD_KEYSET;

/// The TPM-held key's name in the user's Platform Crypto Provider store. Stable forever.
const KEY_NAME: PCWSTR = w!("keylo-vault-tpm-secret");
/// Binds the encrypted value to this use. TPM 2.0 treats an OAEP label as a C string and refuses one
/// without its closing zero byte ("value is out of range"), so it's included.
const LABEL: &[u8] = b"keylo:hello:tpm-secret:v1\0";

struct Handle(NCRYPT_HANDLE);
impl Drop for Handle {
    fn drop(&mut self) {
        if self.0 .0 != 0 {
            let _ = unsafe { NCryptFreeObject(self.0) };
        }
    }
}

fn provider() -> Result<(Handle, NCRYPT_PROV_HANDLE)> {
    let mut prov = NCRYPT_PROV_HANDLE::default();
    unsafe { NCryptOpenStorageProvider(&mut prov, MS_PLATFORM_CRYPTO_PROVIDER, 0) }
        .map_err(|e| Error::msg(format!("This PC's TPM isn't available: {}", e.message())))?;
    Ok((Handle(NCRYPT_HANDLE(prov.0)), prov))
}

/// Opens the TPM key, creating it (RSA 2048, no gesture, no UI) the first time.
fn key(create: bool) -> Result<(Handle, Handle, NCRYPT_KEY_HANDLE)> {
    let (prov_guard, prov) = provider()?;
    let mut k = NCRYPT_KEY_HANDLE::default();
    match unsafe { NCryptOpenKey(prov, &mut k, KEY_NAME, CERT_KEY_SPEC(0), NCRYPT_SILENT_FLAG) } {
        Ok(()) => return Ok((prov_guard, Handle(NCRYPT_HANDLE(k.0)), k)),
        Err(e) if e.code() == NTE_BAD_KEYSET && create => {}
        Err(e) => bail!("Couldn't open Keylo's TPM key: {}", e.message()),
    }
    unsafe { NCryptCreatePersistedKey(prov, &mut k, BCRYPT_RSA_ALGORITHM, KEY_NAME, CERT_KEY_SPEC(0), NCRYPT_FLAGS(0)) }
        .map_err(|e| Error::msg(format!("Couldn't create Keylo's TPM key: {}", e.message())))?;
    let guard = Handle(NCRYPT_HANDLE(k.0));
    let bits = 2048u32.to_le_bytes();
    unsafe { NCryptSetProperty(NCRYPT_HANDLE(k.0), NCRYPT_LENGTH_PROPERTY, &bits, NCRYPT_FLAGS(0)) }
        .map_err(|e| Error::msg(format!("Couldn't create Keylo's TPM key: {}", e.message())))?;
    unsafe { NCryptFinalizeKey(k, NCRYPT_SILENT_FLAG) }
        .map_err(|e| Error::msg(format!("Couldn't create Keylo's TPM key: {}", e.message())))?;
    Ok((prov_guard, guard, k))
}

fn padding() -> BCRYPT_OAEP_PADDING_INFO {
    BCRYPT_OAEP_PADDING_INFO { pszAlgId: BCRYPT_SHA256_ALGORITHM, pbLabel: LABEL.as_ptr() as *mut u8, cbLabel: LABEL.len() as u32 }
}

/// Encrypts `secret` to the TPM key (creating the key the first time). Fails when this PC has no
/// usable TPM; the caller then keeps the Hello unlock without it.
pub fn seal(secret: &[u8]) -> Result<Vec<u8>> {
    let (_p, _k, k) = key(true)?;
    let pad = padding();
    let pad_ptr = Some(&pad as *const _ as *const core::ffi::c_void);
    let mut len = 0u32;
    unsafe { NCryptEncrypt(k, Some(secret), pad_ptr, None, &mut len, NCRYPT_PAD_OAEP_FLAG | NCRYPT_SILENT_FLAG) }
        .map_err(|e| Error::msg(format!("The TPM couldn't protect Keylo's secret: {}", e.message())))?;
    let mut out = vec![0u8; len as usize];
    unsafe { NCryptEncrypt(k, Some(secret), pad_ptr, Some(&mut out), &mut len, NCRYPT_PAD_OAEP_FLAG | NCRYPT_SILENT_FLAG) }
        .map_err(|e| Error::msg(format!("The TPM couldn't protect Keylo's secret: {}", e.message())))?;
    out.truncate(len as usize);
    Ok(out)
}

/// Decrypts a value [`seal`] made. Only this PC's TPM can.
pub fn unseal(sealed: &[u8]) -> Result<zeroize::Zeroizing<Vec<u8>>> {
    let (_p, _k, k) = key(false).map_err(|_| {
        Error::msg("This PC's TPM no longer has Keylo's key (it was cleared or replaced), so Windows Hello can't unlock the vault. Use your master passphrase.")
    })?;
    let pad = padding();
    let pad_ptr = Some(&pad as *const _ as *const core::ffi::c_void);
    let mut len = 0u32;
    let fail = |e: windows::core::Error| Error::msg(format!("The TPM couldn't read Keylo's secret ({}). Use your master passphrase.", e.message()));
    unsafe { NCryptDecrypt(k, Some(sealed), pad_ptr, None, &mut len, NCRYPT_PAD_OAEP_FLAG | NCRYPT_SILENT_FLAG) }.map_err(fail)?;
    let mut out = zeroize::Zeroizing::new(vec![0u8; len as usize]);
    unsafe { NCryptDecrypt(k, Some(sealed), pad_ptr, Some(&mut out), &mut len, NCRYPT_PAD_OAEP_FLAG | NCRYPT_SILENT_FLAG) }.map_err(fail)?;
    out.truncate(len as usize);
    Ok(out)
}

#[cfg(test)]
mod tests {
    /// Needs a real TPM: `cargo test -p keylo-platform tpm -- --ignored`. Leaves Keylo's TPM key in
    /// place (it's shared and never deleted), adds nothing else.
    #[test]
    #[ignore]
    fn a_sealed_secret_round_trips_and_a_changed_one_fails() {
        let sealed = super::seal(b"0123456789abcdef0123456789abcdef").unwrap();
        assert_eq!(&super::unseal(&sealed).unwrap()[..], b"0123456789abcdef0123456789abcdef");
        let mut bad = sealed.clone();
        bad[10] ^= 1;
        assert!(super::unseal(&bad).is_err());
    }
}
