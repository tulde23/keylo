//! A 32-byte secret only this PC's TPM can read back, mixed into the Windows Hello unlock key
//! (hello_key.rs, version 2).
//!
//! The secret is a TPM 2.0 sealed data object (a keyed-hash object holding the bytes) created under
//! the storage root key Windows keeps at persistent handle 0x81000001. The TPM encrypts it with a
//! symmetric key (AES-128-CFB in the standard SRK template) and protects it with an HMAC, both derived
//! from the SRK's seed, which never leaves the chip. So the blob on disk is useless without this
//! physical TPM, and no public-key step is involved: a quantum computer gets nothing from it that a
//! classical one doesn't (Grover leaves AES-128 about 64-bit strong).
//!
//! The object has an empty password and `noDA`, so reading it back needs no prompt and can't trip the
//! TPM's dictionary-attack lockout; the Hello gesture is what gates the unlock. Commands go to the TPM
//! as raw TPM 2.0 bytes through TBS (TPM Base Services), whose handles are per context and flushed
//! when it closes.
//!
//! When the TPM is cleared or replaced (a new motherboard, an fTPM reset by a firmware update), the
//! blob no longer loads: unlock with the master passphrase and turn Hello unlock on again.

use keylo_core::{bail, Error, Result};
use windows::Win32::System::TpmBaseServices::{
    Tbsi_Context_Create, Tbsip_Context_Close, Tbsip_Submit_Command, TBS_COMMAND_LOCALITY_ZERO, TBS_COMMAND_PRIORITY_NORMAL,
    TBS_CONTEXT_PARAMS, TBS_CONTEXT_PARAMS2, TBS_CONTEXT_VERSION_TWO,
};
use zeroize::Zeroizing;

/// Windows' storage root key.
const SRK: u32 = 0x8100_0001;
/// The blob's format: "KTS1", then TPM2B_PRIVATE and TPM2B_PUBLIC as the TPM returned them.
const MAGIC: &[u8; 4] = b"KTS1";

const ST_NO_SESSIONS: u16 = 0x8001;
const ST_SESSIONS: u16 = 0x8002;
const CC_CREATE: u32 = 0x153;
const CC_LOAD: u32 = 0x157;
const CC_UNSEAL: u32 = 0x15E;
const CC_FLUSH_CONTEXT: u32 = 0x165;
const RS_PW: u32 = 0x4000_0009;
const ALG_KEYEDHASH: u16 = 0x0008;
const ALG_SHA256: u16 = 0x000B;
const ALG_NULL: u16 = 0x0010;
/// fixedTPM | fixedParent | userWithAuth | noDA. Not sensitiveDataOrigin: Keylo supplies the bytes.
const SEALED_ATTRIBUTES: u32 = 0x0000_0002 | 0x0000_0010 | 0x0000_0040 | 0x0000_0400;

/// An open TBS context, closed on drop (which also flushes any handle it loaded).
struct Tbs(*mut core::ffi::c_void);

impl Drop for Tbs {
    fn drop(&mut self) {
        unsafe {
            Tbsip_Context_Close(self.0);
        }
    }
}

impl Tbs {
    fn open() -> Result<Tbs> {
        let mut params = TBS_CONTEXT_PARAMS2 { version: TBS_CONTEXT_VERSION_TWO, ..Default::default() };
        params.Anonymous.Anonymous._bitfield = 0x4; // includeTpm20
        let mut ctx = std::ptr::null_mut();
        let rc = unsafe { Tbsi_Context_Create(&params as *const TBS_CONTEXT_PARAMS2 as *const TBS_CONTEXT_PARAMS, &mut ctx) };
        if rc != 0 {
            bail!("This PC has no TPM 2.0 Keylo can use (TBS 0x{rc:08X}).");
        }
        Ok(Tbs(ctx))
    }

    /// Sends one command; returns the response after its header, or the TPM's error.
    fn submit(&self, command: &[u8]) -> Result<Vec<u8>> {
        let mut out = vec![0u8; 4096];
        let mut len = out.len() as u32;
        let rc = unsafe { Tbsip_Submit_Command(self.0, TBS_COMMAND_LOCALITY_ZERO, TBS_COMMAND_PRIORITY_NORMAL, command, out.as_mut_ptr(), &mut len) };
        if rc != 0 {
            bail!("The TPM didn't answer (TBS 0x{rc:08X}).");
        }
        out.truncate(len as usize);
        if out.len() < 10 {
            bail!("The TPM's answer was too short.");
        }
        let code = u32::from_be_bytes(out[6..10].try_into().unwrap());
        if code != 0 {
            bail!("The TPM refused (0x{code:03X}).");
        }
        Ok(out.split_off(10))
    }
}

/// A command: header, handles, then (with sessions) an empty-password session, then parameters.
fn command(code: u32, handles: &[u32], password_session: bool, params: &[u8]) -> Vec<u8> {
    let mut c = Vec::with_capacity(64 + params.len());
    c.extend_from_slice(&(if password_session { ST_SESSIONS } else { ST_NO_SESSIONS }).to_be_bytes());
    c.extend_from_slice(&[0; 4]); // size, filled in below
    c.extend_from_slice(&code.to_be_bytes());
    for h in handles {
        c.extend_from_slice(&h.to_be_bytes());
    }
    if password_session {
        // TPMS_AUTH_COMMAND: TPM_RS_PW, empty nonce, no attributes, empty password.
        c.extend_from_slice(&9u32.to_be_bytes());
        c.extend_from_slice(&RS_PW.to_be_bytes());
        c.extend_from_slice(&[0, 0, 0, 0, 0]);
    }
    c.extend_from_slice(params);
    let size = c.len() as u32;
    c[2..6].copy_from_slice(&size.to_be_bytes());
    c
}

fn tpm2b(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
    out.extend_from_slice(bytes);
}

/// Reads a TPM2B (u16 length, then bytes) at `at`; returns it with its length prefix, and the next offset.
fn read_tpm2b(buf: &[u8], at: usize) -> Result<(&[u8], usize)> {
    let len = buf.get(at..at + 2).map(|b| u16::from_be_bytes([b[0], b[1]]) as usize).ok_or_else(|| Error::msg("The TPM's answer was cut short."))?;
    let end = at + 2 + len;
    let whole = buf.get(at..end).ok_or_else(|| Error::msg("The TPM's answer was cut short."))?;
    Ok((whole, end))
}

/// Seals `secret` (at most 128 bytes) to this PC's TPM. The result is safe to store anywhere.
pub fn seal(secret: &[u8]) -> Result<Vec<u8>> {
    let tbs = Tbs::open()?;
    // TPM2B_SENSITIVE_CREATE { userAuth: empty, data: secret }
    let mut sensitive = Zeroizing::new(Vec::new());
    sensitive.extend_from_slice(&[0, 0]);
    tpm2b(&mut sensitive, secret);
    // TPMT_PUBLIC for a sealed data object: keyed-hash, SHA-256 name, no policy, null scheme.
    let mut public = Vec::new();
    public.extend_from_slice(&ALG_KEYEDHASH.to_be_bytes());
    public.extend_from_slice(&ALG_SHA256.to_be_bytes());
    public.extend_from_slice(&SEALED_ATTRIBUTES.to_be_bytes());
    public.extend_from_slice(&[0, 0]); // authPolicy
    public.extend_from_slice(&ALG_NULL.to_be_bytes()); // TPMS_KEYEDHASH_PARMS.scheme
    public.extend_from_slice(&[0, 0]); // unique
    let mut params = Zeroizing::new(Vec::new());
    tpm2b(&mut params, &sensitive);
    tpm2b(&mut params, &public);
    params.extend_from_slice(&[0, 0]); // outsideInfo
    params.extend_from_slice(&[0, 0, 0, 0]); // creationPCR: none
    let reply = tbs.submit(&command(CC_CREATE, &[SRK], true, &params)).map_err(|e| Error::msg(format!("Couldn't seal Keylo's secret to the TPM: {e}")))?;
    // parameterSize, then outPrivate and outPublic.
    let (private, next) = read_tpm2b(&reply, 4)?;
    let (public, _) = read_tpm2b(&reply, next)?;
    let mut blob = MAGIC.to_vec();
    blob.extend_from_slice(private);
    blob.extend_from_slice(public);
    Ok(blob)
}

/// Reads back a secret [`seal`] made, on the same TPM.
pub fn unseal(sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let unreadable = || Error::msg("Keylo's TPM secret is damaged. Use your master passphrase, then turn Windows Hello unlock off and on again.");
    let body = sealed.strip_prefix(MAGIC.as_slice()).ok_or_else(unreadable)?;
    let (private, next) = read_tpm2b(body, 0).map_err(|_| unreadable())?;
    let (public, end) = read_tpm2b(body, next).map_err(|_| unreadable())?;
    if end != body.len() {
        return Err(unreadable());
    }
    let tbs = Tbs::open().map_err(|e| Error::msg(format!("{e} Use your master passphrase.")))?;
    let mut params = private.to_vec();
    params.extend_from_slice(public);
    let reply = tbs.submit(&command(CC_LOAD, &[SRK], true, &params)).map_err(|e| {
        Error::msg(format!("This PC's TPM can't read Keylo's secret ({e}); it may have been cleared or replaced. Use your master passphrase, then turn Windows Hello unlock on again."))
    })?;
    let handle = u32::from_be_bytes(reply.get(..4).ok_or_else(unreadable)?.try_into().unwrap());
    let result = tbs.submit(&command(CC_UNSEAL, &[handle], true, &[]));
    let _ = tbs.submit(&command(CC_FLUSH_CONTEXT, &[], false, &handle.to_be_bytes()));
    let reply = Zeroizing::new(result.map_err(|e| Error::msg(format!("The TPM couldn't read Keylo's secret ({e}). Use your master passphrase.")))?);
    let (data, _) = read_tpm2b(&reply, 4).map_err(|_| unreadable())?;
    Ok(Zeroizing::new(data[2..].to_vec()))
}

#[cfg(test)]
mod tests {
    /// Needs a TPM 2.0 (most Windows 11 PCs). Creates nothing persistent: the sealed object lives
    /// only in the returned bytes.
    #[test]
    #[ignore]
    fn a_sealed_secret_round_trips_and_a_changed_one_fails() {
        let sealed = super::seal(b"0123456789abcdef0123456789abcdef").unwrap();
        assert_eq!(&super::unseal(&sealed).unwrap()[..], b"0123456789abcdef0123456789abcdef");
        let mut bad = sealed.clone();
        bad[20] ^= 1; // inside the encrypted private part: the TPM's integrity check refuses it
        assert!(super::unseal(&bad).is_err());
        assert!(super::unseal(b"nope").is_err());
    }
}
