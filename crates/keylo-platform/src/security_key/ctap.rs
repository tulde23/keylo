//! Security keys over USB (CTAP2 HID), with the `ctap-hid-fido2` crate: macOS, where any app may
//! talk to a FIDO key directly. Keylo asks for the key's PIN itself and passes it here; the key's
//! own PIN protocol (ECDH with the key) carries it, and the hmac-secret salt and output, encrypted.
//!
//! Built with the `ctap` feature (the desktop app turns it on for macOS). It compiles on every
//! desktop OS so it can be checked anywhere; only macOS uses it (Windows goes through
//! [`super::webauthn`]).

// Windows checks this code (the feature compiles anywhere) but unlocks through WebAuthn.
#![cfg_attr(windows, allow(dead_code))]

use ctap_hid_fido2::fidokey::{AssertionExtension, CredentialExtension, GetAssertionArgsBuilder, MakeCredentialArgsBuilder};
use ctap_hid_fido2::public_key_credential_user_entity::PublicKeyCredentialUserEntity;
use ctap_hid_fido2::{Cfg, FidoKeyHid, FidoKeyHidFactory};
use keylo_core::{bail, Error, Result};
use zeroize::Zeroizing;

use super::{prf_salt, random, Authenticator};

/// A FIDO2 key on USB.
pub(crate) struct Ctap;

/// The one key plugged in.
fn device() -> Result<FidoKeyHid> {
    let mut cfg = Cfg::init();
    // The crate would print "touch the sensor" to stdout; the app says it on screen instead.
    cfg.enable_keep_alive_msg = false;
    FidoKeyHidFactory::create(&cfg).map_err(|e| {
        let m = e.to_string();
        if m.contains("not found") {
            Error::msg("No security key found. Plug it in and try again.")
        } else if m.contains("Multiple") {
            Error::msg("More than one security key is plugged in. Leave just the one you want to use.")
        } else {
            Error::msg(format!("Couldn't reach the security key: {m}"))
        }
    })
}

/// Keylo needs the key's PIN (user verification) and its hmac-secret extension: checks both first,
/// so the error is clear rather than a CTAP status.
fn check(key: &FidoKeyHid, pin: Option<&str>) -> Result<String> {
    let info = key.get_info().map_err(|e| Error::msg(format!("Couldn't read the security key: {e}")))?;
    if !info.extensions.iter().any(|e| e == "hmac-secret") {
        bail!("This security key can't unlock Keylo: it doesn't support the hmac-secret extension (FIDO2). Most YubiKeys from series 5 on, and other FIDO2 keys, do.");
    }
    if !info.options.iter().any(|(name, on)| name == "clientPin" && *on) {
        bail!("Set a PIN on this security key first (with its maker's app, such as Yubico Authenticator). Keylo needs the PIN so the key alone can't open your vault.");
    }
    match pin {
        Some(p) if !p.is_empty() => Ok(p.to_string()),
        _ => bail!("Enter the security key's PIN."),
    }
}

/// A CTAP error, in words.
fn ctap_error(e: impl std::fmt::Display, what: &str) -> Error {
    let m = e.to_string();
    let lower = m.to_lowercase();
    if lower.contains("pin_invalid") || lower.contains("pin invalid") {
        Error::msg("That PIN isn't right. Check it and try again (the key locks after several wrong tries).")
    } else if lower.contains("pin_blocked") || lower.contains("pin_auth_blocked") {
        Error::msg("The security key's PIN is blocked. Unplug the key, plug it in again, and use your master passphrase for now.")
    } else if lower.contains("no_credentials") {
        Error::msg("That security key isn't set up for this vault.")
    } else if lower.contains("credential_excluded") {
        Error::msg("That security key is already set up for this vault.")
    } else if lower.contains("timeout") || lower.contains("action_timeout") {
        Error::msg("The security key wasn't touched in time. Try again.")
    } else {
        Error::msg(format!("The security key didn't work ({what}): {m}"))
    }
}

impl Authenticator for Ctap {
    fn make_credential(&self, rp_id: &str, user_id: &[u8], exclude: &[Vec<u8>], pin: Option<&str>) -> Result<Vec<u8>> {
        let key = device()?;
        let pin = Zeroizing::new(check(&key, pin)?);
        let user = PublicKeyCredentialUserEntity::new(Some(user_id), Some("Keylo vault"), Some("Unlock your Keylo vault"));
        let mut args = MakeCredentialArgsBuilder::new(rp_id, &random::<32>())
            .pin(&pin)
            .user_entity(&user)
            .extensions(&[CredentialExtension::HmacSecret(Some(true))]);
        for id in exclude {
            args = args.exclude_authenticator(id);
        }
        let attestation = key.make_credential_with_args(&args.build()).map_err(|e| ctap_error(e, "adding the key"))?;
        let hmac_on = attestation.extensions.iter().any(|e| matches!(e, CredentialExtension::HmacSecret(Some(true))));
        if !hmac_on {
            bail!("This security key can't unlock Keylo: it didn't turn on the hmac-secret extension.");
        }
        let id = attestation.credential_descriptor.id;
        if id.is_empty() {
            bail!("The security key returned no credential.");
        }
        Ok(id)
    }

    fn prf(&self, rp_id: &str, allow: &[(Vec<u8>, [u8; 32])], pin: Option<&str>) -> Result<(Vec<u8>, Zeroizing<[u8; 32]>)> {
        let key = device()?;
        let pin = Zeroizing::new(check(&key, pin)?);
        // CTAP takes one salt per request, and each slot has its own: first find which of the vault's
        // credentials this key holds, silently (no touch, no PIN), then ask for that one's output.
        let (id, input) = allow
            .iter()
            .find(|(id, _)| {
                let probe = GetAssertionArgsBuilder::new(rp_id, &random::<32>()).without_pin_and_uv().without_up().credential_id(id).build();
                key.get_assertion_with_args(&probe).is_ok()
            })
            .ok_or_else(|| Error::msg("That security key isn't set up for this vault."))?;
        let salt = prf_salt(input);
        let args = GetAssertionArgsBuilder::new(rp_id, &random::<32>())
            .pin(&pin)
            .credential_id(id)
            .extensions(&[AssertionExtension::HmacSecret(Some(salt))])
            .build();
        let mut assertions = key.get_assertion_with_args(&args).map_err(|e| ctap_error(e, "unlocking"))?;
        let found = assertions.iter().find_map(|a| {
            a.extensions.iter().find_map(|e| match e {
                AssertionExtension::HmacSecret(Some(out)) => Some((a.credential_id.clone(), Zeroizing::new(*out))),
                _ => None,
            })
        });
        for a in assertions.iter_mut() {
            zeroize::Zeroize::zeroize(a);
        }
        let (used, output) = found.ok_or_else(|| Error::msg("The security key didn't return its unlock secret (hmac-secret). Use your master passphrase."))?;
        // A key may leave the credential id out when only one was allowed.
        Ok((if used.is_empty() { id.clone() } else { used }, output))
    }
}
