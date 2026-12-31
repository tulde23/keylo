---
title: Unlock with a security key
description: Open your vault with a YubiKey or another FIDO2 security key instead of typing your master passphrase. Add a spare, remove a lost one, and keep the passphrase as your way back in.
---

With a [master passphrase](/docs/reference/configuration/#master-passphrase) set, you can open the
vault with a hardware security key instead of typing the passphrase: plug in the key, enter its PIN,
and touch it. It works like unlocking with Windows Hello or Touch ID. Your passphrase keeps working,
and it stays your way back in if a key is lost.

## What you need

- **Windows 11 version 22H2 or later**, or **macOS**. On an older Windows, Settings says so and
  doesn't offer it. Linux doesn't need it: there, the vault opens with your desktop keyring, and
  there's no master passphrase to replace. Phones aren't supported.
- **A FIDO2 security key** with the `hmac-secret` extension. Most current keys have it, such as the
  YubiKey 5 series and Yubico's Security Key series. An older key that only does U2F (FIDO1) won't
  work.
- **A PIN on the key.** Keylo asks for it so that the key alone can't open your vault. On Windows,
  Windows offers to set one if the key doesn't have one yet. On a Mac, set it first with the key
  maker's app, such as [Yubico Authenticator](https://www.yubico.com/products/yubico-authenticator/).

## Add a key

1. Open **Settings → Passphrase & unlock**. Set a master passphrase if you haven't.
2. Under **Unlock with a security key**, choose **Add a security key**.
3. Give it a name you'll recognize, like "Blue YubiKey". Keylo checks it's you first.
4. Plug in the key and choose **Add key**.
   - **Windows** shows its own security key window: choose the key, enter its PIN, touch it.
   - **On a Mac**, enter the key's PIN in Keylo, then touch the key when it blinks.

You touch the key twice: once to make a credential for Keylo on the key, and once to read the
secret it gives back. The key then shows in the list with the date you added it.

### Add a spare

Add a second key the same way. Each key gets its own slot, so either one unlocks the vault, and a
lost key costs you nothing but a trip to Settings. Keylo takes up to five keys. The same key can't be
added twice.

## Unlock with your key

When Keylo is locked, choose **Use a security key** under the passphrase box.

- **Windows:** Windows asks for the key's PIN and a touch.
- **Mac:** enter the key's PIN, choose **Unlock with security key**, then touch the key.

Have only one key plugged in. Unlocking with a key opens the vault for the `keylo` command and your
agents too, just like typing the passphrase, and counts as your identity check for the session.

## Remove a key

In **Settings → Passphrase & unlock**, choose the trash icon next to the key, then **Remove**. That
key no longer opens the vault. Remove a key right away if you lose it. Your passphrase and your
other keys still work.

The credential stays on the key itself, but it's useless without your vault. To clear it, reset the
key's FIDO2 app with its maker's tool. That clears every site's credentials on it, not just Keylo's.

## When keys are removed for you

These replace the vault key, so every security key is removed and you add them again:

- **Changing your master passphrase.**
- **Removing your master passphrase.** Security keys sit on top of it.
- **The [panic button](/docs/panic-button/)**, which replaces the vault key when you lock.

Keylo tells you when this happens.

## If it doesn't work

- **"Needs Windows 11 version 22H2 or later."** Windows' security key support on older versions
  can't return the secret Keylo needs. Update Windows, or keep using your passphrase.
- **"It doesn't support the hmac-secret extension."** The key is too old (U2F only). Use another key.
- **"Set a PIN on this security key first."** Set one with the key maker's app, then try again.
- **"That security key isn't set up for this vault."** You plugged in a different key, or the key was
  reset. Use your passphrase, then add the key again.
- **A wrong PIN.** The key counts wrong tries and locks itself after several in a row. Unplug it and
  plug it back in to try again. If it's locked for good, reset it and add it again.

## How it works

The key never gives Keylo its secret. When you add it, Keylo asks the key to make a new credential
for Keylo and to mix a random value with that credential's secret (FIDO2's `hmac-secret`, the same
thing websites reach as WebAuthn PRF). The result is 32 bytes that only that key can produce, and
only with its PIN and a touch. Keylo derives a key from it and uses that to lock a copy of the vault
key. Nothing stored on your computer can redo that without the security key. See
[Encryption at rest](/docs/security/encryption/#unlock-with-a-security-key) for the details, and the
[threat model](/docs/security/attack-vectors/#a-lost-or-stolen-security-key) for what it does and
doesn't protect against.
