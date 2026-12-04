---
title: Encryption at rest
description: How Keylo encrypts your vault on each system, on the phone, in sync and in backups.
---

"At rest" means your device is off, or your disk or files are in someone else's hands.

## The vault

On Windows, macOS, Linux with a desktop keyring, Android and iPhone, secrets live in Keylo's vault,
a SQLite database (`keylo.db`):

- **Values** are each encrypted with **AES-256-GCM** and bound to their entry, under sub-keys derived
  with **HKDF-SHA256** from a random 256-bit vault key. A value is decrypted only when it's used, and
  wiped from memory afterwards. Listing and searching never decrypt one.
- **Details** (name, folder, type, username, website and other non-secret fields, notes) are stored
  readable, so anything that can read the data folder can see them. Never put a secret in a
  non-secret field.
- **Integrity.** Each entry carries an HMAC over its details and encrypted value, and the vault keeps
  one over the set of entries. A secret added, removed, changed or rolled back by anything without
  the key is refused. This assumes the attacker doesn't have the key: code running as you can read
  it, and replacing the whole file with an older complete copy can't be caught without an outside
  anchor.
- **Large values** (over 64 KB) go in encrypted files under `blobs/`.

### Who holds the vault key

| System | The vault key is protected by | Tied to |
|---|---|---|
| Windows | DPAPI | your Windows account on this PC |
| macOS | a master key in your login Keychain, on Keylo's access list | your macOS account |
| Linux (desktop) | the desktop keyring (Secret Service: GNOME Keyring, KWallet, KeePassXC…) | your keyring |
| Android | an AES-256-GCM key in the Android Keystore (StrongBox where available), usable only after a strong biometric or the device credential | this phone and its screen lock |
| iPhone | a P-256 key in the Secure Enclave (ECIES), with user presence, only while a passcode is set | this phone and its passcode |

On a computer, a copied disk is useless without your account. The weakness: anything already running
**as you** on your unlocked computer can ask the system to unwrap the key (on macOS, the Keychain asks
you first). That's what the [identity check](/docs/security/unlocking/) and a master passphrase defend
against.

On the phone, the vault key is held in memory only while Keylo is unlocked. The key that wraps it
never leaves the secure hardware. Removing the phone's screen lock makes the Android key unusable.

### The master passphrase

On Windows and macOS you can add a **master passphrase**. Keylo stretches it with **Argon2id** and
wraps the vault key with both your OS account and the passphrase. Then a stolen, still-logged-in
laptop, a cloned disk, or a program running as you can't open the vault while it's locked.

| | OS account only | + master passphrase |
|---|---|---|
| Stolen disk, machine off | safe | safe |
| Stolen machine, logged in | the vault can be unwrapped | still needs the passphrase |
| Forgetting it | nothing to forget | lose the passphrase, lose the vault (keep a backup) |
| Effort | opens silently | unlock once per session |

With a passphrase set, you can turn on **Unlock with Windows Hello** or **Unlock with Touch ID**. The
vault key is wrapped a second way, under a key the gesture releases from the TPM (Windows Hello's
`KeyCredentialManager`) or the Secure Enclave. The private key never leaves the chip. The passphrase
stays your recovery key: a reset PIN or a new machine loses only the shortcut, never the vault.

### The vault file (servers and SSH)

On Linux without a keyring (servers, containers, WSL), and on macOS over SSH, Keylo uses a vault file
(`vault.json`) encrypted with AES-256-GCM under a random key, wrapped with your passphrase through
**PBKDF2-HMAC-SHA256 (600,000 iterations)**. Here the passphrase is the only lock, so choose a strong
one. After unlocking, the key is cached in the kernel keyring for 15 minutes
(`KEYLO_VAULT_CACHE_MINUTES`).

## Sync

Sync never sends anything to a Keylo server; it uses a folder you choose.

- The folder holds `keylo-sync.json` (the vault's id and a check value for the key) and one file per
  device, `devices/<id>.keylo-sync`, written only by that device.
- Each device file is gzipped JSON encrypted with **AES-256-GCM** under a random **256-bit sync key**.
  The device's id is authenticated with it, so files can't be swapped.
- The linking code **is** that key (52 characters of base32), so treat it like a master password.
  Each device stores it protected like its vault key.
- Without the key, the folder shows only how many devices sync and roughly how much data each holds.
  A changed or damaged file fails to decrypt and is ignored.
- Before publishing a mass deletion, Keylo saves the last synced copies to `sync-backups/` on that
  device, as an encrypted backup whose password is the linking code.

## Backups

A backup (`.keylo` file) is encrypted with **AES-256-GCM** under a key derived from your password with
**Argon2id** (memory-hard, random salt). The header is authenticated too. Nothing, not even the
secret names, is readable without the password. A backup opens on any system, which makes it your
portable recovery kit.
