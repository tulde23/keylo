---
title: Encryption at rest
description: How Keylo encrypts your vault on each system, on mobile, in sync and in backups.
---

"At rest" means your device is off, or your disk or files are in someone else's hands.

## The vault

On Windows, macOS, Linux with a desktop keyring, Android, iPhone and iPad, secrets live in Keylo's vault,
a SQLite database (`keylo.db`):

- **Values** are each encrypted with **AES-256-GCM** and bound to their entry, under sub-keys derived
  with **HKDF-SHA256** from a random 256-bit vault key. A value is decrypted only when it's used, and
  wiped from memory afterwards. Listing and searching never decrypt one.
- **Details** (name, folder, type, username, website and other non-secret fields, notes) are
  encrypted too, with AES-256-GCM under their own sub-key. To find a secret by name, the vault stores
  a keyed hash (HMAC-SHA256) of the name instead of the name. Searching and listing decrypt the
  details in memory, never the values. Deleted entries are overwritten on disk
  (`secure_delete`), and a vault from an older version is converted the first time it opens.
- **Integrity.** Each entry carries an HMAC over its details and encrypted value, and the vault keeps
  one over the set of entries. A secret added, removed, changed or rolled back by anything without
  the key is refused. This assumes the attacker doesn't have the key: code running as you can read
  it, and replacing the whole file with an older complete copy can't be caught without an outside
  anchor.
- **Large values** (over 64 KB) go in encrypted files under `blobs/`.
- **What stays readable.** A few files next to the vault mention secrets by name, never by value:
  the activity log, pins and recent secrets, per-secret rules and access-key grants. Anything that can
  read your data folder can see those names and how many secrets you have. On a phone, **Suggest
  before unlocking** keeps a short list of logins outside the vault; see
  [Autofill](#autofill-on-the-phone) below.

<figure class="diagram" data-diagram="key-hierarchy">
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 820 330" role="img" aria-label="The operating system&#x27;s protected store (DPAPI, the Keychain, the Secret Service keyring, the Android Keystore or the Secure Enclave) wraps a random 256-bit vault key. HKDF-SHA256 derives sub-keys from it, and each value is encrypted with AES-256-GCM and bound to its entry in keylo.db. An optional master passphrase, through Argon2id, also wraps the vault key.">
<defs><marker id="key-hierarchy-a" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#C4B5FD"/></marker><marker id="key-hierarchy-r" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#F87171"/></marker><marker id="key-hierarchy-m" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#8C869B"/></marker></defs>
<rect x="20" y="20" width="148" height="40" rx="10" fill="#1A1527" stroke="#3B2A63" stroke-width="1"/>
<text x="94" y="44" font-size="12" fill="#F4F2FA" text-anchor="middle">DPAPI</text>
<rect x="176" y="20" width="148" height="40" rx="10" fill="#1A1527" stroke="#3B2A63" stroke-width="1"/>
<text x="250" y="44" font-size="12" fill="#F4F2FA" text-anchor="middle">Keychain</text>
<rect x="332" y="20" width="148" height="40" rx="10" fill="#1A1527" stroke="#3B2A63" stroke-width="1"/>
<text x="406" y="44" font-size="12" fill="#F4F2FA" text-anchor="middle">Secret Service</text>
<rect x="488" y="20" width="148" height="40" rx="10" fill="#1A1527" stroke="#3B2A63" stroke-width="1"/>
<text x="562" y="44" font-size="12" fill="#F4F2FA" text-anchor="middle">Android Keystore</text>
<rect x="644" y="20" width="148" height="40" rx="10" fill="#1A1527" stroke="#3B2A63" stroke-width="1"/>
<text x="718" y="44" font-size="12" fill="#F4F2FA" text-anchor="middle">Secure Enclave</text>
<text x="410" y="82" font-size="12" fill="#B8B2C8" text-anchor="middle">your system protects</text>
<path d="M94,62 L94,92 L710,92 L710,62" fill="none" stroke="#3B2A63" stroke-width="1.5"/>
<path d="M410,94 L410,118" fill="none" stroke="#C4B5FD" stroke-width="1.6" marker-end="url(#key-hierarchy-a)"/>
<rect x="290" y="122" width="240" height="50" rx="10" fill="#241B3A" stroke="#6D28D9" stroke-width="1.5"/>
<text x="410" y="143" font-size="13.5" fill="#F4F2FA" text-anchor="middle" font-weight="600">Vault key</text>
<text x="410" y="161" font-size="12" fill="#B8B2C8" text-anchor="middle">random, 256-bit</text>
<path d="M410,174 L410,198" fill="none" stroke="#C4B5FD" stroke-width="1.6" marker-end="url(#key-hierarchy-a)"/>
<text x="420" y="192" font-size="12" fill="#D0CBDD" text-anchor="start" stroke="#17151F" stroke-width="4" paint-order="stroke">HKDF-SHA256</text>
<rect x="290" y="202" width="240" height="44" rx="10" fill="#241B3A" stroke="#6D28D9" stroke-width="1.5"/>
<text x="410" y="228" font-size="13" fill="#F4F2FA" text-anchor="middle" font-weight="600">Sub-keys</text>
<path d="M410,248 L410,268" fill="none" stroke="#C4B5FD" stroke-width="1.6" marker-end="url(#key-hierarchy-a)"/>
<rect x="200" y="272" width="420" height="46" rx="10" fill="#1D1A27" stroke="#3A3548" stroke-width="1"/>
<text x="410" y="291" font-size="13" fill="#F4F2FA" text-anchor="middle" font-weight="600">Each value: AES-256-GCM, bound to its entry</text>
<text x="410" y="308" font-size="11.5" fill="#B8B2C8" text-anchor="middle">in keylo.db; decrypted only when used</text>
<rect x="600" y="122" width="200" height="70" rx="10" fill="#14121B" stroke="#6B5A22" stroke-width="1"/>
<text x="700" y="145" font-size="13.5" fill="#FCD34D" text-anchor="middle" font-weight="600">Master passphrase</text>
<text x="700" y="162" font-size="11.5" fill="#FCD34D" text-anchor="middle">optional, Argon2id;</text>
<text x="700" y="179" font-size="11.5" fill="#FCD34D" text-anchor="middle">also wraps the vault key</text>
<path d="M598,150 L534,150" fill="none" stroke="#8C869B" stroke-width="1.6" marker-end="url(#key-hierarchy-m)"/>
<rect x="20" y="122" width="220" height="70" rx="10" fill="#1D1A27" stroke="#3A3548" stroke-width="1"/>
<text x="130" y="145" font-size="12.5" fill="#F4F2FA" text-anchor="middle" font-weight="600">Windows Hello, Touch ID</text>
<text x="130" y="162" font-size="11.5" fill="#B8B2C8" text-anchor="middle">can release it from the</text>
<text x="130" y="178" font-size="11.5" fill="#B8B2C8" text-anchor="middle">TPM or Secure Enclave</text>
<path d="M242,150 L286,150" fill="none" stroke="#8C869B" stroke-width="1.6" marker-end="url(#key-hierarchy-m)"/>
</svg>
<figcaption>Values and details (names, usernames, notes and other fields) are both encrypted in keylo.db.</figcaption>
</figure>

### Who holds the vault key

| System | The vault key is protected by | Tied to |
|---|---|---|
| Windows | DPAPI | your Windows account on this PC |
| macOS | a master key in your login Keychain, on Keylo's access list | your macOS account |
| Linux (desktop) | the desktop keyring (Secret Service: GNOME Keyring, KWallet, KeePassXC…) | your keyring |
| Android | an AES-256-GCM key in the Android Keystore (StrongBox where available), usable only after a strong biometric or the device credential | this device and its screen lock |
| iPhone | a P-256 key in the Secure Enclave (ECIES), with user presence, only while a passcode is set | this device and its passcode |

On a computer, a copied disk is useless without your account. The weakness: anything already running
**as you** on your unlocked computer can ask the system to unwrap the key (on macOS, the Keychain asks
you first). That's what the [identity check](/docs/security/unlocking/) and a master passphrase defend
against.

On mobile, the vault key is held in memory only while Keylo is unlocked. The key that wraps it
never leaves the secure hardware. Removing the device's screen lock makes the Android key unusable.
For everything that can lose the key, and how to get back, see
[Things that lose your vault's key](/docs/reference/troubleshooting/#things-that-lose-your-vaults-key).

Keylo also keeps a marker beside the vault (`keylo.db.marker`): the vault's file name, how its key is
protected and when it was first seen, with an HMAC under a key derived from the vault key. Nothing
in it is secret. If the marker says a vault existed and the file is missing or empty, Keylo reports
the vault as missing and makes no new one. If the OS key is missing while a vault sealed under it
exists, Keylo reports the key as missing and makes no new key. A new vault starts only when you
choose it, and the old file is renamed `keylo.db.damaged-<time>` (`vault.db.damaged-<time>` on Linux), never deleted, even
when it's empty. Any marker counts,
even one that doesn't verify, so changing it can only make Keylo ask first, and deleting it brings
back the first-run behavior. Neither loses data.

When Keylo goes to the background, the native side schedules the lock for the chosen lock time:
a timer and an inexact `AlarmManager` alarm on Android (so the key is dropped even if Android pauses
the process and you never come back), and a background task on iOS that locks at the lock time or
when iOS is about to suspend the app, whichever comes first. Keylo's windows set `FLAG_SECURE` on
Android (no screenshots, recordings or recent-apps preview; debug builds excepted), and on iOS a
cover goes over the window when the app resigns active, so the app-switcher snapshot shows nothing.

The hardware key accepts a strong biometric or the device credential (PIN, pattern, passcode), and
survives a newly enrolled fingerprint or face (`setInvalidatedByBiometricEnrollment(false)` on
Android, `.userPresence` on iOS). That's a deliberate trade-off: a vault that has no sync or backup
would otherwise be lost to a sensor failure or a new enrollment. It means the device credential is
as strong as the biometric: anyone who knows it can open Keylo, or enroll their own biometric and use
that.

### Autofill on the phone

Autofill uses the same vault and key. On Android, the fill screen is part of the Keylo app. On
iPhone, AutoFill is a separate extension that Keylo ships inside the app. It's signed by the same team
and shares two things with the app: Keylo's Keychain access group (where the Secure Enclave key lives)
and an App Group folder (where the encrypted vault lives). The extension asks for Face ID, Touch ID or
the passcode on every fill, unwraps the vault key in its own process, and locks again when it closes.
With **Suggest before unlocking** on, the app registers each login's username and website (never a
password, never an app-only secret) with iOS's credential identity store, so iOS can suggest them
above the keyboard. Turning the setting off empties that store.

On Android, a fill rides the app's unlock: the vault key stays in the process for the lock time after
you last used Keylo, as when you switch away from the app, and a fill within that time takes no new
prompt. The fill screen arms the same background lock as the app, so a vault opened only for a fill
is locked again at the lock time even if the app's main screen never runs. A lock time of zero (the
Careful and Paranoid profiles) asks on every fill and locks when the fill is done.

On Android, the fill screen is an unexported activity. Every intent Keylo's autofill and passkey
services build for it carries an HMAC-SHA256 token over the mode, app, site and login, under a random
key in Keylo's private storage; the screen refuses any request without a valid one. The only exported
way in is the credential-transfer alias, and through it the screen reads nothing but a transfer
request parsed by Jetpack: it must have been started for a result, its output URI must not belong to
Keylo's own providers, and the app named is the one that actually opened it unless that's a system
app (Google Play services, which runs the transfer).

Who's asking is checked before anything is offered. The `webDomain` an app puts in its view tree
counts only when the app is a browser on Android's privileged-browser list, signed with a listed
certificate; any other app is matched by its package. A pick ("you chose it here before") is
remembered per site, or per app package and SHA-256 of its signing certificate, never per package
name alone. A login matched only because the package name looks like its website
(`com.paypal.app` → `paypal.com`) is labeled a possible match and never filled in one tap. Sites are
grouped by the Public Suffix List, private section included (the Rust core's `psl` crate, and OkHttp's
copy on Android), so `evil.github.io` and `victim.github.io` are different sites.

To make suggestions before you unlock, Android's autofill service reads a small index the app writes
while it's unlocked. The index holds login names, usernames and websites, the plain fields of
Web profiles, and a record of which profile you picked on each form. It never holds passwords,
profile notes or app-only secrets. Each form in that record is keyed by a SHA-256 hash of its site
and its fields, not by the site's name. The index lives in Keylo's private files and is excluded
from backups. It's sealed with AES-256-GCM under an Android Keystore key that needs no fingerprint,
because the service must read it while the vault is locked. Turning off **Suggest before unlocking**
deletes it. Cards are never in it: they're app-only, so a payment form only gets a **Fill a card from
Keylo** suggestion, and the card is chosen and read inside Keylo after you confirm it's you. Web
profiles fill without unlocking only in a verified browser or an app (package and certificate) you
filled a login in before; anywhere else the suggestion is locked and opens Keylo first.

### Passkeys

A passkey is a secret of the built-in **Passkey** type, encrypted like any other. Keylo is the
authenticator: it makes an ECDSA P-256 key pair (ES256, COSE algorithm -7) for each passkey, keeps
the PKCS#8 private key as the secret's value, and gives the website only the public key. Passkeys
use "none" attestation with Keylo's AAGUID (`af6784c1-1b77-4031-aee4-ce6a1cbb2503`), report a
signature counter of 0, and set the backup-eligible and backed-up flags, because they sync. Every
sign-in asks for user verification (fingerprint, face or screen lock) before Keylo signs.

Passkeys are always [app-only](/docs/app-only/), ahead of any folder, secret or type setting, so no
agent, command or headless vault can read or use one.

On Android, Keylo is a Credential Manager provider. A browser on Android's list of trusted browsers
passes the website's origin and its own client data hash. Keylo signs only when that origin is the
passkey's site (its relying party ID) or a subdomain, over https. For an app, Keylo builds the client
data itself, with the origin `android:apk-key-hash:` and the SHA-256 of the app's signing
certificate. Not every site checks that hash, so Keylo checks it first: it fetches the site's Digital
Asset Links (`https://<rp id>/.well-known/assetlinks.json`, no redirects) and signs only if a
statement with `delegate_permission/common.get_login_creds` or `common.handle_all_urls` names the
app's package and certificate. Otherwise you're asked whether the app really belongs to the site; a
yes is remembered for that relying party, package and certificate. To list passkeys while the
vault is locked, Android's provider reads a second sealed index, stored like the autofill index:
each passkey's name, website, username and credential ID. Websites already know all of those. It
never holds a private key.

On iPhone, Keylo is a credential provider extension (iOS 17 and later). iOS checks which website or
app is asking, using the site's associated domains, and gives Keylo the relying party ID and the
client data hash. Keylo signs only with a passkey for that relying party, and only one the site
listed when it names any. The app gives iOS's credential identity store each passkey's relying
party ID, username, credential ID, user handle and secret name, so iOS can offer it while Keylo is
locked. Never a private key. These identities stay listed when **Suggest before unlocking** is off,
because iOS offers a provider's passkeys only from that store.

### Moving between apps (Credential Exchange)

On the phone, Keylo moves logins to and from other password managers with the FIDO Alliance's
Credential Exchange Format (CXF 1.0), through the operating system. Nothing is written to a file you
manage. On Android, the transfer goes through Android's credential transfer service (Jetpack
`providerevents`): the importing app gets a file only it and Keylo can open, and Android tells Keylo
which app is asking, so Keylo names it before you confirm. On iOS 26 and later, iOS's
`ASCredentialExportManager` and `ASCredentialImportManager` hand the data between the apps' processes
after you pick the other app.

Keylo sends logins (with their one-time code setups and notes), passkeys (with their PKCS#8 private
keys) and secure notes, grouped in collections by folder. It asks you to confirm it's you first.
Other types stay behind. An incoming passkey Keylo already has (same site and
credential ID) is kept, not doubled.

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

While the vault is unlocked, the CLI and the MCP server open it through a shared session file,
`keylo-session.bin`: the vault key, sealed for your OS account, with its expiry and the time it was
made inside the sealed data. It lasts 15 minutes (`KEYLO_VAULT_CACHE_MINUTES`, at most 60). It's
deleted when Keylo locks, when your screen locks, and by any Keylo program (or the running app,
within 30 seconds) once it has run out. While it exists, a program running as you can unseal it the
way Keylo does. That's the cost of not typing the passphrase for every command.

Setting or changing the passphrase replaces the vault key: Keylo makes a new random key, encrypts
every value and every row's details again with keys derived from it, signs the integrity record
again, and wipes the old ciphertext from the file (`VACUUM` with `secure_delete`), all in one
transaction. The Windows Hello or Touch ID wrap and every security-key wrap are removed, since they
wrapped the old key, and you set them up again. A copy of `keylo.db` taken earlier still opens with the old passphrase (and your OS
account), but holds nothing saved after. If an old passphrase leaked and someone may have a copy, use
the [panic button](/docs/panic-button/) and change the secrets in it. Removing the passphrase keeps
the key and only drops the passphrase wrap.

With a passphrase set, you can turn on **Unlock with Windows Hello** or **Unlock with Touch ID**. The
vault key is wrapped a second way, under a key the gesture releases from the TPM (Windows Hello's
`KeyCredentialManager`) or the Secure Enclave. The private key never leaves the chip. The passphrase
stays the way in when that shortcut is lost: a reset Windows Hello PIN, a cleared TPM or a new
fingerprint loses only the shortcut, never the vault. The passphrase doesn't replace the operating
system's key, though. The vault key is still wrapped by your account (DPAPI, the Keychain, the
keyring), so if that key is lost, the passphrase alone can't open the vault. See
[Things that lose your vault's key](/docs/reference/troubleshooting/#things-that-lose-your-vaults-key).

On Windows with a TPM 2.0, that key also mixes in a random 32-byte secret sealed to the TPM. It's a
TPM sealed data object under the storage root key, encrypted and integrity-protected with keys
derived from a seed that never leaves the chip. The key is HKDF-SHA256 with the secret as the salt
and the Hello signature as the input. A copy of the disk, even with your Windows sign-in, can't
unlock the vault with Hello on another machine. A vault that turned Hello on before this moves to it
the next time you unlock with Hello, with no extra prompt. If the TPM is cleared or replaced, unlock
with the passphrase and turn Hello unlock on again. A PC without a usable TPM keeps the
signature-only key.

### Unlock with a security key

With a passphrase set, a FIDO2 [security key](/docs/security-keys/) can open the vault too. Each key
has its own slot. Adding one makes a non-discoverable credential on the key for the relying party
`keylo:`, with the `hmac-secret` extension on and user verification (the key's PIN) required. That
ID isn't a web address, so no website can ask the key for the same credential. Keylo then asks the
key for its `hmac-secret` output for a random 32-byte input, used as a WebAuthn PRF input: the salt
the key sees is SHA-256("WebAuthn PRF" || 0x00 || input). The key computes HMAC-SHA-256 over that
salt with a secret that never leaves it, so the 32-byte output is the same every time, and only
that key, with its PIN and a touch, can produce it.

The slot's key is HKDF-SHA256 of that output, with the slot's random ID as the salt. It seals a copy
of the vault key with AES-256-GCM, bound to the slot's ID, so a wrap can't be moved to another slot.
The slot keeps the credential ID, the input, the name, the date and the sealed copy. None of it is
secret, and the list is sealed by your OS account like the vault key. Keylo never stores the key's
output or the key derived from it.

- **Windows** reaches the key through Windows' WebAuthn API (`webauthn.dll`), the only way an app
  can use a FIDO key without admin rights. Windows shows its own dialogs and asks for the PIN. The
  `hmac-secret` output on an assertion needs version 4 of that API (Windows 11 22H2), so Keylo
  offers security keys from there on.
- **macOS** talks to the key over USB (CTAP2) with the
  [`ctap-hid-fido2`](https://crates.io/crates/ctap-hid-fido2) crate. Keylo asks for the PIN, and the
  key's PIN protocol carries it, the salt and the output encrypted between Keylo and the key (ECDH
  P-256, AES-256-CBC, HMAC-SHA-256).

Changing or removing the passphrase, and the panic button's new vault key, remove every slot.

### The vault file (servers and SSH)

On Linux without a keyring (servers, containers, WSL), and on macOS over SSH, Keylo uses a vault file
(`vault.db`). The [headless vault](/docs/servers-and-containers/) you publish (`headless-vault.db`)
is the same kind of file. It's built like `keylo.db`: values and details are each encrypted with
AES-256-GCM, names are stored as keyed hashes, and an HMAC covers the whole set. The difference is
the lock. The vault key is wrapped with your passphrase through **Argon2id** (19 MiB, 2 passes),
not by the operating system, so the passphrase is the only lock. Choose a strong one. The vault
stays a single file, large values included, so it can be copied to a server whole. After unlocking,
the passphrase key is cached in the kernel keyring for 15 minutes (`KEYLO_VAULT_CACHE_MINUTES`).

Older versions kept this vault as `vault.json` (PBKDF2-HMAC-SHA256). Keylo converts it the first time
it's unlocked, keeping the same vault key, then deletes the old file.

## Sync

Sync never sends anything to a Keylo server; it uses a folder you choose.

- The folder holds `keylo-sync.json` (the vault's id and a check value for the key) and one file per
  device, `devices/<id>.keylo-sync`, written only by that device.
- Each device file is gzipped JSON encrypted with **AES-256-GCM** under a random **256-bit vault
  key**. The device's id and the file's header are authenticated with it, so files can't be swapped.
- **Device keys.** Each device has its own **Ed25519** signing key and a key-agreement pair
  (**X25519** plus **ML-KEM-768**). They're kept in `sync-trust.bin` with the vault key and the
  roster, protected like the device's vault key (DPAPI, the keychain, or the phone's hardware-wrapped
  key). This replaces `sync.key`.
- **The roster** is the signed list of approved devices: their ids, names and public keys, and the
  vault key's epoch. It's the trust root. Each new version has a higher epoch, names the hash of the
  version it was made from, and is signed by a device the previous version trusted; devices carry
  the last few versions in their file headers.
- **Removals are permanent across the chain.** Once any version a device can follow removes a device,
  that device's signature counts only on the versions that led up to its removal, and the device is
  never trusted again, even if another version still lists it (`sync-trust.bin` keeps the removed
  ids). A device still listed by mistake is removed again, with a new key. If versions disagree so
  that which removal counts depends on which version is read first, the device adopts neither, stops
  syncing and asks you to join it again from a device you trust.
- **Device files are signed.** The whole file (a clear header with the writer, a sequence number, the
  roster chain, open invites and keys sent to other devices, then the encrypted body) is signed by
  the writer's device key. A device applies a file only if the roster vouches for its key, and
  refuses a sequence number lower than one it already read (rollback).
- **Joining.** A join code is a one-time invite (52 characters of base32), good for 24 hours. It isn't
  the vault key: the joining device proves it holds the code, publishes its public keys, and waits.
  When you approve it, the approving device adds it to the roster and sends the vault key in an
  **envelope**: encrypted to that device's X25519 and ML-KEM-768 keys, so a recorded envelope stays
  safe from a later quantum computer.
- **Removing a device** signs a roster without it and makes a new vault key, sent in envelopes only
  to the devices left. The removed device can't read anything written after.
- Without the vault key, the folder shows only how many devices sync and roughly how much data each
  holds. A changed, damaged or unsigned file is ignored, and so is one whose content would unpack to
  more than 512 MiB (64 MiB for a block of shared activity).
- Before applying a confirmed mass deletion, each device saves the last copies to `sync-backups/`,
  as an encrypted Keylo backup. Its password is the **password for copies of deleted secrets**:
  HMAC-SHA256 of the current vault key and its epoch, under a fixed label, as a 52-character code.
  It's one-way, so showing it reveals no key, and it changes with every key rotation (removing a
  device). On the next sync, each device re-encrypts copies made under an older epoch, or with the
  pre-2026-12 password (the vault's first key as a code), to the current one. `keylo sync
  backup-password` shows it after an identity check.

## Backups

A backup (`.keylo` file) is encrypted with **AES-256-GCM** under a key derived from your password with
**Argon2id** (memory-hard, random salt; 19 MiB, 2 passes). The header is authenticated too. Keylo
opens only a backup whose settings are within its own range (Argon2id from 19 to 64 MiB, 2 to 8
passes, 1 to 4 lanes; for older PBKDF2 backups, 600,000 to 1,000,000 iterations) and whose content
unpacks to at most 512 MiB, so a file from someone else can't tie up your device before the password
is checked. Nothing, not even the
secret names, is readable without the password. A backup opens on any system, which makes it your
portable recovery kit.
