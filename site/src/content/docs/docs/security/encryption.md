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

### Autofill on the phone

Autofill uses the same vault and key. On Android, the fill screen is part of the Keylo app. On
iPhone, AutoFill is a separate extension that Keylo ships inside the app. It's signed by the same team
and shares two things with the app: Keylo's Keychain access group (where the Secure Enclave key lives)
and an App Group folder (where the encrypted vault lives). The extension asks for Face ID, Touch ID or
the passcode on every fill, unwraps the vault key in its own process, and locks again when it closes.
With **Suggest before unlocking** on, the app registers each login's username and website (never a
password, never an app-only secret) with iOS's credential identity store, so iOS can suggest them
above the keyboard. Turning the setting off empties that store.

To make suggestions before you unlock, Android's autofill service reads a small index the app writes
while it's unlocked. The index holds login names, usernames and websites, the plain fields of
Web profiles, and a record of which profile you picked on each form. It never holds passwords,
profile notes or app-only secrets. Each form in that record is keyed by a SHA-256 hash of its site
and its fields, not by the site's name. The index lives in Keylo's private files and is excluded
from backups. It's sealed with AES-256-GCM under an Android Keystore key that needs no fingerprint,
because the service must read it while the vault is locked. Turning off **Suggest before unlocking**
deletes it. Cards are never in it: they're app-only, so a payment form only gets a **Fill a card from
Keylo** suggestion, and the card is chosen and read inside Keylo after you confirm it's you.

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
certificate, and the website checks that hash against the apps it trusts. To list passkeys while the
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

With a passphrase set, you can turn on **Unlock with Windows Hello** or **Unlock with Touch ID**. The
vault key is wrapped a second way, under a key the gesture releases from the TPM (Windows Hello's
`KeyCredentialManager`) or the Secure Enclave. The private key never leaves the chip. The passphrase
stays your recovery key: a reset PIN or a new machine loses only the shortcut, never the vault.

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
  vault key's epoch. It's the trust root. Each new version has a higher epoch and is signed by a
  device the previous version trusted; devices carry the last few versions in their file headers.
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
  holds. A changed, damaged or unsigned file is ignored.
- Before applying a confirmed mass deletion, each device saves the last copies to `sync-backups/`,
  as an encrypted Keylo backup. Its password is the **backup password** (the vault's first key, as a
  code; for a folder made before device approval, the old linking code). `keylo sync backup-password`
  shows it after an identity check.

## Backups

A backup (`.keylo` file) is encrypted with **AES-256-GCM** under a key derived from your password with
**Argon2id** (memory-hard, random salt). The header is authenticated too. Nothing, not even the
secret names, is readable without the password. A backup opens on any system, which makes it your
portable recovery kit.
