# Design: sharing secrets with other people

Status: proposal, parked. The nearby steps (Wi-Fi QR code, then new-device setup without a cloud folder) come first. Issue: [#192](https://github.com/tulde23/keylo/issues/192).

## Goal

Share a folder of secrets with another person, read-only or with edit rights, on desktop and phone.
Remove them later, and the folder gets a new key. Keep Keylo's rule that there's no Keylo server.

Not in scope for the first version: organizations, admin consoles, recovery of another person's
vault, emergency access, sharing with someone who doesn't use Keylo.

## The idea in one paragraph

A **share** is a second sync vault. It lives in its own folder in a cloud drive that both people can
open (a shared Google Drive, OneDrive, Dropbox or iCloud folder), has its own key, and has its own
signed member list. Sync between your own devices already solves the same problem among devices:
one file per writer, signed files, a signed roster, keys sent in envelopes, a new key on removal,
merges and conflict copies, held rule changes. Sharing reuses all of it. What's new is that a
share's members are **people**, each with their own devices, and that people have **roles**.

## What we reuse from sync

| Sync today (`crates/keylo-core/src/sync.rs`, `sync/trust.rs`) | In a share |
|---|---|
| Folder layout: `keylo-sync.json`, `devices/{id}.keylo-sync` | Same layout, one folder per share |
| Device files: header in the clear, body under the vault key, signed by the device | Same, signed by the device; the device is vouched for by its person |
| Roster: signed chain of versions, each signed by a device the previous one trusted | Member list: people, their roles and devices; each version signed by an owner |
| Envelopes: vault key sent to a device's X25519 + ML-KEM-768 keys | Share key sent to a person's identity, then to their devices |
| Invite code (a day), approval on a trusted device | Same, approved by an owner |
| Removal: off the roster, new vault key | Same, plus a list of passwords to change |
| Sequence numbers refuse rollback; versions capped a day ahead | Same |
| Mass-deletion guard and `sync-backups/` | Same, per share |
| Loosening rule changes held for review | Same, for changes from other people |

## Design

### 1. Many vaults, not one

Sync assumes one vault per device: one `sync.json`, one `sync-trust.bin`, one `sync-state.bin`.
Step one is to key that state by vault id, with the personal vault as the default. Nothing changes
for the person; this is a refactor with the existing tests as its guard. Everything below builds on
it.

### 2. People: identity keys

- Each person has an **identity key**: an Ed25519 signing key and a key-agreement pair (X25519 plus
  ML-KEM-768), the same kinds as device keys.
- It's made by the first device that needs it and travels to the person's other devices inside their
  **personal** sync vault (an encrypted record that only their own devices can read). A person with
  one device just has it there.
- The identity key signs a **device certificate** for each of the person's devices (device id, its
  public keys, when). A share's member list names people; a device's file is accepted when its
  certificate chains to a member. So adding a laptop to your own sync is enough for it to open your
  shares: no separate join per share.
- Removing a device from your personal sync also revokes its certificate (a signed revocation in the
  personal vault, copied into each share's member list at its next sync).
- **Safety code.** Two people compare a short code made from both identity keys (sorted, hashed,
  shown as 12 words or 60 digits), in person or on a call. A share marks a member **verified** once
  you confirm it matched.

### 3. A share's member list and roles

Roles:

- **Owner**: reads, edits, and changes the member list. The person who made the share is the first
  owner. There can be several.
- **Editor**: reads and edits secrets.
- **Reader**: reads only.

Enforcement, with no server:

- Every member's devices hold the share key, so readers can read everything. Read-only means "can't
  change", not "can't copy".
- A device applies another device's file only if its person is a member with **editor** or
  **owner**. A reader's file carries only what readers may send (joining, leaving, their device
  certificates); anything else in it is ignored.
- Only an owner's signature makes a new member-list version valid, following the chain from the
  version a device already holds, as the device roster does today.

### 4. Inviting and joining

1. An owner chooses **Share** on a folder, picks a role, and gets a one-time code (valid a day). They
   also share the cloud folder with the other person in their drive's own sharing, and Keylo explains
   that step.
2. The other person opens the shared cloud folder in Keylo and enters the code. Their identity key
   and device certificates go into their file; they wait.
3. The owner sees the request with the person's name and safety code, and approves it. Approval
   adds them to the member list and sends the share key in an envelope to their identity key.
4. Both are asked to compare safety codes. Until they do, the share shows the member as **not
   verified**.

The code proves the request came from someone who got the code; the safety code proves it's the
person you meant. That's the same split sync uses today, with a check that matters more between
people than between your own devices.

### 5. Removing someone

- An owner removes a member: a new member-list version without them, and a new share key sent to
  everyone left. Their later syncs can't read anything changed after that. Removed ids are kept so
  they can't rejoin with the old code.
- They keep what they already saw. Keylo then lists the share's passwords and keys they could read,
  ranked by how much they matter (reusing the panic plan's ranking in `panic_plan.rs`), and offers to
  change each one.
- Keylo reminds the owner to stop sharing the cloud folder with them too. Without that they can still
  read the folder's files, but not decrypt anything new.
- A member can leave on their own: their devices delete the share and their file says they left.

### 6. How it looks

- Each share shows as a top-level folder, `Shared/{share name}/…`. A secret's identity stays its full
  path, so pins, grants and activity work unchanged.
- Moving a secret or folder into a share shares it; moving it out makes a private copy (the share
  sees a deletion).
- Folder rules and per-secret rules (sites, commands, app only) travel with shared secrets. Looser
  rules from another person wait for review on each device, as they do between your own devices.
- Access keys, agents' grants, sandbox setups and settings never travel. Sharing a secret with a
  person never gives their agents access to anything of yours, and theirs decide for themselves.
- Activity: a share carries no personal activity in version 1. A later option could show who used a
  shared secret.
- Desktop: a **Share** button on folders, a **Shares** screen (members, roles, verified, pending
  requests, leave or remove), and `keylo share create | invite | join | approve | remove | leave |
  list`.
- Phone: the same screens. The phone reaches a share through the same `SyncFolder` layer as sync.

### 7. Phone risk to check first

The Android Drive picker doesn't show Drive's "Computers" section; it may not show "Shared with me"
folders either. Before building the phone part, test opening another account's shared folder from
the picker. If it can't, the fallbacks are a shortcut in My Drive (Drive's "Add shortcut") or a
shared drive. iCloud shared folders work through the Files app.

## Threat model additions

For the threat model page (`site/src/content/docs/docs/security/`):

- **A person you share with is trusted with that share and nothing else.** They can read everything
  in it, keep copies, and (as an editor) change or delete it. The mass-deletion guard and backups
  apply to their deletions.
- **They can hold back or delay their own changes**, like any device. Sequence numbers stop them from
  replaying old files.
- **Removing someone protects later changes only.** Change the passwords they could read; Keylo lists
  them.
- **The cloud service sees file names, sizes and timing,** as it does for sync, and who the folder is
  shared with.
- **Not verifying safety codes** leaves one attack: someone who intercepts the invite code and joins
  first. The owner would see an unexpected request; verifying makes it detectable even when it's
  approved.
- **A reader can't change anything**, but has everything they need to read it, forever.

## Nearby, without a cloud folder (comes first)

Added 2026-12-19. Two smaller steps that need no shared cloud folder and no Keylo server. They come
before shares, in this order.

**Why not NFC or Bluetooth.** Phones don't let apps pass data to each other over NFC (only the
system wallet and payments can), and most computers have no NFC reader. Bluetooth would need four
separate builds (Windows, macOS, Android, iOS), pairs unreliably, and has no Tauri support. Neither
adds security: the protection comes from end-to-end encryption, whatever carries the bytes. So the
two steps start with a QR code, which every device with a camera or a screen can do.

### A. Wi-Fi QR code

The existing Wireless router type (`wireless_router`: network name, Wi-Fi password, security) shows a QR code in its details. A guest
points their phone camera at it and joins: no Keylo needed on their side. It uses the standard
`WIFI:T:WPA;S:<name>;P:<password>;;` format that iOS and Android cameras read.

- Desktop, phone and tablet show the code behind a **Show QR code** button, never by default, with
  the same identity check as showing a password.
- The code hides again when the details close or the app locks.
- Nothing leaves the device; the guest reads it from the screen.
- Small: no new type or fields, just a QR renderer and the button. The router admin password is never in the code.

### B. Set up a new device without a cloud folder

Today a new phone or computer joins your vault through sync, which needs a cloud folder both devices
can open. This adds a direct path for people who don't want a cloud service at all.

1. The trusted device shows a QR code that holds a one-time key, its address on the local network
   and a short expiry (minutes).
2. The new device scans it, connects over the local Wi-Fi, and both sides agree on a session key
   from the one in the QR code (the same X25519 + ML-KEM-768 envelope as sync).
3. Both screens show a short safety code to compare. The trusted device asks for the identity check
   before sending anything.
4. The vault goes across encrypted. When the network blocks local connections (guest and hotel
   Wi-Fi often do), fall back to an encrypted file sent by AirDrop, Quick Share or a USB cable, with
   the QR code holding its key.

What it reuses: the sync envelope keys, the device roster (the new device is added as if it had
joined through sync), and the backup file format for the fallback.

Open points: the firewall prompt on Windows and macOS for the listening side; whether to keep the
devices in step afterwards over local Wi-Fi (probably not in the first version: it's a one-time copy,
and sync stays the way to stay in step); iOS needs the local network permission.

### Then

**Send a copy** of one secret to someone nearby (same QR + local Wi-Fi path as B, into their vault)
only if people ask for it. Shares, below, stay parked.

## Build order

1. **Many vaults** (section 1). Refactor only.
2. **Identity keys and device certificates**, carried in personal sync.
3. **Shares in core**: member list with roles, invite, approve, verify, remove with a new key, leave.
   Tests for each, including a reader's file being ignored and a removed person not reading new
   changes.
4. **CLI**: `keylo share …`.
5. **Desktop**: Share button, Shares screen, invite, verify, remove with the list to change.
6. **Phone**: after the picker check in section 7.
7. **Docs**: a Sharing page, the threat model additions, the architecture page.

Bundled as two or three PRs: 1–4, then 5–7 (or 5 and 6–7).

## Open questions

1. **Same cloud service for both people.** Is that acceptable for version 1? Recommended: yes. A
   relay server, if ever, is a separate decision.
2. **Safety code required or encouraged?** Recommended: encouraged, with an unverified badge that
   stays until it's done. Requiring it blocks people who can't meet or call.
3. **Single secrets or folders only?** Recommended: folders only. A single secret becomes a share
   with one item, which the UI can offer as a shortcut later.
4. **Who can invite?** Recommended: owners only in version 1.
