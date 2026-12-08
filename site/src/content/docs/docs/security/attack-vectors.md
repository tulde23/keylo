---
title: Attack vectors
description: The realistic ways secrets get lost, and which of Keylo's layers stops each.
---

For each realistic way secrets get lost, which layer is the defense, where's the gap, and how do you
harden it?

## The disk or laptop is stolen (powered off)

- **Defense:** encryption at rest. A vault sealed by your OS needs your account; a vault file needs
  its passphrase; a mobile vault needs the device's secure hardware and your screen lock.
- **Gap:** a weak passphrase on a vault file, or an attacker who can also sign in as you.
- **Harden:** add a **master passphrase** (`keylo passphrase set`), so even a signed-in or cloned disk
  needs it.

## Someone grabs your unlocked computer

- **Defense:** the identity check, a short session, and locking when the screen locks (by the app at
  once, or by the next `keylo` command when the app isn't running). In **Always** mode, every use
  asks again.
- **Gap:** `hello = never`, or a very long session.
- **Harden:** `keylo config hello session` and a short `session-minutes`.

## A program running in your unlocked session

Any code running under your account, whether malware or an agent you started, shares your identity.
The identity check proves "the person unlocked recently", not "this caller is the person". While the
vault is unlocked, Keylo **can't tell your own process from one you started**. That's a ceiling for any
local secrets manager, and Keylo is built around it:

- **An agent's own commands don't ride your session.** A `keylo` command an agent started (its
  markers, its process, or no terminal at all) asks for a fresh check to use a value. See
  [Commands an agent starts](/docs/security/unlocking/#commands-an-agent-starts).
- **Reveal is never ambient.** Showing or copying a value needs a fresh check every time. Access keys
  can never read a value. The one exception is a run of an [app Keylo starts](/docs/launch-apps/):
  you approve each start, its program is pinned by a fingerprint, and its key ends when it closes.
- **Bulk reveal isn't on the command line.** Plain-text export and bulk import are in the app only.
- **Use is bounded.** Command allowlists apply to `keylo run` and `run_with_secrets` alike, before the
  value is read; the program is pinned to where it was, options that would make it run another
  program are refused, and output is redacted when it's captured.
- **Every rule change asks.** A process can't silently strip a rule and walk through it, and there's
  no MCP tool that changes anything. Changes to secrets ask too, but after you approve one, more go
  through for a few minutes (the [change window](/docs/security/unlocking/#changes-in-a-row)). In that
  time a process running as you could add, edit or delete secrets, never read them or touch a rule.
  `keylo config change-window-minutes 0` closes that gap.
- **Edits behind Keylo's back don't count.** Policy is [signed](/docs/security/signed-policy/).
  Deleting the signing key or the signatures doesn't turn that off: a record in the vault keeps
  protection on, and the settings fall back to their most restrictive. Putting back an older signed
  copy is caught by its counter. Turning protection off takes your approval.
- **Run the agent sandboxed.** [`keylo shell`](/docs/security/command-isolation/#the-sandbox) makes it a
  lesser principal that can't ride your unlock, without your exported credentials, with your credential
  folders hidden and its network limited.
- **Gap:** the agent checks are signals: a program that hides them (clears its environment, fakes a
  terminal, detaches) looks like you and rides the session. A secret with no command allowlist can
  still be fed to any program while the vault is unlocked; that same process can read your other
  on-disk credentials with or without Keylo, and edit the settings files of the programs on an
  allowlist; on Windows the sandbox has no file isolation yet, its network proxy is cooperative, and
  a program started for it by a Windows service runs outside it; with only
  **basic** policy signing, malware aimed at Keylo could re-sign policy, and with sync on, it could
  use this device's sync keys to vouch for looser rules here, or send tighter ones to your other
  devices (see [Signed policy](/docs/security/signed-policy/#sync)). It could also approve a device
  that asks to join, or remove one of yours (see [Attacks on sync](#attacks-on-sync)).
- **Harden:** set command rules on every secret an agent can reach; prefer `hello = always` or a
  short session; give agents their own scoped, expiring key; run them in `keylo shell`; set a master
  passphrase so a locked vault is closed.

## A compromised AI agent or tool

An agent you gave a key misbehaves: prompt-injected, or buggy.

- **Defense:** the key is use-only, scoped and expiring. Values are kept out of its view and redacted
  from what comes back. Egress and command allowlists bound where a used value can go. "Always ask"
  environments can't be released by a key.
  An approval covers only the exact command or address you saw, and redirects are never followed.
  Allowlists check the host the request actually goes to (a URL like `https://evil.com?@api.github.com/`
  is refused), and a secret only travels over HTTPS.
- **Gap:** scope **all**, no expiry, or a reachable secret with no allowlist. Redaction catches an
  accidental echo, not a value a program is coaxed into writing to a file or a socket.
- **Harden:** scope and expire the key; set allowlists on every secret it can reach, naming the tool
  itself rather than a launcher like `npx` or `bash`; set cards, bank
  details and ID documents to [Keylo app only](/docs/app-only/) so no key can reach them (they are by
  default). The security score and the password check nudge you.

## Shoulder-surfing and the clipboard

- **Defense:** values stay hidden until you approve; copies clear themselves (30 seconds by default)
  and skip clipboard history and cloud clipboards. On mobile, copies are marked sensitive and stay
  on the device.
- **Harden:** a shorter `clipboard-seconds`.

## A malicious app on your phone

Another app installed on your phone tries to get Keylo to fill your passwords into it, or to sign in
with your passkey.

- **Defense:** Keylo's fill screen only answers requests its own services made. A website address
  counts only from a verified browser; other apps are matched by package and signing certificate,
  and a login guessed from an app's name shows as a possible match you have to check. An app gets
  a site's passkey only if the site's asset links list it, or you confirm it. Web profiles don't
  fill into an app you haven't used Keylo in without unlocking. Keylo's screen is hidden from
  screenshots and the app switcher, and it locks on time in the background.
- **Gap:** you confirming a look-alike app, or someone who knows your screen lock (it opens Keylo
  just like your fingerprint).
- **Harden:** install apps from their real publishers; read the **Possible match** and "can't
  confirm this app" warnings; keep a long screen lock.

## Copies elsewhere

Sync folders and headless vaults hold copies off the machine.

- **Defense:** both are encrypted: sync end to end, headless under its own passphrase.
- **Gap:** a headless server's disk; the headless passphrase held for the session while **keep in
  sync** is on.
- **Harden:** publish only what a server needs.

## Attacks on sync

Anyone who can write to your sync folder (the storage service, a shared link, malware on any computer
that syncs the folder) can add, change, delete or hold back files there. Keylo treats the folder as
untrusted. See [Sync](/docs/sync/) and [Encryption at rest](/docs/security/encryption/#sync).

- **A forged or overwritten device file.** Each device file is signed by its device. Another device
  reads it only if the signed device list (the roster) vouches for that key, and a device can only
  write as itself. A file that fails is ignored.
- **A leaked join code.** A code works once, for one device, and expires after 24 hours. It only lets
  a device ask to join; it gets nothing until you approve it on the device that showed the code.
- **A stolen vault key.** The key alone reads what's in the folder, but can't change anything:
  writes need a device key on the roster. Removing a device makes a new vault key.
- **Rollback or withholding.** Every device file has a sequence number. An older copy put back, or a
  newer one held back and then replaced by an older one, is refused and reported ("ignored an older
  copy of Desktop's file"). A device that hasn't synced in 14 days is flagged, since held-back files
  look like that too.
- **A lost or stolen device.** Remove it from another device. It goes off the roster, and a new vault
  key goes only to the devices left, so it can't read anything written after. It keeps what it already
  had: change the passwords that matter.
- **A mass delete.** A sync that would delete more than half your secrets (and more than five) is
  held unless the device that made it says you confirmed it. Even then, every device saves a backup
  before it deletes anything.
- **Far-future versions.** A change dated more than a day ahead of this device's clock is ignored,
  so a device can't pin a secret forever with a huge version.
- **Looser rules from a trusted device.** A device on the roster may be one malware took over. Rules
  that tighten apply as they arrive; rules that loosen wait for your review on each device.
- **Gap:** trust starts on first use when you update from a version without a roster: any device
  that held the old linking code can ask to be approved, and Keylo can't tell whose device it is.
  Malware running as you on a trusted device can still approve a device or remove one of yours (the
  identity check proves you're there, not which program asked), and can use that device's keys. A secret
  moved out of a folder that has rules isn't treated as loosening, so it arrives without the folder's
  rules and without a review.
- **Harden:** approve only devices you recognize, and check the device list after updating; remove
  devices you no longer use; never send a join code over email or chat; set rules on the secret
  itself, not only its folder, for secrets that matter most.

No layer covers every case. That's why the security score looks at the combination rather than any
one setting.
