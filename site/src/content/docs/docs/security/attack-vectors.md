---
title: Threat model
description: Who might go after your secrets, what each attacker can try, what stops them in Keylo, what's left, and how to close the gap.
---

This page walks through every realistic attacker, one at a time: what they can try, which part of
Keylo stops them, what's still possible, and what you can do about it. The deeper pages explain how
each defense works.

No secrets manager is unbreakable. Malware with full control of an unlocked device can read what you
can read, and a stolen device in the right hands with your passcode opens like it does for you. The
goal is to make every other attack fail, to make the remaining ones need a lot, and to be honest
about where the lines are. The [known limits](#known-limits) are collected at the end.

## At a glance

| Attacker | Outcome with Keylo set up well |
|---|---|
| [Stolen laptop, powered off](#a-stolen-laptop-powered-off) | Stopped by encryption at rest |
| [Stolen phone, locked](#a-stolen-phone-locked) | Stopped by the phone's secure hardware and screen lock |
| [Someone at your unlocked computer](#someone-at-your-unlocked-computer) | Stopped by the identity check and short sessions |
| [Someone with your unlocked phone](#someone-with-your-unlocked-phone) | Limited by auto-lock; your passcode opens Keylo unless you require biometrics |
| [A misbehaving AI agent](#a-misbehaving-ai-agent) | Limited to the secrets, sites and tools you allowed |
| [A program running as you](#a-program-running-as-you) | Bounded while locked; the same-user ceiling while unlocked |
| [Malware with admin or root](#malware-with-admin-or-root) | Not stoppable by any app |
| [A malicious app on your phone](#a-malicious-app-on-your-phone) | Stopped: Keylo only answers the system's own requests |
| [A phishing site or look-alike app](#a-phishing-site-or-look-alike-app) | Stopped by exact site and app matching |
| [A web page in your browser](#a-web-page-in-your-browser) | Gets a login only on its own site, only on your click |
| [A compromised browser extension](#a-compromised-browser-extension) | Limited to logins for the sites you open, while unlocked |
| [A hostile network](#a-hostile-network) | Stopped by HTTPS-only and end-to-end encryption |
| [Your cloud storage account](#your-cloud-storage-account) | Can't read or change anything; can delay sync |
| [A leaked join code](#a-leaked-join-code) | Gets nothing without your approval |
| [A lost or compromised paired device](#a-lost-or-compromised-paired-device) | Cut off by removing it; it keeps what it had |
| [Shoulder-surfing and the clipboard](#shoulder-surfing-and-the-clipboard) | Values hidden; copies clear themselves |
| [Copies elsewhere](#copies-elsewhere) | Encrypted; headless servers need care |

## Devices

### A stolen laptop, powered off

The thief has your disk, or a copy of it.

- **What stops them:** [encryption at rest](/docs/security/encryption/). The vault is AES-256-GCM
  with a per-row and whole-vault integrity check. Its key is sealed by your operating system (DPAPI
  on Windows, the Keychain on macOS, your desktop keyring on Linux), so the thief
  also needs to sign in as you. With a **master passphrase**, they need that too (Argon2id).
- **The session file:** while a passphrase-protected vault is unlocked, the command line shares a
  short session sealed by your OS. Its expiry is sealed inside it, so it can't be stretched, and Keylo
  deletes expired ones on every start and every 30 seconds while the app runs. It lasts 15 minutes by
  default and never more than 60.
- **What's left:** without a master passphrase, the vault is only as strong as your OS password. A
  weak passphrase can be guessed offline.
- **Harden:** `keylo passphrase set` with a long passphrase, and full-disk encryption (BitLocker,
  FileVault, LUKS).

### A lost or stolen security key

Someone has a [security key](/docs/security-keys/) that unlocks your vault.

- **What stops them:** the key needs its PIN, and it locks itself after several wrong tries. The key
  alone opens nothing: they also need your vault file and your OS account, since the copy of the vault
  key it unlocks is sealed by your OS account too.
- **What's left:** someone with the key, its PIN and your signed-in computer can open the vault, as
  they could with your passphrase. On Windows, any program running as you can ask Windows for the
  key's unlock secret. Windows then shows its own dialog, and it still needs the PIN and a touch.
- **Harden:** remove a lost key in **Settings → Passphrase & unlock** right away. Use a PIN that
  isn't your passphrase or your computer's PIN.

### A stolen phone, locked

- **What stops them:** the vault key is wrapped by the phone's secure hardware (the Secure Enclave on
  iPhone and iPad, StrongBox or the Keystore on Android), only works on that device, and needs your
  fingerprint, face or passcode. It's left out of iCloud and Google backups.
- **What's left:** someone who knows your passcode. The passcode opens Keylo just like your
  fingerprint, and they could add their own fingerprint later.
- **Harden:** a long passcode, not a 4-digit one, or turn on
  [Require biometrics](/docs/mobile-app/#require-biometrics) so the passcode can't open Keylo.

### Someone at your unlocked computer

- **What stops them:** the [identity check](/docs/security/unlocking/) (Windows Hello, Touch ID or
  your passphrase) before any value is shown or copied, a short session, and locking when the screen
  locks. The app locks at once; without the app, the next `keylo` command ends the session if the
  screen was locked. In **Always** mode, every use asks.
- **What's left:** `hello = never`, a long session (see [Fewer prompts](/docs/fewer-prompts/)), or a lock followed by an unlock with no `keylo`
  command in between while the app isn't running.
- **Harden:** `keylo config hello session` and a short `session-minutes`. Keep the app running.

### Someone with your unlocked phone

- **What stops them:** Keylo locks after its timeout in the background, even if it's never reopened.
  Its screen is hidden from screenshots, screen recordings and the app switcher.
- **What's left:** on iPhone, iOS suspends apps after about 30 seconds in the background, so a
  longer lock time is cut to that. Your passcode opens Keylo, unless you turn on Require biometrics.
- **Harden:** a short lock time, and Require biometrics.

## Agents and programs on your computer

### A misbehaving AI agent

An agent you gave a key is prompt-injected, or buggy, and tries to use or leak your secrets. See
[Agent access](/docs/security/agent-access/).

- **Use, never see.** Access keys can use a secret, never read it. No tool returns a value. Values,
  and the encoded forms Keylo itself produces (Basic auth, URL-encoded, JSON-escaped), are replaced
  with `[keylo:name]` in anything that comes back.
- **Scope.** A key covers only the secrets you chose. Anything else asks you, with the exact command
  or address. An approval covers only that exact request; a different command or address asks again.
  "Always ask" environments ask every time.
- **Only your sites.** [Egress rules](/docs/egress-and-command-rules/) are checked on the address the
  request really goes to, parsed by the same code that sends it. Addresses with a user name in them
  (`https://evil.com?@api.github.com/`) are refused. Secrets only travel over HTTPS, except to your
  own computer. Paths are normalized, so `/repos/../admin` doesn't pass a `/repos` rule. Redirects are
  never followed; the agent gets the new address and has to make a new call, which is checked again.
  The address a site's name points to is checked when Keylo connects, so a name aimed at your own
  computer, a private network (for wildcard rules) or a cloud metadata service is refused. Rules
  allow ports 443 and 80 unless they name another.
- **Only your tools.** [Command rules](/docs/security/command-isolation/) run the program directly,
  with no shell, so nothing can be chained on. The program is pinned to the path where you allowed
  it; a copy planted earlier on your `PATH` is refused. Options that make a tool run another program
  (`git -c`, `--upload-pack`, `ssh -o ProxyCommand`, npm install scripts, and more) are refused, and
  variables that load code are removed.
- **Its own shell.** An agent running `keylo run` in its own terminal doesn't ride your unlocked
  session: when Keylo sees an agent's markers, an agent among the parent processes, or no terminal
  at all, using a value needs a fresh check.
- **Its settings file.** Connected agents get a reference to their key, not the key itself; the key
  stays sealed by your OS.
- **Its own powers.** Inside [`keylo shell`](/docs/keylo-shell/#files-the-agent-cant-change), on
  Linux and macOS, an agent can't edit its settings, hooks or MCP server lists, your shell startup
  files, git hooks or the programs on your `PATH`, so it can't give itself new tools or plant
  something that runs later. That's the kind of attack behind the 2026 Cursor and Claude Code
  settings bugs (CVE-2026-50548, CVE-2026-50549, CVE-2026-33068). Changes it could still make are
  undone when the sandbox ends.
- **After untrusted input.** Once an agent's session has read an API response, downloaded something,
  or reported outside content, a change, a new site or command, or a new secret asks you, even
  within its key. See [After untrusted input](/docs/security/agent-access/#after-untrusted-input-keylo-asks).
- **What's left:** a key with scope **all** and no expiry, or a secret with no rules. Redaction
  catches values in output, not a value a program is coaxed into writing to a file. An allowed site
  that echoes a value somewhere else.
- **Harden:** scope and expire every key; put site and tool rules on every secret an agent can
  reach, naming the tool itself rather than `npx` or `bash`; keep cards, bank details and IDs
  [app only](/docs/app-only/) (the default); run agents in [`keylo shell`](/docs/keylo-shell/).

### A program running as you

Malware, or an agent you started outside `keylo shell`, running under your own account.

Any code running as you shares your identity. The identity check proves "you were here recently",
not "this program is you". While the vault is unlocked, Keylo **can't tell your own program from one
you started**. That's a ceiling for every local secrets manager, and Keylo is built around it:

- **Reveal is never ambient.** Showing or copying a value needs a fresh check from the command line.
  Plain-text export and bulk import are in the app only.
- **Agents don't ride your session** (above), and every rule change asks.
- **The change window.** After you approve a change to a secret, more changes go through for a
  minute ([change window](/docs/security/unlocking/#changes-in-a-row)). In that time a program could
  add, edit or delete secrets, never read them or touch a rule. `keylo config change-window-minutes
  0` closes it.
- **Edits behind Keylo's back don't count.** Access keys and rules are
  [signed](/docs/security/signed-policy/). Deleting the signing key or the signatures falls back to
  the most restrictive settings, because a record inside the vault keeps protection on. Putting back
  an older signed copy is caught by its counter. Turning protection off takes your approval.
- **`keylo shell`.** Runs an agent as a [lesser principal](/docs/security/command-isolation/#the-sandbox)
  that can't ride your unlock, without your exported credentials, with credential folders hidden.
  On Windows, it runs in a job it can't leave, and its lock records can't be deleted while it runs.
- **What's left:** the agent checks are signals; a program that hides them looks like you. A secret
  with no command rule can be used by any program while the vault is unlocked. On Windows,
  `keylo shell` has file isolation and a kernel network limit only with `--isolate-fs`, a preview
  AI agents can't run in yet. Without it, its network limit relies on the program honoring the
  proxy, and a program started through Task Scheduler, WMI or COM runs outside it. On a computer with sync,
  malware could use this device's keys to approve or remove a device. With **basic** policy signing,
  malware aimed at Keylo could re-sign policy. Once you approve a program for an SSH key in the
  [SSH agent](/docs/ssh-agent/), that program can sign with the key until the approval ends, to any
  server the key may sign in to. A key with no allowed hosts can sign in anywhere. Its allowed hosts
  are checked against `known_hosts`, which malware running as you could edit.
- **Harden:** `hello = always` or a short session; command rules on every secret an agent can reach;
  scoped, expiring keys; `keylo shell`; presence-level policy signing; a master passphrase so a locked
  vault is closed.

### Malware with admin or root

- **What it can do:** read any process's memory, unseal anything your OS seals for you, install a
  keylogger, and watch you unlock.
- **What stops it:** nothing in any app. Keylo's values are only in memory while used, and a locked
  vault with a master passphrase stays closed until you type it, but the next time you unlock,
  it's there.
- **Harden:** keep your OS updated, don't run as admin day to day, and treat a compromised computer
  as compromised: rebuild it, then change your important passwords from a clean device.

## Phones

### A malicious app on your phone

Another app tries to get Keylo to fill your passwords into it, or to sign in with your passkey.

- **What stops it:** Keylo's fill screen only answers requests that Android or iOS made for it. A
  request another app forges is refused. The import screen used to move logins to another password
  manager accepts only a real import request.
- **Matching:** an app is matched by its package name *and* signing certificate. A website address
  counts only when it comes from a browser Keylo recognizes. A login guessed from an app's name
  (`com.paypal.something`) shows as **Possible match** and never fills in one tap. "You chose it
  here before" is remembered per app and certificate.
- **Passkeys:** an app gets a site's passkey only if the site's `assetlinks.json` lists that app and
  certificate, or you confirm it's the real app once.
- **Web profiles** (name, email, address) fill without unlocking only into a recognized browser or an
  app you've filled before.
- **What's left:** you confirming a look-alike app.
- **Harden:** install apps from their real publishers; read the **Possible match** and "can't confirm
  this app" warnings.

### A phishing site or look-alike app

- **What stops it:** logins are matched to the site you saved them for, grouped by the
  [Public Suffix List](https://publicsuffix.org/). That means `evil.github.io` doesn't match a login
  for `victim.github.io`, and `bank.com.evil.net` doesn't match `bank.com`. On iPhone, the system
  tells Keylo the site; on Android, only recognized browsers can. Passkeys are tied to the site by
  design. In the browser extension, Keylo writes a passkey's client data with the origin from the
  browser's own address for the tab (never from the page), and accepts a relying party id only at or
  under that page's registrable domain, never a public suffix or an IP address.
- **Warnings:** in the browser, Keylo also flags a page that looks like it's passing itself off as one
  of your sites: an address that hides its real site before an `@`
  (`https://accounts.google.com@hacker.com`), one of your sites inside someone else's address
  (`google.com.login-secure.xyz`), a name one or two letters off or spelled with lookalike characters
  (`g00gle.com`, Cyrillic letters), or a bare public IP address. It compares against the sites of
  your own logins, inside the app. On a flagged page the extension's mark in the field gets a red frame and every
  password action is refused: fill, copy from search, a suggested password and its draft. You can
  go ahead only by approving it in the Keylo app's own window, with your identity check each time,
  for that one action on that one address, for a minute. There is no "fill anyway" in the page.
- **What's left:** a login saved for the wrong site, you picking a login by hand on a phishing page,
  or you approving a flagged page in Keylo.
- **Harden:** use passkeys where a site offers them. If Keylo doesn't suggest a login on a page
  you expected it to, or warns you about a page, stop and check the address.

## Browsers

These apply when you use the [browser extension](/docs/browser-extension/). It fills logins in Chrome,
Edge and Brave through the Keylo app, which keeps the vault and makes every decision.

### A web page in your browser

A page tries to get Keylo to fill a login into it: a phishing copy of a real site, or a real site
with a script injected into it.

- **What stops it:** the Keylo app, not the extension, decides which logins belong to a page. It
  matches the page's address to the login's saved website by registrable domain (the
  [Public Suffix List](https://publicsuffix.org/)), the same rules as on your phone. Only `https`
  pages count, plus plain `http` on `localhost`. Plain `http` on a private network address
  (`192.168.x.x`, `10.x.x.x`, `.local`) fills only with your consent in the app, each time; plain
  `http` anywhere else never. An IP address or a bare name matches only itself, and a port saved with
  the login must match. Before releasing a login, the app also checks where the page's form sends it
  (its `action` and the button's `formaction`): plain `http` is refused, and so is a lookalike of one
  of your sites. The fill refuses if the form's destination changes after that check.
- **Search and copy:** the popover's search returns names, usernames and sites only, never values, and
  a search result is never filled. Copying a password goes through the app, with the identity check
  (or your session) and Keylo's clipboard clearing, and is recorded in Activity.
- **Suggested passwords:** the app generates them (the extension has no generator of its own). Filling
  one saves it at once as a draft login in the **Drafts** folder, through the app's normal write path,
  so a failed sign-up doesn't lose it.
- **Clicks:** values go out only after a trusted click or key press in the extension's own popup or
  menu. The menu is an extension page in a frame inside a closed shadow root, at a random address,
  so the page can't read it, script it or click it. It refuses to fill when the page covers or hides
  it (IntersectionObserver v2, in Chromium browsers). The fill runs only in the frame Keylo checked,
  and only if that frame is still on the origin Keylo checked. It refuses in a browser that reports automation
  (`navigator.webdriver`).
- **What's left:** a page on the login's real site can read what's filled into its own form, like
  any password manager's fill. A site that serves other people's content from its own domain counts
  as that site.
- **Harden:** save each login with the exact sign-in address. If Keylo doesn't offer a login where
  you expected it, check the address bar before typing anything.

### A compromised browser extension

The Keylo extension itself is changed, or another program pretends to be it.

- **What stops it:** the browser starts the `keylo` helper only for Keylo's extension ids, listed in
  the host's manifest: the id of a copy you load yourself (fixed by the key in its manifest), the ids
  the Chrome Web Store and Edge Add-ons gave Keylo, and its Firefox add-on id. The stores sign what
  they publish, and only Keylo's developer account can publish under those ids. The helper forwards requests to
  the Keylo app over its local channel and checks the app's program first. The app answers only the
  `keylo` program installed beside it, and only for Keylo's extension ids. Safari starts no helper:
  it hands the extension's messages to the app extension inside Keylo.app (sandboxed), which reaches
  the app over a socket in Keylo's app group container. Before it sends anything it asks the macOS
  kernel about the process answering: its code signature must be valid, signed by the same Apple
  team as the app extension, with Keylo's bundle id. The kernel checked that signature when the
  process started, and only Apple's certificate for a team gives a program that team's id. The app
  answers that socket only for the app extension inside its own bundle.
- **Linking:** a browser profile gets nothing until you link it: the extension and the app show the
  same code, and you approve it with your identity check. The app keeps only a hash of the link's
  token, in the [signed config](/docs/security/signed-policy/), so a program that writes Keylo's
  files can't link itself. Unlinking stops the token at once.
- **What's left:** a changed extension that's linked can ask for the logins of any site you open in
  that browser, while Keylo is unlocked, and each answer is recorded in Activity as that browser. It
  can search the names, usernames and sites of your logins (never their values), copy a username to
  the clipboard, copy a password only after the identity check (or within your session), and save or
  update draft logins in the **Drafts** folder. It can't read any other secret, and it can't approve a
  flagged page: that takes your answer in the app's own window and your identity check. A program running as you can start the
  helper too, but without a link token it gets only a password generator, whether Keylo is open
  and unlocked, and a link request that waits for your approval. See [A program running as you](#a-program-running-as-you): one that can read the browser's
  storage can read the token.
- **Harden:** install the extension only from Keylo's release or a browser store; set Keylo to ask
  every time (`hello = always`) so each fill needs your identity check; unlink browsers you don't use
  in **Settings → Browser**.

## Network and cloud

### A hostile network

Public Wi-Fi, a compromised router, or anyone on the path.

- **What stops it:** secrets only go over HTTPS (TLS with a post-quantum key exchange, see
  [Post-quantum](/docs/security/post-quantum/)). Plain `http://` is refused except to your own
  computer. Sync files are encrypted end to end before they leave your device, and pairing moves
  nothing over the network: you carry the code yourself.
- **What's left:** a site you allowed that is itself compromised.

### Your cloud storage account

Sync goes through a folder you pick (OneDrive, Dropbox, iCloud Drive, Google Drive). Anyone with that
account, or the provider itself, can read, change, delete or hold back the files there. Keylo treats
the folder as untrusted. See [Sync](/docs/sync/).

- **Reading:** everything is encrypted with AES-256-GCM before it's written. The folder never holds
  the key. Names, values, rules and device names are all inside the encryption.
- **Changing:** every device file is signed by the device that wrote it, and checked against a
  signed list of your devices (the roster). A forged file, or one device's file written over
  another's, is ignored.
- **Rolling back:** every device file has a sequence number. An older copy put back is refused and
  reported. A device that hasn't synced in 14 days is flagged, since held-back files look like that.
- **Far-future versions:** a change dated more than a day ahead is ignored, so nobody can pin a
  secret forever with a huge version.
- **Activity logs:** each device's [shared activity](/docs/sync/#shared-activity) is encrypted under
  a key derived from the vault key, and each block is signed with the device's own key and names the
  block before it. A changed, reordered or forged block is left out, and a file put in another
  device's name doesn't verify. A file started over can't take back entries other devices already read.
- **What's left:** the provider can see how many devices you have, roughly how big your vault is,
  and when you sync. The size and timing of the monthly activity files show roughly how much each
  device uses Keylo. It can stop sync by deleting the folder. On Android with Google Drive, Keylo
  needs access to your Drive files to find the folder.

### A leaked join code

- **What stops it:** a join code works once, for one device, and expires after 24 hours. It only lets
  a device ask to join. It gets nothing until you approve it, after an identity check, on a device
  you already trust.
- **What's left:** you approving a device you don't recognize.
- **Harden:** never send a join code over email or chat. Approve only a device whose name you expect,
  right after you added it.

### A lost or compromised paired device

- **What stops it:** remove it from any other device. It's taken off the roster, and a new vault key
  goes only to the devices left, encrypted to each one. It can't read anything written after that,
  and anything it writes is ignored. The next time it syncs, it's told it was removed. A removal is
  for good: a device that was offline follows it when it catches up, and never trusts the removed
  device again. If it finds that your devices disagree about who was removed, it stops syncing until
  you add it again from a device you trust.
- **Changes it made:** while it was trusted, a device can't loosen rules on your other devices on its
  own. Looser site, tool and app-only rules wait for your review on each device; tighter ones apply
  at once. A sync that would delete more than half your secrets is held unless the device says you
  confirmed it, and every device saves a backup before applying a large delete.
- **What it did:** **Activity → All devices** and the panic button show what each device shared
  about its own use, so you can see which device read a secret and when. Bursts of reads and reads at
  unusual hours on another device are flagged.
- **What's left:** it keeps everything it had before you removed it. A device that was offline may
  stop syncing until you add it again. Keep every device up to date. A secret moved out of a folder
  that has rules arrives without them and without a review. A compromised device can leave its own
  reads out of what it shares, so its shared activity shows what it chose to report, not proof of
  what it didn't do. Its activity that was read before you removed it stays.
- **Harden:** after removing a device, change the passwords that matter. Set rules on the most
  important secrets themselves, not only their folder. Remove devices you no longer use.

## Everyday exposure

### Shoulder-surfing and the clipboard

- **What stops it:** values stay hidden until you reveal them. Copies clear themselves (30 seconds by
  default) and skip clipboard history and cloud clipboards. On phones,
  copies are marked sensitive and stay on the device.
- **Harden:** a shorter `clipboard-seconds`.

### Copies elsewhere

- **Backups** are encrypted with your backup password (Argon2id).
- **Headless vaults** on servers are encrypted under their own passphrase. The server's disk, and the
  passphrase held for the session while **keep in sync** is on, are the weak points.
- **Harden:** publish only what a server needs; keep backup files somewhere private.

## Known limits

Everything Keylo doesn't stop today, in one place:

- **The same-user ceiling.** While unlocked, a program running as you can use any secret without
  rules, and can hide the signs that it's an agent.
- **Admin or root malware** beats every app, Keylo included.
- **A command that uses a secret has the value.** Keylo passes it as an environment variable or a
  temp file, so the program can do anything with it. Redaction hides exact values, and the
  encodings Keylo itself writes, in what comes back. A value the program changes (base64, reversed,
  hashed), writes to a file, or sends somewhere else gets past it, and values under 4 characters
  aren't hidden. [Command rules](/docs/egress-and-command-rules/) limit which programs get a value.
- **The Windows installer isn't code-signed yet.** Check it with its
  [checksum or attestation](/docs/install/#verify-a-download). The macOS app and all in-app updates
  are signed.
- **`keylo shell` on Windows** has file isolation, write protection and a kernel network limit only
  with `--isolate-fs` (an AppContainer preview that AI agents, PowerShell and Git Bash can't run in
  yet). Without it: no file isolation or write protection, a cooperative network limit, and programs
  started through Task Scheduler, WMI or COM aren't contained.
- **`keylo shell` on Linux without bubblewrap** (Landlock only) lets UDP and DNS out, can't block a
  Docker socket, and only undoes changes to git hooks and agent settings in the working folder after
  the run.
- **Inside `keylo shell`, site rules are whole sites.** The proxy can't see inside HTTPS, so path
  and method rules don't apply there, and any site the sandbox can reach is a place it could send
  data. Sites that front many others (some CDNs) may also carry traffic meant for another site.
- **Passcode fallback on phones, by default.** Your phone passcode opens Keylo, and new fingerprints
  or faces don't lock Keylo out. Turn on [Require biometrics](/docs/mobile-app/#require-biometrics) to
  close this. Then a change to your fingerprints or face locks you out too, until you reinstall and
  restore from a backup or sync.
- **iPhone background lock** is effectively capped at about 30 seconds by iOS.
- **An old copy of the vault keeps its old key.** Changing your master passphrase (or the
  [panic button](/docs/panic-button/)) replaces the vault key, so a copy taken earlier can't read
  anything saved after. That copy still opens with the old passphrase and shows what it held then.
- **Removed devices keep what they had.** Removing one protects new data, not old.
- **Trust on first use when updating sync.** When you update from a version before device approval,
  any device that had the old linking code can ask to be approved, and Keylo can't tell whose it is.
- **A trusted device with malware** can approve or remove devices.
- **Shared activity is self-reported.** A device can leave entries out of its own log; signatures only
  stop it forging or changing another device's. And every device you sync can see how and when the
  others use your secrets. Turn on **Keep activity on this device** where that's too much.
- **Secrets moved out of a ruled folder** don't get a sync review.
- **A linked browser profile** can ask for the logins of any site it opens while Keylo is unlocked.
  Unlink browsers you don't use.
- **Screen lock without the app.** A lock and unlock with no `keylo` command in between isn't seen
  when the app isn't running.
- **Redaction is for accidents.** A command can still print a value in a form the redactor doesn't
  know: reversed, hashed, compressed, encrypted, encoded twice, or in pieces. See
  [what redaction catches](/docs/security/agent-access/#what-redaction-catches).
- **The programs an entry names are a hint, not proof.** Keylo reads the chain of programs that
  asked, and the agent among them, from the OS. But a program running as you can rename itself, run
  from a renamed copy, or be started by something else, and the log then shows what it chose. See
  [Who asked](/docs/security/agent-access/#who-asked).
- **The activity log is tamper-evident, not tamper-proof.** A program running as you that can unseal
  its key (as it could read your vault while unlocked) can rewrite it, and putting back an older copy
  of both the log and its chain record isn't detected. `keylo log verify` catches edits by anything
  else.

## How Keylo was reviewed

Keylo's code had a full internal review in December 2026: the desktop app and command line, the
agent broker, sync, and the phone apps. The findings were fixed, each with a test that reproduces
the attack, and what remains is listed under [known limits](#known-limits).
Keylo hasn't had an outside penetration test yet. Found something? See
[Reporting a problem](/docs/security/#reporting-a-problem).

No layer covers every case. That's why the [security score](/docs/security/) looks at the
combination rather than any one setting.
