---
title: Sync your devices
description: Keep the same secrets on your computers, phones and tablets, through a folder in your own cloud storage.
---

Sync is optional. When you turn it on, each device writes its own encrypted file into a folder you
choose, and reads the other devices' files. Keylo has no server: the folder lives in storage you
already use, and that service only ever sees encrypted files.

- **Computers only:** any synced folder works: Google Drive, iCloud Drive, OneDrive, Dropbox, a
  network share, or Syncthing.
- **With a phone or tablet:** use a folder in **Google Drive** (Android, iPhone or iPad) or **iCloud Drive**
  (iPhone), so the device can reach it too. This works with phones only, too: no computer needed.

<figure class="diagram" data-diagram="sync">
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 820 300" role="img" aria-label="Each device writes its own encrypted, signed file into a folder in your cloud storage and reads the others. The storage service only sees encrypted files. A device counts only once you approve it, and only files signed by an approved device are read.">
<defs><marker id="sync-a" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#C4B5FD"/></marker><marker id="sync-r" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#F87171"/></marker><marker id="sync-m" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#8C869B"/></marker></defs>
<rect x="270" y="90" width="280" height="120" rx="10" fill="#14121B" stroke="#2A2635" stroke-width="1"/>
<text x="410" y="130" font-size="13.5" fill="#F4F2FA" text-anchor="middle" font-weight="600">Sync folder</text>
<text x="410" y="147" font-size="11.5" fill="#B8B2C8" text-anchor="middle">in Google Drive, iCloud Drive…</text>
<text x="410" y="164" font-size="11.5" fill="#B8B2C8" text-anchor="middle">keylo-sync.json</text>
<text x="410" y="180" font-size="11.5" fill="#B8B2C8" text-anchor="middle">devices/&lt;id&gt;.keylo-sync (one each)</text>
<rect x="20" y="20" width="190" height="60" rx="10" fill="#1D1A27" stroke="#3A3548" stroke-width="1"/>
<text x="115" y="46" font-size="13.5" fill="#F4F2FA" text-anchor="middle" font-weight="600">Windows PC</text>
<text x="115" y="64" font-size="11.5" fill="#B8B2C8" text-anchor="middle">writes devices/pc…</text>
<rect x="20" y="210" width="190" height="60" rx="10" fill="#1D1A27" stroke="#3A3548" stroke-width="1"/>
<text x="115" y="236" font-size="13.5" fill="#F4F2FA" text-anchor="middle" font-weight="600">Mac</text>
<text x="115" y="254" font-size="11.5" fill="#B8B2C8" text-anchor="middle">writes devices/mac…</text>
<rect x="610" y="110" width="190" height="80" rx="10" fill="#1D1A27" stroke="#3A3548" stroke-width="1"/>
<text x="705" y="138" font-size="13.5" fill="#F4F2FA" text-anchor="middle" font-weight="600">Phone or tablet</text>
<text x="705" y="155" font-size="11.5" fill="#B8B2C8" text-anchor="middle">writes its own file;</text>
<text x="705" y="172" font-size="11.5" fill="#B8B2C8" text-anchor="middle">reads the others</text>
<path d="M212,56 L266,110" fill="none" stroke="#C4B5FD" stroke-width="1.6" marker-end="url(#sync-a)"/>
<text x="250" y="62" font-size="12" fill="#D0CBDD" text-anchor="start" stroke="#17151F" stroke-width="4" paint-order="stroke">write</text>
<path d="M212,236 L266,196" fill="none" stroke="#C4B5FD" stroke-width="1.6" marker-end="url(#sync-a)"/>
<text x="240" y="236" font-size="12" fill="#D0CBDD" text-anchor="middle" stroke="#17151F" stroke-width="4" paint-order="stroke">write</text>
<path d="M606,150 L554,150" fill="none" stroke="#C4B5FD" stroke-width="1.6" marker-end="url(#sync-a)"/>
<text x="580" y="142" font-size="12" fill="#D0CBDD" text-anchor="middle" stroke="#17151F" stroke-width="4" paint-order="stroke">write</text>
<path d="M266,128 L214,72" fill="none" stroke="#8C869B" stroke-width="1.6" stroke-dasharray="5 4" marker-end="url(#sync-m)"/>
<path d="M266,180 L214,222" fill="none" stroke="#8C869B" stroke-width="1.6" stroke-dasharray="5 4" marker-end="url(#sync-m)"/>
<text x="410" y="236" font-size="12" fill="#B8B2C8" text-anchor="middle">The service sees only encrypted files:</text>
<text x="410" y="254" font-size="12" fill="#B8B2C8" text-anchor="middle">AES-256-GCM under the vault key.</text>
<text x="610" y="230" font-size="12" fill="#B8B2C8" text-anchor="start">Each file is signed by its</text>
<text x="610" y="248" font-size="12" fill="#B8B2C8" text-anchor="start">device. Only devices you</text>
<text x="610" y="266" font-size="12" fill="#B8B2C8" text-anchor="start">approved are read.</text>
</svg>
<figcaption>No Keylo server is involved. Solid arrows write a device&#x27;s own file; dashed arrows read the others.</figcaption>
</figure>

:::caution
A join code works once, for one device, and expires after 24 hours. It only lets a device ask to
join: it gets nothing until you approve it. Still, show the code only to the device you're adding.
Don't send it by email or chat, and don't save it in the sync folder.
:::

## On your first computer

1. Open **Settings → Sync** and choose **Start syncing**.
2. Pick a new, empty folder inside your synced storage, for example `G:\My Drive\Keylo`.
3. Give this device a name, and start.

From a terminal: `keylo sync create "G:\My Drive\Keylo"`.

## Add another computer

1. On the first computer, choose **Add a device**, then **Show the code**. Keylo checks it's you
   first, then shows a QR code and the code to type, side by side.
2. On the other computer, open **Settings → Sync → Join another device**, choose the same folder
   (as it appears on that computer), and type the code.
3. The new computer shows **Waiting for approval**. Nothing syncs to it yet, and nothing it sends
   applies.
4. Back on the first computer, Keylo asks you to approve the new one as soon as it joins (keep
   **Settings → Sync** open). Choose **Approve**, and confirm it's you. Approve on the computer that showed the code: only it can
   check the request.

Approving adds the computer to your list of devices, and the new device gets the vault key and your secrets on its next sync.

<figure class="diagram" data-diagram="sync-join">
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 820 400" role="img" aria-label="A device that already syncs, a computer or a phone, shows a one-time code. The new device joins with it and sends a request with its own public keys, then waits. Nothing it sends applies yet. On the device that showed the code, you approve the request with an identity check. That device adds the new device to the signed list of devices and sends it the vault key, encrypted to the new device&#x27;s own keys. On its next sync, the new device gets the key and your secrets.">
<defs><marker id="sync-join-a" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#C4B5FD"/></marker><marker id="sync-join-r" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#F87171"/></marker><marker id="sync-join-m" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#8C869B"/></marker></defs>
<rect x="30" y="10" width="200" height="40" rx="10" fill="#1D1A27" stroke="#3A3548" stroke-width="1"/>
<text x="130" y="35" font-size="13.5" fill="#F4F2FA" text-anchor="middle" font-weight="600">New device</text>
<rect x="310" y="10" width="200" height="40" rx="10" fill="#14121B" stroke="#2A2635" stroke-width="1"/>
<text x="410" y="35" font-size="13.5" fill="#F4F2FA" text-anchor="middle" font-weight="600">Sync folder</text>
<rect x="590" y="10" width="200" height="40" rx="10" fill="#1D1A27" stroke="#3A3548" stroke-width="1"/>
<text x="690" y="35" font-size="13.5" fill="#F4F2FA" text-anchor="middle" font-weight="600">A device that syncs</text>
<line x1="130" y1="52" x2="130" y2="372" stroke="#2E2A3B" stroke-width="1.5" stroke-dasharray="4 4"/>
<line x1="410" y1="52" x2="410" y2="372" stroke="#2E2A3B" stroke-width="1.5" stroke-dasharray="4 4"/>
<line x1="690" y1="52" x2="690" y2="372" stroke="#2E2A3B" stroke-width="1.5" stroke-dasharray="4 4"/>
<path d="M686,86 L134,86" fill="none" stroke="#8C869B" stroke-width="1.6" stroke-dasharray="5 4" marker-end="url(#sync-join-m)"/>
<text x="410" y="78" font-size="12" fill="#D0CBDD" text-anchor="middle" stroke="#17151F" stroke-width="4" paint-order="stroke">1  one-time code, by QR or typed</text>
<path d="M134,132 L406,132" fill="none" stroke="#C4B5FD" stroke-width="1.6" marker-end="url(#sync-join-a)"/>
<text x="270" y="124" font-size="12" fill="#D0CBDD" text-anchor="middle" stroke="#17151F" stroke-width="4" paint-order="stroke">2  asks to join, with its own keys</text>
<rect x="30" y="150" width="200" height="48" rx="10" fill="#14121B" stroke="#6B5A22" stroke-width="1"/>
<text x="130" y="170" font-size="12.5" fill="#FCD34D" text-anchor="middle" font-weight="600">Waiting for approval</text>
<text x="130" y="187" font-size="11.5" fill="#FCD34D" text-anchor="middle">nothing it sends applies</text>
<path d="M414,176 L686,176" fill="none" stroke="#C4B5FD" stroke-width="1.6" marker-end="url(#sync-join-a)"/>
<text x="550" y="168" font-size="12" fill="#D0CBDD" text-anchor="middle" stroke="#17151F" stroke-width="4" paint-order="stroke">3  the request shows up</text>
<rect x="590" y="194" width="200" height="48" rx="10" fill="#1A1527" stroke="#3B2A63" stroke-width="1"/>
<text x="690" y="214" font-size="12.5" fill="#F4F2FA" text-anchor="middle" font-weight="600">4  You approve it</text>
<text x="690" y="231" font-size="11.5" fill="#B8B2C8" text-anchor="middle">with an identity check</text>
<path d="M686,270 L414,270" fill="none" stroke="#C4B5FD" stroke-width="1.6" marker-end="url(#sync-join-a)"/>
<text x="550" y="262" font-size="12" fill="#D0CBDD" text-anchor="middle" stroke="#17151F" stroke-width="4" paint-order="stroke">5  adds it to the device list;</text>
<text x="550" y="292" font-size="12" fill="#D0CBDD" text-anchor="middle" stroke="#17151F" stroke-width="4" paint-order="stroke">vault key, sealed to its keys</text>
<path d="M406,326 L134,326" fill="none" stroke="#C4B5FD" stroke-width="1.6" marker-end="url(#sync-join-a)"/>
<text x="270" y="318" font-size="12" fill="#D0CBDD" text-anchor="middle" stroke="#17151F" stroke-width="4" paint-order="stroke">6  key, then your secrets</text>
<text x="410" y="392" font-size="12" fill="#B8B2C8" text-anchor="middle">The code works once, for one device, and expires after 24 hours. It can&#x27;t open anything itself.</text>
</svg>
<figcaption>A device only gets your secrets after you approve it on a device that already syncs.</figcaption>
</figure>

From a terminal: `keylo sync code` on the first computer, `keylo sync join FOLDER` on the other,
then `keylo sync approve DEVICE` on the first.

If a device you don't recognize asks to join, don't approve it. [Remove it](#removing-a-device)
instead, which turns the request down.

The joining computer keeps the secrets it already has. If both have a secret with the same name but
different contents, the joining computer's copy is kept as a [conflict](#when-two-devices-change-the-same-secret).

## Start on a phone or tablet

You don't need a computer to sync. A phone or tablet can start syncing, then add your other devices.

1. Open Keylo, then **Settings → Sync your devices**, and choose **Start syncing here**.
2. Choose an empty folder:
   - **Android:** tap **Choose in Google Drive…** and sign in with Google. Open the place you want,
     then tap **Make a folder here**, or pick an empty folder.
   - **iPhone and iPad:** tap **Choose in Files…**, then pick or make a folder in iCloud Drive, or in
     Google Drive (install the Google Drive app first so it shows up in Files).
3. Give the device a name and choose **Start syncing**.

To add another device, see [Add a device from a phone or tablet](#add-a-device-from-a-phone-or-tablet).

## Add a phone or tablet

1. On a device that already syncs, choose **Add a device** and show the code. It shows a QR code
   and the code to type.
2. On your phone or tablet, open Keylo, then **Settings → Sync your devices**, and choose **Join my
   other devices**.
3. Choose **Scan the QR code** and point the camera at the other device's screen. Or type or paste
   the code.
4. Choose the folder:
   - **Android:** tap **Choose in Google Drive…**, sign in with Google, allow Keylo to use your Drive,
     and pick the sync folder. Keylo marks the folder that holds its sync files.
   - **iPhone:** tap **Choose in Files…**, then pick the folder in iCloud Drive, or in Google Drive (install
     the Google Drive app first so it shows up in Files).
5. Give the device a name and choose **Join**. It waits for approval.
6. On the device that showed the code, Keylo asks you to approve it as soon as it joins. Approve
   it and confirm it's you. The new device notices within seconds and starts syncing.

On Android, Keylo talks to Google Drive directly, and only uses its access to read and write Keylo's
files in the folder you picked. See [Privacy](/privacy/).

## Add a device from a phone or tablet

A phone or tablet that syncs can add your other devices, as a computer does.

1. On the phone, open **Settings → Sync your devices**, then **Add a device → Join code**. Confirm
   it's you with your fingerprint, face or screen lock.
2. The phone shows a QR code and the code as text. Scan the QR code with another phone or tablet,
   or type the code on the new device, or tap **Copy**. Keylo clears the clipboard after your usual
   time.
3. On the new device, join with the code and choose the same folder. A computer can join too:
   **Settings → Sync → Join another device**.
4. Keep the phone on the sync screen. As soon as the new device joins, the phone asks you to approve
   it. Tap **Approve** and confirm it's you. Only the phone that showed the code can approve it.

## When it syncs

- **Desktop:** every 30 seconds while Keylo is unlocked, and within seconds when another device's
  file changes. **Sync** in the top bar, beside Settings, syncs at once (so does `keylo sync`). It
  spins while a sync runs and its tooltip says when the last one was.
- **Mobile:** when you unlock, when Keylo comes back on screen, and while it's open. It doesn't sync
  in the background. The sync button beside Settings syncs at once.
- Keylo never syncs while locked.

## The sync status

The desktop app's footer shows the sync status, such as **Synced 2 min ago**, **Syncing…**,
**Sync held** or **Sync failed**. It also says when something needs you: **2 rule changes to
review**, **Waiting for approval** (this device isn't approved yet) or **1 device asking to join**.
Click it to open **Settings → Sync**.
`keylo sync status` shows the folder, the devices and the last result.

**Settings → Sync** lists your devices. Some may be marked:

- **Asks to join:** a device waits for you to approve it. Approve it, or turn it down if it isn't yours.
- **Hasn't synced since** a date two weeks or more ago: if you don't use that device anymore,
  [remove it](#removing-a-device).
- **Its file in the folder is older than one already seen:** your cloud storage put back an older copy of that
  device's file, for example after a restore, or held a newer one back. Keylo keeps what it already
  has and ignores the old copy. It clears once that device syncs again.

A change dated more than a day ahead of this device's clock is ignored, and the result says so.
Check the clock on your other devices.

## What syncs

**Syncs:** every secret with its value and details (its tags too), moves and renames, custom types, folders with
their icons, colors, descriptions and rules, uploaded icons, and your color theme. Whether a secret
or folder is [app only](/docs/app-only/) syncs too.

**Shared, not synced:** each device's activity. Your other devices can show it, but each keeps its
own log. See [Shared activity](#shared-activity).

**Doesn't sync:** access keys and what they cover, other settings (light or dark included), pins and
recent secrets. These belong
to each device, so an agent's key on one computer does nothing on another.
[Linked secrets](/docs/linked-vaults/) don't sync either. Each one stays on the device where you
made it, because another device may not have that vault's tool or be signed in to it.

Earlier versions of Keylo synced links. After you update, each device removes the links it got from
another device the first time it syncs. The device that made a link keeps it.

### Rule changes from your other devices

A change to a secret's or folder's [rules](/docs/egress-and-command-rules/) made in Keylo on another
device works like this:

- **A change that makes rules tighter applies right away.** For example, a new or narrower allowlist,
  or turning on app only.
- **A change that makes rules looser waits for your review on this device.** For example, a wider or
  removed allowlist, a folder's rules removed, or turning app only off. The app shows the
  **Review** banner for settings changed outside Keylo, and the sync result says how many changes
  wait. On a phone or tablet, **Settings → Sync** shows a count, and **Rule changes to review** lists
  each one (see [the mobile app](/docs/mobile-app/#review-rule-changes-from-your-other-devices)). Until you accept, the rules you last approved here still apply, and agents can't use a
  secret whose change waits.

Why ask again? A device you trust could be one that malware took over. It can't loosen your rules
everywhere without you.

A change made outside Keylo, such as someone editing Keylo's files by hand, also waits for your
review, and it's never sent to your other devices. See [Signed policy](/docs/security/signed-policy/#sync).

## When two devices change the same secret

If two devices change different things before they sync, Keylo merges them. For example, a new value
on one device and new notes on the other both stay, and so do a login's username changed on one and
its password on the other. Folders and types merge the same way: an icon changed on one device and a
new folder made on another both stay.

If both devices change the same field in different ways, the newest change wins on every device. For
a secret, the other version is kept. The desktop app shows a banner, **Resolve**, that opens **Resolve sync conflicts**. For each secret you can keep the current
version, use the other device's, compare the values, or keep both under separate names. Nothing is
lost without you choosing.

The mobile app shows a banner too, and **Settings → Sync conflicts**. For each secret, choose
**Keep this** on the version you want. See [The mobile app](/docs/mobile-app/#when-a-secret-changed-in-two-places).

## When many secrets are deleted at once

Deleting a secret deletes it on every device. But some syncs are **held**, because they look like a
reset or broken device rather than something you did:

- a sync that would delete more than half of your secrets (and more than five);
- a sync that would delete **every** secret this device had synced, even just one or two;
- a sync from a device whose vault is empty while its last sync had secrets.

A device that lost its vault never deletes your secrets on your other devices. The same holds the
other way: if another device's changes would delete all of this device's secrets, this device holds
too. The app says how many secrets are missing on this device and aren't synced, and offers:

- **Review and delete everywhere…**: check the list and confirm, and they're deleted on every
  device. Keylo saves a backup of them first.
- **Restore them**: bring them back on this device from the sync folder.

The mobile app shows the same choices. From a terminal: `keylo sync --delete-missing` or
`keylo sync --restore-missing`.

If a device's vault is lost or damaged, its recovery screen offers **Restore from sync**. Keylo
starts a new vault there and, on the next sync, brings back everything that device had from the sync
folder, the way a new device gets everything when it joins. It publishes no deletions. See
[When the vault can't open](/docs/reference/troubleshooting/#when-the-vault-cant-open).

When you confirm a large deletion on one device, each of your other devices also saves a backup of
those secrets before it deletes them. Only a deletion you confirmed gets this far: an unconfirmed
one is held on the device that made it.

The backups are in the `sync-backups` folder of [Keylo's data folder](/docs/reference/configuration/).
Each is a regular Keylo backup: restore it in **Settings → Backup**. Its password is the
**password for copies of deleted secrets**, which every device in your sync group shares. It's not
the password of backups you make yourself. Keylo shows it after checking it's you:
`keylo sync backup-password`, or **Show…** at the bottom of the Sync card in **Settings → Sync** in
the desktop app, or in Settings → Sync on your phone.

The password is made from the current sync key, so it changes whenever a device is removed. A
removed device never learns the new one, and seeing the password doesn't reveal the key. On each
device's next sync, Keylo re-encrypts its older copies to the new password. A copy it can't open
there is renamed to end in `-old` and keeps the password it had.

## Removing a device

There are two ways a device stops syncing:

- **Remove it from another device.** Use **Remove** on its card in **Settings → Sync**, or
  `keylo sync remove DEVICE`, and confirm it's you. Keylo takes it off your list of devices and makes
  a new vault key that only your other devices get. The removed device keeps the secrets it already
  had, but it can't read anything new. Its next sync says it was removed. Join codes that haven't
  been used stop working too. Removing a device that's waiting to join turns it down.
- **Stop syncing on this device.** Choose **Stop syncing on this device…** at the bottom of the Sync card in **Settings → Sync**, or
  `keylo sync leave`. This device leaves the list, and its secrets stay. The key doesn't change.

When you lose a device or stop trusting it, remove it from another device. Then change the passwords
that matter most, since it still has the secrets it had before.

A removal is for good. Your other devices never trust a removed device again, including a device that
was off or offline when you removed it: it catches up with the removal the next time it syncs.

To sync a removed device again, stop syncing on it, then join with a new code.

### When sync stops because your devices disagree

Rarely, a device that was away finds that your other devices disagree about which devices you
removed. Keylo can't tell which one to believe, so it stops syncing on that device and says so. It
applies nothing until you fix it:

1. On a device you trust, open **Settings → Sync**. Remove any device you don't recognize or no
   longer use.
2. On the device that stopped, choose **Stop syncing on this device…**. Its secrets stay.
3. Add it again with a new code from the device you trust.

Not sure which device to remove? The [panic button](/docs/panic-button/) shows how many secrets each
device read in the last 30 days, from the activity it shared. See [Shared activity](#shared-activity).

## Shared activity

Each device shares its activity (uses of your secrets and changes to your vault) through the sync
folder, so **Security → Activity** on your computer, and **Settings → Activity** on your phone, can
show **All devices** as well as **This device**. On the command line, `keylo audit --log --devices`
adds the other devices' entries, `keylo audit --readers` lists which devices read your secrets, and
`keylo audit --alerts` shows unusual reads.

- **How it's shared.** Each device writes only its own files, one per month, in the folder's
  `devices` folder. They're encrypted with your sync key, so only your devices can read them. Each
  device signs its entries with its own key, and adds to its file without changing what's there.
- **How it's read.** When a device syncs, it reads the other devices' files, checks the signatures,
  and keeps a copy of their entries in its own data folder. An entry that's changed, or signed by a
  device that didn't write it, is left out, and the app's diagnostics say so. An entry already read
  stays, even if that device later changes its file.
- **Removed devices.** A device you remove isn't read any more, and its files are deleted from the
  folder. What was already read from it stays, marked as from a removed device. It can't read
  activity written after it was removed.
- **Program paths stay on the device.** Each entry names the programs that asked and the agent among
  them. Their full paths can include your user name, so they aren't shared: other devices see the
  names only.
- **Clocks.** Entries dated more than a day ahead of this device's clock are left out, so a device
  with a wrong clock can't push its entries to the top.
- **How long.** As long as **Activity kept** in Settings → Security profile, up to a year. Each
  device deletes its own older months.
- **Keep activity on this device.** Turn this on in **Settings → Sync** (on a phone, at the
  bottom of **Activity**) to stop sharing this device's activity. It deletes what this device already shared from the folder. It still shows the
  other devices' activity. Activity from while it was on is never shared, even if you turn it off
  later.

What it can't do:

- **A device can leave things out.** Signatures stop a device from making up or changing another
  device's entries, but a device that's been taken over can leave its own uses out of what it
  shares. Absence from the log doesn't prove a device didn't read a secret.
- **It shows how you use your secrets.** Anyone with your sync key (every device you sync) can see
  which secrets each device used and when. If that's too much, keep activity on that device.
- **Phones download the last three months** of the other devices' activity, to save data. A
  phone shares the changes made on it, not each time you copy or fill a secret there.

## Updating from an earlier version

Older versions of Keylo trusted any device with the linking code. When you update:

1. The first device that syncs after updating starts your list of devices, with itself on it.
2. Each other device asks to be approved after it updates, and shows **Waiting for approval**. It
   syncs nothing until then.
3. Approve each one in **Settings → Sync** on any device that's already approved, including a phone
   or tablet, or with `keylo sync approve DEVICE`.

A device still on an older Keylo stops syncing and asks you to update it.

Keep all your devices up to date. Some protections, like making sure a removed device stays removed
on a device that was away, are strongest when every device runs the latest Keylo.

**Tags** came in Keylo 2.5.119. A device on 2.5.118 or older doesn't know about them: when it syncs a
tagged secret, it sends it back without its tags, and the tags are gone on every device. Update every
device before you add tags or import. Newer versions of Keylo keep the details a later version adds
to a secret when they save it, so what a later version adds won't be lost this way.

When you approve, check that every device asking is one of yours. Only devices that already had the
linking code can ask this way, but Keylo can't tell your device from someone else's that had the code.

## Limits

- **An approved device is trusted fully.** It can read and change every synced secret. Approve only
  your own devices, and remove the ones you no longer use.
- **Sync is for one person.** It isn't for sharing secrets with other people.
- How sync is encrypted is in [Encryption at rest](/docs/security/encryption/#sync).
