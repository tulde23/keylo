---
title: Privacy
description: What Keylo collects (nothing), what leaves your devices, and when.
tableOfContents: true
editUrl: false
---

_Last updated: December 12, 2026_

This policy covers the Keylo desktop app, the `keylo` command line, the Keylo mobile app ("Keylo
Vault"), the Keylo browser extension and this website. "We" means Admonis LLC, the company that makes Keylo. Using Keylo is also
covered by the [Terms of use](/terms/).

## The short version

- Keylo has **no account and no server**. We don't collect, receive or store your secrets or any
  information about you.
- Keylo has **no analytics, tracking, ads or crash reporting**.
- Your secrets stay on your devices, encrypted. If you turn on sync, encrypted files go to a folder
  **you** choose in your own cloud storage. We can't read them and never receive them.

## What stays on your device

Keylo keeps your vault in the app's own data folder on each device:

| Device | Where |
|---|---|
| Windows | `%LOCALAPPDATA%\Keylo` |
| macOS | `~/Library/Application Support/Keylo` |
| Linux | `~/.local/share/Keylo` |
| Android | the app's private storage, excluded from Android backups |
| iPhone | the app's private storage, excluded from iCloud and device backups |

Secrets are encrypted (AES-256-GCM): their values, and their **details** too (name, folder, type,
username, website, other fields and notes). The key is held by your operating system or your
device's secure hardware (Android Keystore, the iPhone's Secure Enclave). A few files, such as the
activity log and your pins, still name the secrets they're about, but never hold a value. See
[Encryption at rest](/docs/security/encryption/) for the details.

Keylo also keeps an activity log on each device. It records which secret was used or changed, when,
and by what. It never records values. It stays on the device and isn't synced.

The browser extension keeps only a link token in your browser's extension storage, so the Keylo
app knows the browser is one you linked. It reads the sign-in fields of the pages you visit to show
the Keylo icon, and it sends the page's address to the Keylo app on your computer to find that site's
logins. It sends nothing anywhere else. See [Browser extension](/docs/browser-extension/).

## When Keylo goes online

Keylo connects to the internet only in these cases:

### Update check (desktop only)

The desktop app checks for a new version a few seconds after it starts and every 6 hours. It
downloads `https://github.com/tulde23/keylo/releases/latest/download/latest.json` from GitHub. It
sends nothing about you or your secrets. GitHub sees the request like any download, including your
IP address. You can turn the automatic check off in **Settings → About**. The mobile app doesn't
check for updates; the app store does that.

### Sync (optional)

Sync is off until you turn it on. When it's on, each device writes one encrypted file to a folder
you choose and reads the others' files from it. The file is encrypted with a key that only your
devices have. Whoever stores the folder (Google, Apple, Microsoft or another service) sees only
encrypted files, their sizes and when they change.

- **On a computer**, Keylo writes to a normal folder on disk. Your own sync app (Google Drive,
  iCloud Drive, OneDrive, Dropbox, Syncthing…) moves the files. Keylo doesn't talk to those services.
- **On Android**, the folder is in Google Drive, and Keylo talks to Google Drive directly. You sign
  in with your Google account through Google's own sign-in screen and allow Keylo to access your
  Drive. Keylo asks for access to your Drive files because the sync files are created by Keylo on
  your computer, and Google's narrower permission only covers files the mobile app created itself.
  Keylo uses this access **only** to list folders while you pick the sync folder, and then to read
  and write Keylo's files in the folder you picked. It doesn't read, change or delete anything else.
  This happens on your device, between your device and Google. The sign-in token is kept in memory
  only, and we never receive it or your files.
- **On iPhone**, you pick the folder in the Files app (iCloud Drive, or another provider such as
  Google Drive). iOS moves the files. Keylo doesn't connect to the internet itself.

### Linking a phone or tablet

To link your phone or tablet, you scan a QR code that Keylo on your computer shows, or type or paste a join code that another of your devices shows.
The device uses the camera only to read that code. No picture is saved or sent anywhere.

The Android app scans the code with Google's ML Kit barcode scanner, which runs on the device. Google's
libraries may send Google basic diagnostic data about how the scanner runs, under
[Google's privacy policy](https://policies.google.com/privacy). Keylo doesn't send anything itself.

### Linked vaults (optional, desktop only)

If you link secrets to another vault (**1Password**, **Bitwarden**, **AWS Secrets Manager**, **Azure
Key Vault**, **Google Cloud Secret Manager**, **HashiCorp Vault** or **Doppler**), Keylo runs that
vendor's own command-line tool (`op`, `bw`, `aws`, `az`, `gcloud`, `vault` or `doppler`) on your
computer, signed in as you. That tool talks to the vendor. Keylo never sees your sign-in for it.

### Things you or your agents ask for

- **API calls with secrets.** When you or an AI agent uses `call_with_secrets`, Keylo sends that
  request to the address given, with the secret added. You can limit which sites each secret may be
  sent to.
- **Commands with secrets.** `keylo run` and `run_with_secrets` start the program you name. What
  that program does online is up to it.
- **Icons.** If you paste an image address as a secret's or folder's icon, Keylo downloads that
  image once.

## What we never get

We don't run any service that Keylo connects to, so we never receive your secrets, your secrets'
names, your sync files, your Google or Apple account details, your IP address, or any usage data.
There's nothing for us to sell or share.

## This website

keylo.dev is a website hosted by Cloudflare. It doesn't use cookies, analytics or trackers, and
its fonts are served from keylo.dev itself. Cloudflare handles the requests and may keep standard
server logs, under [Cloudflare's privacy policy](https://www.cloudflare.com/privacypolicy/).

When you click a download button, keylo.dev counts the download, then sends your browser to the
file on GitHub. The count holds only which file, the time, and the country and state or region
Cloudflare places the request in. We never see or keep your IP address, and nothing in the count
tells you apart from anyone else. The totals are public on the [downloads page](/stats/).

## Children

Keylo isn't aimed at children and doesn't knowingly collect anything from anyone.

## Deleting your data

Everything Keylo keeps is on your devices and in your own sync folder. Uninstalling the mobile app
removes its data. On a computer, uninstalling leaves your secrets in the data folder listed above,
so you can delete that folder too. To remove synced copies, delete the sync folder from your cloud
storage. On Android, you can remove Keylo's access to Google Drive in your
[Google account's connections](https://myaccount.google.com/connections).

## Changes and contact

If this policy changes, we'll update this page and its date. Questions:
[open an issue on GitHub](https://github.com/tulde23/keylo/issues). For security problems, see
[Support](/support/).
