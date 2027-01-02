---
title: Privacy
description: What Keylo collects (nothing), what leaves your devices and when, and what this website counts.
tableOfContents: true
editUrl: false
---

_Last updated: December 22, 2026_

This policy covers the Keylo desktop app, the `keylo` command line, the Keylo mobile app ("Keylo
Vault"), the Keylo browser extension and this website. "We" means Admonis LLC, the company that makes Keylo. Using Keylo is also
covered by the [Terms of use](/terms/).

## The short version

- Keylo has **no account and no server**. We don't collect, receive or store your secrets or any
  information about you.
- The Keylo apps have **no analytics, tracking, ads or crash reporting**.
- This website **counts downloads**, without cookies and without your IP address. A count notes
  the file, roughly where you are, the site that sent you here, and your kind of system and
  browser. Nothing in it tells you apart from anyone else. See [This website](#this-website).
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

The browser extension keeps almost nothing. See [The browser extension](#the-browser-extension)
below.

## The browser extension

This covers the Keylo extension for Chrome, Edge, Brave, Firefox and Safari, wherever you got it
(the Chrome Web Store, Microsoft Edge Add-ons, Firefox Add-ons, inside the Mac app, or from GitHub).
It's a helper for the Keylo app on your computer. It has no server, no account, no analytics and no
network access of its own. **It never sends anything to us or to anyone else.**

**What it reads.** On the pages you visit, it looks at sign-in, sign-up and password-change forms:
the fields, their labels, the form's buttons and heading, and where the form sends to. It does this
only to show the Keylo icon in those fields and to fill them when you ask. When you send a form with a
password, it reads the username and password you typed, so Keylo can offer to save or update that
login. When a site asks for a passkey, it passes the request to Keylo. It doesn't read the rest of the
page, your browsing history, or pages without a form.

**Where that goes.** Only to the Keylo app on the same computer, through the browser's native
messaging (in Safari, through a part of Keylo.app). That includes the page's address, so Keylo can
find that site's logins. Nothing goes over the internet. The Keylo app decides what to send back,
and only for the page you're on, when you click.

**What it stores in your browser:**

- a link token, so the Keylo app knows this browser is one you linked;
- the sites where you chose **Never** when Keylo offered to save a login;
- while Keylo offers to save a login you just sent, that login, in the browser's memory for up to
  two minutes. It's gone when you answer, close the tab or quit the browser.

Your passwords and other secrets aren't stored in the browser. A fill's values go into the page and
aren't kept. Removing the extension removes everything it stored.

We don't sell, share or transfer any data from the extension, and we don't use it for advertising,
credit decisions or anything other than filling and saving your logins. See
[Browser extension](/docs/browser-extension/) for how it works.

## When Keylo goes online

Keylo connects to the internet only in these cases:

### Update check

The desktop app checks for a new version a few seconds after it starts and every 6 hours. It
downloads `https://github.com/tulde23/keylo/releases/latest/download/latest.json` from GitHub. It
sends nothing about you or your secrets. GitHub sees the request like any download, including your
IP address. You can turn the automatic check off in **Settings → About**.

The mobile app checks at most once a day, a few seconds after it opens, and when you tap **Check for
updates** in **Settings → Feedback & about**. You can turn the daily check off there. On iPhone and
iPad it asks Apple's public App Store lookup
(`https://itunes.apple.com/lookup?bundleId=dev.keylo.app`) for Keylo's current version. On Android
it asks the Google Play app on your phone. It sends nothing about you or your secrets. Apple or
Google sees the request, including your IP address. The store installs the update.

### Leaked passwords (optional, desktop only)

This is off until you turn it on in **Security → Passwords**. When it's on, **Check passwords** also
asks [Have I Been Pwned](https://haveibeenpwned.com/Passwords), a service we don't run, whether each
password is in a known data breach.

Keylo never sends a password, a username, a site or a name. It turns each password into a 40-character
code (a SHA-1 hash) on your computer and sends only the first 5 characters. The service answers with
every leaked code that starts that way, usually hundreds, and Keylo looks for a match on your
computer. The service sees those 5 characters for each password and your IP address, like any
website. We never receive any of it.

Keylo only asks when you choose **Check passwords**, never in the background.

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
- **Icons.** If you paste an image address as a secret's or folder's icon, or tap **Use the
  website's icon**, on your computer or your phone, Keylo downloads that image once, when you ask.

### Feedback and ratings

Keylo never sends feedback on its own. **Send feedback** opens a page on GitHub in your browser, or a
new message in your email app, with your Keylo version and system filled in. Nothing else from
Keylo is added, and you see all of it before you send. GitHub issues and discussions are public. If
you email support@keylo.dev, we get your email address and what you write, and use them only to
answer you.

Now and then, the phone app may show the store's rating prompt. Google Play or the App Store shows
it, and Keylo doesn't learn whether you rated it or what you gave. To space out the prompts, Keylo
keeps a small file on your device with when it last asked. It holds nothing about your secrets.

## What we never get

We don't run any service that Keylo connects to, so we never receive your secrets, your secrets'
names, your sync files, your Google or Apple account details, your IP address, or any data on how
you use the apps. We see only download counts, from this website, GitHub and the app stores.
There's nothing for us to sell or share.

## This website

keylo.dev is a website hosted by Cloudflare. It doesn't use cookies, trackers or anyone else's
analytics, and its fonts are served from keylo.dev itself. It counts downloads, as below, and
nothing else you do there. Cloudflare handles the requests and may keep standard
server logs, under [Cloudflare's privacy policy](https://www.cloudflare.com/privacypolicy/).

When you click a download button, keylo.dev counts the download, then sends your browser to the
file on GitHub. The count holds only:

- which file, and the time
- the country and state or region Cloudflare places the request in
- the keylo.dev page the button was on
- the name of the other website that sent you to keylo.dev, if one did (like `reddit.com`, never
  the page), and the tag of a tagged link you came in on (like `keylo.dev/?ref=reddit`)
- the kind of system and browser (like "Windows" and "Edge"), not their versions
- the first language your browser asks for
- whether the request came from a cloud or data center network
- whether your browser marked it as started by a person (a click or a tap), which tells people
  apart from crawlers, not one person from another

To know where you came from, the site keeps that website's name and the tag in your browser for
the current tab only (session storage, not a cookie), and adds them to the download link when you
click it. They're gone when you close the tab. We never see or keep your IP address, and nothing in
the count tells you apart from anyone else. The totals are public on the
[download stats page](/stats/).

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
[open an issue on GitHub](https://github.com/tulde23/keylo/issues), or email
[support@keylo.dev](mailto:support@keylo.dev). For security problems, see
[Support](/support/).
