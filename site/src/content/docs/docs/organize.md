---
title: Move and organize
description: Folders, icons, moving and renaming secrets, folder descriptions and pins.
---

## Folders

Folders can hold other folders: `Work/AWS` is the `AWS` folder inside `Work`. A folder can have an
icon and a color, and its secrets and subfolders use them unless they set their own.

In the app, your folders are listed beside the search on the **Secrets** page. Choose one to show
only its secrets. The **Folders** page is where you create, nest, rename, restyle, pin and delete
folders. Open it from the top bar, from the folder count in the footer, or by right-clicking a folder
in the list. See [Folders](/docs/desktop-app/#folders).

When you delete a folder, you can keep what's inside: its secrets and subfolders move up one level,
into the folder above. Or delete everything in it.

On your phone, open a folder from **Folders** and tap the palette at the top to change its icon and
color. See [Icons and colors](/docs/mobile-app/#icons-and-colors).

## Icons

In the app, click a secret's icon at the top of its page to change its icon and color. It's also
under **Icon and color** when you edit it. A folder's is on the **Look** tab of the Folders page. Pick one of Keylo's icons, or use a picture:

- **Upload image**: choose a picture on your computer, or paste one.
- **Use the website's icon**: Keylo gets the site's own icon. It shows when the secret has a
  website. On a folder, pick one of the sites of the logins in it, or a site its rules let agents
  send to. With just one site, there's nothing to pick.
- **Paste an image address**: an `https://` address of a picture.

Keylo contacts a site only when you click, and only that one site. It never fetches icons on its
own, on import or for a whole list. It uses `https://` only, and it won't connect to your own
computer or your local network. It accepts PNG, JPEG, GIF, WebP and ICO pictures, but not SVG.

Your choice stays until you change it. To go back, pick another icon, or **Auto** to use the
folder's or type's.

## Moving and renaming

A secret's full name includes its folder, so moving a secret and renaming it are the same thing.

**In the app:**

- Open a secret and choose **Move to folder…**.
- Choose **Select** on the Secrets page, pick several secrets, then **Move to folder…**.
- Drag secrets onto a folder in the folder list.
- On the **Folders** page, drag secrets or folders onto any folder, or choose **Move to…**. Press
  **F2** to rename. **Ctrl+Z** undoes a move or a rename.

**From a terminal:**

```bash
keylo mv github-token dev/github/token      # rename and move one secret
keylo mv api-key Billing/                   # move into a folder, keep its name
keylo mv old-team/ new-team/                # move a folder and everything in it
keylo mv a b c Archive/                     # move several secrets
keylo mv old-team/ new-team/ --dry-run      # see what would change first
```

When you move a secret, everything in Keylo that points at it follows: access keys, pins, sandbox
settings, published headless secrets and folder rules. References outside Keylo, such as a
`keylo run` command in a script, don't change. If a secret already exists at the new name, Keylo
stops, unless you choose to replace it (`--overwrite`, or **Replace the secrets already there**).

Moves sync to your other devices.

## Folder descriptions

A folder can have a short description, up to 280 characters, such as "App Store Connect keys for the
iOS release". It's shown in the app and to agents, which helps them pick the right secret. Don't put
secrets in it.

- **App:** on the **Folders** page, pick the folder, then **Look → Description**.
- **Terminal:** `keylo folder describe Work/AWS "Production AWS keys"`.

## Files as secrets

A secret's value can be a file, such as a certificate (`.p12`, `.pfx`), a Java keystore or a key
file, up to 4 MB.

- **App:** **From file…** when adding a secret, or drop the file on the window.
- **Terminal:** `keylo set cert --file ./server.p12`.

A binary file can only be used as a file: `keylo run --file VAR=NAME` writes it to a private
temporary file and gives the program its path. See
[Run a command with a file](/docs/agents/#files).

### View photos and PDFs

Keep scans of a passport or driver's license, or a signed PDF, as secrets too. The app shows them
right in the secret: choose **View photo** or **View PDF**, after Windows Hello or Touch ID. Click
the picture to see it larger. It's hidden again when you close the secret or Keylo locks.

Keylo shows only photos (PNG, JPEG, GIF, WebP) and PDFs. Keys, certificates, keystores and archives
are never shown on screen, even if they're named like a photo. Use **Save to file** for those.

### Identity

The **Identity** type keeps a person's name and address, with photos of their driver's license or
state ID (front and back), passport and Social Security card. Each photo is a card you click to add a
picture or drop one on. Keylo shrinks it to a sensible size.

Identity secrets are [app only](/docs/app-only/) by default, so agents and the command line can't
reach them. Only the photos are encrypted. The name and address can be searched. The photos show after Windows
Hello or Touch ID, with a license's front and back side by side. On the phone you can view them; add
or change them on your computer.

### Web profile

A **Web profile** keeps the details you type into forms: your name, email, phone, company and
address. They aren't secrets, so you can search them, but they're still encrypted in the vault like
everything else. Its **Private notes** are kept like a password: shown only when you ask. They're
optional: you can save a profile with just a name or an address. On Android, Keylo [fills them into forms](/docs/mobile-app/#fill-names-and-addresses)
without asking you to unlock. Keep one for home and one for work.

In **Settings → Secret types**, your own types can have **Photo** fields too. Name a pair
"Badge (front)" and "Badge (back)" to show them side by side.

## Dates

Each secret shows four dates at the bottom of its page:

| Date | What it means |
|---|---|
| **Added** | When you added it. |
| **Password changed** | When its password last changed. For a secret without a password, this is **Value changed**: when its key, token or other secret value last changed. |
| **Last used** | When it was last shown, copied, filled, used in a command or used by an agent. With [sync](/docs/sync/), uses on your other devices count too. |
| **Updated** | When anything about it last changed, even just its icon. |

Keylo started keeping the first three in this version. For an older secret, **Added** says "before" the
oldest date Keylo has. **Last used** starts from the uses already in your activity log.

A folder's dates come from the secrets in it. Sort a folder by any of these dates on the Secrets page.
The password check lists passwords you haven't changed in over a year, and secrets you haven't used in
over a year, in case you no longer need them.

## Pins and recent secrets

Pin a secret or folder to keep it at the top of the Secrets page. To pin a folder, right-click it in
the folder list, or use **Look → Pin to the top of Secrets** on the Folders page. Pins and recent
secrets are per device and don't sync.
