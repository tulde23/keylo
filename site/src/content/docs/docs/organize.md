---
title: Move and organize
description: Folders, moving and renaming secrets, folder descriptions, pins and icons.
---

## Folders

Folders can hold other folders: `Work/AWS` is the `AWS` folder inside `Work`. A folder can have an
icon and a color, and its secrets and subfolders use them unless they set their own.

In the app, your folders are listed beside the search on **Home**. Choose one to show only its
secrets, or pin it to keep it at the top. **Manage folders** creates, nests, renames, restyles and
deletes folders. Drag a folder onto another to nest it.

## Moving and renaming

A secret's full name includes its folder, so moving a secret and renaming it are the same thing.

**In the app:**

- Open a secret and choose **Move to folder…**.
- Choose **Select** on Home, pick several secrets, then **Move to folder…**.
- Drag secrets onto a folder in the folder list.
- In **Manage folders**, drag a folder, rename it, or choose where to move it.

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

- **App:** **Manage folders**, then the folder's **Description**.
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

For the details on the card itself, use the **Identity** type: number, name, date of birth, and when
it was issued and expires.

## Pins and recent secrets

Pin a secret or folder to keep it at the top of Home. Pins and recent secrets are per device and
don't sync.
