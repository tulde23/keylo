---
title: Move and organize
description: Folders, tags, icons, moving and renaming secrets, folder descriptions and pins.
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

On your phone or tablet, open a folder from **Folders**, tap **Folder settings**, then **Icon and
color**. See [Icons and colors](/docs/mobile-app/#icons-and-colors).

## Icons

In the app, click a secret's icon at the top of its page to change its icon and color. When you
add a new secret, you can pick them under **Icon and color**. For a folder, open it on the Folders page and click its icon. Pick one of Keylo's icons, or use a picture:

- **Upload image**: choose a picture on your computer, or paste one.
- **Use the website's icon**: Keylo gets the site's own icon. It shows when the secret has a
  website. On a folder, pick one of the sites of the logins in it, or a site its rules let agents
  send to. With just one site, there's nothing to pick.
- **Paste an image address**: an `https://` address of a picture.

Keylo contacts a site only when you ask. It never fetches icons on its own or on import. It uses
`https://` only, and it won't connect to your own computer or your local network. It accepts PNG,
JPEG, GIF, WebP and ICO pictures, but not SVG. Keylo opens each picture itself and redraws it as a
new, plain picture, so nothing else a site puts in the file reaches the app.

Some logos are dark on a clear background, so they'd vanish in dark mode. Keylo puts those on a
light tile in dark mode, on your computer, phone and tablet.

### Icons for many secrets at once

In the app, **Settings › Website icons** gets the site's icon for every secret that
has a website and no icon yet. Secrets that already have an icon keep it. After an import, the app offers this
for just the secrets it added.

1. Click **Get website icons…**. Keylo shows how many secrets will get one.
2. Addresses that look unusual are held back: a bare network address, a name with letters that
   can imitate another name, an unusual port, or a user name built in. Tick **Include** to add one.
3. Keylo asks four sites at a time, and shows what's done, what's left and what it couldn't get.
   You can pause, stop, or close Settings while it works.
4. Look the new icons over. Click any that look wrong to leave them out, then **Keep**. Nothing
   changes until you do. An icon that matches another secret's but came from a different site is
   left out until you click it, so a look-alike login can't borrow a real one's icon.

Each site sees a visit from you, so it can tell you have an account there. Nothing about your
secrets is sent. Agents can't start it.

Your choice stays until you change it. To go back, pick another icon, or **Auto** to use the
folder's or type's.

## Several secrets at once

Choose **Select** on the Secrets page and pick the secrets (or **Select all**). **Move to folder…**
is on the bar; the rest are under **More**:

- **Add tag…** and **Remove tag…**.
- **Copy names**: their full names, folder included, one per line. Paste them into an agent's
  access list or a `keylo run` command. Only the names are copied, never the values.
- **Merge…**: pick two or more secrets that are really one account, like two logins for the same
  site. Keylo shows them side by side, the same way [Doctor](/docs/doctor/#combine-secrets-you-pick)
  does. Pick the one to keep, then **Combine**. On your phone or tablet, tap **Select**, tick them,
  then **Merge**.
- **Delete…**: Keylo lists what will go and asks you to confirm. Commands and agents that use them
  stop working, and it can't be undone.

## Moving and renaming

A secret's full name includes its folder, so moving a secret and renaming it are the same thing.

**In the app:**

- Open a secret and choose **More** (**…**), then **Move to folder…**.
- Choose **Select** on the Secrets page, pick several secrets, then **Move to folder…**.
- On your phone, tap **Select** above the list, tick the secrets (or **Select all**), then **Move to
  folder…**. To gather every passkey in one folder, filter by **Types → Passkey** first.
- Drag secrets onto a folder in the folder list, or onto **All secrets** to take them out of their
  folder.
- On the **Folders** page, open a folder, then drag secrets from its **Contents** onto any folder in
  the list. Drag a folder onto another to nest it, or choose **Move to…**. Press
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

## Tags

Tags are labels you put on a secret, beside its folder: `work`, `banking`, `shared-with-sam`. A
secret can have several, and a tag can be on secrets in any folder. Everything you import is tagged
with the app it came from, like `1password` (see
[Import](/docs/import-export-backup/#import-from-another-password-manager)).

- **Case doesn't matter.** `Work` and `work` are the same tag. A secret keeps the spelling it got
  first, and the tag list shows the spelling most secrets use.
- **Limits:** up to 16 tags on a secret, each up to 40 characters, and 256 bytes for all of them
  together. On Windows, Keylo keeps a secret's tags in one Windows Credential Manager field, and
  that's the most one field holds. The same limits apply everywhere, so tags sync as they are.
  Keylo tells you which limit you hit.

**In the app:**

- Open a secret and add tags under **Tags**: type one and press Enter (a comma works too). Click
  a tag's **×** to remove it. Click the tag to see every secret that has it.
- Your tags are listed under your folders beside the search, each with how many secrets have it.
  Click one to show only those secrets.
- On a tag's page, **Rename tag** changes it on every secret that has it, and **Delete tag** removes
  it from all of them. The secrets stay. You can also right-click a tag in the list.
- Choose **Select**, pick several secrets, then **More** → **Add tag…** or **Remove tag…**. A secret that has
  no room for another tag is skipped, and Keylo tells you which.

**On your phone:** open a secret to add or remove its tags. Tap a tag to see the secrets that have
it. Your tags are also listed under the search box: tap one to filter the list, and tap it again to
clear it.

**From a terminal:**

```bash
keylo tags                                  # every tag, with how many secrets have it
keylo tag add github-token work ci          # add tags to a secret
keylo tag rm github-token ci                # remove one
keylo tag set github-token work             # replace all of its tags
keylo tag add work --category Work/AWS      # tag every secret in a folder
keylo tag rename 1password imported         # rename a tag everywhere
keylo tag delete 1password                  # remove a tag from every secret
keylo list tag:work                         # the secrets with a tag
```

Search finds tags too: `tag:work` shows only secrets tagged `work`, and other words match tags as
well as names (see [Search](/docs/concepts/#search)). Agents see a secret's tags in `search_secrets`.

Tags sync with the secret. Keylo 2.5.118 and older don't know about tags: a device still on one of
those removes tags from the secrets it syncs, on every device. Update all your devices before you
use tags. See [Sync](/docs/sync/#updating-from-an-earlier-version).

## Folder descriptions

A folder can have a short description, up to 280 characters, such as "App Store Connect keys for the
iOS release". It's shown in the app and to agents, which helps them pick the right secret. Don't put
secrets in it.

- **App:** on the **Folders** page, open the folder, then click under its name.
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
the folder list, or open it on the Folders page and choose the pin at its top. Pins and recent
secrets are per device and don't sync.
