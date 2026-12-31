---
title: Import, export and backup
description: Bring your passwords in from another password manager, take them out again, and keep an encrypted backup.
---

Importing and exporting passwords happen in the Keylo app, behind your identity check. They're not
on the command line, so a script or agent can't quietly dump your vault. Backups work in both. The
[mobile app](/docs/mobile-app/) can import, back up and restore too. It can also move logins
straight to and from another password manager on the same phone, which is the easiest way to
switch: see [The easiest way: start on your phone](#the-easiest-way-start-on-your-phone).

## The easiest way: start on your phone

You don't need an export file. Bring everything into Keylo on your phone, then sync it to your other
devices.

1. [Install Keylo](/docs/install/) on your phone.
2. Bring in your passwords straight from the other app:
   - **Android:** open **Settings → Import from another app → Choose an app**, and pick the app.
     This works with Chrome's saved passwords (Google Password Manager) and 1Password. Keylo shows what
     it found before anything is added.
   - **iPhone (iOS 26 and later):** in Apple Passwords or another password manager, choose
     **Export**, then pick **Keylo**.
3. Turn on sync on the phone (**Settings → Sync your devices → Start syncing here**), then add your
   computer and tablet. See [Start on a phone or tablet](/docs/sync/#start-on-a-phone-or-tablet).

Why this way is better:

- **Your passkeys come too.** Most export files leave them behind.
- **No plain-text file.** An export file holds every password unencrypted until you delete it.
- **You import once.** Sync brings everything to your other devices.

Logins, passkeys, one-time codes and notes move this way. Use an export file instead when:

- You don't use Keylo on a phone, or your iPhone is older than iOS 26.
- The other app can't share with Keylo. On Android, Keylo tells you when no app on your phone can.
- You want more than logins: a 1Password 1PUX file also brings cards, SSH keys and other kinds of
  items, with each vault as a folder.
- Your passwords are saved only in a browser on your computer.

## Import from another password manager

1. Export your passwords from the other app. From 1Password, export as 1PUX to keep your vaults
   and your cards, notes and other items. From Bitwarden, export as JSON to bring your passkeys, cards and identities too.
   From Proton Pass and Dashlane, choose the `.zip` file they save. From Enpass, export as JSON.
   From KeePass, KeePassXC or KeePassDX, skip this step: Keylo opens the database itself. Other apps
   export a CSV file.
2. In Keylo, open **Settings → Backup & import → Import passwords**, then click **Browse…** and
   choose the file.
3. Review what Keylo found, change any choices, then import.

| From | Where to export (menus vary by version) |
|---|---|
| Chrome, Edge, Brave | the browser's password settings, "Export passwords" |
| Google Password Manager | passwords.google.com, Settings, "Export passwords" |
| Firefox | `about:logins`, the ⋯ menu, export |
| Bitwarden | Export vault, as `.json` (brings passkeys, cards and identities too; not "JSON (Encrypted)") or `.csv` |
| 1Password | the desktop app's Export, as `.1pux` (keeps vaults and item kinds) or CSV |
| LastPass | Advanced options, Export |
| KeePass, KeePassXC, KeePassDX | nothing to export: choose the database itself (the `.kdbx` file) |
| Apple Passwords | the Passwords app's File menu, export |
| Proton Pass | Settings, Export, **without** encryption: a `.zip` (keeps vaults, folders, cards, identities and extra fields) or CSV |
| Dashlane | Settings, Export, as CSV: a `.zip` holding your logins, notes, payments and IDs (choose the `.zip`, or one of the files in it) |
| Enpass | File, Export, as `.json` |
| mSecure | Settings, Export, as CSV |
| RoboForm | the desktop app's Options, Import & Export, Export, as CSV |
| AliasVault | Settings, Import / Export, Export to CSV |

- Keylo recognizes the format from what's in the file. Any CSV with a password column works.
- Each row becomes a login, or a secure note. A row with only notes is a note. A row with a
  website or username but no password is a login you can add the password to later. Folders, groups and tags become folders, with their
  subfolders: a 1Password tag or Bitwarden folder like `Work/Cloud` becomes that folder path.
- **If you choose a folder for the import, everything goes inside it.** The export's own folders, and
  a `/` in a title, become subfolders of yours: importing into `From Bob` puts a `Work/github` row
  at `From Bob/Work/github`, never next to your own `Work` folder. Leave the folder empty to keep the
  export's folders as they are, which is how a Keylo export comes back with the same names. Parts
  named `.` or `..` are dropped; Keylo doesn't allow them as folder names.
- **1Password's 1PUX export** keeps more. Each vault becomes a folder (like `Personal` or `Work`),
  and each item keeps its kind: logins, passwords, secure notes, credit cards, bank accounts,
  databases, servers, email accounts, API keys, SSH keys, software licenses, Wi-Fi routers and crypto
  wallets come in as those types. Kinds Keylo has no type for, like passports and memberships, come
  in as secure notes with every field written out. Documents (files) aren't imported. Archived items
  come in tagged `archived`. A 1Password CSV has no vaults, so its first tag is the folder.
- **Proton Pass, Dashlane, Enpass, mSecure, RoboForm and AliasVault** keep what they can. Logins,
  notes, credit cards, bank accounts, SSH keys and Wi-Fi networks come in as those types, and Proton
  Pass identities as **Identity**. Kinds Keylo has no type for, like passports and Dashlane's IDs,
  come in as secure notes with every field kept. Vaults, folders, Dashlane's categories and
  mSecure's groups become folders. Extra fields come in as [custom fields](#custom-fields), hidden
  ones hidden, and a login's extra websites as **Other website** fields. Proton Pass email aliases
  come in as notes tagged `alias`, and an AliasVault alias's name, gender and birth date as custom
  fields. Items in the trash, attached files and Proton Pass passkeys aren't imported. An encrypted
  Proton Pass export can't be read: export it again without encryption.
- **Everything you import is tagged with where it came from**: `1password`, `bitwarden`, `lastpass`,
  `keepass` (or `keepassxc` from a CSV), `apple-passwords`, `firefox`, or `browser` for Chrome, Edge and Brave. The export's
  own tags come along too. Search for `tag:1password` to see everything that came from 1Password.
  Once you've sorted an import, you can rename the tag or delete it from every secret at once: on
  the tag's page in the app, or with `keylo tag delete 1password`. See [Tags](/docs/organize/#tags).
- Chrome, Edge and Brave exports have no folders. Turn on **Organize into folders**, and logins
  with no folder go in one for their kind of site: Banking, Credit cards, Investing, Email,
  Password managers, Phone carriers, Government, Health, Work, Shopping, Social or Developer. It's on
  by default when the export has no folders. A site Keylo doesn't know stays at the top level. The
  review lists each folder with how many logins go in it: rename one, or untick it to leave its
  logins at the top level. Each new folder gets an icon for its kind, like a bank for Banking or a
  cart for Shopping; change it like any other. If you already have a folder by that name, they go in
  yours, and it keeps its look. Logins that
  come with a folder keep it, and nothing you already have moves. On your phone, it happens on its
  own when the export has no folders and you leave the import's folder empty.
- **A KeePass database** (`.kdbx`, or KeePass 1's `.kdb`) opens with the master password, key file
  or both that you use in KeePass. Keylo only reads it and never changes it. Each group becomes a
  folder, with its subgroups, and entries keep their tags. One-time codes come along, however
  KeePassXC, KeePass or its plugins saved them. KeePassXC's passkeys come along too. Other fields
  come along as [custom fields](#custom-fields). Expired entries are tagged `expired`.
  An entry that uses another entry's password or username gets the value itself: see
  [KeePass field references](#keepass-field-references).
  The recycle bin, the templates group, attached files and each entry's history aren't imported.
  Databases unlocked with a YubiKey (challenge-response) can't be opened yet: export a CSV instead.
- One-time code setups come across where the other app exports them. With
  [Keep 2FA codes separate](/docs/one-time-codes/#keep-2fa-codes-separate) on, a login with a password
  comes in without its code, and the import tells you which ones it left out.
- Passkeys come across from Bitwarden's JSON export and KeePassXC databases. Each becomes a passkey beside its login, and
  works on your phone like one Keylo made. Keylo uses P-256 passkeys, the kind nearly every site
  uses; any other kind is listed as skipped.
- Rows with nothing to keep (no password, username, website, notes or custom fields), and cards
  and identities in a CSV, aren't imported. The review lists them with the reason. Bitwarden's JSON
  export brings cards and SSH keys. Each identity comes in as an **Identity**, with its name and
  address. Its title, company, email, phone and username come in as custom fields, and its Social
  Security, passport and license numbers as hidden ones.
- On your phone, you can skip the file: Android and iOS 26 can move logins, passkeys, one-time codes
  and notes straight from another password manager. See
  [Move between apps on your phone](/docs/mobile-app/#move-between-apps-on-your-phone).

### Custom fields

Extra fields you added in the other app come along as the secret's own
[custom fields](/docs/concepts/#custom-fields), with their names, in their order. That covers
Bitwarden's custom fields, KeePass's extra fields, 1Password fields Keylo has no place for, custom
fields from an app that shares with your phone, and extra fields of items you import from a
[linked vault](/docs/linked-vaults/).

- **Hidden ones stay hidden.** A hidden field in Bitwarden, a protected one in KeePass or a concealed
  one in 1Password comes in hidden, so it's masked and read only after your identity check.
- **A Bitwarden CSV doesn't say which fields were hidden**, so all of its custom fields come in
  hidden. Show one and turn off **Hidden** in the editor if it isn't secret. Bitwarden's JSON export
  keeps the difference, so use it when you can.
- **Bitwarden's yes/no fields** come in as "Yes" or "No". Its linked fields only point to the
  username or password, which come in anyway.
- **An item with only custom fields** (no password, website or notes) comes in as a secure note that
  holds them.
- **A field named like one of the type's own** (say, "Website" on a login) gets " (custom)" added to
  its name, and a repeated name gets a number, so none is lost.

The review says how many custom fields each item keeps, like "3 custom fields kept (1 hidden)".

### KeePass field references

In KeePass, an entry can use another entry's value instead of its own copy, with a field reference
such as `{REF:P@I:46C9B1FFBD4ABC4BBB260C6190BAD20C}`. KeePassXC makes one when you clone an entry
and choose to reference the username and password. Keylo has no references, so the import copies
the value in. The two entries don't stay linked: change the password in one place in Keylo, and
change it in the other too.

The import follows references the way KeePass does:

- **What a reference can bring in:** the title (`T`), username (`U`), password (`P`), website (`A`)
  or notes (`N`).
- **How it finds the other entry:** by its ID (`I`, the usual kind), or by the first entry whose
  title, username, password, website, notes or other field (`T`, `U`, `P`, `A`, `N`, `O`) contains the text.
- **Anywhere in a field:** a reference can be part of a longer value, like `{REF:U@I:…}@example.com`,
  and a reference to an entry that itself uses a reference works too.
- **Entries in the recycle bin** can be the target, though they aren't imported themselves.

If Keylo can't find the entry a reference points to, the review says so. A password is then left
empty, so you can type it in, rather than saved as the reference's text. Any other field keeps the
text as it was. Other KeePass placeholders, such as `{USERNAME}` or `{S:Field}`, aren't filled in: they
come across as written.
### The review

Before anything is written, Keylo checks every row against your vault the way
[Doctor](/docs/doctor/) does: logins by site and username,
everything else by value, never just by name. Each row lands in one of these groups. Click a group
to see only its rows.

| Group | What happens by default | Your other choices |
|---|---|---|
| New | Added | Skip |
| Already have | Skipped, even if yours has another name | Add anyway |
| Different password | Yours gets the imported password. Your old one is kept in its earlier passwords. | Keep mine, or keep both |
| Another account | Added under a clearer name, like "GitHub (jo-personal)". Yours stays as it is. | Skip |
| Duplicate inside | Two rows in the export for the same login become one, with the newer password. The other goes to its earlier passwords. | Keep both |

The line at the bottom sums it up before you import. Nothing of yours is written over without a
choice, and a login for a different account never replaces yours, even when the names match.

:::caution
The export file holds every password in plain text. Delete it when you're done, and empty the
recycle bin. Keylo can delete it for you after importing: tick **Delete the export file** next to
the import button. It's off until you tick it. A KeePass database is encrypted, so Keylo
never offers to delete it: keep it until you're sure everything came across.
:::

### Icons for what you imported

Importing never contacts a website. In the app, if the import added logins with a website, a
banner at the top of the window offers to get their icons. Click **Get website icons** and Keylo
starts right away, showing its progress in the banner. When it's done, click **Review icons**, leave
out any that look wrong, and click **Keep**. Nothing is kept before that. Addresses that look unusual
are left out; you can include them from **Settings › Website icons**. Or close the banner to skip it.
See [Icons for many secrets at once](/docs/organize/#icons-for-many-secrets-at-once).

## Import files

Turn files into secrets, one per file, named after the file. Use **Import → Files…** or
**Import → Folder…** in the top bar. In the Import panel, use **Add files** and **Add a folder** to
add more. Keylo spots SSH keys, database
addresses, API tokens and passwords, and lets you change each name, type and folder before
importing. An export from a password manager goes to the password import instead, so its logins come
in one by one. A file whose value you already have under another name is skipped, and the result says
which secret has it. Links (shortcuts and symbolic links) aren't followed: a folder you import can't
pull in a file from somewhere else, such as your cloud credentials. They're listed as skipped.

## Export to another password manager

**Settings → Backup & import → Export passwords** writes a file in one of three formats. You can
export everything or one folder (with its subfolders).

| Format | For |
|---|---|
| Bitwarden | A CSV for Bitwarden, and other apps that import a Bitwarden CSV. Keeps folders, one-time codes, notes and other fields, custom fields included. |
| Browser | A CSV for Chrome, Edge, Firefox, Apple Passwords, KeePassXC and most other password managers. Name, website, username and password, with other details (custom fields too) in the note. |
| KeePass database | An encrypted `.kdbx` file for KeePassXC, KeePass, KeePassDX, Strongbox and other KeePass apps. Keeps the most: see below. |

The two CSV formats hold every value in plain text. Save the file somewhere that doesn't sync, and
delete it after importing. In a CSV, a login with more than one website exports the first as its
website and lists the others with its other details. Linked secrets and files aren't exported.

### Export to KeePass

The KeePass format is the one to choose if you're leaving Keylo, or want a copy you can open
without it. The file is encrypted, so it's safe to keep.

1. Choose **KeePass database**, and type a password for the file, twice. It needs at least 10
   characters. The wand makes a memorable passphrase for you.
2. Choose where to save it. Keylo checks it's you (Windows Hello, Touch ID or your passphrase)
   before writing it.
3. Open the file in your KeePass app with that password. Keylo can't recover the password, so keep
   it somewhere safe: a [paper copy](#print-a-paper-copy) works well.

What goes in:

- Each folder becomes a group, with its subfolders inside.
- A login's username, password, website, notes and tags go in KeePass's own fields. Its other
  websites become `KP2A_URL_1`, `KP2A_URL_2` and so on, which KeePassXC and Keepass2Android use.
- One-time codes go in the `otp` field, where KeePassXC and KeePassDX show the code.
- Every other field keeps its name, such as a card's number or a server's host. Secret fields stay
  hidden. So do custom fields: each one is a KeePass field with its name, and a hidden one stays
  protected.
- Passkeys use KeePassXC's passkey fields, so KeePassXC can sign in with them.
- Photos and files (a keystore, a `.p12`) become attachments.

Linked secrets (1Password, AWS and other vaults) and each secret's history aren't exported. The
file uses KDBX 4 with Argon2id, which every current KeePass app opens.

A name, username, website, note or folder that starts like a spreadsheet formula (`=`, `+`, `-`, `@`)
gets a `'` in front, so opening the file in Excel or Google Sheets can't run it. Keylo's import takes
the `'` off again. Passwords and one-time codes are written exactly, so they import correctly: open
the file in a text editor rather than a spreadsheet.

## Backups

A backup is one encrypted file with everything: every secret's value and details, folders, custom
types and icons. It opens on any computer, on Windows, macOS or Linux, and in the mobile app.

- **App:** **Settings → Backup & import → Back up** and **Restore**.
- **Mobile app:** **Settings → Backup**. See [Back up and restore](/docs/mobile-app/#back-up-and-restore).
- **Terminal:**

  ```bash
  keylo backup ~/keylo-2026-12-04.keylo             # asks for a password, twice
  keylo restore ~/keylo-2026-12-04.keylo --dry-run  # see what it would do
  keylo restore ~/keylo-2026-12-04.keylo
  ```

- The password needs at least 10 characters, and can't be an obvious one. The app can make a strong
  one for you.
- [App-only](/docs/app-only/) settings come back with a restore.
- Restoring skips secrets you already have, unless you choose to replace them (`--overwrite`).
- Making a backup always asks for your identity check.

:::danger[There's no recovery]
If you lose the backup's password, the backup can't be opened. Keep the password somewhere other
than Keylo. On your phone you can [print it](#print-your-master-passphrase) right after making the
backup.
:::

A backup is your recovery kit if you forget your master passphrase or lose a computer. If you
[sync](/docs/sync/), your other devices are a second copy.

## Print a paper copy

For the passwords you can't afford to lose, keep a copy on paper, in a safe or a fire box, where no
lost phone or broken computer can take it with it.

- **App:** **Settings → Backup & import → Print a paper copy**.
- **Mobile app:** **Settings → Paper copy**.

Your pinned secrets and important accounts (email, bank and others, as the
[password check](/docs/desktop-app/#the-passwords-page) rates them) start selected. Select anything else you want on
the page, or clear what you don't. To print every secret of one kind, such as all your cards or Wi-Fi
networks, choose its type above the list, then **Select all**.

A login prints its website, username, password and one-time code setup key, plus its notes, where
recovery codes usually are. Other types print their own fields, such as a Wi-Fi network's name and
password. Custom fields print after them, the hidden ones marked like a password. Photos and
linked secrets are left out.

Passkeys are never printed. Nobody can type a passkey back in, and the page would hold its private key.
For an account you sign in to with a passkey, keep its recovery codes in a note and print that.

- Printing always asks for your identity check first, like a plain-text export.
- Keylo opens your computer's or phone's print dialog and saves no file. If you choose **Save as
  PDF** there, that file isn't encrypted: print it, then delete it.
- Each printed secret shows **printed** in its activity.

:::caution
Anyone who reads the paper can sign in as you. Keep it locked away. When you change one of those
passwords, print a new copy and shred the old one.
:::

Your [emergency code](/docs/reference/configuration/#emergency-code) isn't on this page. Keylo shows
it only once, when you make it, and prints it then on a page of its own. Keep that page with your
paper copy.

## Print your master passphrase

When you set or change your master passphrase in the desktop app, Keylo offers to print it before
you go on. When you make a backup on your phone, **The backup you just made** has **Print the
password**. The page holds only that one password, with the date, so you can keep it apart from the
computer or the backup file.

When you make an [emergency code](/docs/reference/configuration/#emergency-code), Keylo offers to
print it the same way.

### Restore onto a fresh vault

If your vault is missing, damaged, or you can't unlock it, Keylo's recovery screen does this for
you. Choose **Restore from a backup file**, pick the file and type its password. Keylo checks the
password first. Then it keeps the old vault file aside (as `keylo.db.damaged-<time>`, or `vault.db.damaged-<time>` on Linux), starts a new
vault and restores the backup into it. On the desktop unlock screen, **Forgot your passphrase?**
leads to the same choice, and to your emergency code if you made one. On a phone, the lock screen offers it.

From a terminal:

```bash
keylo recover --new-vault        # keeps the old file aside, starts a new vault
keylo restore ~/keylo-2026-12-04.keylo
```

See [When the vault can't open](/docs/reference/troubleshooting/#when-the-vault-cant-open).

### Open a backup without Keylo

You don't need Keylo to get your secrets back. The [backup format](/docs/reference/backup-format/) is
public, and a small separate tool opens a backup with only its password. You still need the password:
nothing opens a backup without it.
