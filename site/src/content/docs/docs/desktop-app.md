---
title: The desktop app
description: A tour of the Keylo app on Windows, macOS and Linux.
---

![The Keylo app's Secrets page: the folder list on the left, and a search box in the middle](../../../assets/screens/desktop-home.png)

Open **Keylo** from the Start menu, Applications or your desktop's app menu. Only one copy runs at a
time.

## Unlocking

Keylo opens locked. Choose **Unlock** (or press Enter) for your identity check. Keylo locks again
when your screen locks, and when your session ends.

With a master passphrase, you type it to unlock, or use Windows Hello, Touch ID or a
[security key](/docs/security-keys/) if you set one up. The unlock screen also has a **Forgot your passphrase?** link. Nobody can
recover a forgotten passphrase, but the link shows your ways back: restore from sync or from a
backup file onto a new vault, or start a new vault. The old vault file is always kept.

### When the vault can't open

If the vault is missing, damaged, was changed outside Keylo, or its key is gone, Keylo shows a
recovery screen instead of an empty list. It says what happened in plain words and offers:

- **Restore from sync**, when this computer syncs: a new vault that gets everything back from your
  other devices.
- **Restore from a backup file**: pick a `.keylo` file and type its password.
- **Start a new vault**: an empty vault, with a clear warning first.
- **Show the vault folder**, and a link to the help.

Each choice that replaces the vault keeps the old file as `keylo.db.damaged-<time>` (`vault.db.damaged-<time>` on Linux) and asks for
your identity check first. See [When the vault can't open](/docs/reference/troubleshooting/#when-the-vault-cant-open).

## The top bar

Each tab has an icon. Point at a tab to see what it's for. The same line shows under the page's
title.

- **Secrets**: find, add and use your secrets.
- **Folders**: organize secrets and set rules for each folder. See [Folders](#folders) below.
- **Agents** and **Apps** show when [How will you use Keylo?](/docs/security-profile/#how-will-you-use-keylo)
  is set to everything (the default).
- **Agents**: choose what AI agents can use, and run them in a sandbox. Connect AI apps, manage
  their access keys and sandboxes, and see or stop the Keylo programs running on this computer. See
  [Connect your AI apps](/docs/connect-agents/).
- **Apps**: programs that sign in with your passwords and one-time codes, such as a trading tool.
  They show up as icons on a desktop: double-click one to start it (no prompt: the click is your
  approval), and the dock shows what's running. Keylo starts them with only the secrets you pick. See [Apps Keylo starts](/docs/launch-apps/).
- **Security**: your setup score, password checks and activity: a setup score, a password check,
  duplicates to tidy up, the activity log and a password generator.
- The **ⓘ** beside a page or section title says what it's for, with a link to its guide here.
- On the right: the command palette (**Ctrl+K**, or **⌘K** on a Mac), **New**, **Import** (files, a
  folder, or items from another vault), **Lock** (**Ctrl+L**) and **Settings** (how Keylo locks,
  syncs and looks). On a Mac, **⌘,** opens Settings.

## Secrets

Type to search names, folders, usernames, notes, tags and other non-secret fields. Values are never
searched. **All secrets**, at the top of the folder list, lists every secret, with **Sort** and **Select**. Your folders are listed beside the search, then your tags, with your pinned folders and
secrets and your recent secrets below. Click a tag to show its secrets; right-click it to rename or
delete it everywhere (see [Tags](/docs/organize/#tags)).

A long folder list shows its first folders, then **Show N more folders**. **Show fewer** shortens it
again, and Keylo remembers your choice. Filtering shows every match. Subfolders start closed: open
one with its arrow, or with the Right arrow key. Pinned folders come first. Right-click a folder for
**Manage…** (opens it on the Folders page), **Add a sub-folder**, **Rename** and **Pin to the top**.

With a folder open, **New** files the new secret in that folder; you can still change it. **Sort**
orders its secrets by name, last used, newest, oldest password or recently updated. Keylo remembers
your choice. Under the folder's name are its dates: when its first secret was added, when something
in it last changed, and when one was last used.
**Manage folder** opens it on the Folders page.

Choose a secret to open its details. In a wide window they show in a panel beside the list, so you
can choose another secret without closing them. Drag the panel's left edge to make it wider or
narrower; Keylo remembers the width. Double-click the edge to reset it, and press Esc to close the
panel. In a narrower window, the details slide in over the list.

A secret opens on its **Details** tab: its fields, notes, tags and dates. The **Use** tab builds
a `keylo run` command for you to copy: pick the program (an installed app, a program file, or a
tool like `aws`), add its arguments, and choose the field and variable name. It warns you if the
secret's command rules would refuse that program. Some secrets offer a one-click start, like **Connect with psql** for a database. With no program picked, it shows a command that checks the value arrives. (The
tab isn't there if you use Keylo for passwords only.) The
**Rules** tab holds who can use it, where agents can send it, which commands can use it, and which
access keys cover it. Its label shows how many limits it has, or **App only**. The **History** tab
has its earlier passwords and its activity: each use and change, and who made it. From the details you can:

- copy the main value or any field (the clipboard clears itself after 30 seconds). Custom fields
  show after the type's own, a hidden one masked until you choose **Show**;
- show values, edit or pin it. **More** (**…**) has move, push to another vault and delete;
- click its icon to change its icon and color;
- add or remove its tags;
- see when it was added, when its password last changed, and when it was last used (see
  [Dates](/docs/organize/#dates)).

**New secret** (Ctrl+N, or ⌘N on a Mac) opens the editor, with a preview of the secret at the top. Pick a type from
the tiles (or **Something else?** for the rest), name it, and fill in its fields. A password field
shows how strong it is and has **Generate**. Numbers someone else gives you, like a card number,
a PIN or an API key's secret, don't. A saved one-time code shows its current code.
**Add field** adds a [custom field](/docs/concepts/#custom-fields): give it a name and a value, and
turn on **Hidden** if it's secret. The arrows reorder them, and **X** removes one. The bottom of the
editor says where it will be saved.

## Folders

The **Folders** page works like the Secrets page. Your folders are one list in the middle, with
subfolders under their parent. Filter it, or choose **New folder**. Secrets that aren't in a folder
are at the end, under **Not in a folder**.

Click a folder to open it. On a wide window it opens beside the list, and you can drag its edge to
resize it. On a narrower window it opens over the list. Press **Esc** to close it. At its top,
the pin keeps the folder at the top of the Secrets page, and **More** (**…**) has **Add a
sub-folder**, **Rename**, **Move to…** and **Delete…**. Click the folder's icon to change its icon
and color. For the icon, you can upload a picture or use the icon of a website in the folder. Keylo
contacts the site only when you click. See [Icons](/docs/organize/#icons). Click under its name to
add a description. It has two tabs:

- **Contents**: its subfolders and secrets. Tick secrets to move several at once, or drag them onto
  a folder in the list. While a folder is open, **New** in the top bar adds the secret to it.
- **Rules**: who can use the secrets, where agents can send them, and which commands can use them.
  A rule set on a folder above says which folder, with a link to it. See
  [Rules for a whole folder](/docs/egress-and-command-rules/#rules-for-a-whole-folder).
  If another device sent a change that gives agents more room, it waits here until you choose
  **Allow** or **Turn down**.

Folders sync with the rest of your vault. You set up sync in **Settings**. See [Sync](/docs/sync/).

To get there, choose **Folders** in the top bar, the folder count in the footer (it opens the folder
you're in), or right-click a folder in the list on the Secrets page.

| To | Do this |
| --- | --- |
| Make a folder | **New folder** above the list, or **More → Add a sub-folder** in an open folder. **Ctrl+Shift+N** makes one inside the open folder. Name it, choose where it goes and a color if you like, then **Create folder**. |
| Open a folder | Click it, or use the arrow keys and press **Enter**. |
| Rename a folder | Double-click it, or press **F2**. Press Enter to save, Esc to cancel. |
| Move a folder or secrets | Drag them onto any folder in the list, or onto a subfolder in an open folder's **Contents**. While you drag, drop on the bar above the list to move to the top level. The folder you hover over says what will happen, such as "Move 3 secrets here" or "Can't go inside itself". Or choose **Move to…** (**Ctrl+Shift+M**). |
| Delete a folder | **Delete…**, or the **Delete** key. |
| Undo | **Undo** on the message that appears, or **Ctrl+Z**. |
| Close a menu, dialog or the open folder | **Esc** |

On a Mac, use **⌘** for **Ctrl**, and **⌘⌫** to delete.

A folder name can't be blank or contain `/`, and two folders in the same place can't share a name.
Keylo won't merge two folders by renaming one.

When you delete a folder, you choose what happens to what's inside:

- **Keep what's inside** moves its secrets and subfolders up one level. For example, deleting
  `Work/AWS` moves `Work/AWS/Staging/key` to `Work/Staging/key`. You can undo this.
- **Delete everything in it** deletes its secrets and subfolders too. This can't be undone, so Keylo
  asks for your identity check first.

<figure class="diagram" data-diagram="folder-keep">
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 820 250" role="img" aria-label="Deleting the folder Work/AWS and keeping what&#x27;s inside. Before: Work holds AWS, which holds prod-key and the subfolder Staging with staging-key. After: prod-key is directly in Work, and Staging, with staging-key still in it, is now Work/Staging.">
<defs><marker id="folder-keep-a" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#C4B5FD"/></marker><marker id="folder-keep-r" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#F87171"/></marker><marker id="folder-keep-m" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#8C869B"/></marker></defs>
<text x="20" y="28" font-size="13" fill="#F4F2FA" text-anchor="start" font-weight="600">Before</text>
<rect x="20" y="44" width="300" height="40" rx="10" fill="#14121B" stroke="#2A2635" stroke-width="1"/>
<text x="34" y="68" font-size="12.5" fill="#D0CBDD" text-anchor="start" font-family="JetBrains Mono, monospace">Work / AWS / prod-key</text>
<rect x="20" y="96" width="300" height="40" rx="10" fill="#14121B" stroke="#2A2635" stroke-width="1"/>
<text x="34" y="120" font-size="12.5" fill="#D0CBDD" text-anchor="start" font-family="JetBrains Mono, monospace">Work / AWS / Staging / staging-key</text>
<rect x="350" y="60" width="140" height="60" rx="10" fill="#1A1527" stroke="#3B2A63" stroke-width="1"/>
<text x="420" y="86" font-size="13" fill="#F4F2FA" text-anchor="middle" font-weight="600">Delete AWS</text>
<text x="420" y="103" font-size="11.5" fill="#B8B2C8" text-anchor="middle">keep what&#x27;s inside</text>
<path d="M322,64 L346,80" fill="none" stroke="#8C869B" stroke-width="1.6" marker-end="url(#folder-keep-m)"/>
<path d="M322,116 L346,100" fill="none" stroke="#8C869B" stroke-width="1.6" marker-end="url(#folder-keep-m)"/>
<text x="520" y="28" font-size="13" fill="#F4F2FA" text-anchor="start" font-weight="600">After: up one level</text>
<rect x="520" y="44" width="280" height="40" rx="10" fill="#14121B" stroke="#2F5E43" stroke-width="1"/>
<text x="534" y="68" font-size="12.5" fill="#86EFAC" text-anchor="start" font-family="JetBrains Mono, monospace">Work / prod-key</text>
<rect x="520" y="96" width="280" height="40" rx="10" fill="#14121B" stroke="#2F5E43" stroke-width="1"/>
<text x="534" y="120" font-size="12.5" fill="#86EFAC" text-anchor="start" font-family="JetBrains Mono, monospace">Work / Staging / staging-key</text>
<path d="M492,80 L516,64" fill="none" stroke="#C4B5FD" stroke-width="1.6" marker-end="url(#folder-keep-a)"/>
<path d="M492,100 L516,116" fill="none" stroke="#C4B5FD" stroke-width="1.6" marker-end="url(#folder-keep-a)"/>
<rect x="20" y="168" width="780" height="60" rx="10" fill="#14121B" stroke="#6B5A22" stroke-width="1"/>
<text x="410" y="193" font-size="12" fill="#FCD34D" text-anchor="middle">Subfolders keep their own look and rules, and access keys and pins follow the secrets.</text>
<text x="410" y="211" font-size="12" fill="#FCD34D" text-anchor="middle">Undo puts it all back. &quot;Delete everything in it&quot; deletes the secrets too, and asks for your identity check.</text>
</svg>
<figcaption>Keep what&#x27;s inside moves everything up one level, keeping the folders below it as they were.</figcaption>
</figure>

Moves, renames, new folders and **Keep what's inside** can all be undone. Nothing asks "Are you
sure?" first.

## The footer

The footer shows how many secrets and folders you have, how many were used today, and the
[sync status](/docs/sync/#the-sync-status). Choose the folder count to open the Folders page. On the right are the version (opens **About**), your
[security profile](/docs/security-profile/) as a colored shield, and your setup score (opens
**Security**). Choose the profile for a short summary; when it's Custom, it shows what differs and
offers to go back to the closest level.

## Security

The **Security** page has six sections, listed down the left side. Score, Setup, Passwords and Doctor show a badge with what needs attention.

- **Score**: a setup score from 0 to 100, what helps it, and what to fix first. Passwords aren't in
  the number: the ring shows their status beside it. A lower score means a
  wider attack surface, not a mistake: many choices are a fair trade between safety and convenience.
  `keylo audit` shows the same score in a terminal.
- **Setup**: each setting behind the score, with a **Learn more** explanation.
- **Passwords**: checks every saved password for weak, reused and old ones (and leaked ones, if you turn that on), and what agents can
  reach. See [The Passwords page](#the-passwords-page).
- **Doctor**: finds secrets saved more than once, out-of-date copies, and look-alikes that are
  different accounts, and helps you combine or rename them. See [Doctor](/docs/doctor/).
- **Activity**: every use of a secret and every change to your vault, and every agent request Keylo
  refused (shown as **Refused a command with** or **Refused an API call with**, with why). Filter it by **All**,
  **Uses** or **Changes**; by who (**Everyone**, **You**, **Agents** or **Approved**); by app or key,
  action and time range. Group it by day, secret, who or program. It updates by itself every few
  seconds while it's open. The refresh button next to the title updates it now.
  - Each row names the agent that asked, such as **Claude Code**, when Keylo knows it, and the
    program that called Keylo. Click a row to see **Started from**: every program in the chain,
    nearest first, with its process ID and where it runs from. Older entries show names only.
    The agent is worked out from those programs, so it's a strong hint, not proof.
  - If you [sync](/docs/sync/#shared-activity), choose **This device** or **All devices**. All devices
    adds what your other devices shared, each entry marked with the device it came from. Entries
    from a device you removed stay, marked **(removed)**. Your other devices' activity arrives when
    this device syncs. Until another device has shared something, All devices says so. Phones share
    only the changes made on them.
  - A warning at the top flags a burst of reads (30 or more within 10 minutes) or reads at an hour
    another device doesn't usually use secrets, in the past week.
  - Another device's access keys can't be revoked from here. Do that on that device.
- **Tools**: make a random password or passphrase.
- **Panic button**: for when you think an account, a device or your vault was exposed. It cuts off
  access, removes your other devices, replaces the vault key and lists the passwords to change. See
  [Panic button](/docs/panic-button/).

### The Score page

- **Right now** shows whether Keylo is unlocked and when it locks again, how many agents are
  connected (with their icons), when this device last synced and with how many devices, and how
  your rules are signed. **Lock now** locks Keylo right away.
- **The ring** shows your score and what it means (**Strong setup**, **Fair setup** or **Weak
  setup**), with your password status beside it. The line under it says what you reach by fixing the
  items below.
- **Fix these first** lists what lowers your score the most, with the points each one adds. Click
  one to open a panel on the right. It says what Keylo found, why it matters and how to fix it.
  Where it can, one button fixes it, such as **Use 15 minutes** for a long unlock window or **Limit**
  for an agent key that can use everything. Otherwise the button takes you to the right setting.
  **Learn more** explains the topic, and **Related activity** shows recent uses that show the risk,
  such as what a broad key used. **Open in Activity** shows the full log.
- **What's protecting you** lists what's already set up well. A check mark means it's a strength. A
  dash means it's fine but optional, like a master passphrase.

### The Passwords page

**Check passwords** looks at every saved password. It runs on this device and sends nothing
anywhere, unless you turn on the check for [leaked passwords](#leaked-passwords). It asks for your identity check first, because it reads every password.

- **Start here** shows the three fixes that matter most. Keylo ranks them by what someone could get
  into: email, banking, phone carrier and government accounts come before shopping and games.
  Keylo works out each login's kind from its website, type or folder. You can change it on the
  secret's page.
- **By issue** has a tab for each kind of problem:
  - **Leaked**: passwords found in a known data breach. Shown only when that check is on.
  - **Reused**: logins that share a password, in groups. Open a group to see its logins, important
    ones first.
  - **Weak**: passwords that are easy to guess.
  - **No one-time codes**: logins where the site offers codes but Keylo has no setup key. Hidden
    when [Keep 2FA codes separate](/docs/one-time-codes/#keep-2fa-codes-separate) is on.
  - **Old**: passwords not changed in over a year.
  - **Open to agents**: ID documents agents can use, and secrets agents can use with no limits.
    **Keylo app only** fixes an ID document in one click.
  - **Not used**: secrets you haven't used in over a year, in case you no longer need them. These
    aren't counted as a problem.
- **By login** lists each login once, with all its problems as tags. Choose **Important** or
  **Everyday**.
- **Not important** sets a login aside, so it stops showing up. **Show set aside** at the bottom
  brings those logins back into view, and **Put back** undoes it.
- Type in the filter box to narrow the list by name or kind.

#### Leaked passwords

Turn on **Look for leaked passwords too**, then choose **Check passwords** or **Check again**. Keylo
asks [Have I Been Pwned](https://haveibeenpwned.com/Passwords), a free service, whether each password
is in a known data breach. Change the ones it finds first: people who break into accounts try leaked
passwords before anything else. The leak may have come from a different site, or from someone else who
chose the same password. Either way, it isn't safe to keep using.

This is the one password check that goes online, so it's off until you turn it on. Your passwords
never leave your computer:

1. Keylo turns each password into a 40-character code, called a hash.
2. It sends only the first 5 characters. It sends no password, username or site.
3. The service sends back every leaked code that starts with those 5, usually hundreds.
4. Keylo looks for a full match on your computer. The service never learns if there was one.

The service does see those 5 characters and your internet address. They don't give away a strong
password. If one of your passwords is weak, someone who had them could rule out most wrong guesses,
which is one more reason to change it.

If Keylo can't reach the service, it says that not every password was checked, so you don't mistake
that for good news. A password that isn't found isn't proven safe: it just isn't in the leaks this
service knows about.

The phone app doesn't have this check yet.

#### Change a password

**Change** opens a short guide. Keylo can't change a password on a website for you, but it makes
sure you don't lose either password along the way:

1. Keylo makes a new, random password. Choose **Save and continue**. Keylo saves it to the login
   right away and keeps the old one in its **earlier passwords**.
2. Choose **Open** to go to the site's change-password page. The site asks for your old password,
   then the new one. Copy each one from the guide.
3. Once the site shows the change worked, choose **Yes, it changed**. If it didn't work, choose
   **No, keep the old one**, and Keylo puts the old password back. The new one stays in the
   earlier passwords in case the site took it after all.

<figure class="diagram" data-diagram="change-password">
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 820 230" role="img" aria-label="Changing a password in three steps. 1, new password: Keylo makes a random one and saves it to the login; the old one goes to its earlier passwords. 2, change it on the site: open the site&#x27;s page and enter the old password, then the new one. 3, did it work? Yes: done. No: Keylo puts the old one back and keeps the new one in the earlier passwords. At every step both passwords are in the login.">
<defs><marker id="change-password-a" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#C4B5FD"/></marker><marker id="change-password-r" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#F87171"/></marker><marker id="change-password-m" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#8C869B"/></marker></defs>
<rect x="20" y="20" width="240" height="120" rx="10" fill="#241B3A" stroke="#6D28D9" stroke-width="1.5"/>
<text x="140" y="59" font-size="14" fill="#F4F2FA" text-anchor="middle" font-weight="600">1  New password</text>
<text x="140" y="77" font-size="12" fill="#B8B2C8" text-anchor="middle">Keylo makes a random one</text>
<text x="140" y="94" font-size="12" fill="#B8B2C8" text-anchor="middle">and saves it to the login;</text>
<text x="140" y="112" font-size="12" fill="#B8B2C8" text-anchor="middle">the old one: earlier passwords</text>
<rect x="290" y="20" width="240" height="120" rx="10" fill="#1D1A27" stroke="#3A3548" stroke-width="1"/>
<text x="410" y="59" font-size="14" fill="#F4F2FA" text-anchor="middle" font-weight="600">2  Change it on the site</text>
<text x="410" y="77" font-size="12" fill="#B8B2C8" text-anchor="middle">open the site&#x27;s page,</text>
<text x="410" y="94" font-size="12" fill="#B8B2C8" text-anchor="middle">enter the old password,</text>
<text x="410" y="112" font-size="12" fill="#B8B2C8" text-anchor="middle">then the new one</text>
<rect x="560" y="20" width="240" height="120" rx="10" fill="#1A1527" stroke="#3B2A63" stroke-width="1"/>
<text x="680" y="59" font-size="14" fill="#F4F2FA" text-anchor="middle" font-weight="600">3  Did it work?</text>
<text x="680" y="77" font-size="12" fill="#B8B2C8" text-anchor="middle">yes: done</text>
<text x="680" y="94" font-size="12" fill="#B8B2C8" text-anchor="middle">no: Keylo puts the old one back,</text>
<text x="680" y="112" font-size="12" fill="#B8B2C8" text-anchor="middle">the new one: earlier passwords</text>
<path d="M262,80 L286,80" fill="none" stroke="#C4B5FD" stroke-width="1.6" marker-end="url(#change-password-a)"/>
<path d="M532,80 L556,80" fill="none" stroke="#C4B5FD" stroke-width="1.6" marker-end="url(#change-password-a)"/>
<rect x="20" y="162" width="780" height="48" rx="10" fill="#14121B" stroke="#2F5E43" stroke-width="1"/>
<text x="410" y="190" font-size="12" fill="#86EFAC" text-anchor="middle">At every step, both passwords are in the login: one as its password, the other in its earlier passwords.</text>
</svg>
<figcaption>Keylo can&#x27;t change the password on the site, but it never loses either one.</figcaption>
</figure>

If the password was shared with other important logins, Keylo offers the next one. To see earlier
passwords, open the secret and choose **History** → **Earlier passwords…**. To use a different
change-password page for a login, set it on the secret's page.

## Settings

Settings' sections are grouped under **You**, **Data**, **Connections** and **Help**.

| Section | What's there |
|---|---|
| Security profile | Your [security profile](/docs/security-profile/) (Relaxed to Paranoid) and what it sets, **How will you use Keylo?**, and under **Fine-tune**: when to check it's you, session length, how long changes from the keylo command go through without asking, clipboard timeout, how long to keep the activity log, and whether shortcuts start apps without asking |
| Passphrase & unlock (Windows, macOS) | The master passphrase and what it does to your score, and unlocking with Windows Hello, Touch ID or a [security key](/docs/security-keys/) instead of typing it |
| Appearance | Light, dark or match your system, and one of ten color themes. With [sync](/docs/sync/), the color theme applies on all your devices; light or dark stays per device. |
| Website icons | Gets the site's own icon for every secret that has a website and no icon yet. You look them over before any is kept. See [Icons for many secrets at once](/docs/organize/#icons-for-many-secrets-at-once). |
| Access keys | Keys that let agents use secrets, and how keys work |
| Secret types | Your own types, icons and colors for built-in ones, and which types are [app only](/docs/app-only/) |
| Browser | Browsers linked to the [extension](/docs/browser-extension/), and **Email aliases**: the [alias service](/docs/browser-extension/#use-a-new-email-alias) the extension uses for a new address when you sign up |
| Vault providers | Connect another vault (1Password, Bitwarden, AWS, Azure, Google Cloud, HashiCorp Vault, Doppler), and set up AWS or Doppler environments |
| Sync | [Sync your devices](/docs/sync/), and **Keep activity on this device** (don't [share it with your other devices](/docs/sync/#shared-activity)) |
| SSH agent | Use the SSH keys in your vault for `ssh` and `git`: turn the agent on, make new keys, choose which keys it offers, and set up Windows, Git, WSL or your SSH config. An SSH key's **Rules** tab sets which servers it can sign in to, and Git commit signing. See [SSH agent](/docs/ssh-agent/) |
| Headless access | Secrets and folders you publish for servers, WSL, containers and SSH sessions. See [Servers, WSL and containers](/docs/servers-and-containers/) |
| Command line (macOS) | Whether the `keylo` command is on your PATH, and **Install the keylo command** or **Remove**. See [Install](/docs/install/#macos) |
| Backup & import | Backups, a printed paper copy of your most important passwords, and importing or exporting passwords |
| Diagnostics | Keylo's own error log (never values), with a summary of the last 24 hours, search and filters |
| Help | How Keylo works, in short topics that link to the right setting |
| About | Version, updates, build details, where your data is, and **Send feedback**: report a problem, suggest an idea, ask a question or email us. See [Support](/support/) |

Changing when Keylo checks it's you always asks for your identity check first, even if it's set to
never ask.

## AutoFill on the Mac

On a Mac, Keylo can fill your logins in any app's sign-in form, not just in a browser with the
Keylo extension. It works in Safari's own fields and in apps that sign in to a website.

**Turn it on.** Open System Settings, choose **General**, then **AutoFill & Passwords**, and turn on
**Keylo**. Keylo needs to be running.

**Fill a login.** Click in a username or password field. In the AutoFill menu that appears, choose
**Keylo**, or **Passwords…** and then Keylo. Keylo's sheet lists only the logins saved for that site.
Choose one, confirm with Touch ID, and macOS fills the username and password.

- If Keylo is locked, the sheet says so. **Unlock with Touch ID** unlocks it.
- Keylo doesn't fill a site it flags as a lookalike here. Use the browser extension, which asks you
  first.
- Some apps don't say which website their sign-in is for. Keylo can't tell which login fits there,
  so copy it from the Keylo app instead.
- Each fill is listed in Activity as **filled by macOS AutoFill**.

Keylo doesn't add your logins to the Mac's own AutoFill suggestions, so its logins don't appear in
the menu until you choose Keylo. Passkeys still come from the
[browser extension](/docs/browser-extension/).

## Keyboard

- **Ctrl+N** (**⌘N**): new secret.
- **Ctrl+K** (**⌘K**): command palette and search.
- **Ctrl+L** (**⌘L**): lock.
- **Ctrl+,** (**⌘,**): open Settings.
- **F5** or **Ctrl+R** (**⌘R**): refresh the screen. Keylo also picks up changes by itself, such as
  when you come back to its window or a sync finishes.
- **Esc**: close a panel or dialog.
