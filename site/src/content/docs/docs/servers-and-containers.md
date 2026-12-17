---
title: Servers, WSL and containers
description: Give a server, WSL or a container only the secrets it needs, in a vault that unlocks with a passphrase.
---

Your desktop vault is locked by your computer's own keychain and Windows Hello or Touch ID. A
server, WSL, a Docker container or an SSH session can't use those. For them, Keylo publishes a
**headless vault**: a separate file, `headless-vault.db`, that unlocks with a passphrase and holds
only the secrets you choose. Files and large values go in too, such as keystores and certificates.

<figure class="diagram" data-diagram="headless">
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 820 290" role="img" aria-label="From your desktop vault you choose secrets and folders. keylo headless publish writes only those into headless-vault.db, locked with a passphrase, in the folder you choose. WSL, a container or a server reads it with the passphrase.">
<defs><marker id="headless-a" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#C4B5FD"/></marker><marker id="headless-r" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#F87171"/></marker><marker id="headless-m" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#8C869B"/></marker></defs>
<rect x="20" y="20" width="220" height="250" rx="10" fill="#241B3A" stroke="#6D28D9" stroke-width="1.5"/>
<text x="130" y="42" font-size="13" fill="#F4F2FA" text-anchor="middle" font-weight="600">Your desktop vault</text>
<rect x="34" y="56" width="192" height="28" rx="10" fill="#14121B" stroke="#2F5E43" stroke-width="1"/>
<text x="130" y="74" font-size="11" fill="#86EFAC" text-anchor="middle" font-family="JetBrains Mono, monospace">deploy-key</text>
<rect x="34" y="90" width="192" height="28" rx="10" fill="#14121B" stroke="#2F5E43" stroke-width="1"/>
<text x="130" y="108" font-size="11" fill="#86EFAC" text-anchor="middle" font-family="JetBrains Mono, monospace">work/ci/build-token</text>
<rect x="34" y="124" width="192" height="28" rx="10" fill="#14121B" stroke="#2F5E43" stroke-width="1"/>
<text x="130" y="142" font-size="11" fill="#86EFAC" text-anchor="middle" font-family="JetBrains Mono, monospace">work/ci/registry</text>
<rect x="34" y="158" width="192" height="28" rx="10" fill="#14121B" stroke="#2A2635" stroke-width="1"/>
<text x="130" y="176" font-size="11" fill="#8C869B" text-anchor="middle" font-family="JetBrains Mono, monospace">bank/login</text>
<rect x="34" y="192" width="192" height="28" rx="10" fill="#14121B" stroke="#2A2635" stroke-width="1"/>
<text x="130" y="210" font-size="11" fill="#8C869B" text-anchor="middle" font-family="JetBrains Mono, monospace">personal/email</text>
<rect x="34" y="226" width="192" height="28" rx="10" fill="#14121B" stroke="#2A2635" stroke-width="1"/>
<text x="130" y="244" font-size="11" fill="#8C869B" text-anchor="middle" font-family="JetBrains Mono, monospace">dev/github-token</text>
<path d="M244,120 L296,120" fill="none" stroke="#C4B5FD" stroke-width="1.6" marker-end="url(#headless-a)"/>
<text x="270" y="108" font-size="12" fill="#D0CBDD" text-anchor="middle" stroke="#17151F" stroke-width="4" paint-order="stroke">only these</text>
<rect x="300" y="70" width="230" height="100" rx="10" fill="#14121B" stroke="#6B5A22" stroke-width="1"/>
<text x="415" y="99" font-size="13" fill="#FCD34D" text-anchor="middle" font-weight="600">headless-vault.db</text>
<text x="415" y="117" font-size="11.5" fill="#FCD34D" text-anchor="middle">locked with a passphrase</text>
<text x="415" y="133" font-size="11.5" fill="#FCD34D" text-anchor="middle">written by keylo headless</text>
<text x="415" y="150" font-size="11.5" fill="#FCD34D" text-anchor="middle">publish --to FOLDER</text>
<rect x="590" y="20" width="210" height="66" rx="10" fill="#1D1A27" stroke="#3A3548" stroke-width="1"/>
<text x="695" y="49" font-size="13.5" fill="#F4F2FA" text-anchor="middle" font-weight="600">WSL</text>
<text x="695" y="67" font-size="11.5" fill="#B8B2C8" text-anchor="middle">\\wsl$\…\Keylo</text>
<path d="M532,120 L586,53" fill="none" stroke="#C4B5FD" stroke-width="1.6" marker-end="url(#headless-a)"/>
<rect x="590" y="106" width="210" height="66" rx="10" fill="#1D1A27" stroke="#3A3548" stroke-width="1"/>
<text x="695" y="135" font-size="13.5" fill="#F4F2FA" text-anchor="middle" font-weight="600">Docker container</text>
<text x="695" y="153" font-size="11.5" fill="#B8B2C8" text-anchor="middle">KEYLO_HOME=/keylo</text>
<path d="M532,120 L586,139" fill="none" stroke="#C4B5FD" stroke-width="1.6" marker-end="url(#headless-a)"/>
<rect x="590" y="192" width="210" height="66" rx="10" fill="#1D1A27" stroke="#3A3548" stroke-width="1"/>
<text x="695" y="221" font-size="13.5" fill="#F4F2FA" text-anchor="middle" font-weight="600">Server or SSH</text>
<text x="695" y="239" font-size="11.5" fill="#B8B2C8" text-anchor="middle">~/.local/share/Keylo</text>
<path d="M532,120 L586,225" fill="none" stroke="#C4B5FD" stroke-width="1.6" marker-end="url(#headless-a)"/>
<text x="300" y="210" font-size="12" fill="#B8B2C8" text-anchor="start">Keep in sync republishes a secret or</text>
<text x="300" y="228" font-size="12" fill="#B8B2C8" text-anchor="start">folder automatically when it changes.</text>
</svg>
<figcaption>The other machine never holds the rest of your vault, and needs only the passphrase: no Windows Hello or Touch ID.</figcaption>
</figure>

## Choose and publish

In the app, open **Settings → Headless access**. Pick where it goes (**This machine**, **A folder**
or **A server**), choose **Add** to pick secrets or whole folders, then choose **Publish**. Or use the
command line:

```bash
keylo headless add deploy-key work/ci/ --sync   # a secret, and a folder (ends in /); --sync keeps them current
keylo headless publish --to FOLDER              # write them (asks for a passphrase)
keylo headless publish --ssh you@server         # or send them to a server over SSH
keylo headless                                  # what's published, and whether it's current
```

A folder includes every secret in it, subfolders too, each time you publish. Add a secret to the
folder later and the next publish includes it; move one out and the next publish removes it.

`--to` sets the folder Keylo writes `headless-vault.db` into, and `--ssh` sets a server. Keylo
remembers either, so the next `keylo headless publish` goes there too. `--local` switches back to
this machine. With no folder
set, macOS and Linux publish for SSH sessions on the same machine; Windows always needs a folder.

Secrets and folders marked **Keep in sync** are republished automatically when they change (and, for
a folder, when a secret is added to it), while the app is unlocked after a publish.

### The passphrase

The first publish sets the passphrase. It needs at least 10 characters, and Keylo refuses ones that
are easy to guess. A few random words work well.

A script or scheduled job has no terminal to ask in. Keep the passphrase in a file only you can read
and point Keylo at it:

```bash
keylo headless publish --passphrase-file ./keylo-passphrase.txt
```

You can also pipe it in. Publishing doesn't read `KEYLO_PASSPHRASE` or `KEYLO_PASSPHRASE_FILE`: those
open the vault on the machine that reads it.

To change the passphrase, publish with a new one. In the app, check **Set a new passphrase** when you
publish, or run:

```bash
keylo headless publish --new-passphrase
```

You don't need the old one. Keylo makes a new file and puts it in place of the old one. Then give the
new passphrase to every machine that reads it. Old copies of the file still open with the old
passphrase, so if someone else may have one, change the secrets in it too.

Wherever it's used, the passphrase is the only check: no Windows Hello, Touch ID or system password
is needed, so it works in containers and on servers with no one at the keyboard.

## WSL

Publish straight into WSL's Keylo folder from Windows:

```powershell
keylo headless publish --to \\wsl$\Ubuntu\home\you\.local\share\Keylo
```

Then, in WSL, with the Linux version of Keylo installed:

```bash
keylo list                                   # asks for the passphrase
keylo run --env DB_URL=db-password -- ./migrate.sh
```

## Docker and other containers

Publish into a folder on the host, mount it into the container, and point `KEYLO_HOME` at it. Pass
the passphrase as a file, not an environment variable, so it doesn't show up in `docker inspect`:

```yaml
# compose.yaml
services:
  app:
    image: my-app
    volumes:
      - ./keylo:/keylo:ro
    environment:
      KEYLO_HOME: /keylo
      KEYLO_PASSPHRASE_FILE: /run/secrets/keylo_passphrase
    secrets:
      - keylo_passphrase
    command: keylo run --env DB_URL=db-password -- ./start.sh

secrets:
  keylo_passphrase:
    file: ./keylo-passphrase.txt
```

```bash
keylo headless publish --to ./keylo
```

The container needs the `keylo` command; install the Linux package in its image.

### How an app in the container gets its secrets

Start the app through `keylo run`, as in the example above. The app reads `DB_URL` like any other
environment variable and doesn't need to know about Keylo. An app can also run `keylo get db-password`
itself when it needs a value.

- **Anything in the container that can read the passphrase file can read every secret in the vault.**
  Publish only what that container needs. For containers with different jobs, use a separate folder
  and passphrase for each.
- **Let the app's user read both files.** If the container doesn't run as root, that user needs to
  read `headless-vault.db` and the passphrase file.
- **A changed secret needs a restart.** A running app keeps the values it started with.
- **If the passphrase is wrong or missing, the command fails** and your app doesn't start.

## Servers and SSH

Keylo can send the file to a server for you, over SSH:

- **App:** in **Settings → Headless access**, choose **A server**. Enter the server (`you@server`, or
  an alias from your SSH config), and a port and folder if they aren't the usual ones. Choose
  **Test**, then **Connect**.
- **Terminal:** `keylo headless publish --ssh you@server`. Add `--port 2222` or `--dir /srv/keylo`
  if you need them.

The file goes to `~/.local/share/Keylo` on the server, where Keylo looks for it. If you pick another
folder, set `KEYLO_HOME` to it on the server.

Keylo uses your own `ssh` command, keys and SSH config. It never asks for a server password. Before
the first publish:

- **Sign in with a key.** If the server asks for a password, add your key to it with
  `ssh-copy-id you@server`.
- **Connect once in a terminal** (`ssh you@server`) to check and accept the server's host key. Keylo
  never accepts an unknown key for you.

The server needs a standard shell (Linux, macOS, most containers). Each publish replaces the file in
one step, so the server never reads half of it. Keep in sync works here too.

You can also copy the file there yourself, or publish into a folder the server can read.

On a Mac or Linux desktop you SSH into, publish with no folder: SSH sessions there read it, while
the desktop keeps using its own vault.

## Good to know

- **The passphrase protects everything in the file.** Use a long one. If yours is short, or you
  published from a script and aren't sure one was set, [set a new one](#the-passphrase). Keep it out of shell
  history and plain environment variables where you can.
- **The file holds a copy.** Changes made on the server or in the container stay there and are
  replaced by your next publish. Change secrets on your desktop.
- **Remove a secret** from the headless set, then publish again: Keylo removes it from the file.
- **Files and large values** (keystores, certificates) are published like any other secret. They
  stay inside `headless-vault.db`, so it's still one file to copy.
- **Older headless vaults** (`headless-vault.json`) are converted to `headless-vault.db` the first
  time they're unlocked, by a publish or on the server. Update Keylo on the server too: older
  versions can't open the new file.
- **[App-only secrets](/docs/app-only/)** can't be published. They're left out of a folder you
  publish, and Keylo refuses to add one by name.
- **WSL or a container with its own vault:** if the folder already has a `vault.db` (or an older
  `vault.json`), Keylo uses that instead. The published file is used only when there's no vault of its own.
