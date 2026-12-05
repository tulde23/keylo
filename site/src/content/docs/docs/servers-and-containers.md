---
title: Servers, WSL and containers
description: Give a server, WSL or a container only the secrets it needs, in a vault that unlocks with a passphrase.
---

Your desktop vault is locked by your computer's own keychain and Windows Hello or Touch ID. A
server, WSL, a Docker container or an SSH session can't use those. For them, Keylo publishes a
**headless vault**: a separate file, `headless-vault.json`, that unlocks with a passphrase and holds
only the secrets you choose.

## Choose and publish

In the app, open **Settings → Headless access**, choose **Add…** to pick secrets or whole folders,
choose where to publish, and choose **Publish**. Or use the command line:

```bash
keylo headless add deploy-key work/ci/ --sync   # a secret, and a folder (ends in /); --sync keeps them current
keylo headless publish --to FOLDER              # write them (asks for a passphrase)
keylo headless                                  # what's published, and whether it's current
```

A folder includes every secret in it, subfolders too, each time you publish. Add a secret to the
folder later and the next publish includes it; move one out and the next publish removes it.

`--to` sets the folder Keylo writes `headless-vault.json` into, and Keylo remembers it, so the next
`keylo headless publish` goes there too. `--local` switches back to this machine. With no folder
set, macOS and Linux publish for SSH sessions on the same machine; Windows always needs a folder.

Secrets and folders marked **Keep in sync** are republished automatically when they change (and, for
a folder, when a secret is added to it), while the app is unlocked after a publish.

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

## Servers and SSH

On a server, put `headless-vault.json` in `~/.local/share/Keylo` (or the folder in `KEYLO_HOME`).
Copy it there, or publish into a folder the server can read.

On a Mac or Linux desktop you SSH into, publish with no folder: SSH sessions there read it, while
the desktop keeps using its own vault.

## Good to know

- **The passphrase protects everything in the file.** Use a long one, and keep it out of shell
  history and plain environment variables where you can.
- **The file holds a copy.** Changes made on the server or in the container stay there and are
  replaced by your next publish. Change secrets on your desktop.
- **Remove a secret** from the headless set, then publish again: Keylo removes it from the file.
- **Large or file-backed secrets** (keystores, certificates) can't be published yet.
- **WSL or a container with its own vault:** if the folder already has a `vault.json`, Keylo uses
  that instead. The published file is used only when there's no vault of its own.
