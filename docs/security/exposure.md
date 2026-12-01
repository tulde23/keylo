# Where secrets travel

The strongest vault only protects what stays inside it. Three Keylo features deliberately move secrets — or the means to unlock them — beyond this machine. Each is useful; each widens the attack surface, and the score makes that visible.

## Sync (a shared folder)

Keylo can sync your vault to your other devices through a folder they already share (OneDrive, iCloud, Dropbox, Syncthing) — **no server**. What lands in the folder is **end‑to‑end encrypted**: per‑device files sealed with AES‑256‑GCM under a 256‑bit vault key that never leaves your devices. Settings, access keys, and the audit log do **not** sync — they stay per‑device.

Tradeoff: encrypted blobs now sit in a cloud folder. Security rests on that vault key staying secret and on the **join code** (shown only after an identity check) not leaking. It's safe by design, but it's one more place your data lives.

## Headless publishing

`keylo headless publish` copies a **chosen subset** of secrets into a separate passphrase vault (`headless-vault.json`) meant to live on a server or be read over SSH. Least‑privilege by design — the headless box holds only its working set, not your whole vault — but those secrets now exist on a second machine whose disk is part of your attack surface.

**Keep‑in‑sync** (`--sync`) re‑publishes a secret automatically whenever it changes. For that to run unattended, the headless passphrase is held for the session — so the live passphrase plus a second copy of the secrets are both exposed while it's active. Convenient for automation; weigh it against the extra exposure. The score distinguishes a one‑off publish from auto‑sync.

## Environment settings

A few environment variables change how Keylo unlocks or where it keeps data:

- `KEYLO_PASSPHRASE` / `KEYLO_PASSPHRASE_FILE` — auto‑unlock the passphrase vault with no prompt. Right for CI and automation; weaker for an interactive session, since any process sharing the environment can read it.
- `KEYLO_VAULT_CACHE_MINUTES` — how long an unlocked vault key is cached. Longer means fewer prompts and a longer‑lived key in memory.
- `KEYLO_HOME` — relocates the data directory. Keep it intentional.

The score surfaces these when they're set so nothing about how your vault unlocks is invisible.
