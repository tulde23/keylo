# Attack vectors, and what stops each

A way to reason about the score: for each realistic way secrets get lost, which layer is the defense? On {{os}} your stores read as **{{store}}** and your presence check is **{{verifier}}**.

## Someone steals the disk / the laptop (cold)

The machine is off or the drive is pulled.

- **Defense:** at‑rest sealing. An OS‑key‑sealed vault needs your account; a passphrase vault needs the passphrase.
- **Gap:** a passphrase vault with a weak passphrase, or an OS‑key vault on a machine where the attacker can also log in as you.
- **Harden:** add a **master passphrase** (`keylo passphrase set`) so even a logged‑in or cloned disk needs a second factor.

## Someone grabs the unlocked, logged‑in machine (warm)

You stepped away; the session is open.

- **Defense:** the presence gate + a short session + screen‑lock re‑locking. In *Always* mode every value access re‑prompts.
- **Gap:** `hello = never`, or a very long session window.
- **Harden:** `keylo config hello session` and a short `session-minutes`.

## Malware or another program running as you

Code already running under your account.

- **Defense:** the presence gate (it must prompt for a value) and run‑only access keys (a key can't read values). The at‑rest key alone doesn't help here — your session can unseal the vault.
- **Gap:** `hello = never` lets any such process use secrets silently; a broad, un‑expiring access key widens what a compromised tool can run.
- **Harden:** keep the gate on; scope and expire access keys.

## A compromised AI agent / tool

An agent you gave an access key misbehaves.

- **Defense:** keys are run‑only (no value reads), scoped, and expiring; output is redacted; "always‑ask" production environments can't be released by a key.
- **Gap:** scope *all* + no expiry.
- **Harden:** see *Agent access*.

## Shoulder‑surfing and the clipboard

- **Defense:** values aren't shown until {{verifier}} approves; copied secrets auto‑clear (default 30 s) and are kept out of clipboard history/sync.
- **Harden:** a short `clipboard-seconds`.

## Secrets copied elsewhere

Sync folders and headless/SSH vaults hold copies off this machine.

- **Defense:** both are encrypted (sync end‑to‑end; headless under its own passphrase).
- **Gap:** the sync vault key or join code leaking; a headless box's disk; a session‑held headless passphrase during auto‑sync.
- **Harden:** see *Where secrets travel*.

No layer covers every row — that's why the score reads the whole combination rather than any one setting.
