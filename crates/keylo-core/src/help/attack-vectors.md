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

## A process in your unlocked session (the hard boundary)

Any code running under your account — malware, or an agent you launched — shares your OS identity. The presence gate proves *"the human unlocked recently,"* not *"this specific caller is the human,"* so while the vault is unlocked, Keylo **cannot tell your own process from one you spawned.** This sets a ceiling on what any local secrets manager can promise, and Keylo is built around it rather than pretending otherwise:

- **Reveal is never ambient.** Printing, copying or exporting a value (`keylo get`, `keylo otp`) requires a **fresh presence check every time** — it never rides the session unlock. So a co‑resident process can't silently read a value out of an unlocked vault; it would raise a {{verifier}} prompt the human sees and it can't satisfy. Access keys can *never* read a value at all.
- **Bulk reveal isn't on this surface.** Plain‑text export and bulk import live in the **desktop app only**, behind its identity check — not on the CLI/MCP where an unattended process could drive them. A whole‑vault plain‑text dump is never one command away.
- **Use is bounded, not free.** `keylo run` / `run_with_secrets` only hand a secret to a program on its **command allowlist** (enforced identically on both surfaces, for you and for keys, before the value is read), and output is **redacted** whenever it's captured rather than shown on your own terminal.
- **Every change is gated like a reveal.** *Mutation* never rides the session unlock: adding, editing or deleting a secret, clearing or widening an egress/command allowlist, changing a folder floor, a sync/headless/provider/link change, creating an access key, or lowering the presence mode all require a **fresh presence check**. So a co‑resident process can't silently strip a guard and then walk through it, nor quietly alter the vault. (There is no MCP tool to change anything at all; the broker tools only search and use. The CLI stays a pure broker + present‑human admin surface; bulk import/plain‑text export are the app's alone.)
- **Run the agent sandboxed.** `keylo shell [--secret… | --category… | --all] -- <agent>` runs a command as a *distinct, lesser principal*: a scoped, ephemeral access key in a **sealed** context that can't ride your unlock, can't reveal or mutate, and denies anything outside its scope — on both the Bash `keylo` path and the agent's MCP server. The seal rides the key, so a sandboxed agent can't lift it by clearing `KEYLO_NO_AMBIENT`. It also shrinks the agent's reach beyond Keylo: the credential variables you've exported (`$AWS_SECRET_ACCESS_KEY`, `$GITHUB_TOKEN`, …) are scrubbed from the child; the common cloud CLIs are pointed at an empty dir so they find no ambient login; `--isolate-fs` runs it under a kernel sandbox (bubblewrap on Linux, `sandbox-exec` on macOS) with your credential directories (`~/.ssh`, `~/.aws`, …) hidden; and `--isolate-net` bounds its network to the secrets' egress hosts (plus `--allow-host`) — on Linux and macOS as a **kernel boundary** (`bwrap --unshare-net` / `sandbox-exec`: no route off‑allowlist), on Windows as a cooperative proxy — so a held value can't be POSTed off‑list. See https://keylo.dev/docs/security/command-isolation/.
- **Gap (irreducible):** a secret with **no** command allowlist can still be fed to any program while the vault is unlocked; folder‑level policy is kept in a plain file (`categories.json`), so a process that is already *you* could edit it directly rather than through Keylo (per‑secret allowlists live in the sealed store and are harder to tamper with); and that same process can read your other on‑disk credentials (SSH keys, `~/.aws`, browser cookies) with or without Keylo — on **Windows** the sandbox's file isolation isn't available yet (its environment/key seals and the credential‑store shield still apply; run the agent in WSL2, a container, or a separate account for a hard file boundary), and the network proxy is cooperative (a raw socket can ignore it). No app‑level gate claws back your own OS identity; the sandbox narrows the blast radius, and keeping the vault locked (a master passphrase) is the off‑switch.
- **Harden:** command‑lock every agent‑reachable secret (`--allow-command`); prefer `hello = always` (or a short session) so there's no standing unlock for a co‑resident process to ride; give agents their own scoped, expiring key and let them reach Keylo only through the MCP server, never your interactive session.

## A compromised AI agent / tool

An agent you gave an access key misbehaves (prompt‑injected, or buggy).

- **Defense — the broker model:** a key is **use‑only** (it can never read, copy or export a value), **scoped** to chosen secrets, and **expiring**. A secret is only ever *used*: injected into a command (`run_with_secrets`) or an HTTP request (`call_with_secrets`), with the value kept out of the agent's view and **redacted** from what comes back. Two destination gates, each checked *before the value is read*, bound where a used value can go: the **egress allowlist** (which hosts an API call may reach) and the **command allowlist** (which programs a secret may run). "Always‑ask" production environments can't be released by a key at all.
- **One surface, one rule:** these limits hold wherever the key is presented — the MCP tools and `keylo run` alike — so a key can't dodge a limit by dropping from the MCP server to the CLI.
- **Gap:** scope *all*, no expiry, or an agent‑reachable secret with no command/egress allowlist (the value can be *used* toward a destination you didn't intend). Redaction catches an accidental echo, not a value a program is coaxed into writing to a file or a socket — only the allowlists bound that.
- **Harden:** scope and expire the key; set an egress and/or command allowlist on every secret the key can reach (the security score nudges this); see *Agent access*.

## Shoulder‑surfing and the clipboard

- **Defense:** values aren't shown until {{verifier}} approves; copied secrets auto‑clear (default 30 s) and are kept out of clipboard history/sync.
- **Harden:** a short `clipboard-seconds`.

## Secrets copied elsewhere

Sync folders and headless/SSH vaults hold copies off this machine.

- **Defense:** both are encrypted (sync end‑to‑end; headless under its own passphrase).
- **Gap:** the sync vault key or join code leaking; a headless box's disk; a session‑held headless passphrase during auto‑sync.
- **Harden:** see *Where secrets travel*.

No layer covers every row — that's why the score reads the whole combination rather than any one setting.
