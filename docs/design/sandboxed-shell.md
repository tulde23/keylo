# Design: the sandboxed agent shell

Status: **proposed** (next initiative). Owner: TBD. Supersedes nothing; builds on the broker model
(`docs/security/agent-access.md`, `docs/security/attack-vectors.md`).

## The gap this closes

Keylo's guards — use-only keys, egress/command allowlists, redaction, fresh-presence gating of reveal
and mutation — all bound what a **key-holding** agent can do. They cannot touch the one irreducible
problem stated in *attack-vectors → "A process in your unlocked session"*:

> An agent you launch runs as **your OS user**. While the vault is unlocked, Keylo can't tell your own
> process from one you spawned, and that process can read your other on-disk credentials (`~/.ssh`,
> `~/.aws`, browser cookies) with or without Keylo.

Every mitigation so far raises the cost of misuse; none removes the premise. The premise is that **the
agent has your identity.** The fix is to stop giving it your identity: run the agent as a *distinct,
lesser principal* in a box that was never you. Then "distinguish agent from user" is no longer a
question — they differ by construction.

## Goal

A first-class way to run an agent (or any untrusted command) such that:

1. Its principal is a **scoped access key**, not your session unlock. It can *use* secrets through the
   broker within the key's scope + allowlists; it can never reveal a value or mutate the vault.
2. It **does not inherit your ambient unlock.** Even with the vault unlocked for you, the sandboxed
   process is treated as key-only — it cannot ride your presence.
3. (Phased) It is **OS-isolated**: a restricted filesystem view and a restricted network, so it can't
   read your other on-disk secrets or exfiltrate off the egress allowlist.

Shape: `keylo shell [--key NAME] [--allow-net] -- <command>` (or a long-lived `keylo shell` session),
and an agent-runtime variant the MCP launcher uses.

## Design

### Phase 1 — the software boundary (cross-platform, small)

The win that needs no OS sandboxing: make the child a key principal with no ambient unlock.

- `keylo shell` mints or takes a **scoped, short-lived access key**, sets `KEYLO_ACCESS_KEY` in the
  child's environment, and launches the command.
- The child's Keylo context is marked **sealed**: a new env marker (e.g. `KEYLO_NO_AMBIENT=1`, honored
  by `Context`/`AccessGate`) makes `browse()`/`ensure`/`confirm` **refuse to ride or perform a presence
  unlock** in that process. So inside the shell, the vault behaves as if locked-except-for-the-key:
  `run`/`call` work within the key; `get`/`otp`/`set`/`edit`/every mutation fail (no human to present).
- Net effect: even though your *outer* session is unlocked, the agent in the shell is use-only and
  key-bounded. The command/egress allowlists (already enforced on both surfaces) are its whole world.

This already removes the "agent rides your unlock to `keylo get`" and "agent clears a policy then
exfils" paths *for anything launched through the shell*, with no kernel features.

### Phase 2 — filesystem isolation (per-platform)

Stop the agent reading your *other* on-disk secrets.

- **Linux:** a user namespace + bind-mounts (bubblewrap-style): a minimal rootfs, the project dir
  read-write, everything else absent; `~/.ssh`, `~/.aws`, keyrings not mounted.
- **macOS:** `sandbox-exec` profile (or the App Sandbox if packaged) denying file reads outside an
  allowlist.
- **Windows:** a restricted token + separate desktop/Job Object, or AppContainer with explicit
  capability grants; deny the user profile dirs. (Hardest; may ship later than the Unix variants.)

### Phase 3 — network isolation

Make the egress allowlist a *kernel* boundary, not just Keylo's own check.

- Route the child's traffic through a local proxy that enforces the union of its secrets' egress
  allowlists, or use per-platform firewall/namespace rules. Then even a value the agent extracted
  (Phase 2 can't stop a program *using* a value it was legitimately handed) can't be POSTed off-list.

## What each phase closes

| Threat | Today | Phase 1 | Phase 2 | Phase 3 |
|---|---|---|---|---|
| Agent rides your unlock to `keylo get` | fresh-gate (prompt you can't bypass) | **structurally impossible in-shell** | — | — |
| Agent clears a policy, then exfils | fresh-gate | **impossible in-shell** (no mutate) | — | — |
| Agent feeds a secret to an arbitrary program | command allowlist | command allowlist | command allowlist | — |
| Agent reads `~/.ssh`, `~/.aws`, cookies | **open** (it's you) | open | **denied** | denied |
| Agent POSTs an extracted value off-allowlist | redaction (shallow) | redaction | redaction | **denied** |

## Residual / open questions

- A secret with **no** command allowlist is still usable by any command *inside* the key's scope — the
  sandbox narrows the blast radius, not the posture nudge's job (command-lock agent-reachable secrets).
- Key lifecycle: does `keylo shell` mint an ephemeral key per session (auto-revoked on exit)? Likely
  yes — short-lived, scoped to what the task needs.
- How does the MCP launcher adopt Phase 1 (so agents configured via `keys create --add-to-claude` run
  sealed by default)?
- Windows isolation is materially harder than Unix; Phase 1 ships everywhere, Phase 2/3 land per-OS.

## Relationship to the current work

The broker hardening already shipped (fresh-presence reveal/mutation, allowlist-for-all on run,
shared enforcement, redaction, GUI-only import/export) is the *necessary* substrate: the sandbox's
Phase-1 "sealed, key-only" child relies on exactly those gates being real on the CLI. This design is
the next step, not a replacement.
