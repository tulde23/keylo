# Design: the sandboxed agent shell

Status: **Phases 1–2 shipped** (software boundary + environment isolation); Phases 3–4 (OS
filesystem/network isolation) proposed. Builds on the broker model (`docs/security/agent-access.md`,
`docs/security/attack-vectors.md`).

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
   broker within the key's scope + allowlists; it can never reveal a value or mutate the vault. *(Phase 1)*
2. It **does not inherit your ambient unlock**, and can't lift that seal from inside. *(Phase 1)*
3. It **does not inherit the credentials you've exported** in your own shell. *(Phase 2)*
4. (Phased) It is **OS-isolated**: a restricted filesystem view and network, so it can't read your other
   on-disk secrets or exfiltrate off the egress allowlist. *(Phases 3–4)*

Shape: `keylo shell [--all | --secret S… | --category C…] [--keep-env VAR…] [--no-scrub-env] -- <command>`,
and the MCP launcher that confines an agent's `keylo mcp` server to the same scoped, sealed key.

## Design

### Phase 1 — the software boundary (cross-platform, small) — **SHIPPED**

The win that needs no OS sandboxing: make the child a key principal with no ambient unlock.

- `keylo shell [--all | --secret S… --category C…] [--expires-days N] -- <command>` mints a
  **scoped, ephemeral access key** (auto-revoked when the child exits; a short expiry backstops a hard
  kill), sets `KEYLO_ACCESS_KEY` in the child's environment, and launches the command. Minting is
  fresh-presence gated — you authorize the box.
- The child's gate is **sealed** via `KEYLO_NO_AMBIENT` (`gate::SEALED_ENV`) **and** by the key itself
  (`AccessKey.sandboxed`): `AccessGate::is_unlocked` returns false and `ensure`/`confirm` return
  `AccessDenied` instead of prompting. So inside the shell the vault behaves as locked-except-for-the-key:
  `run`/`call` work within the key; `get`/`otp`/every mutation fail (no human to present), as does any
  out-of-scope secret.
- **The seal rides the key, not just the environment.** `keylo shell` marks its ephemeral key
  `sandboxed`, and any process authorized by that key is sealed regardless of `KEYLO_NO_AMBIENT`. A
  sandboxed agent therefore can't lift its own seal by clearing the variable (verified: an in-shell
  `set KEYLO_NO_AMBIENT=` followed by `keylo get`/out-of-scope `keylo run` is still denied). The
  environment marker remains for the standing registration and as belt-and-suspenders.
- Net effect: even though your *outer* session is unlocked, the command in the shell is use-only and
  key-bounded. The command/egress allowlists (enforced on both surfaces) are its whole world.

This removes the "agent rides your unlock to `keylo get`" and "agent clears a policy then exfils" paths
*for anything launched through the shell*, with no kernel features. Verified end-to-end: a sealed child
uses an in-scope secret through the broker (redacted) but is refused on reveal, on mutation, and on an
out-of-scope secret; the ephemeral key is gone afterward.

**MCP confinement.** An agent's main path is its own `keylo mcp` server, which normally carries a
standing broad key — so the shell writes an ephemeral MCP registration pointing at a `keylo mcp` that
inherits the shell's scoped key + `KEYLO_NO_AMBIENT`, exposes it as `KEYLO_MCP_CONFIG`, and for Claude
Code passes `--strict-mcp-config` so the standing registration is ignored. In a sealed MCP server:
`search_secrets` returns **only** the key's secrets (out-of-scope names aren't leaked), and an
out-of-scope `run_with_secrets`/`call_with_secrets` is **denied outright** (no approval dialog — there's
no human in the box). The **standing** registration (`keys create --add-to-claude`) is now itself
registered sealed + scoped, so even a directly-launched agent (no shell) is use-only, scoped, and
can't escalate by dialog — the shell is the stronger per-task option on top.

### Phase 2 — environment isolation (cross-platform) — **SHIPPED**

A sandboxed agent receives its secrets through the broker, so it has no reason to inherit the
credential-bearing variables you have exported in your own shell. `keylo shell` strips them from the
child's environment (`keylo_core::sandbox`): any variable whose name is a well-known credential
(`AWS_SECRET_ACCESS_KEY`, `GITHUB_TOKEN`, `DATABASE_URL`…) or ends in a telltale suffix (`_TOKEN`,
`_API_KEY`, `_SECRET`, `_PASSWORD`, `_PRIVATE_KEY`, …). Keylo's own variables and the agent's model
auth (`ANTHROPIC_*`, `CLAUDE*`) are never scrubbed, so the agent still runs. `--keep-env VAR` keeps
one; `--no-scrub-env` keeps all. (Verified: launching a child with `AWS_SECRET_ACCESS_KEY` and
`GITHUB_TOKEN` exported — both arrive empty in the sandbox, `KEYLO_ACCESS_KEY` intact.)

This covers secrets carried in the *environment*. Secrets on disk (`~/.ssh`, `~/.aws`) and the network
are Phases 3–4; they need OS-level isolation and are per-platform.

### Phase 3 — filesystem isolation (per-platform)

Stop the agent reading your *other* on-disk secrets.

- **Linux:** a user namespace + bind-mounts (bubblewrap-style): a minimal rootfs, the project dir
  read-write, everything else absent; `~/.ssh`, `~/.aws`, keyrings not mounted.
- **macOS:** `sandbox-exec` profile (or the App Sandbox if packaged) denying file reads outside an
  allowlist.
- **Windows:** a restricted token + separate desktop/Job Object, or AppContainer with explicit
  capability grants; deny the user profile dirs. (Hardest; may ship later than the Unix variants.)

### Phase 4 — network isolation

Make the egress allowlist a *kernel* boundary, not just Keylo's own check.

- Route the child's traffic through a local proxy that enforces the union of its secrets' egress
  allowlists, or use per-platform firewall/namespace rules. Then even a value the agent extracted
  (Phase 2 can't stop a program *using* a value it was legitimately handed) can't be POSTed off-list.

## What each phase closes

| Threat | Today | Phase 1 (key) | Phase 2 (env) | Phase 3 (fs) | Phase 4 (net) |
|---|---|---|---|---|---|
| Agent rides your unlock to `keylo get` | fresh-gate | **impossible in-shell** | — | — | — |
| Agent clears a policy, then exfils | fresh-gate | **impossible in-shell** (no mutate) | — | — | — |
| Agent lifts the seal by clearing `KEYLO_NO_AMBIENT` | n/a | **denied** (seal rides the key) | — | — | — |
| Agent reads a credential you exported (`$GITHUB_TOKEN`) | **open** | open | **scrubbed** | scrubbed | scrubbed |
| Agent feeds a secret to an arbitrary program | command allowlist | command allowlist | command allowlist | command allowlist | — |
| Agent reads `~/.ssh`, `~/.aws`, cookies | **open** (it's you) | open | open | **denied** | denied |
| Agent POSTs an extracted value off-allowlist | redaction (shallow) | redaction | redaction | redaction | **denied** |

## Residual / open questions

- A secret with **no** command allowlist is still usable by any command *inside* the key's scope — the
  sandbox narrows the blast radius, not the posture nudge's job (command-lock agent-reachable secrets).
- **Direct file tampering remains the irreducible escape:** a process running as you can still edit
  `config.json` to add its own (non-sandboxed) key, or read `~/.ssh`/`~/.aws` directly. Only Phase 3
  (filesystem isolation) closes that — it's the boundary that finally makes the agent "not you."
- Env scrubbing is a denylist; an unusually-named credential variable (no telltale suffix, not a known
  name) would slip through. `--keep-env`/`--no-scrub-env` tune it; a stricter allowlist mode is
  possible but risks breaking tools that need ordinary variables.
- Phases 1–2 ship everywhere; Phases 3–4 are per-OS, and Windows isolation is materially harder than
  Unix (bubblewrap/sandbox-exec vs. AppContainer), so the Unix variants will likely land first.

## Relationship to the current work

The broker hardening already shipped (fresh-presence reveal/mutation, allowlist-for-all on run,
shared enforcement, redaction, GUI-only import/export) is the *necessary* substrate: the sandbox's
Phase-1 "sealed, key-only" child relies on exactly those gates being real on the CLI. This design is
the next step, not a replacement.
