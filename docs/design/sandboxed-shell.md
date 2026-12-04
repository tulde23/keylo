# Design: the sandboxed agent shell

Status: **Phases 1–4 shipped.** Software boundary + environment isolation + filesystem shielding +
network isolation. Phase 3 (filesystem) kernel isolation runs on **Linux** (bubblewrap) and **macOS**
(`sandbox-exec`); **Windows** kernel FS isolation is still open (see the Phase 3 note for why). Phase 4
(network) is **kernel-enforced on Linux** (`bwrap --unshare-net` + a bound-in proxy socket) and
**macOS** (`sandbox-exec` denying all outbound but the proxy port), and **cooperative** on Windows. Builds on the broker model (`docs/security/agent-access.md`,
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

Shape: `keylo shell [--all | --secret S… | --category C…] [--keep-env VAR…] [--no-scrub-env]
[--no-shield-fs] [--isolate-fs] [--share PATH…] [--isolate-net] [--allow-host HOST…] -- <command>`, and
the MCP launcher that confines an agent's `keylo mcp` server to the same scoped, sealed key.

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

**The sandbox key lock** (`keylo_core::sandbox_lock`). Agents other than Claude Code (Codex, Gemini,
Cursor…) load Keylo from their own settings file, where the connector put a *standing* key. Without
`--strict-mcp-config` they'd pick that key up inside the shell and get its whole scope, and a process
that cleared `KEYLO_ACCESS_KEY`/`KEYLO_NO_AMBIENT` would fall back to your unlock. So `keylo shell`
registers each sandbox in `<data>/sandbox-locks/`: `<id>.json` (its key id, the shell's pid, the hash of
a nonce, a stale-after time) and `<id>.probe` (the nonce). A Keylo process that finds a record works
out whether it's inside that sandbox:

- **Kernel sandbox** (`--isolate-fs`/kernel net on Linux, any `sandbox-exec` run on macOS): the lock
  folder is read-only inside and the sandbox's own probe is masked (`--ro-bind /dev/null` under
  bubblewrap; a `file-read*` deny on macOS). A process that can't read a probe back matching its hash
  is inside that sandbox. The view is inherited by every descendant, detached (`setsid`, daemons) or not.
- **Otherwise** (Windows; Linux without a kernel sandbox) the process tree decides: a process descended
  from the shell is inside.

Inside a sandbox, `access::from_environment` accepts **only** the sandbox's key (any other key, such as
a connector's standing key, is refused with a message saying so), and the gate is sealed whatever the
environment says. Records are removed when the shell exits; a crashed shell's record is pruned once
its key has been expired for a day. Verified live under bubblewrap: the sandbox's key works; a standing
key, a cleared environment and a `setsid`-detached process are all refused; outside, the standing key
works as before.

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

### Phase 3 — filesystem isolation — **SHIPPED (Linux + macOS); Windows open**

Stop the agent reading your *other* on-disk secrets. Two mechanisms, shipped in order of tractability:

**3a. Credential-store shield (cross-platform, default on).** Many CLIs read their credentials from a
location named by an environment variable, so `keylo shell` points those at an empty sandbox directory
(`keylo_core::sandbox::credential_store_env`): `AWS_SHARED_CREDENTIALS_FILE`, `AWS_CONFIG_FILE`,
`AZURE_CONFIG_DIR`, `CLOUDSDK_CONFIG`, `DOCKER_CONFIG`, `GH_CONFIG_DIR`, `KUBECONFIG`. The cloud CLIs
then find *no* ambient login instead of your real `~/.aws`, `~/.config/gcloud`, etc. `--no-shield-fs`
disables it. This is **cooperative, not a kernel boundary**: a tool that reads an absolute path anyway,
or the agent reading a credential file directly, is not stopped — that's 3b.

**3b. Kernel isolation (opt-in `--isolate-fs`), on Linux and macOS.** A *real* kernel boundary that
hides the credential directories while leaving the rest of `$HOME` so the agent's own config still
works (a denylist, so an unusual credential path could still leak). `--share PATH` un-hides one. On a
host without a backend, `--isolate-fs` is a clear error, never a silent no-op.

- **Linux — bubblewrap** (`keylo_core::sandbox::bwrap_command`): the system read-only, `$HOME` and the
  working directory read-write, and each well-known credential directory (`~/.ssh`, `~/.aws`,
  `~/.config/gcloud`, `~/.kube`, `~/.docker`, `~/.azure`, `~/.gnupg`, `~/.config/gh`) overlaid with an
  empty tmpfs; credential *files* (`~/.netrc`, `~/.npmrc`) are masked by binding `/dev/null` over them.
  Paths are resolved first, so a dotfile-managed `~/.ssh -> ~/dotfiles/ssh` hides the real directory;
  a missing path, or a link that resolves outside everything the sandbox mounts (e.g. into `/mnt/c` on
  WSL), is skipped — it isn't visible inside, and bwrap can't mount over it.
- **macOS — `sandbox-exec`** (`keylo_core::sandbox::macos_sandbox_profile`): an SBPL profile that
  allows everything by default but `(deny file-read* (subpath …))` on the same credential directories
  (and, for a symlinked one, its resolved location too — the sandbox matches real paths).
  `sandbox-exec` ships with macOS, so there's no install step.

**3c. Write protection (with `--isolate-fs`, Linux and macOS).** Hiding credentials covers *reading*.
An agent running as you could still *write* things that pay off later, outside the sandbox. So
`--isolate-fs` also makes these read-only inside it (`keylo_core::sandbox::protected_paths`):

- **Keylo's policy files** (`PROTECTED_DATA_FILES`): `config.json` (access keys, the identity-check
  mode), `categories.json` (folder command/egress floors), `types.json`, `store.txt`, `session.bin`,
  `touchid.bin`, `sync.json`, `headless.json`. Without this, a sandboxed agent could mint itself a key,
  set `hello` to `never`, or loosen a folder's policy for the next session. The data folder itself is
  pinned: on Linux it is bound onto itself, making it a mount point that can't be renamed or replaced
  (`EBUSY`); on macOS a `literal` write deny covers the folder node. The rest of the folder (the
  vault, `audit.log`, lock files) stays writable, because the sandboxed `keylo` writes it. The audit
  log keeps working from inside the sandbox.
- **Persistence spots** under `$HOME` (`PERSISTENCE_HOME_PATHS`): shell startup files (`.bashrc`,
  `.profile`, `.zshrc`, `.zshenv`, …, fish's config), `.gitconfig` and `.config/git`, and login
  autostart (`.config/autostart`, `.config/systemd`, `~/Library/LaunchAgents`).
- **The repository's hooks**: `.git/hooks` of the repository containing the working directory, so a
  planted `pre-commit` doesn't run on your next commit.

On Linux each existing path (symlinks resolved) is bound read-only, a mount of its own that can be
neither written, deleted nor replaced by a rename. On macOS each is a `deny file-write*` rule
(`macos_write_protection`); missing paths are denied too, so a `~/.zshrc` you never had can't be
created. `--share PATH` leaves one writable. Validated live on both: writing, replacing or deleting
`config.json`, renaming the data folder and planting a hook are refused, dotfiles are read-only, work
files in the repository stay writable, and a sandboxed `keylo run` works and is audited.

Still writable, and therefore residual:
- **`.git/config`.** `core.hooksPath` or `core.fsmonitor` there can point git at a writable script, so
  the hooks protection stops a naive drop-in, not a determined agent. Making it read-only would break
  `git push -u` and `git remote add`; `--share` would then be needed for those.
- **On Linux, startup files you don't have** (bwrap can't mount over a missing path, and creating an
  empty `.bash_login` would change which file bash reads), and the *link* of a symlinked dotfile (its
  target is protected). macOS covers both.
- **`PATH` directories under `$HOME`** (`~/.local/bin`, `~/.cargo/bin`): a binary planted there runs
  when you next type its name. Agents legitimately install tools there.
- **The agent's own configuration**, such as `~/.claude.json` with its MCP registrations. The agent
  rewrites it constantly.
- **The vault and the audit log** can be deleted or truncated: a denial of service, not an escalation.

The complete answer is a read-only `$HOME` with only the workspace and the agent's own state
writable (Landlock on Linux would make that an unprivileged allowlist). It needs a per-agent list of
writable paths, so it's future work.

**Why Windows is still open.** Windows has no clean user-space, per-process "hide these directories,
keep the rest" primitive. The two candidates both fail the bar:

- **AppContainer** is *deny-by-default* — the inverse of the Unix model — so it breaks general agents
  (node, git, the agent's own tool tree) unless each path is granted back, and it **blocks loopback**,
  so a child in an AppContainer can't even reach the Phase-4 egress proxy without an admin loopback
  exemption (`CheckNetIsolation`). Granting the container access to real directories (CWD, `%APPDATA%`)
  also means merging into their live DACLs — a sharp operation to run on a user's own profile dirs.
- **Restricted tokens** can drop privileges but can't name filesystem paths, so they can't carve out
  just the credential dirs without also cutting the agent off from its own files.

A correct Windows backend (a filesystem filter, or a managed container / WSL2) is a separate initiative.
Until then, on Windows the credential-store shield (3a), the env scrub (Phase 2), and the Phase-4 egress
proxy are the active layers; for a hard filesystem boundary, run the agent in **WSL2** (with
`--isolate-fs`), a container, or a separate Windows account.

### Phase 4 — network isolation — **SHIPPED (kernel-enforced on Linux and macOS; cooperative on Windows)**

Make the egress allowlist bound the child's *network*, not just Keylo's own broker check. Opt-in with
`--isolate-net`. The allowlist is the **union of the in-scope secrets' effective egress rules** (own
rules + folder floor), plus any `--allow-host HOST` for the agent's *own* control-plane (e.g.
`api.anthropic.com`), which the secrets' allowlists don't name. If a covered secret has **no** egress
allowlist the union would allow everything, so the proxy is **not started** and `keylo shell` says so.

The enforcing proxy itself is `crate::proxy::EgressProxy` (loopback/UNIX, std only, no new deps): it
allows a `CONNECT`/HTTP target only if its host is on the allowlist (`egress::host_allowed`), and
counts refusals. Two strengths:

**Cooperative (every platform).** The proxy listens on loopback TCP and the child is pointed at it via
`HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` (plus `NO_PROXY=localhost,127.0.0.1,::1`). Well-behaved HTTP
clients (curl, most SDKs and agents) honor it — but a program can open a raw socket and ignore it.

**Kernel-enforced (Linux with `bwrap`).** `--isolate-net` runs the child under `bwrap --unshare-net`,
so the kernel gives it a fresh network namespace with **no network but loopback** — a raw socket to the
outside has *no route*. The only way out is restored narrowly: the proxy listens on a UNIX socket, that
socket is **bind-mounted into the sandbox**, and an in-netns forwarder (`keylo __net-bridge`, started
inside the namespace) presents it as a loopback proxy (`127.0.0.1:3128`) that the child's
`HTTP(S)_PROXY` points at. So every byte out passes the allowlist, enforced by the kernel rather than by
the child's cooperation — and it composes with `--isolate-fs` in the *same* `bwrap` invocation (one
namespace, files hidden + network bounded). Rootless: it uses bubblewrap's user+network namespaces, no
`iptables`/`nft`/root. Validated live (rootless bwrap 0.6.1 on Ubuntu/WSL2): inside, only `lo`
exists; an allowlisted host through the proxy returns 200; an off-allowlist host gets a 403 from the
proxy (and is counted); `curl --noproxy '*'` can't even resolve, and a raw connection to an IP has no
route; with `--isolate-fs` in the same invocation, `~/.ssh` is empty.

**Kernel-enforced (macOS with `sandbox-exec`).** `--isolate-net` keeps the loopback TCP proxy (and its
`HTTP(S)_PROXY` env) and runs the child under a `sandbox-exec` profile
(`keylo_core::sandbox::macos_sandbox_profile`) that adds `(deny network-outbound)`, then carves back
exactly one route: `(remote ip "localhost:<proxy port>")`. Local UNIX sockets stay allowed (agents,
git, language servers use them) **except** the DNS resolver's (`/private/var/run/mDNSResponder`), so
DNS can't be used to tunnel around the proxy — the proxy resolves allowed hosts itself, as on Linux.
SBPL is last-match-wins, so each allow follows the deny it narrows. It composes with `--isolate-fs`
in the same profile. Note the loopback carve-out is the proxy's port only: the agent can't reach
*other* local services (a dev server, a local SOCKS proxy) — matching Linux, where the sandbox's
loopback is its own. Unit-tested; validate on a Mac before relying on it.

Still open: a kernel egress boundary on **Windows** (`--isolate-net` there stays cooperative, pending
a kernel sandbox backend).

### Secure by default

Phases 3 and 4 started as opt-in flags, which made the strong sandbox the one you had to remember.
`keylo shell` now turns everything on unless told otherwise:

- File isolation and network isolation are **on by default**. `--no-isolate-fs` / `--no-isolate-net`
  (or a saved profile with them off) turn one off; that, `--no-scrub-env` and `--no-shield-fs` print a
  red "Protection turned OFF" line and write an audit entry (`sandbox started with … off`).
- **Network isolation fails closed.** A covered secret with no egress allowlist adds no hosts (the
  sandbox can't send it anywhere) instead of switching the limit off, and an empty allowlist means the
  egress proxy lets nothing out.
- **What a machine can't enforce, it says.** On Windows (no kernel file sandbox; a cooperative proxy)
  or Linux without bubblewrap, the sandbox starts with what can be enforced and prints a yellow
  "Not enforced on this machine: …" line per gap. `--isolate-fs` / `--isolate-net` mean "required":
  then a missing backend is an error.
- Saved profiles without the isolation fields load as protected; the app passes only opt-outs.

## What each phase closes

| Threat | Today | Phase 1 (key) | Phase 2 (env) | Phase 3 (fs) | Phase 4 (net) |
|---|---|---|---|---|---|
| Agent rides your unlock to `keylo get` | fresh-gate | **impossible in-shell** | — | — | — |
| Agent clears a policy, then exfils | fresh-gate | **impossible in-shell** (no mutate) | — | — | — |
| Agent lifts the seal by clearing `KEYLO_NO_AMBIENT` | n/a | **denied** (seal rides the key) | — | — | — |
| Agent in the shell loads a standing key from its own settings (Codex, Gemini…) | n/a | **refused** (key lock; kernel-backed under `--isolate-fs`) | — | — | — |
| Agent reads a credential you exported (`$GITHUB_TOKEN`) | **open** | open | **scrubbed** | scrubbed | scrubbed |
| Agent feeds a secret to an arbitrary program | command allowlist | command allowlist | command allowlist | command allowlist | — |
| Agent reuses your cloud login via a CLI (`aws`, `gcloud`…) | **open** | open | open | **shielded** (CLIs see no creds) | shielded |
| Agent reads `~/.ssh`, `~/.aws` files directly | **open** (it's you) | open | open | **hidden on Linux/macOS** (`--isolate-fs`); open on Windows | hidden |
| Agent POSTs an extracted value off-allowlist | redaction (shallow) | redaction | redaction | redaction | **kernel-blocked on Linux and macOS** (`--isolate-net`: no route off-allowlist); cooperative (proxy env) on Windows |

## Residual / open questions

- A secret with **no** command allowlist is still usable by any command *inside* the key's scope — the
  sandbox narrows the blast radius, not the posture nudge's job (command-lock agent-reachable secrets).
- **Direct file tampering is the irreducible escape off Linux/macOS:** a process running as you can
  still edit `config.json` to add its own (non-sandboxed) key, or read `~/.ssh`/`~/.aws` directly.
  `--isolate-fs` closes the file-read half and the policy and persistence part of the write half
  (3c) with a kernel boundary on **Linux** (bubblewrap) and **macOS** (`sandbox-exec`); on
  **Windows** it's still open until a filesystem-filter/container backend lands. 3c lists what's still
  writable.
- **Network isolation is a kernel boundary on Linux and macOS, cooperative on Windows.** There,
  `--isolate-net` bounds a proxy-respecting client to the allowlist, but a program that opens a raw
  socket ignores the proxy — treat it as defense in depth over redaction, not a hard exfiltration
  boundary (run the agent in WSL2 for the kernel one). Everywhere, the allowlist is host-level: an
  allowed host that also accepts arbitrary uploads is still a channel. A covered secret with no egress
  allowlist disables the proxy (nothing to enforce) — command/egress-lock agent-reachable secrets.
- **The key lock is only as strong as the boundary under it.** Without a kernel sandbox the lock
  folder is writable, so a process in the shell could delete its own record (as it could edit
  `config.json`, above), and a process that escapes the shell's process tree (re-parented by a
  service manager or scheduler) isn't recognized. Under `--isolate-fs` neither works.
- Env scrubbing is a denylist; an unusually-named credential variable (no telltale suffix, not a known
  name) would slip through. `--keep-env`/`--no-scrub-env` tune it; a stricter allowlist mode is
  possible but risks breaking tools that need ordinary variables.
- Phases 1–2 and the Phase-3a shield ship everywhere; Phase-3b kernel FS isolation runs on Linux and
  macOS (Windows open, above); Phase 4's proxy ships everywhere and is kernel-enforced on Linux and
  macOS (Windows open).

## Relationship to the current work

The broker hardening already shipped (fresh-presence reveal/mutation, allowlist-for-all on run,
shared enforcement, redaction, GUI-only import/export) is the *necessary* substrate: the sandbox's
Phase-1 "sealed, key-only" child relies on exactly those gates being real on the CLI. This design is
the next step, not a replacement.
