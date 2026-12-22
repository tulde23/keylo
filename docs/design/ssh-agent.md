# Design: Keylo as an SSH agent

Status: accepted, tracked in [#314](https://github.com/tulde23/keylo/issues/314).

## Goal

`ssh`, `git`, `scp`, VS Code Remote and anything else that speaks the SSH agent protocol can use
the SSH keys in Keylo, without the private key ever leaving the vault or being written to disk. You
approve each program once per session with Touch ID or Windows Hello. A key can be limited to the
servers it's for. AI agents in the Keylo shell get SSH access only to the keys their access key
covers, and every signature is in the audit log.

Desktop only (Windows, macOS, Linux). Phones don't run `ssh`.

Not in the first version: agent forwarding policy beyond "refuse",
FIDO/`sk-` keys, certificates (`*-cert-v01`), a headless `keylo ssh-agent` without the app.

## What exists today

- The **SSH key** type: `username`, `private_key`, `passphrase`, `host`, `public_key`
  (`docs/concepts.md`). Import brings SSH keys from 1Password (1PUX), Bitwarden JSON and folders of
  key files.
- The **Keylo shell** hides `~/.ssh` from agents it starts, so today an agent there has no SSH at
  all.
- **Approvals, sessions and the audit log** for `keylo run`, `call_with_secrets` and the app, and
  **egress rules** (host, path, method) for API keys.

## How it works

```
ssh / git ──agent protocol──▶ Keylo app (agent listener)
                                │ 1. who's asking? (peer process id → program path)
                                │ 2. which key? is it offered, allowed for this host?
                                │ 3. approved this session? else Touch ID / Windows Hello
                                │ 4. sign inside Keylo, return the signature, write the audit entry
                                ▼
                              vault (private key decrypted only to sign, then wiped)
```

The app answers the standard protocol (draft-miller-ssh-agent): `REQUEST_IDENTITIES`,
`SIGN_REQUEST` (Ed25519, ECDSA P-256/384/521, RSA with `rsa-sha2-256`/`-512`; never SHA-1 RSA),
and the `session-bind@openssh.com` extension. It refuses `ADD_IDENTITY`, `REMOVE_*`, `LOCK` and
`UNLOCK`: keys are managed in Keylo, not with `ssh-add`. Libraries: `ssh-agent-lib` (protocol)
and `ssh-key` (parsing OpenSSH and PEM keys, decrypting with the stored passphrase, signing).

### Where it listens

| OS | Listener | How `ssh` finds it |
|---|---|---|
| macOS | Unix socket `~/Library/Group Containers/…/keylo-agent.sock` (0600, folder 0700) | `IdentityAgent` line in `~/.ssh/config`, or `SSH_AUTH_SOCK` |
| Linux | Unix socket `$XDG_RUNTIME_DIR/keylo/agent.sock` | same |
| Windows | Named pipe `\\.\pipe\openssh-ssh-agent`, ACL: the current user only | Windows' OpenSSH always uses that pipe |

**Windows:** the pipe name belongs to the built-in **OpenSSH Authentication Agent** service. Keylo
can only take it when that service is stopped and set to Disabled (1Password does the same). Setup
checks the service and offers to do it, which needs one UAC prompt. If the service is running,
Keylo says so and doesn't listen; it never fights over the pipe. Git for Windows' own `ssh.exe`
doesn't use the pipe: setup offers to set `core.sshCommand` to `C:/Windows/System32/OpenSSH/ssh.exe`.

**macOS and Linux:** setup offers to add, at the top of `~/.ssh/config`:

```
Host *
  IdentityAgent "<socket path>"
```

shown before it's written, with a backup of the old file. `SSH_AUTH_SOCK` is the alternative for
people who manage their config by hand.

### WSL

`ssh` and `git` inside WSL reach Keylo through a relay: a Unix socket in WSL whose connections are
passed to the Windows pipe by a small Windows helper (the `npiperelay` approach, built into
`keylo.exe`). Setup offers to add `SSH_AUTH_SOCK` to the WSL shell profile. The relay passes
protocol messages and nothing else; approvals name the WSL program where Windows can tell it.

### Who's asking

Each request is tied to the program that opened the connection: `GetNamedPipeClientProcessId`
(Windows), `LOCAL_PEERPID` (macOS), `SO_PEERCRED` (Linux), then the process's executable path, and
the parent chain up to the first program a person would recognize (`git` started by VS Code shows
as "VS Code (git)"). On Windows, the client's signature is checked as for the CLI today.

### Approval

- The first signature by a program with a key asks: "**git** wants to use **github-personal** to
  sign in to **github.com**", with Touch ID or Windows Hello.
- Approved, the pair (program, key) is allowed for the Keylo session (15 minutes by default, the
  same setting as other approvals). Locking Keylo ends it.
- The security profile sets how strict this is: Relaxed approves a program for the whole unlock;
  Strict asks for every signature.
- If Keylo is locked, a request opens the unlock prompt; if nobody answers within 60 seconds, the
  request fails and `ssh` falls back to its other keys.
- Listing keys never asks, but only lists the keys that are **offered** (below).

### Which keys are offered

`ssh` tries each listed key in turn, and many servers cut you off after 6. So each SSH key has an
**Offer to SSH** setting:

- **Always** (the default for a key with a `host`): listed for every connection.
- A key with no `host`, imported ones included, starts as **Never** until you choose.
- **Only for its hosts**: listed only when the connection is to one of its hosts (needs
  `session-bind`, see below).
- **Never**: Keylo keeps the key but doesn't serve it.

### Per-host rules

OpenSSH 8.9 and later (Windows 11 ships 9.5) sends `session-bind@openssh.com` before signing: the
server's host key and the session id, signed by the server. Keylo checks that signature and looks
the host key up in `~/.ssh/known_hosts` to get the host name. So a key can carry an **allowed hosts**
list, like egress rules for API keys:

- An SSH key's `host` field becomes its first allowed host.
- A signature for any other host is refused, with no prompt, and logged.
- A client too old to send `session-bind` can't use a key that has allowed hosts (shown in the
  key's details, with the fix: update OpenSSH).
- Agent forwarding: a bind marked as forwarded is refused in the first version. A forwarded agent
  lets the remote server use your keys, which is the attack this protects against.

### AI agents

The Keylo shell already hides `~/.ssh`. It gets its own agent socket (or pipe:
`\\.\pipe\keylo-agent-<session>`, passed through `SSH_AUTH_SOCK` and `GIT_SSH_COMMAND`) that offers
only the SSH keys the agent's access key covers. Its signatures follow the access key's rules
(run, needs approval, always ask) and the key's allowed hosts. The audit log records each one with
the agent's name, the program, the key and the host.

### Git commit signing

`git` signs SSH commits with `ssh-keygen -Y sign`, which uses the agent. In a key's details, a
**Use for Git commit signing** button shows (and can run) the three settings:
`gpg.format ssh`, `user.signingkey "key::<public key>"`, `commit.gpgsign true`.

### Keys

- **New SSH key** in the app: Ed25519 by default, RSA 4096 when asked. Shows the public key with a
  Copy button and links to add it on GitHub and GitLab.
- Keys with a passphrase are decrypted with the stored `passphrase` field at signing time. A key
  whose passphrase is missing asks for it once, then offers to save it.
- `public_key` is filled in from the private key when empty, so listing keys never decrypts.

## Security notes

- The private key is decrypted in memory only to sign, then zeroized; it's never written to disk
  or returned by any API.
- The socket is owner-only (0600 in a 0700 folder; on Windows, a pipe ACL for the current user and
  `FILE_FLAG_FIRST_PIPE_INSTANCE`, so another process can't create the pipe first and pretend to
  be the agent).
- Keylo signs whatever data the client sends, as every agent does. Approval is what protects the
  key: it names the program and the host, and the host is verified, not taken from the client.
- The listener is off until you turn it on in **Settings → SSH agent**, even after setup.

## Settings and UI

- **Settings → SSH agent**: on or off, status (listening, or why not: the Windows service is
  running, the config line is missing), **Set up** (service, `~/.ssh/config`, Git for Windows), and
  the list of offered keys.
- **An SSH key's details**: Offer to SSH, allowed hosts, recent uses (from the audit log), Git
  commit signing.
- **Activity**: SSH signatures appear like other uses, with program, key and host.

## Docs

A new **SSH agent** page (setup per OS, approvals, per-host rules, Git signing, AI agents, a flow
diagram), plus changes to the SSH key type in **Concepts**, **Keylo shell**, **Security** (threat
model) and **Settings**.

## Testing

- Unit: protocol messages, key formats (OpenSSH, PEM, PKCS#8, encrypted), each signature
  algorithm, `session-bind` checks, the known-hosts lookup (hashed and plain).
- Integration on Windows, macOS and Linux (WSL for Linux): `ssh -T git@github.com`, `git clone`
  and `git push` over SSH, signed commits, VS Code Remote-SSH, an old client without
  `session-bind`, a key refused by host, Keylo locked, the Windows service running.
- Against `ssh-agent`'s own behavior: `ssh-add -l` and `-L` give the same output for the same keys.

## Order of work

1. Agent core in `keylo-core`: protocol, signing, offered keys, audit entries. Tested with a test
   socket and real `ssh`.
2. Listeners and process identification in `keylo-platform` (Unix socket, named pipe).
3. Approvals, the session and the security profile; the Settings page and setup (Windows service,
   `~/.ssh/config`).
4. `session-bind` and allowed hosts.
5. Keylo shell sockets for AI agents.
6. New SSH key, Git commit signing, docs.

Phase 1 is steps 1–3 plus WSL forwarding. Phase 2 is steps 4–6.

### As built in phase 2

- **Allowed hosts** are the key's `host` field, its own egress rules and its folders' egress rules,
  together. A key with none of them signs in anywhere. A name from `~/.ssh/config` is matched through
  its `HostName` (`ssh -G`).
- **WSL**: the relay passes the distribution's `known_hosts` path (`known-hosts@keylo.dev`), and the
  agent takes only a `\\wsl.localhost\` or `\\wsl$\` path ending in `.ssh\known_hosts`.
- **Host certificates** (`@cert-authority`) aren't checked yet: such a server can't use a key that
  has allowed hosts.
- **Keylo shell**: the shell process serves the sandbox's agent, at a pipe open to the sandbox's
  AppContainer on Windows, or a socket bound into the sandbox elsewhere. The network limit still
  carries only HTTPS, so `ssh` out of a sandbox needs `--no-isolate-net` for now. An SSH key's hosts
  don't widen the sandbox's website allowlist.
- **Git signing** sets `gpg.ssh.program` too: Windows' own `ssh-keygen` (Git's bundled one can't
  reach the pipe), or a two-line script that sets `SSH_AUTH_SOCK` (macOS, Linux).

## Decisions

1. The agent is off until turned on, even after setup.
2. Relaxed profile: an approval lasts for the whole unlock.
3. WSL forwarding is in phase 1.
4. **Offer to SSH** for a key with no host, imported ones included: Never until chosen.
