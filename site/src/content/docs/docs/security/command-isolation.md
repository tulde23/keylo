---
title: Command isolation
description: How Keylo bounds the run path, and how keylo shell sandboxes an agent on each system.
---

Keylo's promise for agents is **deny before the value is read**. For API calls, the egress allowlist
keeps it. Command isolation does the same for commands.

## The gap

`run_with_secrets` hands a value to a command as an environment variable or a temporary file. Without
a limit, an agent with run access can hand it to **any** command, including one that sends it away.
The egress allowlist doesn't help: it guards requests **Keylo** makes, not commands the agent runs.
Scope limits **which** secrets a key can use, not **what command** they go into.

## Command allowlists

```bash
keylo set deploy-key --allow-command aws
keylo set repo-token --allow-command "git push" --allow-command gh
```

A rule is a program name, optionally with required leading arguments (`aws`, `git push`,
`node build.js`). The program matches by base name, so `aws`, `/usr/bin/aws` and `C:\…\aws.exe` are
the same. Required arguments must come first, in order; extra arguments are fine. The rule is
enforced for `run_with_secrets` **and** for `keylo run`, for keys and for you.

### Single command only

A command-limited secret must be used in **one invocation**: no `;`, `|`, `&&`, `||`, redirects
(`>`, `<`), backticks or `$(…)`. `aws s3 ls; curl evil` isn't an `aws` command at all, so it's
refused rather than allowed on its first word.

### Run directly, never through a shell

Checking the command line isn't enough if the line then goes to a shell: bash and PowerShell expand
`"$(…)"` and backticks inside double quotes, PowerShell evaluates `(…)` in an argument, and cmd.exe
doesn't treat `'` as a quote. So a command-limited secret is **never run through a shell**. Keylo
parses the invocation into arguments and starts the program directly. It expands simple variable
references itself (`$VAR`, `${VAR}`, `$env:VAR`, `%VAR%`, but not inside single quotes), and never
re-splits an expanded value. Anything that would be a substitution in a shell stays plain text.

- **The program must be a plain name looked up on PATH** (`aws`, not `./aws` or `/tmp/x/aws`), written
  literally. Otherwise a script the agent wrote could pass a rule for `aws`. The current directory is
  never searched.
- **Batch files on Windows** (`npm.cmd`, `az.cmd`) run through cmd.exe, which expands `%VAR%` and
  `!VAR!` even inside quotes. Every argument is quoted, and an argument containing `"`, `%`, `!` or a
  newline is refused for a batch file.

### Folder floor

```bash
keylo folder allow-command deploy aws
keylo folder allow-command ci --command-service github
```

Every secret in the folder (and below) inherits the rule. A secret can add commands, but can't escape
the folder's.

Command isolation is defense in depth against a **prompt-injected or confused agent**. It isn't a
guarantee against an attacker who already has a shell as you, who can run their own commands
regardless.

## The sandbox

`keylo shell` runs a command as a **distinct, lesser principal**. That removes the premise behind
most remaining risk: that the agent has your identity.

1. **A scoped, ephemeral key.** Minting it needs your identity check. It's revoked when the command
   exits (a short expiry backs that up after a hard kill).
2. **A sealed gate.** Inside, the vault behaves as locked except for the key: `run` and `call` work
   within it; `get`, `otp` and every change fail, and so does anything out of scope. The seal rides
   the **key**, not just an environment variable, so clearing `KEYLO_NO_AMBIENT` doesn't lift it.
3. **The sandbox key lock.** Apps other than Claude Code load Keylo from their own settings, with a
   standing key. Keylo registers each sandbox in `sandbox-locks/`; a Keylo process that finds itself
   inside a sandbox (by a masked probe file under a kernel sandbox, or by process ancestry otherwise)
   accepts **only** the sandbox's key.
4. **Environment scrub.** Well-known credential variables and names ending in `_TOKEN`, `_API_KEY`,
   `_SECRET`, `_PASSWORD`, `_PRIVATE_KEY` and similar are removed. Keylo's own variables and the
   agent's model sign-in are kept.
5. **Credential-store shield.** Variables such as `AWS_SHARED_CREDENTIALS_FILE` and `AWS_CONFIG_FILE`
   point the common cloud CLIs at an empty folder.
6. **File isolation.** Credential folders (`~/.ssh`, `~/.aws`, …) are hidden, and Keylo's policy files,
   shell startup files and the repository's git hooks are read-only, so the agent can't grant itself a
   key or plant something you'll run later. (`.git/config` and PATH folders under `$HOME` stay
   writable.)
7. **Network isolation.** Outbound traffic goes through a proxy that allows only the secrets' egress
   hosts, `--allow-host` hosts, and a known agent's own API. It fails closed: no egress rules means no
   hosts.

| | Linux | macOS | Windows |
|---|---|---|---|
| Key, seal, scrub, shield | ✓ | ✓ | ✓ |
| File isolation | bubblewrap; Landlock when bubblewrap isn't installed | `sandbox-exec` | not yet |
| Network isolation | kernel: `bwrap --unshare-net` with a bound-in proxy socket (Landlock: Linux 6.7+) | kernel: `sandbox-exec` denies all outbound but the proxy | cooperative proxy; a raw socket can ignore it |

File and network isolation are on by default. Where a backend is missing, the sandbox says what isn't
enforced; `--isolate-fs` / `--isolate-net` make that an error. Turning a protection off
(`--no-isolate-fs`, `--no-isolate-net`, `--no-scrub-env`, `--no-shield-fs`) prints a red warning and is
audited. On Windows, run untrusted code in WSL2, a container or a separate account for a hard file
boundary.
