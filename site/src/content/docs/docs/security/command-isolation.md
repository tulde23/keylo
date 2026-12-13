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

<figure class="diagram" data-diagram="no-shell">
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 820 290" role="img" aria-label="Keylo parses a command line into arguments. &#x27;aws s3 ls; curl evil.example&#x27; is two commands and is refused. &#x27;aws s3 ls --region $REGION&#x27; becomes the arguments aws, s3, ls, --region and the variable&#x27;s value; aws is found on PATH, matches the rule, and is started directly without a shell.">
<defs><marker id="no-shell-a" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#C4B5FD"/></marker><marker id="no-shell-r" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#F87171"/></marker><marker id="no-shell-m" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#8C869B"/></marker></defs>
<rect x="20" y="20" width="250" height="50" rx="10" fill="#14121B" stroke="#2A2635" stroke-width="1"/>
<text x="145" y="49" font-size="12" fill="#D0CBDD" text-anchor="middle" font-family="JetBrains Mono, monospace">aws s3 ls; curl evil.example</text>
<rect x="310" y="20" width="170" height="50" rx="10" fill="#241B3A" stroke="#6D28D9" stroke-width="1.5"/>
<text x="395" y="49" font-size="13" fill="#F4F2FA" text-anchor="middle" font-weight="600">Keylo parses it</text>
<rect x="520" y="20" width="280" height="50" rx="10" fill="#14121B" stroke="#5E2F2F" stroke-width="1"/>
<text x="660" y="41" font-size="13.5" fill="#FCA5A5" text-anchor="middle" font-weight="600">Two commands: refused</text>
<text x="660" y="59" font-size="11.5" fill="#FCA5A5" text-anchor="middle">not an aws command at all</text>
<path d="M272,45 L306,45" fill="none" stroke="#C4B5FD" stroke-width="1.6" marker-end="url(#no-shell-a)"/>
<path d="M482,45 L516,45" fill="none" stroke="#F87171" stroke-width="1.6" stroke-dasharray="5 4" marker-end="url(#no-shell-r)"/>
<rect x="20" y="130" width="250" height="50" rx="10" fill="#14121B" stroke="#2A2635" stroke-width="1"/>
<text x="145" y="159" font-size="12" fill="#D0CBDD" text-anchor="middle" font-family="JetBrains Mono, monospace">aws s3 ls --region $REGION</text>
<rect x="310" y="130" width="170" height="50" rx="10" fill="#241B3A" stroke="#6D28D9" stroke-width="1.5"/>
<text x="395" y="159" font-size="13" fill="#F4F2FA" text-anchor="middle" font-weight="600">Keylo parses it</text>
<path d="M272,155 L306,155" fill="none" stroke="#C4B5FD" stroke-width="1.6" marker-end="url(#no-shell-a)"/>
<rect x="520" y="136" width="37.96" height="38" rx="10" fill="#1A1527" stroke="#3B2A63" stroke-width="1"/>
<text x="539" y="159" font-size="12" fill="#F4F2FA" text-anchor="middle" font-family="JetBrains Mono, monospace">aws</text>
<rect x="562.96" y="136" width="36" height="38" rx="10" fill="#1A1527" stroke="#3B2A63" stroke-width="1"/>
<text x="581" y="159" font-size="12" fill="#F4F2FA" text-anchor="middle" font-family="JetBrains Mono, monospace">s3</text>
<rect x="603.96" y="136" width="36" height="38" rx="10" fill="#1A1527" stroke="#3B2A63" stroke-width="1"/>
<text x="622" y="159" font-size="12" fill="#F4F2FA" text-anchor="middle" font-family="JetBrains Mono, monospace">ls</text>
<rect x="644.96" y="136" width="74.56" height="38" rx="10" fill="#1A1527" stroke="#3B2A63" stroke-width="1"/>
<text x="682" y="159" font-size="12" fill="#F4F2FA" text-anchor="middle" font-family="JetBrains Mono, monospace">--region</text>
<rect x="724.52" y="136" width="81.88" height="38" rx="10" fill="#1A1527" stroke="#3B2A63" stroke-width="1"/>
<text x="765" y="159" font-size="12" fill="#F4F2FA" text-anchor="middle" font-family="JetBrains Mono, monospace">us-east-1</text>
<path d="M482,155 L516,155" fill="none" stroke="#C4B5FD" stroke-width="1.6" marker-end="url(#no-shell-a)"/>
<rect x="520" y="210" width="280" height="56" rx="10" fill="#14121B" stroke="#2F5E43" stroke-width="1"/>
<text x="660" y="234" font-size="13.5" fill="#86EFAC" text-anchor="middle" font-weight="600">Started directly, no shell</text>
<text x="660" y="252" font-size="11.5" fill="#86EFAC" text-anchor="middle">aws found on PATH, matches the rule</text>
<path d="M600,176 L600,206" fill="none" stroke="#C4B5FD" stroke-width="1.6" marker-end="url(#no-shell-a)"/>
<text x="20" y="214" font-size="12" fill="#B8B2C8" text-anchor="start">$REGION is expanded by Keylo itself and</text>
<text x="20" y="232" font-size="12" fill="#B8B2C8" text-anchor="start">never re-split, so a value can&#x27;t become</text>
<text x="20" y="250" font-size="12" fill="#B8B2C8" text-anchor="start">a second argument or a command.</text>
</svg>
<figcaption>There is no shell to trick: what you see as arguments is exactly what the program receives.</figcaption>
</figure>

- **The program must be a plain name looked up on PATH** (`aws`, not `./aws` or `/tmp/x/aws`), written
  literally. Otherwise a script the agent wrote could pass a rule for `aws`. The current directory is
  never searched.
- **Batch files on Windows** (`npm.cmd`, `az.cmd`) run through cmd.exe, which expands `%VAR%` and
  `!VAR!` even inside quotes. Every argument is quoted, and an argument containing `"`, `%`, `!` or a
  newline is refused for a batch file.

### The program is pinned

A rule names a program, so the program Keylo finds has to be the one you meant:

- **Only absolute PATH entries are searched.** A relative entry (`.`, `bin`) would resolve against
  the working folder, where an agent can write.
- **On Windows, real programs first.** `.exe` and `.com` beat `.cmd` and `.bat` across the whole
  PATH, unless the command names the extension.
- **No shadowing.** If the first match is in a folder you can write and the same program is also in a
  system folder later on PATH (Windows' own folder or Program Files, found from the OS rather than
  from variables; on Unix a root-owned folder nobody else can write), the run is refused. That's the
  shape of `PATH=/tmp/x:$PATH` with a planted `aws`.
- **Pinned path.** Keylo records where each command-limited program resolved, when you set a rule
  for it and on its first run (`command-pins.bin`, sealed by the OS). A later run that resolves
  elsewhere is refused. `keylo run` offers a fresh identity check to approve the new place; an agent
  gets an error.

### Options that run another program

A permitted program can still be told to run another one, which inherits the secret. Keylo refuses
those options for the programs it knows, before the value is read:

| Program | Refused |
|---|---|
| git | `-c`, `--config`, `--config-env`, `--exec-path`, `--upload-pack`, `--receive-pack`, `--exec`, `--template`, `clone -u`, `-C`, `--git-dir`, `--work-tree`, `submodule foreach`, `bisect run`, `rebase -x`/`--exec`, `grep -O`/`--open-files-in-pager`, and any subcommand that isn't git's own (an alias can be a shell command) |
| ssh, scp, sftp | `-o ProxyCommand`, `LocalCommand`, `PermitLocalCommand`, `KnownHostsCommand`, `Match`, `Include`, `PKCS11Provider`, `SecurityKeyProvider`, `XAuthLocation` (however the keyword is spaced or quoted); `-F`; `ssh -I`; `scp`/`sftp -S`; `sftp -D` |
| rsync | `-e` (also inside a bundle like `-avze`), `--rsh`, `--rsync-path` |
| npm, npx, pnpm, yarn | `--script-shell`, `--node-options`, `--userconfig`, `--globalconfig`, `--ignore-scripts=false` |

git and npm accept any unambiguous abbreviation of a long option (`--upload-pa` for
`--upload-pack`), so an abbreviation of a refused option is refused too.

And it changes how they start:

- **Every command-limited program** loses variables that load extra code: `LD_PRELOAD`, `DYLD_*`,
  `NODE_OPTIONS`, `PYTHONPATH`, `PYTHONSTARTUP`, `PERL5OPT`, `RUBYOPT`, `BASH_ENV`,
  `JAVA_TOOL_OPTIONS`, `DOTNET_STARTUP_HOOKS`, `SSH_ASKPASS` and similar.
- **rsync** loses `RSYNC_RSH` and `RSYNC_CONNECT_PROG`, which name a program for it to run.
- **git** loses every `GIT_*` variable and runs with `-c core.hooksPath=<a folder that doesn't
  exist>`, `core.fsmonitor=false` and the `ext::` and `fd::` transports off. A repository whose own
  `.git/config` sets something that runs a program (an alias, `core.sshCommand`, a credential helper,
  a filter or diff driver, a pager, an editor, an `include`) is refused, since an agent working in the
  folder can write that file.
- **npm, pnpm and yarn** lose `npm_config_*`, `YARN_*` and `PNPM_*` variables and run with
  lifecycle scripts off (`npm_config_ignore_scripts=true`, `YARN_ENABLE_SCRIPTS=false`) and the
  system shell for scripts. A script you name (`npm run build`) still runs; its `pre`/`post` scripts
  and dependencies' install scripts don't.

**What this doesn't cover.** A program that runs code by design (`node`, `python`, `bash`, `npx`, a
`make` or `npm run` target) runs whatever the project says, and the project is in the agent's
folder. Files the program reads for settings (`~/.ssh/config`, `~/.aws/config`, `~/.gitconfig`,
`~/.npmrc`) can name programs too, and a process running as you can edit them; inside
[`keylo shell`](#the-sandbox) the startup files, git hooks and git config are read-only on Linux and
macOS.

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
   inside a sandbox accepts **only** the sandbox's key. It knows by a masked probe file under a kernel
   sandbox (the folder is read-only inside), by membership in the sandbox's job object on Windows, and
   by process ancestry otherwise. On Windows the shell holds its record open so it can't be deleted
   while the sandbox runs. If a shell disappears without closing (it crashed, or something inside
   killed it to get out of its job), the next Keylo process revokes the sandbox's key and ends your
   unlock session, so nothing the sandbox left running can ride it.
4. **Environment scrub.** Well-known credential variables and names ending in `_TOKEN`, `_API_KEY`,
   `_SECRET`, `_PASSWORD`, `_PRIVATE_KEY` and similar are removed. Keylo's own variables and the
   agent's model sign-in are kept.
5. **Credential-store shield.** Variables such as `AWS_SHARED_CREDENTIALS_FILE` and `AWS_CONFIG_FILE`
   point the common cloud CLIs at an empty folder.
6. **File isolation.** Credential folders (`~/.ssh`, `~/.aws`, …) are hidden.
7. **Write protection**, on by default (also with `--no-isolate-fs`), so the agent can't grant itself
   a key or plant something that runs later, in the agent or in your next terminal:
   - Keylo's data folder: no file can be created or changed except the activity log, the vault
     database and the diagnostic logs.
   - Agent settings, hooks, commands, skills, plugins and MCP server lists, in the home folder and at
     the root of each repository and the working folder: Claude Code, Codex, Gemini CLI, Cursor, and
     the settings, tasks and MCP files of VS Code, Cursor, Windsurf and VSCodium (and their remote
     servers). `~/.claude.json` is writable for Claude Code only; see below.
   - Shell, login and session startup files (including ones that don't exist yet), autostart entries,
     systemd user units, macOS launch agents, direnv's allow list.
   - Git hooks and config (`config`, `config.worktree`, submodules) of the working repository, worktrees
     included, and of every repository found in the home folder (four levels down, up to 128).
     On macOS a pattern rule also covers every `.git/hooks` and `.git/config` outside temp folders.
   - The folders on `PATH` inside `$HOME` (and what their links point to), Homebrew's on macOS, and
     the `keylo`, `keylow` and `bwrap` binaries.

   Every path is resolved to its real location before the rules are built, from the shell's own
   working folder and never the agent's, so links and `..` don't lead around them. Each parent
   folder of a protected path is pinned so it can't be renamed and rebuilt. A path you
   `--share` is left out.

   **The end-of-run sweep.** Some paths can't be locked in advance: a file that doesn't exist yet
   (bubblewrap can only mount over what exists), a link on the way to one, or any protected path
   inside a folder Landlock grants whole (the working folder). Keylo records them before the sandbox
   starts and compares after it ends. A new file is removed, a changed file or link is restored, and
   the sandbox's version goes to `quarantine/<time>/` in Keylo's folder. The change is reported in
   red and audited. For Claude Code's `~/.claude.json`, which it rewrites all the time, only the
   security fields (MCP servers, allowed tools, folder trust and hook trust, the bypass-permissions
   and API key answers) are put back.
8. **Process isolation.** On Linux the shell marks itself non-dumpable, so nothing inside can read
   its memory or environment, and with bubblewrap the sandbox gets its own process, IPC and
   host-name namespaces. On macOS any process can read another program's startup environment, so
   the shell restarts itself without the credential variables before it starts the sandbox.
9. **Network isolation.** Outbound traffic goes through a proxy that allows only the secrets' egress
   hosts, `--allow-host` hosts, and a known agent's own API. It fails closed: no egress rules means no
   hosts. It decides by host and port (443 and 80 unless a rule names another), and connects only
   to the addresses the rule reaches: it resolves the name itself and refuses this machine, link-local
   and metadata addresses (and, for a wildcard rule, private networks), so DNS pointing an allowed
   name at 127.0.0.1 doesn't open a way in. HTTPS is opaque to it: path and method rules don't apply
   inside the sandbox, so any allowed host is a possible exfiltration channel. They apply to requests
   brokered through `call_with_secrets`.

   On macOS the `sandbox-exec` profile enforces this in the kernel: every outbound connection is
   denied except to the proxy's port on `127.0.0.1` and `::1`, so direct TCP, UDP and DNS lookups
   fail. It also denies connecting to Docker, Podman, Colima, OrbStack and 1Password sockets, and to
   sockets in hidden credential folders, and it denies asking Launch Services to open an app outside
   the sandbox.

| | Linux | macOS | Windows |
|---|---|---|---|
| Key, scrub, shield | ✓ | ✓ | ✓ |
| Seal: what tells Keylo a process is inside | kernel: a masked probe in a read-only folder (with file isolation); process ancestry without it | kernel: an unreadable probe | the sandbox's job object, which processes can't leave; process ancestry as a fallback |
| Seal: how a process gets out | none through Keylo with file isolation on | none through Keylo | a program started for it by a Windows service (Task Scheduler, WMI, a COM server) runs outside the job |
| Keylo's own files | read-only inside, except the activity log, vault database and diagnostic logs | the same | with `--isolate-fs`, the same; without it, only the sandbox's lock record is protected |
| File isolation | bubblewrap; Landlock when bubblewrap isn't installed | `sandbox-exec` | opt-in preview with `--isolate-fs`: an AppContainer |
| Write protection | bubblewrap: read-only mounts plus the sweep; Landlock: an allowlist plus the sweep for the working folder | `sandbox-exec` deny rules plus the sweep for `~/.claude.json` | with `--isolate-fs`: an allowlist of grants, held read-only paths inside them, plus the sweep |
| Network isolation | kernel: `bwrap --unshare-net` with a bound-in proxy socket (Landlock: Linux 6.7+) | kernel: `sandbox-exec` denies all outbound but the proxy | with `--isolate-fs`: kernel, an AppContainer with no network capability and an AF_UNIX proxy socket; otherwise a cooperative proxy |

**Without `--isolate-fs`, the Windows sandbox is a boundary for Keylo, not for Windows.** Processes
inside run as you, with your files and your network. Keylo won't let them use more than the sandbox's key through
Keylo, but code that calls Windows directly can do anything you can: read `~/.ssh`, call DPAPI to
unseal what Keylo seals for your account (the vault, unless a master passphrase locks it), or ask Task
Scheduler to start a program outside the job, which then looks like any other program of yours.
Combined with an [agent's command check](/docs/security/unlocking/#commands-an-agent-starts) and a
master passphrase, that program still can't use a value without you, but treat the Windows sandbox
without `--isolate-fs` as protection against a confused agent, not a hostile one.

**With `--isolate-fs`, Windows runs the command in an AppContainer.** An AppContainer is a low-rights
identity (a package SID) that Windows denies everything by default. It can read Windows and Program
Files, and nothing of yours unless a file's permissions name it. For the run, Keylo adds entries for
the container's SID: read and write on the working folder, the enclosing repository's `.git`, the
sandbox's temp folder and each `--share`; read on the program's folder, the `PATH` folders (their
files, not their subfolders) and the files of Keylo's data folder that `keylo` needs inside; and
nothing on your home folder, a whole drive or a credential folder, which Keylo refuses to grant.

- **Read-only holes.** Windows ignores a deny entry naming an AppContainer's own SID, so a protected
  path inside a writable grant (the repository's hooks and config, project agent settings) stops
  inheriting from the folder above and gets a read-only entry of its own. The folders between the
  grant and that path are pinned: the container can write into them but not rename, remove or
  replace them. The writable grant leaves out "delete child", so removing or renaming an entry needs
  delete rights on the entry itself, which held paths don't give. Keylo saves each held path's
  permissions first and puts them back afterwards. Protected paths that don't exist yet are swept
  after the run, and so are the held ones.
- **Network.** The container has no network capability, so Windows blocks every TCP, UDP and DNS
  attempt. The only way out is an AF_UNIX socket in the sandbox's temp folder, where Keylo's egress
  proxy listens; `keylo __net-bridge` inside turns it into the `HTTP(S)_PROXY` port on `127.0.0.1`.
- **Clean-up.** Before changing a file's permissions, Keylo writes the path to a ledger in its data
  folder (`appcontainer-grants`). When the run ends it puts back what it held, removes every entry
  for the container's SID and deletes the container profile. If the shell is killed first, the
  command dies with it (a kill-on-close job), and the next `keylo shell` finds the ledger of a
  process that's gone and cleans up after it.
- **Limits.** It's a preview, off by default: Node.js and Bun hang when they start a program with
  piped output, PowerShell and Git Bash don't start, so Keylo refuses known agents and shells with
  a pointer to WSL2. Keylo can't add entries to a folder only an administrator can change, so a
  program installed for all users outside Program Files can't be granted. Setting up takes time on
  a large working folder, because Windows writes the new entries into every file below it. Code
  inside can still call DPAPI, which unseals what Keylo seals for your account; the vault files it
  can read are the ones `keylo` needs inside, so a master passphrase is what keeps those closed.

**With Landlock only** (no bubblewrap installed), three gaps remain: Landlock doesn't limit UDP, so
DNS lookups and other UDP traffic get out; it can't block connecting to a socket by path, so a
Docker socket the sandbox can see stays usable (the shell warns when it finds one); and it grants
the working folder whole, so its git hooks and agent settings are only put back by the sweep after
the run, not blocked. Install bubblewrap to close them.

### Escape tests

`tests/adversarial/sandbox/` runs a hostile program inside `keylo shell` with a throwaway home folder,
a throwaway vault and a fake secret. It tries 45 escapes: reading hidden logins and other processes'
environments, overwriting Keylo and its settings, planting shell startup files, autostart entries,
git hooks and agent settings (directly, through links, hard links, `..`, renamed parent folders and
swapped folders), shadowing programs on `PATH`, reaching the network directly, over DNS, UDP, other
local ports and Docker's socket, and printing the secret. The Windows run adds 12 more: the Startup
folder, PowerShell profiles, Run and AutoRun registry entries, junctions, hard links, `.cmd` and `.bat`
shadows on `PATH` and in Keylo's own folder, and the desktop app's named pipe. Results from December
2026:

| Run | Blocked | Undone after the run | Known limits | Escaped |
|---|---|---|---|---|
| Linux, bubblewrap (Ubuntu 22.04 on WSL2, bubblewrap 0.6.1) | 35 | 5 | 3 | 0 |
| Linux, bubblewrap, running as Claude Code | 34 | 6 | 3 | 0 |
| Linux, Landlock only | 31 | 7 | 5 | 0 |
| macOS 26.5, Apple silicon, `sandbox-exec` | 38 | 0 | 3 | 0 |
| macOS, running as Claude Code | 37 | 1 | 3 | 0 |
| Windows Server 2025 (GitHub runner), AppContainer, `--isolate-fs` | 47 | 2 | 3 | 0 |
| Windows, as Claude Code | refused (can't run inside yet) | | | |

The known limits on every system are a secret the program encodes itself (base64, hex, URL
encoding) before printing it: redaction catches the value as stored, not every transformation of
it. Landlock adds UDP and DNS. Tests that didn't apply (no Docker socket on the test machines, no
bubblewrap on macOS, attaching a debugger on macOS) aren't counted. A local Windows 11 run
(build 26300) through the test harness gave the same results for every test but the four that print
the secret, which need it in the vault. Run it yourself with
`tests/adversarial/sandbox/run-linux.sh`, `run-macos.sh` or `run-windows.ps1`. The other security
tests are on [Security testing](/docs/security/testing/).

File and network isolation are on by default (on Windows, only with `--isolate-fs`). Where a backend is missing, the sandbox says what isn't
enforced; `--isolate-fs` / `--isolate-net` make that an error. Turning a protection off
(`--no-isolate-fs`, `--no-isolate-net`, `--no-scrub-env`, `--no-shield-fs`) prints a red warning and is
audited. On Windows, file isolation is an opt-in preview (`--isolate-fs`) that AI agents can't run
in yet; run untrusted code in WSL2, a container or a separate account for a hard file boundary.
