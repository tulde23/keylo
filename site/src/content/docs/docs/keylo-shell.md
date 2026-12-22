---
title: Keylo shell
description: Run an AI agent in a sandbox, with a short-lived key for only the secrets it needs, no access to your other logins and a network limited to the sites those secrets need.
---

An agent you start runs as **you**. It can read anything you can: your SSH keys, your cloud logins,
every token in your environment. `keylo shell` starts the agent (or any command) in a sandbox
instead, with a short-lived key for only the secrets you name.

## Start an agent in a sandbox

Put `keylo shell` and the secrets in front of the command you'd normally run:

```bash
# Claude Code, able to use one secret
keylo shell --secret github-token -- claude

# every secret in a folder, plus one more
keylo shell --category ci --secret deploy/aws-key -- ./agent-task.sh
```

You confirm with Windows Hello, Touch ID or your password, and the agent starts. When it exits, its
key is gone.

<figure class="diagram">
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 820 150" role="img" aria-label="Lifecycle: you run keylo shell, your identity check mints a key for only the named secrets, the agent runs sandboxed, and on exit the key is revoked.">
<defs><marker id="la" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#C4B5FD"></path></marker></defs>
<line x1="40" y1="44" x2="780" y2="44" stroke="#3A3548" stroke-width="2"></line>
<g font-family="Inter">
<circle cx="80" cy="44" r="14" fill="#2C2342" stroke="#A78BFA" stroke-width="2"></circle>
<text x="80" y="88" text-anchor="middle" fill="#F4F2FA" font-size="14" font-weight="600">You run it</text>
<text x="80" y="108" text-anchor="middle" fill="#B8B2C8" font-size="12">keylo shell --secret …</text>
<circle cx="300" cy="44" r="14" fill="#2C2342" stroke="#A78BFA" stroke-width="2"></circle>
<text x="300" y="88" text-anchor="middle" fill="#F4F2FA" font-size="14" font-weight="600">A key is minted</text>
<text x="300" y="108" text-anchor="middle" fill="#B8B2C8" font-size="12">after your identity check,</text>
<text x="300" y="124" text-anchor="middle" fill="#B8B2C8" font-size="12">for the named secrets only</text>
<circle cx="520" cy="44" r="14" fill="#6D28D9" stroke="#C4B5FD" stroke-width="2"></circle>
<text x="520" y="88" text-anchor="middle" fill="#F4F2FA" font-size="14" font-weight="600">The agent runs sandboxed</text>
<text x="520" y="108" text-anchor="middle" fill="#B8B2C8" font-size="12">it can run and call with them,</text>
<text x="520" y="124" text-anchor="middle" fill="#B8B2C8" font-size="12">never read them</text>
<circle cx="740" cy="44" r="14" fill="#2C2342" stroke="#A78BFA" stroke-width="2"></circle>
<text x="740" y="88" text-anchor="middle" fill="#F4F2FA" font-size="14" font-weight="600">It exits</text>
<text x="740" y="108" text-anchor="middle" fill="#B8B2C8" font-size="12">the key is revoked</text>
</g>
</svg>
<figcaption>A sandbox&#39;s key exists only while the command runs. A short expiry revokes it even if the process is killed.</figcaption>
</figure>

In the app, open **Agents**, choose **Add**, then **New sandbox**, pick what runs and the secrets it may use, and
choose **Start sandbox**, or **Save and start** to keep it in the list.

## What happens when the agent uses a secret

Inside the sandbox, Keylo is **sealed**: it behaves as locked except for the sandbox's key. The
agent can run a command or call an API with a secret in that key. It can't show a value, read a
one-time code, change your vault or reach anything else, even while your own Keylo is unlocked.

<figure class="diagram">
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 820 390" role="img" aria-label="Sequence: the agent asks sealed Keylo to run gh with github-token. Keylo checks the key and the command rule, starts gh with GH_TOKEN, gh reaches api.github.com through the proxy, and the output returns to the agent with the token redacted. A request to read the value is refused.">
<defs>
<marker id="qa" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#C4B5FD"></path></marker>
<marker id="qr" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#F87171"></path></marker>
</defs>
<g font-family="Inter" font-size="13.5" font-weight="600" text-anchor="middle">
<rect x="20" y="10" width="150" height="40" rx="10" fill="#2C2342" stroke="#6D28D9"></rect><text x="95" y="35" fill="#F4F2FA">Agent</text>
<rect x="230" y="10" width="170" height="40" rx="10" fill="#241B3A" stroke="#A78BFA"></rect><text x="315" y="35" fill="#F4F2FA">Keylo (sealed)</text>
<rect x="460" y="10" width="140" height="40" rx="10" fill="#1D1A27" stroke="#3A3548"></rect><text x="530" y="35" fill="#F4F2FA">gh</text>
<rect x="650" y="10" width="150" height="40" rx="10" fill="#1D1A27" stroke="#3A3548"></rect><text x="725" y="35" fill="#F4F2FA">api.github.com</text>
</g>
<g stroke="#2E2A3B" stroke-width="1.5" stroke-dasharray="4 4"><line x1="95" y1="52" x2="95" y2="380"></line><line x1="315" y1="52" x2="315" y2="380"></line><line x1="530" y1="52" x2="530" y2="380"></line><line x1="725" y1="52" x2="725" y2="380"></line></g>
<g font-family="Inter" font-size="12.5" fill="#D0CBDD">
<line x1="97" y1="86" x2="311" y2="86" stroke="#C4B5FD" stroke-width="1.6" marker-end="url(#qa)"></line>
<text x="204" y="78" text-anchor="middle">run gh release list, GH_TOKEN = github-token</text>
<rect x="322" y="100" width="190" height="52" rx="8" fill="#17131F" stroke="#3B2A63"></rect>
<text x="334" y="121">In the sandbox's key? yes</text>
<text x="334" y="140">Command rule allows gh? yes</text>
<line x1="317" y1="174" x2="526" y2="174" stroke="#C4B5FD" stroke-width="1.6" marker-end="url(#qa)"></line>
<text x="422" y="166" text-anchor="middle">starts gh directly, token in its env</text>
<line x1="532" y1="206" x2="721" y2="206" stroke="#C4B5FD" stroke-width="1.6" marker-end="url(#qa)"></line>
<text x="627" y="198" text-anchor="middle">through the proxy: allowed</text>
<line x1="723" y1="232" x2="534" y2="232" stroke="#C4B5FD" stroke-width="1.6" marker-end="url(#qa)"></line>
<line x1="528" y1="260" x2="319" y2="260" stroke="#C4B5FD" stroke-width="1.6" marker-end="url(#qa)"></line>
<text x="422" y="252" text-anchor="middle">output</text>
<line x1="313" y1="290" x2="99" y2="290" stroke="#C4B5FD" stroke-width="1.6" marker-end="url(#qa)"></line>
<text x="204" y="282" text-anchor="middle">output, token replaced by [keylo: github-token]</text>
<line x1="97" y1="336" x2="311" y2="336" stroke="#F87171" stroke-width="1.6" stroke-dasharray="5 4" marker-end="url(#qr)"></line>
<text x="204" y="328" text-anchor="middle" fill="#FCA5A5">get github-token</text>
<text x="324" y="341" fill="#FCA5A5">refused: sealed, and logged</text>
</g>
</svg>
<figcaption>The value goes from Keylo to the program, never to the agent. Each step, allowed or refused, is written to the activity log.</figcaption>
</figure>

Other AI apps load Keylo from their own settings, with a standing key. Inside a sandbox, Keylo
accepts **only** the sandbox's key, so a standing key can't widen it. For Claude Code, Keylo also
replaces its Keylo connection with one limited to the same key.

## What the agent can see

The sandbox removes the credentials the agent would otherwise inherit from you:

- **Environment.** Variables like `GITHUB_TOKEN`, `AWS_SECRET_ACCESS_KEY` and any name ending in
  `_TOKEN`, `_API_KEY`, `_SECRET` or `_PASSWORD` are removed. Keylo's own variables and the agent's
  model sign-in stay. `--keep-env VAR` keeps one; `--no-scrub-env` keeps them all.
- **Cloud logins.** Common cloud command-line tools see an empty settings folder instead of your real
  `~/.aws`, `~/.config/gcloud` and so on. `--no-shield-fs` turns this off.
- **SSH.** `SSH_AUTH_SOCK` doesn't point at your agent. If the sandbox's secrets include SSH keys, it
  gets an [SSH agent of its own](/docs/ssh-agent/#ai-agents-in-a-keylo-shell) with only those keys,
  each limited to its hosts. With file isolation off, `ssh` can still find the Keylo app's agent,
  which asks you as it would for any program.
- **Files.** Your credential folders (`~/.ssh`, `~/.aws` and others) are hidden. Files that could
  give the agent more power, now or the next time something starts, are read-only: see
  [Files the agent can't change](#files-the-agent-cant-change). `--share PATH` shows one hidden path
  or lets the agent write one; `--no-isolate-fs` stops hiding folders.

<figure class="diagram">
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 820 300" role="img" aria-label="Your home folder mapped to what the agent sees: ~/.ssh, ~/.aws and ~/.config/gcloud are hidden; ~/.bashrc, the agent's settings and hooks, Keylo's settings and .git/hooks are read-only; the project folder stays read and write.">
<defs><marker id="fa" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#8C869B"></path></marker></defs>
<text x="20" y="22" fill="#F4F2FA" font-family="Inter" font-size="14" font-weight="600">Your files</text>
<text x="470" y="22" fill="#F4F2FA" font-family="Inter" font-size="14" font-weight="600">Inside the sandbox</text>
<g font-family="JetBrains Mono" font-size="12.5">
<rect x="20" y="38" width="290" height="32" rx="8" fill="#1D1A27" stroke="#3A3548"></rect><text x="34" y="59" fill="#E9E5F5">~/.ssh</text>
<rect x="20" y="78" width="290" height="32" rx="8" fill="#1D1A27" stroke="#3A3548"></rect><text x="34" y="99" fill="#E9E5F5">~/.aws</text>
<rect x="20" y="118" width="290" height="32" rx="8" fill="#1D1A27" stroke="#3A3548"></rect><text x="34" y="139" fill="#E9E5F5">~/.config/gcloud</text>
<rect x="20" y="158" width="290" height="32" rx="8" fill="#1D1A27" stroke="#3A3548"></rect><text x="34" y="179" fill="#E9E5F5">~/.bashrc, ~/.claude/settings.json</text>
<rect x="20" y="198" width="290" height="32" rx="8" fill="#1D1A27" stroke="#3A3548"></rect><text x="34" y="219" fill="#E9E5F5">Keylo settings and rules</text>
<rect x="20" y="238" width="290" height="32" rx="8" fill="#1D1A27" stroke="#3A3548"></rect><text x="34" y="259" fill="#E9E5F5">~/projects/app, .git/hooks</text>
</g>
<g stroke="#8C869B" stroke-width="1.4">
<line x1="314" y1="54" x2="462" y2="54" marker-end="url(#fa)"></line><line x1="314" y1="94" x2="462" y2="94" marker-end="url(#fa)"></line><line x1="314" y1="134" x2="462" y2="134" marker-end="url(#fa)"></line><line x1="314" y1="174" x2="462" y2="174" marker-end="url(#fa)"></line><line x1="314" y1="214" x2="462" y2="214" marker-end="url(#fa)"></line><line x1="314" y1="254" x2="462" y2="254" marker-end="url(#fa)"></line>
</g>
<g font-family="Inter" font-size="13">
<rect x="470" y="38" width="330" height="32" rx="8" fill="#14121B" stroke="#5E2F2F" stroke-dasharray="4 3"></rect><text x="484" y="59" fill="#FCA5A5">hidden</text>
<rect x="470" y="78" width="330" height="32" rx="8" fill="#14121B" stroke="#5E2F2F" stroke-dasharray="4 3"></rect><text x="484" y="99" fill="#FCA5A5">hidden, and AWS tools see an empty folder</text>
<rect x="470" y="118" width="330" height="32" rx="8" fill="#14121B" stroke="#5E2F2F" stroke-dasharray="4 3"></rect><text x="484" y="139" fill="#FCA5A5">hidden</text>
<rect x="470" y="158" width="330" height="32" rx="8" fill="#14121B" stroke="#6B5A22"></rect><text x="484" y="179" fill="#FCD34D">read-only</text>
<rect x="470" y="198" width="330" height="32" rx="8" fill="#14121B" stroke="#6B5A22"></rect><text x="484" y="219" fill="#FCD34D">read-only</text>
<rect x="470" y="238" width="330" height="32" rx="8" fill="#14121B" stroke="#2F5E43"></rect><text x="484" y="259" fill="#86EFAC">read and write; hooks read-only</text>
</g>
</svg>
<figcaption>The working folder stays writable, so the agent can still do its job.</figcaption>
</figure>

## Files the agent can't change

An agent that can edit its own settings can give itself new powers: a hook that runs a command, an
MCP server that runs a program, a permission to skip your approval. An agent that can edit your
shell startup files or a git hook can run code the next time **you** open a terminal or commit.
Inside `keylo shell`, on Linux and macOS (and on Windows with `--isolate-fs`), these are read-only by
default:

- **Agent settings, hooks and tool lists**, in your home folder and in projects: Claude Code
  (`.claude/settings.json`, `hooks`, `commands`, `agents`, `skills`, `plugins`), Codex
  (`.codex/config.toml`), Gemini CLI (`.gemini/settings.json`, `trustedFolders.json`, `extensions`),
  Cursor (`.cursor/mcp.json`, `hooks.json`), project `.mcp.json` files, and the settings, tasks and
  MCP files of VS Code, Cursor, Windsurf and VSCodium.
- **Shell and login startup files**: `.bashrc`, `.zshrc`, `.profile` and the rest, including ones
  that don't exist yet, autostart entries, systemd user units and macOS launch agents. On Windows:
  the Startup folder, PowerShell profiles, Windows Terminal settings, and the registry's Run and
  cmd.exe AutoRun entries.
- **Git**: the hooks and config of the repository you're in and of the other repositories Keylo finds
  in your home folder, so `core.hooksPath` can't be pointed somewhere new.
- **Programs you run**: the folders on your `PATH` inside your home folder, and Keylo itself.
- **Keylo's own files**: settings, rules, sandbox records and keys.

Some protections can't be enforced up front (for example, files inside the working folder when
Landlock is the only backend). Keylo checks these when the sandbox ends and undoes any change,
keeping the sandbox's version in Keylo's `quarantine` folder and telling you what it found. The
change is recorded in the activity log.

### Each agent's defaults

Agents still need to save their own state, so only the files that grant power are locked.

| Agent | Read-only | Still writable |
|---|---|---|
| Claude Code | `~/.claude/settings.json`, hooks, commands, agents, skills, plugins; project `.claude/settings*.json` and `.mcp.json` | `~/.claude.json` (sign-in state, history, tips), sessions and history under `~/.claude` |
| Codex | `~/.codex/config.toml`, `AGENTS.md` | sessions, logs, sign-in |
| Gemini CLI | `~/.gemini/settings.json`, `trustedFolders.json`, extensions, commands | history, sign-in |
| Cursor | `~/.cursor/mcp.json`, `hooks.json`, `cli-config.json`, extensions | chats and other state |

Claude Code writes `~/.claude.json` all the time, so it stays writable for Claude Code. When the
sandbox ends, Keylo puts back the parts that grant power (such as MCP servers, allowed tools and
"trust this folder" answers) and keeps the rest. For any other agent, `~/.claude.json` is read-only.

### Let the agent change one of them

Share the path, and the agent can write it:

```bash
keylo shell --secret github-token --share ~/.claude/settings.json -- claude
```

A shared path is left out of every check, including the one when the sandbox ends. Share as little
as you can, and only for an agent you trust with it.

## Where the agent can connect

All outbound traffic goes through a Keylo proxy. It allows the hosts in the sandbox's secrets'
[site rules](/docs/egress-and-command-rules/), any `--allow-host HOST`, and a known agent's own API
(Claude Code reaches `api.anthropic.com`). Everything else is refused. A sandbox whose secrets have
no site rules reaches no other site. `--no-isolate-net` turns this off.

Only the sandbox can use its proxy. Each run has its own password, which the sandbox gets in the
proxy address (`HTTPS_PROXY=http://keylo:…@127.0.0.1:PORT`); curl, git, npm, Python, the AWS CLI,
Go and Node send it from there. (Node uses the proxy only when `NODE_USE_ENV_PROXY` is set, which
Keylo does; Node 22.21 and 24.5 or later honor it.) Another program on your computer that finds the port gets
`407 Proxy Authentication Required`. On Linux the proxy's socket is also private to you.

The proxy decides by site and port, and checks the address each site points to, the same way as for
[a secret's site rules](/docs/egress-and-command-rules/#site-rules). It can't see inside an HTTPS
connection, so it can't check paths or methods. A rule like `GET api.github.com/repos/my-org/`
lets the sandbox send **any** request to `api.github.com`, such as creating a gist. Paths and
methods are checked only when an agent sends a request through Keylo (`call_with_secrets`). Treat
every site a sandbox can reach as a place it could send data, and allow as few as you can.

<figure class="diagram">
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 820 250" role="img" aria-label="The agent's connections go through the Keylo proxy, which allows api.github.com, registry.npmjs.org and api.anthropic.com and blocks other hosts. On Linux and macOS a direct connection that skips the proxy is blocked by the kernel; on Windows the proxy is cooperative.">
<defs>
<marker id="na" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#C4B5FD"></path></marker>
<marker id="nr" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#F87171"></path></marker>
</defs>
<rect x="10" y="20" width="250" height="200" rx="14" fill="#211A33" stroke="#A78BFA" stroke-width="2" stroke-dasharray="8 5"></rect>
<text x="26" y="44" fill="#C4B5FD" font-family="Space Grotesk" font-size="13.5" font-weight="600">sandbox</text>
<rect x="40" y="70" width="150" height="50" rx="10" fill="#2C2342" stroke="#6D28D9"></rect>
<text x="115" y="100" text-anchor="middle" fill="#F4F2FA" font-family="Inter" font-size="14" font-weight="600">agent</text>
<rect x="300" y="64" width="170" height="62" rx="12" fill="#241B3A" stroke="#6D28D9"></rect>
<text x="385" y="91" text-anchor="middle" fill="#F4F2FA" font-family="Inter" font-size="14" font-weight="600">Keylo proxy</text>
<text x="385" y="110" text-anchor="middle" fill="#B8B2C8" font-family="Inter" font-size="12">checks each host</text>
<line x1="192" y1="95" x2="296" y2="95" stroke="#C4B5FD" stroke-width="1.6" marker-end="url(#na)"></line>
<g font-family="JetBrains Mono" font-size="12.5">
<rect x="560" y="22" width="240" height="32" rx="8" fill="#14121B" stroke="#2F5E43"></rect><text x="574" y="43" fill="#86EFAC">api.github.com</text>
<rect x="560" y="62" width="240" height="32" rx="8" fill="#14121B" stroke="#2F5E43"></rect><text x="574" y="83" fill="#86EFAC">registry.npmjs.org</text>
<rect x="560" y="102" width="240" height="32" rx="8" fill="#14121B" stroke="#2F5E43"></rect><text x="574" y="123" fill="#86EFAC">api.anthropic.com</text>
<rect x="560" y="142" width="240" height="32" rx="8" fill="#14121B" stroke="#5E2F2F"></rect><text x="574" y="163" fill="#FCA5A5">anything else</text>
</g>
<g stroke="#C4B5FD" stroke-width="1.4"><line x1="472" y1="88" x2="556" y2="40" marker-end="url(#na)"></line><line x1="472" y1="94" x2="556" y2="78" marker-end="url(#na)"></line><line x1="472" y1="100" x2="556" y2="116" marker-end="url(#na)"></line></g>
<line x1="472" y1="108" x2="520" y2="150" stroke="#F87171" stroke-width="1.6"></line><line x1="512" y1="142" x2="528" y2="158" stroke="#F87171" stroke-width="2.4"></line><line x1="528" y1="142" x2="512" y2="158" stroke="#F87171" stroke-width="2.4"></line>
<path d="M115,122 C115,196 300,206 420,206" stroke="#F87171" stroke-width="1.6" fill="none" stroke-dasharray="5 4" marker-end="url(#nr)"></path>
<text x="432" y="202" fill="#FCA5A5" font-family="Inter" font-size="12.5">direct connection, skipping the proxy:</text>
<text x="432" y="220" fill="#FCA5A5" font-family="Inter" font-size="12.5">blocked by the kernel on Linux and macOS</text>
</svg>
<figcaption>On Windows the kernel blocks direct connections only with <code>--isolate-fs</code>. Without it the proxy is cooperative: well-behaved programs use it, but a program can open its own connection.</figcaption>
</figure>

## On each system

| | Linux | macOS | Windows |
|---|---|---|---|
| Own key, clean environment, cloud logins hidden | Yes | Yes | Yes |
| Sealed Keylo, for everything the agent starts | Yes, enforced by the kernel | Yes, enforced by the kernel | Yes, except programs started for it by Windows itself (Task Scheduler, for example) |
| Hidden credential folders | Yes (bubblewrap, or Landlock without it) | Yes (`sandbox-exec`) | Preview, with `--isolate-fs` (AppContainer) |
| Read-only settings, hooks and startup files | Yes, on by default | Yes, on by default | Preview, with `--isolate-fs` |
| Network limited to allowed sites | Enforced by the kernel | Enforced by the kernel | Enforced by the kernel with `--isolate-fs`; otherwise a proxy that a program can get around |

Where a protection can't be enforced, the sandbox still starts with everything else and says plainly
what isn't covered. `--isolate-fs` or `--isolate-net` makes that an error instead.

On Windows, the sandbox keeps the agent to its key when it goes through Keylo, and everything it
starts stays in the sandbox. Without `--isolate-fs` it doesn't stop a program that works around
Keylo: that program can read your files, reach the network, or ask Windows to start something
outside the sandbox. For code you don't trust, run the agent in WSL2, a container or a separate user
account.

### Windows file isolation (preview)

`keylo shell --isolate-fs` runs the command in a Windows AppContainer. The command sees only the
working folder, the folders on your `PATH`, its own program folder and what you `--share`. Your
credential folders are hidden, the files above are read-only, and the kernel blocks every network
connection except the one to Keylo's proxy. Keylo adds its own entries to the folders' permissions
for the run and removes them when it ends. If the shell is killed first, the next `keylo shell`
cleans up after it.

It's off by default because most AI agents can't run inside an AppContainer yet. What works and what
doesn't (Windows 11, December 2026):

| Program | Inside the AppContainer |
|---|---|
| cmd.exe, Git (`git.exe`), Cargo, Python | Works |
| Node.js 22 to 27 and Bun | Simple scripts work. Starting a program with its output piped back hangs, which breaks most tools. |
| PowerShell 7 and Windows PowerShell | Doesn't start: it needs to read the drive root. |
| Git Bash and other MSYS2 programs | Doesn't start. |
| Claude Code, Codex, Gemini CLI, Cursor and other agents | Can't run (they need Node.js, Git Bash or PowerShell). Keylo refuses and suggests WSL2. |

Programs must be installed in Program Files or somewhere you own (your user folder, or "for me
only"). Keylo can't grant the sandbox a folder only an administrator can change, such as a Python
installed for all users in `C:\Python313`; it tells you which folders it couldn't grant. For AI agents on Windows, use WSL2 for now.

## Recipes

### Save a setup and reuse it

```bash
keylo shell --category ci --save-profile ci-agent -- claude
keylo shell --profile ci-agent
```

`--save-profile NAME` keeps the settings. `--profile NAME`, or plain `keylo shell` in the same
folder, starts them again (running `claude` unless you saved a command).

### Let a build reach a package registry

```bash
keylo shell --secret npm-token --allow-host registry.npmjs.org -- claude
```

### Show the agent one path it would otherwise not see

```bash
keylo shell --secret deploy-key --share ~/.kube/dev-config -- ./deploy.sh
```

## Turning a protection off

`--no-isolate-fs`, `--no-isolate-net`, `--no-scrub-env` and `--no-shield-fs` each turn one off.
Keylo prints a red warning and records it in the activity log. `--no-isolate-fs` stops hiding your
credential folders, but the [files the agent can't change](#files-the-agent-cant-change) stay
read-only. To let the agent write one, share it. On Windows, file isolation and its read-only files
are off unless you turn them on with `--isolate-fs`.

The technical details, including how the seal and the sandbox key lock work, are in
[Command isolation](/docs/security/command-isolation/).
