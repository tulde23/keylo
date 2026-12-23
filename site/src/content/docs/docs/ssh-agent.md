---
title: SSH agent
description: Use the SSH keys in your Keylo vault for ssh and git. Keylo asks before a program uses a key, names the program and the server, limits each key to its servers, and logs each use. The private keys stay in the vault.
---

Keylo can be your SSH agent. `ssh`, `git` and other programs that use SSH sign in with the keys in
your vault, so the private keys don't sit in files in `~/.ssh`. The first time a program uses a key,
Keylo asks you, with Windows Hello or Touch ID, and names the program and the server. Each key can be
limited to the servers it's for, and each use is in **Activity**.

The agent is off until you turn it on. It runs inside the Keylo app, so the app has to be open.

## Turn it on

1. Make a key with **New SSH key** (below), or save the one you have with the **SSH key** type: paste
   the private key, and its passphrase if it has one. You can also import keys from 1Password or
   Bitwarden.
2. Open **Settings**, then **SSH agent**, and turn on **Use Keylo as my SSH agent**.
3. Under **Set up**, follow what Keylo lists for your computer. It's different on Windows and on
   macOS and Linux (below).
4. Try it: `ssh -T git@github.com`, or `git pull` in a repository that uses SSH.

To check from a terminal, run `keylo ssh-agent status`.

## Make a new key

In **Settings**, then **SSH agent**, choose **New SSH key**. Give it a name, and the host it's for if
you know it, such as `github.com`. Keylo makes an Ed25519 key, or RSA with 4096 bits if a server
needs RSA, and saves it in your vault. The private key is never shown or written to a file.

Keylo shows the public key with a **Copy** button, and buttons that open the page where you add it on
GitHub or GitLab. You can copy it again later from the key's details.

## How it works

`ssh` asks the agent for its keys, then asks it to sign the server's challenge with one of them.
The agent lists the keys you offer, from their public keys, without opening the vault. When `ssh`
asks for a signature, Keylo checks which program asked. If you haven't approved that program for
that key yet, it asks you. Then it signs and logs the use. The private key never leaves Keylo, not
even to `ssh`.

<figure class="diagram" data-diagram="ssh-agent-path">
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 820 300" role="img" aria-label="ssh or git asks the agent in the Keylo app for its keys and gets the public keys you offer. It then asks for a signature. Keylo names the program from the connection, asks you with Windows Hello or Touch ID the first time, signs inside Keylo, logs the use, and sends back only the signature. The server checks the signature. The private key never leaves the vault.">
<defs><marker id="ssh-agent-path-a" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#C4B5FD"/></marker><marker id="ssh-agent-path-r" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#F87171"/></marker><marker id="ssh-agent-path-m" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#8C869B"/></marker></defs>
<rect x="20" y="44" width="150" height="64" rx="10" fill="#1D1A27" stroke="#3A3548" stroke-width="1"/>
<text x="95" y="64" font-size="13" fill="#F4F2FA" text-anchor="middle" font-weight="600">ssh or git</text>
<text x="95" y="81" font-size="11.5" fill="#B8B2C8" text-anchor="middle">a terminal, VS Code</text>
<text x="95" y="98" font-size="11.5" fill="#B8B2C8" text-anchor="middle">or WSL</text>
<rect x="220" y="10" width="590" height="190" rx="14" fill="none" stroke="#A78BFA" stroke-width="1.5" stroke-dasharray="7 5"/>
<text x="234" y="32" font-size="12.5" fill="#C4B5FD" text-anchor="start" font-weight="600">Keylo app</text>
<rect x="240" y="44" width="160" height="64" rx="10" fill="#241B3A" stroke="#6D28D9" stroke-width="1.5"/>
<text x="320" y="64" font-size="13" fill="#F4F2FA" text-anchor="middle" font-weight="600">SSH agent</text>
<text x="320" y="81" font-size="11.5" fill="#B8B2C8" text-anchor="middle">lists the keys</text>
<text x="320" y="98" font-size="11.5" fill="#B8B2C8" text-anchor="middle">you offer</text>
<rect x="428" y="44" width="190" height="64" rx="10" fill="#1A1527" stroke="#3B2A63" stroke-width="1"/>
<text x="523" y="64" font-size="13" fill="#F4F2FA" text-anchor="middle" font-weight="600">Which program?</text>
<text x="523" y="81" font-size="11.5" fill="#B8B2C8" text-anchor="middle">approved for this key?</text>
<text x="523" y="98" font-size="11.5" fill="#B8B2C8" text-anchor="middle">if not: Hello or Touch ID</text>
<rect x="646" y="44" width="150" height="64" rx="10" fill="#241B3A" stroke="#6D28D9" stroke-width="1.5"/>
<text x="721" y="64" font-size="13" fill="#F4F2FA" text-anchor="middle" font-weight="600">Signs</text>
<text x="721" y="81" font-size="11.5" fill="#B8B2C8" text-anchor="middle">with the key in</text>
<text x="721" y="98" font-size="11.5" fill="#B8B2C8" text-anchor="middle">your vault</text>
<rect x="428" y="132" width="190" height="52" rx="10" fill="#1A1527" stroke="#3B2A63" stroke-width="1"/>
<text x="523" y="154" font-size="13" fill="#F4F2FA" text-anchor="middle" font-weight="600">Activity</text>
<text x="523" y="171" font-size="11.5" fill="#B8B2C8" text-anchor="middle">program, key, time</text>
<path d="M172,64 L236,64" fill="none" stroke="#C4B5FD" stroke-width="1.6" marker-end="url(#ssh-agent-path-a)"/>
<text x="204" y="40" font-size="12" fill="#D0CBDD" text-anchor="middle" stroke="#17151F" stroke-width="4" paint-order="stroke">asks</text>
<path d="M402,76 L424,76" fill="none" stroke="#C4B5FD" stroke-width="1.6" marker-end="url(#ssh-agent-path-a)"/>
<path d="M620,76 L642,76" fill="none" stroke="#C4B5FD" stroke-width="1.6" marker-end="url(#ssh-agent-path-a)"/>
<path d="M720,110 L720,158 L622,158" fill="none" stroke="#8C869B" stroke-width="1.6" marker-end="url(#ssh-agent-path-m)"/>
<path d="M236,92 L172,92" fill="none" stroke="#8C869B" stroke-width="1.6" marker-end="url(#ssh-agent-path-m)"/>
<text x="204" y="128" font-size="12" fill="#D0CBDD" text-anchor="middle" stroke="#17151F" stroke-width="4" paint-order="stroke">the</text>
<text x="204" y="144" font-size="12" fill="#D0CBDD" text-anchor="middle" stroke="#17151F" stroke-width="4" paint-order="stroke">signature</text>
<rect x="20" y="216" width="150" height="60" rx="10" fill="#1D1A27" stroke="#3A3548" stroke-width="1"/>
<text x="95" y="242" font-size="13" fill="#F4F2FA" text-anchor="middle" font-weight="600">The server</text>
<text x="95" y="259" font-size="11.5" fill="#B8B2C8" text-anchor="middle">checks the signature</text>
<path d="M95,110 L95,212" fill="none" stroke="#C4B5FD" stroke-width="1.6" marker-end="url(#ssh-agent-path-a)"/>
<text x="240" y="236" font-size="12.5" fill="#B8B2C8" text-anchor="start">The private key never leaves the vault, not even to ssh.</text>
<text x="240" y="258" font-size="12.5" fill="#B8B2C8" text-anchor="start">Another key or another program asks again; locking Keylo ends every approval.</text>
</svg>
<figcaption>Only the signature leaves Keylo.</figcaption>
</figure>

## Which keys it offers

Settings lists every secret of the SSH key type. Next to each one, choose:

- **Offer to SSH**: listed for every connection.
- **Only for its hosts**: listed only when `ssh` connects to one of the servers the key may sign in
  to (see the next section). Good for a vault with many keys.
- **Don't offer**: kept in Keylo, never used for SSH.

A key with a **host** filled in is offered until you choose otherwise: you saved it for a server. A
key with no host, such as one you imported, isn't offered until you choose.

Offer only the keys you use. `ssh` tries each offered key in turn, and many servers stop after five
or six tries.

The agent lists a key by its public key. If a key has none saved, Settings says so. Choose **Fill in
public keys** and Keylo reads the private key and saves its public key. You only do this once.

Keylo works with Ed25519, ECDSA (P-256, P-384 and P-521) and RSA keys. RSA keys sign with SHA-2
(`rsa-sha2-256` and `rsa-sha2-512`). The old SHA-1 signature is refused, as current OpenSSH does.
Keys can be in the OpenSSH format, encrypted or not, or in the older PEM formats without a passphrase.
For an encrypted PEM key, run `ssh-keygen -p -f yourkey` once to save it in the OpenSSH format.

## Which servers a key can sign in to

A key with a **host** filled in signs in only to that server. Add more on the key's **Rules** tab,
under **Which servers it can sign in to**: `github.com`, a name from your SSH config such as `mac`, a
port when it isn't 22 (`git.example.com:2222`), or `*.example.com` for its subdomains. Hosts set on
the key's folder apply too, as they do for an API key's websites. A key with no host and no rules can
sign in anywhere.

Keylo doesn't take the server's name from the program. Before `ssh` asks for a signature, it tells
the agent which server it's connected to, signed by that server's host key, and Keylo checks that
signature. Then it looks the host key up in your `known_hosts`, the file `ssh` itself checks servers
against, hashed entries included. A name from your SSH config is matched through its `HostName`.

A sign-in to any other server is refused before anyone is asked, and the refusal is in **Activity**
with the server's name. So are:

- A server whose host key `known_hosts` marks `@revoked`.
- A request from a program that doesn't say which server it's for: OpenSSH before 8.9, or another
  SSH tool. Update OpenSSH. Windows 11's, current macOS and current Linux all say so.
- A server that signs in with a host certificate. Keylo doesn't check certificates yet; list the
  server's own host key in `known_hosts`.

Signing a Git commit isn't a sign-in, so these rules don't apply to it.

## When Keylo asks

The first time a program uses a key, Keylo shows which program asked, which key, and which server it's
signing in to, and asks for
Windows Hello or Touch ID. It names the program from the connection itself, as your computer reports
it, never from what the program says. It also names the app behind it, such as "VS Code (git)".

How long your answer lasts follows your [security profile](/docs/security-profile/):

| Profile | An approval lasts |
|---|---|
| Relaxed | Until Keylo locks |
| Balanced and Careful | Your session length (Settings, then Security profile, then Fine-tune), or until Keylo locks with **Remember approvals until Keylo locks** on |
| Paranoid | One signature: Keylo asks every time |

To be asked less often, turn on **Remember approvals until Keylo locks** in Keylo's SSH agent
settings. Paranoid still asks every time.

An approval covers one program and one key. Another key, or another program, asks again. There's
one exception: when you allow a key to sign in to a server, any program using that key to sign in
to the same server goes through too, for as long as the approval lasts. That only applies to a
server the agent checked by its host key, not to signing a commit or a file. Locking Keylo ends
every approval.

When a program needs your answer, Keylo's window comes to the front, even when it's minimized or
behind the program, and the Windows Hello or Touch ID prompt opens on top of it. That way you always
see what's asking. A request you've already approved goes through without moving Keylo. If Keylo is
locked, that one check unlocks Keylo and approves the request. If your vault needs its master
passphrase, which Windows Hello can't give, type it in Keylo's window, then run the command again. If nobody answers within a
minute, the signature fails and `ssh` goes on to its other keys.

Each signature, and each refusal, is in **Activity**, with the program that asked. When a program
signs over and over, such as a build that opens many connections, Activity shows the run as one row
with how many signatures it covers.

## Windows

Windows' own `ssh` (in `C:\Windows\System32\OpenSSH`) looks for an agent in one fixed place. Keylo
listens there, so `ssh` finds it without any setting. Only you can connect to it, and only from this
computer.

**Set up** lists what to change:

- **Windows' own SSH agent.** The OpenSSH Authentication Agent service uses the same place. If it's
  running, or set to start, choose **Turn it off**. Windows asks for an administrator, then Keylo
  stops the service and sets it to Disabled.
- **Git for Windows.** Git comes with its own `ssh`, which can't reach the agent. Choose **Use
  Windows' ssh**, and Keylo sets Git's `core.sshCommand` to Windows' `ssh`. That's the same as running
  `git config --global core.sshCommand C:/Windows/System32/OpenSSH/ssh.exe`.
- **WSL.** Each WSL distribution gets a **Set up** button. Keylo adds a few lines to your
  `~/.bashrc` (and `~/.zshrc`, if you have one). They set `SSH_AUTH_SOCK` and start a small relay:
  `socat` passes each connection to `keylo.exe ssh-agent relay`, which reaches the agent on Windows.
  If `socat` isn't installed, **Set up** installs it first, with the distribution's own package
  manager. Then open a new terminal there. The relay also tells Keylo where that distribution's `known_hosts`
  is, so a key's servers are checked against the ones WSL's `ssh` knows.

### Putting things back

Keylo notes how each of these was set before it changed it. A row Keylo changed shows **Restore**:

- **Windows' own SSH agent:** puts the service back as it was (for example, Automatic and running)
  and turns Keylo's agent off, since only one of them can use the connection `ssh` looks for.
  Windows asks for an administrator.
- **Git for Windows:** puts back the `core.sshCommand` you had, or removes it if you had none.
- **WSL:** takes Keylo's lines out of your shell profile, and leaves the rest of the file as it was.
  Open a new terminal there afterwards.

## AI agents in a Keylo shell

An agent you start with [`keylo shell`](/docs/keylo-shell/) can't read `~/.ssh`, and it doesn't get
the Keylo app's agent either. When the secrets you give it include SSH keys, the shell starts an SSH
agent of its own for the sandbox and points `SSH_AUTH_SOCK` at it:

- It lists only the SSH keys the sandbox's key covers, and nothing set to Keylo app only.
- It signs without asking you, the way the sandbox uses its other secrets. Each key still signs in
  only to its hosts, and never through a forwarded agent.
- Each signature, and each refusal, is in **Activity** under the sandbox's key, with the program and
  the server.
- It stops when the command ends.

```bash
keylo shell --secret ssh/github --no-isolate-net -- claude
```

The sandbox's network limit, on by default, lets programs reach only the websites their secrets need,
over HTTPS. `ssh` and `git` over SSH can't get out through it, so add `--no-isolate-net` for an agent
that pushes over SSH. Git commit signing works either way.

## Sign Git commits

Git can sign your commits with an SSH key, and GitHub and GitLab show them as **Verified**. Open the
key's **Rules** tab and choose **Use for Git commit signing**. Keylo sets Git, for every repository:

- `gpg.format` to `ssh`, and `user.signingkey` to the key's public key;
- `commit.gpgsign` to `true`, so every commit is signed;
- `gpg.ssh.program` to the `ssh-keygen` that reaches Keylo's agent. On Windows it's Windows' own. On
  macOS and Linux it's a two-line script in Keylo's data folder, because `ssh-keygen` doesn't read
  your SSH config.

Keylo keeps the old values. **Restore** puts them back. Then add the public key on GitHub as a
**Signing key**, or on GitLab as a key for signing. The first signed commit asks you, as any first
use does; Activity shows it as signing for `git`.

## macOS and Linux

The agent listens on a socket that only you can open. Settings shows its path. Programs find it
through your SSH config:

- Choose **Add the lines** under **Set up**. Keylo adds an `IdentityAgent` line for every host at the
  top of `~/.ssh/config`, and keeps a copy of the old file next to it
  (`config.before-keylo-` and the date).
- Or set `SSH_AUTH_SOCK` to the socket's path in your shell profile.

If your config already points at another agent first, such as 1Password's, Settings says so. `ssh`
uses the first `IdentityAgent` that matches.

## What it won't do

- **Hand out a private key.** The agent signs. It never sends a key, to `ssh` or anything else.
- **Take keys from `ssh-add`.** Adding, removing or locking keys through the agent is refused. You
  manage keys in Keylo.
- **Work for "Passwords and logins" only.** If you chose that under [How will you use
  Keylo?](/docs/security-profile/#how-will-you-use-keylo), the agent refuses every request, and logs
  why. It's on Settings' list only for the other two choices.

## Good to know

- **Agent forwarding.** `ssh -A`, or `ForwardAgent yes`, lets the server you're on use your agent.
  Keylo refuses: it lists no keys and signs nothing for a forwarded agent, because the server would be
  asking, not you. Use `ProxyJump` (`ssh -J`) to reach a server through another one instead; your keys
  stay on your computer. OpenSSH before 8.9 doesn't say when it forwards, so update it.
- **Another agent.** If you already use 1Password's agent or the OpenSSH one, you can keep it and
  point only some hosts at Keylo, with `IdentityAgent` inside a `Host` block.
- **The keys stay in your vault.** They sync and back up with everything else. You can delete the
  files in `~/.ssh` once Keylo has them. Keep `known_hosts` and `config`.

## Commands

| Command | What it does |
|---|---|
| `keylo ssh-agent` | Where the agent listens, and whether it's answering |
| `keylo ssh-agent relay [--known-hosts PATH]` | Passes one connection between stdin and stdout and the agent. WSL uses it, with its own `known_hosts` |

See the [command line reference](/docs/reference/cli/).
