---
title: Unlocking and approvals
description: The identity check, sessions, and why some actions always ask.
---

Before Keylo shows, copies or uses a secret, it asks for your identity check: Windows Hello, Touch ID,
polkit on Linux, or your fingerprint, face or screen lock on a phone or tablet.

The prompt says what it's for, such as "Keylo: show 'github-token'", or on a Mac "Keylo is trying to
show 'github-token'". That includes unlocking the vault, approving a change to Keylo's rules, and
SSH signatures. If Windows can't put the text in one of those prompts, it shows only "Making sure
it's you", so the Keylo window names the action while the prompt is open, and the CLI prints it in
the terminal.

A face match can close the prompt in about a second. So afterward, Keylo shows a short note at the
top of its window for a few seconds: what you were asked, and whether it was allowed. Click the note
to close it sooner.

With a master passphrase, opening the vault (typing the passphrase, Windows Hello, Touch ID or a
[security key](/docs/security-keys/)) counts as the identity check for that session.

This is a **presence check**: proof that a person is at the device right now. It is **not**
encryption. Once the vault is open, values can be decrypted; the check guards the moment of use. Its
job is to stop someone walking by, or a background program, from quietly using secrets while you're
signed in. For a stolen disk, see [Encryption at rest](/docs/security/encryption/).

## The three modes (desktop)

- **Session** (the default): check once, then Keylo trusts you for the session length (15 minutes by
  default). One check covers a burst of work, and the window closes on its own.
- **Always**: check on every use of a value. Most effort, most assurance. Good on a shared or
  high-value machine.
- **Never**: no check; rely on your computer sign-in alone. Any program running as you can then use
  any secret without asking.

`keylo config hello session|always|never`. A longer session means fewer prompts, but a bigger window
in which someone, or something, can use secrets without checking again. Keylo also **locks when your
screen locks**. The app does that the moment it happens. Without the app running, the next `keylo`
command that runs while the screen is locked ends the session instead, so nothing left running
overnight can ride it. (A command over SSH on Windows can't see the desktop's lock screen and
doesn't count.) Quitting the Keylo app locks Keylo too. Shortening the session takes effect at once.

<figure class="diagram" data-diagram="session">
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 820 190" role="img" aria-label="In session mode, one identity check opens a 15-minute window in which running commands and agent uses don&#x27;t ask again. Showing a value and changing a rule still ask, inside the window too. The window ends after 15 minutes or when your screen locks.">
<defs><marker id="session-a" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#C4B5FD"/></marker><marker id="session-r" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#F87171"/></marker><marker id="session-m" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#8C869B"/></marker></defs>
<line x1="40" y1="80" x2="780" y2="80" stroke="#3A3548" stroke-width="2"/>
<rect x="80" y="56" width="560" height="48" rx="10" fill="#241B3A" stroke="#6D28D9"/>
<text x="360" y="85" font-size="12.5" fill="#F4F2FA" text-anchor="middle" font-weight="600">session: 15 minutes by default</text>
<circle cx="80" cy="80" r="9" fill="#6D28D9" stroke="#C4B5FD" stroke-width="2"/>
<text x="80" y="42" font-size="12.5" fill="#F4F2FA" text-anchor="middle" font-weight="600">identity check</text>
<text x="640" y="42" font-size="12.5" fill="#F4F2FA" text-anchor="middle" font-weight="600">ends; next use asks</text>
<line x1="640" y1="52" x2="640" y2="108" stroke="#C4B5FD" stroke-width="2"/>
<line x1="180" y1="106" x2="180" y2="122" stroke="#86EFAC" stroke-width="2"/>
<text x="180" y="142" font-size="12" fill="#D0CBDD" text-anchor="middle">run a command</text>
<text x="180" y="160" font-size="12" fill="#86EFAC" text-anchor="middle">no prompt</text>
<line x1="330" y1="106" x2="330" y2="122" stroke="#86EFAC" stroke-width="2"/>
<text x="330" y="142" font-size="12" fill="#D0CBDD" text-anchor="middle">agent uses a secret</text>
<text x="330" y="160" font-size="12" fill="#86EFAC" text-anchor="middle">no prompt</text>
<line x1="470" y1="106" x2="470" y2="122" stroke="#FCD34D" stroke-width="2"/>
<text x="470" y="142" font-size="12" fill="#D0CBDD" text-anchor="middle">keylo get</text>
<text x="470" y="160" font-size="12" fill="#FCD34D" text-anchor="middle">asks again</text>
<line x1="580" y1="106" x2="580" y2="122" stroke="#FCD34D" stroke-width="2"/>
<text x="580" y="142" font-size="12" fill="#D0CBDD" text-anchor="middle">edit a rule</text>
<text x="580" y="160" font-size="12" fill="#FCD34D" text-anchor="middle">asks again</text>
<text x="700" y="142" font-size="12" fill="#D0CBDD" text-anchor="middle">screen lock</text>
<text x="700" y="160" font-size="12" fill="#B8B2C8" text-anchor="middle">ends it early</text>
</svg>
<figcaption>A session saves prompts for using secrets, never for reading them or loosening the rules.</figcaption>
</figure>

## What always asks

Some actions never ride an open session. They ask for a fresh check every time, in every mode
except Never:

- **Showing a value** in the terminal (`keylo get`, `keylo otp`). A program running as you can't
  silently read a value out of an unlocked vault.
- **Every change to a rule or setting**: egress or command rules, a secret's or folder's rules,
  app-only, sync, headless and vault-provider changes, access keys, apps, settings, and the
  identity-check mode. A program can't quietly remove a rule and then walk through the gap.
- **Changes to secrets**: adding, editing, moving or deleting one. These ask too, but a few in a row
  ask only once (see below).
- **Bulk export and import** are in the desktop app only, behind its check. A whole-vault plain-text
  dump is never one command away. A [paper copy](/docs/import-export-backup/#print-a-paper-copy)
  asks too, on the desktop and on a phone.

On Windows and macOS, the approval for a rule change is also what [signs it](/docs/security/signed-policy/).

## Commands an agent starts

An AI agent's shell runs as you, so an agent could run `keylo run --env TOKEN=github-token -- …`
itself and ride the session you opened. Keylo treats a command as an agent's when:

- the agent's markers are set (`CLAUDECODE`, `CLAUDE_CODE_ENTRYPOINT`, `GEMINI_CLI`,
  `CODEX_SANDBOX`, `CURSOR_AGENT`, `OPENCODE`), or `KEYLO_ACCESS_KEY` is;
- an agent program (`claude`, `codex`, `gemini`, `cursor-agent` and others) started it, however many
  shells deep; or
- it has no terminal at all: stdin, stdout and stderr are all pipes or files.

Such a command can't use a value on the strength of your session or the change window. Each use asks
for a fresh check. For `keylo run`, `get` and `set`, Keylo's
[approval window](/docs/agents/#when-an-agent-uses-the-keylo-command) shows the secrets, the command
and the reason the agent gave with `--reason`, and an AI agent that gives no reason is refused. Other
commands get the identity prompt, which says the request came from an agent. Commands you type in
your own terminal work as before. A valid access key that covers the secret still works without
asking, as always.

These are signals, not a wall. A program running as you can clear its environment, fake a terminal
and detach from the agent. For automation, give the program an [access key](/docs/access-keys/);
for agents, use the MCP server or [`keylo shell`](/docs/keylo-shell/), and **Always** mode on a
machine where agents run unattended.

A program you run yourself that isn't an agent, such as a build tool with no terminal, asks each time
too. You can have Keylo [remember an approval for a program](/docs/fewer-prompts/#remember-an-approval-for-a-program)
for up to 15 minutes. It's off by default, and it trades some safety for fewer prompts.

## Changes in a row

Adding twelve secrets from the terminal shouldn't take twelve checks. After you approve a change to
a secret with `keylo set`, `edit`, `mv`, `rm`, `otp --set` or `link`, more changes like it go
through without asking for **1 minute** (you can set it longer). This is the **change window**.

- It covers changes to a secret's data only. A command that also touches a rule (`--allow`, a move
  that changes which folder rules apply, deleting a secret that has its own rules) still asks.
- It ends after its length, when Keylo locks (`keylo lock`, or your screen locks), or when the
  session ends, whichever comes first. `keylo status` shows when it ends.
- It works only in **Session** mode, never inside a [`keylo shell`](/docs/security/command-isolation/#the-sandbox) sandbox, and never for an [agent's command](#commands-an-agent-starts).
- Every change is still in the activity log.
- Set its length with `keylo config change-window-minutes N` (0 to 60), or in **Settings → Security profile**.
  `0` asks for every change, as before.

The tradeoff: while the window is open, a program running as you can also add, change or delete
secrets without a prompt. It still can't read a value, change a rule or settings, or make an access
key. Where your approval [signs rule changes](/docs/security/signed-policy/) (Windows Hello, Touch
ID), it signs the window too, so a program can't open one by itself. Riding the window never lets it
sign a rule change. If you'd rather approve each
change, set it to `0`.

## Approvals for agents

When an agent asks for a secret its key doesn't cover, Keylo shows an approval window with the
agent's key, the secrets (and environments), the exact command or request, and the agent's reason.
**Allow once** lasts for your session; **Always allow** adds the secrets to the key. Allowing needs
your identity check. The buttons only respond after a short delay, so a stray click can't answer,
and unanswered requests are denied.

## Mobile

The mobile app has no session setting. It locks when it leaves the screen for longer than you chose
(1 minute by default), and always starts locked. Unlocking releases the vault key from the device's
secure hardware, so on mobile the check **is** what opens the vault.
