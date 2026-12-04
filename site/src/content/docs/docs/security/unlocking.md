---
title: Unlocking and approvals
description: The identity check, sessions, and why some actions always ask.
---

Before Keylo shows, copies or uses a secret, it asks for your identity check: Windows Hello, Touch ID,
polkit on Linux, or your fingerprint, face or screen lock on the phone.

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
screen locks**. Shortening the session takes effect at once.

## What always asks

Some actions never ride an open session. They ask for a fresh check every time, in every mode
except Never:

- **Showing a value** in the terminal (`keylo get`, `keylo otp`). A program running as you can't
  silently read a value out of an unlocked vault.
- **Every change**: adding, editing, moving or deleting a secret; changing egress or command rules or
  a folder's rules; sync, headless and vault-provider changes; creating an access key; lowering the
  identity-check mode. A program can't quietly remove a rule and then walk through the gap.
- **Bulk export and import** are in the desktop app only, behind its check. A whole-vault plain-text
  dump is never one command away.

On Windows and macOS, the approval for a rule change is also what [signs it](/docs/security/signed-policy/).

## Approvals for agents

When an agent asks for a secret its key doesn't cover, Keylo shows an approval window with the
agent's key, the secrets (and environments), the exact command or request, and the agent's reason.
**Allow once** lasts for your session; **Always allow** adds the secrets to the key. Allowing needs
your identity check. The buttons only respond after a short delay, so a stray click can't answer,
and unanswered requests are denied.

## The phone

The phone app has no session setting. It locks when it leaves the screen for longer than you chose
(1 minute by default), and always starts locked. Unlocking releases the vault key from the phone's
secure hardware, so on the phone the check **is** what opens the vault.
