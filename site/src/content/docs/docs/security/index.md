---
title: Security overview
description: How Keylo protects your secrets, in layers, and what it can't protect against.
---

Keylo's protection comes from a few independent layers. No single layer is "the" protection. The
Security page in the app (and `keylo audit`) scores how each is set on your machine.

| Layer | What it stops | Details |
|---|---|---|
| **Encryption at rest** | A stolen or copied disk, other users on the computer, the sync service | [Encryption at rest](/docs/security/encryption/) |
| **The identity check** | Someone at your unlocked computer, a background program quietly reading values | [Unlocking and approvals](/docs/security/unlocking/) |
| **Use-only agent access** | Values reaching an AI agent's context, agents using secrets they shouldn't | [Agent access](/docs/security/agent-access/) |
| **Egress and command rules** | A used secret being sent to the wrong site or program | [Command isolation](/docs/security/command-isolation/) |
| **Signed policy** | Rules and keys changed behind Keylo's back | [Signed policy](/docs/security/signed-policy/) |
| **The sandbox** | An agent reading your other credentials, or reaching the network freely | [Command isolation](/docs/security/command-isolation/#the-sandbox) |
| **The activity log** | Uses and changes going unnoticed | [Concepts](/docs/concepts/#the-activity-log) |

## What Keylo protects against

- **Values reaching an agent.** No MCP tool returns a value. Access keys are use-only. Values that
  show up in output or a response are replaced with `[keylo:name]`.
- **Agents using secrets they shouldn't.** Access keys cover chosen secrets; anything else needs your
  approval. "Always ask" environments need it every time.
- **Secrets going to the wrong place.** Egress and command rules are checked before the value is read.
- **Secrets in plain-text files** being read, committed, synced or shared.
- **Values in shell history or the process list.** Values are never taken as arguments.
- **Other users on the computer, and a stolen disk or backup.** Values are encrypted under a key your
  operating system protects for your account.
- **The sync folder and the service that stores it.** Synced data is encrypted with a key that
  service never sees.
- **Clipboard leaks.** Copied values skip clipboard history and cloud clipboards, and clear themselves.

## What it doesn't protect against

- **A command you approve.** It gets the real value and can do anything with it. Redaction catches
  accidents, not a program trying to leak.
- **Malware running as you while Keylo is unlocked.** It shares your identity. Keylo narrows what it
  can do (see [Attack vectors](/docs/security/attack-vectors/)), and a master passphrase keeps the
  vault closed while locked, but no app can fully defend against your own account.
- **The other vault's security** for linked secrets. Keylo is only as strong as your 1Password or AWS setup.
- **A synced device you no longer control,** or anyone with the linking code and the sync folder.

## What Keylo connects to

Keylo has no server and no account. It goes online only to check for updates (from GitHub), to
download an icon from an address you paste, for sync on Android (Google Drive), through the `op` and
`aws` tools for linked vaults, and for the requests you or your agents ask it to make. See
[Privacy](/privacy/).

## Reporting a problem

Please report security problems privately. See
[SECURITY.md](https://github.com/tulde23/keylo/blob/main/SECURITY.md).
