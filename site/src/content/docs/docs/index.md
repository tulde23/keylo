---
title: Keylo docs
description: Start here. What Keylo is, how it controls what agents can do, and where to find each part of the docs.
---

Keylo is a password manager and a locked-down vault: your logins, passkeys, API keys, tokens,
one-time codes and private files. It runs on your own devices, with no Keylo account and no Keylo
server. Secrets for you, access for your agents.

It's built for a world where AI agents, such as Claude Code, do real work with your credentials.
An agent can **use** a secret but never **see** it: it names the secret, and Keylo runs the command
or makes the web request with the value, then hides the value in what comes back. You decide
exactly what each agent may do:

- **Which secrets.** Each agent gets its own [access key](/docs/access-keys/), limited to the folders
  and secrets you choose. Anything else asks you first.
- **Where they go.** [Site and command rules](/docs/egress-and-command-rules/) limit which hosts a
  secret is sent to and which programs may receive it. The rules are
  [signed](/docs/security/signed-policy/), so a changed rule denies.
- **What the agent can reach.** [Keylo shell](/docs/keylo-shell/) runs an agent in a sandbox, with a
  short-lived key, no access to your other logins and a network limited to the sites its secrets
  need.
- **When you're asked.** Production secrets and anything outside a key ask for Windows Hello,
  Touch ID or your password, every time.

Every use, allowed or denied, is in the activity log.

Keylo is also your personal vault, on your computer and on your phone or tablet.

## Where to start

- **New to Keylo?** [Install it](/docs/install/), then follow the [Quick start](/docs/quick-start/).
- **Want the ideas first?** Read [Concepts](/docs/concepts/).
- **Using it with an AI agent?** Read [How agents use secrets](/docs/agents/), then run it in [Keylo shell](/docs/keylo-shell/).
- **Checking whether you can trust it?** Read the [Security overview](/docs/security/).

## The parts of Keylo

| Part | What it is |
|---|---|
| **Desktop app** | The Keylo app for Windows, macOS and Linux (the program is called `keylow`). |
| **Command line** | The `keylo` command. It does almost everything the app does, and more. |
| **MCP server** | `keylo mcp`, which AI agents start to find and use your secrets. |
| **Mobile app** | Keylo Vault for Android, and for iPhone and iPad in beta. |

Found a mistake in these docs? Every page has an **Edit page** link at the bottom.
