---
title: Quick start
description: Add a secret, use it in a command, and give an AI agent its own key, in three commands.
---

After you [install Keylo](/docs/install/), open a terminal.

## 1. Add a secret

```bash
keylo set github-token --category dev
```

Keylo asks for the value, so it never shows on screen or lands in your shell history. The secret's
full name is now `dev/github-token`: the folder, then the name.

## 2. Use it in a command

```bash
keylo run --env GITHUB_TOKEN=github-token -- gh repo list
```

Keylo starts `gh` with the token in the `GITHUB_TOKEN` environment variable. The value exists only
for that command. If it shows up in the output, Keylo replaces it with `[keylo:dev/github-token]`.

You can write `github-token` instead of `dev/github-token` while no other folder has a secret with
that name.

## 3. Give your AI agent its own key

```bash
keylo keys create "Claude Code" --category dev --add-to-claude
```

This makes an **access key** that covers the `dev` folder, and connects Keylo to Claude Code with
it. Restart Claude Code (or run `/mcp`). Claude can now find `github-token` and run commands with
it. The value goes to the command, not to Claude, and is hidden in the output. If it asks for a secret outside `dev`, Keylo asks you first.

## In the desktop app

- **New** in the top bar adds a secret.
- The **Agents** page connects Claude Code and other AI apps (Claude Desktop, Cursor, VS Code and
  more) with one click. See [Connect your AI apps](/docs/connect-agents/).

## Next

- [Concepts](/docs/concepts/): secrets, folders, types and how you unlock Keylo.
- [How agents use secrets](/docs/agents/): what an agent can and can't do.
- [Sync your devices](/docs/sync/): the same secrets on your computers, phones and tablets.
- [Bring your passwords](/docs/import-export-backup/#the-easiest-way-start-on-your-phone): the
  easiest way is from your phone, straight from Chrome, 1Password and other password managers, then sync.
