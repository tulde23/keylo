---
title: How agents use secrets
description: AI agents use your secrets through Keylo, without ever reading them.
---

AI coding agents, such as Claude Code, Cursor or Copilot, run commands and call APIs for you. Those
need credentials, and the usual ways of giving them leak:

- **`.env` files** sit in plain text next to your code. Agents read them, repeat them and sometimes
  commit them.
- **Pasting a key into the chat** puts it in the conversation, its logs, and the AI provider's servers.
- **Environment variables** reach every program you start, and an agent that runs `env` prints them all.
- **Command output** often repeats tokens back (`curl -v`, debug logs, error messages), straight into
  the agent's context.

Keylo gives the secret to the **command**, never to the **agent**.

![An agent using Keylo's MCP server: it finds the orders-db secret by name, runs the migrations with the connection string in DATABASE_URL, and when it prints the variable the output shows [keylo:orders-db:connection_string] instead of the value](/images/keylo-mcp-demo.gif)

## An example

You've saved your database login in Keylo as `prod-db`. You ask Claude Code to run your migrations,
`npm run migrate`, which reads the `DATABASE_URL` environment variable.

1. **The agent finds the secret by name.** Keylo's `search_secrets` tool returns `prod-db`, its type
   and field names, and whether the agent's key lets it use it. Never the value.
2. **The agent asks Keylo to run the command**, and says which variable gets which secret:
   `{"DATABASE_URL": "prod-db:connection_string"}`.
3. **Keylo checks the agent's access key.** If `prod-db` isn't covered, Keylo asks you first.
4. **Keylo runs the command** with the value in `DATABASE_URL`. If the value shows up in the output,
   Keylo replaces it with `[keylo:prod-db]` before the agent sees it.
5. **Keylo records the use** in the activity log.

There's no tool that returns a value. An agent can use a secret, but can't read it.

## Calling an API

When the agent needs a web API rather than a command, it uses `call_with_secrets`. It gives Keylo the
request and names the secret to add, for example as a bearer token. Keylo makes the request, returns
the response with the secret removed, and logs it.

## Files

Some programs read a credential from a file: a Google service-account JSON, a kubeconfig, a PEM key,
a `.p12` certificate. For these, Keylo writes the value to a temporary file only you can read, sets
the variable to its path, and deletes the file when the command ends.

```bash
keylo run --file GOOGLE_APPLICATION_CREDENTIALS=google-sa -- gcloud auth activate-service-account
```

Agents use the `files` option of `run_with_secrets` the same way.

## Approvals

When an agent wants a secret its key doesn't cover, Keylo opens an approval window that shows the
agent's key, the secrets, the exact command and the reason the agent gave. You choose:

- **Deny**: the agent is told no, and asked not to retry.
- **Allow once**: allowed until your Keylo session ends (15 minutes by default).
- **Always allow**: the secrets are added to the agent's key.

Allowing needs your identity check. The buttons wait a moment before they respond, so a stray click
can't answer, and a request nobody answers is denied.

## What agents can't do

- Read a value. No tool returns one.
- Use a secret outside their key without your approval.
- Use a secret from an "always ask" environment (such as prod) without your approval, every time.
- See their own access key from inside a command.
- Change anything in Keylo: secrets, folders, rules, keys or settings.

## What Keylo can't stop

Hiding values in output catches **accidents**, not a program that's trying to leak. A command that
receives a secret has the real value, and could send it somewhere or scramble it so Keylo doesn't
recognize it. That's why Keylo also limits **where** a secret can go:

- [Egress and command rules](/docs/egress-and-command-rules/) say which sites and programs a secret
  may be given to. Anything else is refused before the value is read.
- [Keylo shell](/docs/keylo-shell/) runs an agent in a sandbox with only the secrets it needs.

Don't approve a command you don't understand. The technical details are in
[Agent access](/docs/security/agent-access/).
