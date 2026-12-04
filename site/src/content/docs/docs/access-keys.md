---
title: Access keys
description: Give each agent its own key, scoped to the secrets it needs.
---

An **access key** identifies an agent or script (it starts with `kyl_`) and sets which secrets it may
use **without asking you**.

- **Selected folders and secrets:** everything in the folders you choose, including subfolders and
  secrets added later, plus any secrets you pick one by one. With nothing chosen, every use asks.
- **Every secret:** including ones added later. Convenient, but a leaked key can use anything.

Keys are **use-only**. They let an agent run a command or call an API with a secret. They never let
it read, copy or export a value, even with `keylo get`.

## Make a key

**App:** the **Agents** page, then **Connect an app…** (or **Settings → Access keys**).

**Terminal:**

```bash
keylo keys create "Claude Code" --category dev --secret stripe/test-key --expires-days 30
keylo keys create "CI" --all
keylo keys                    # list keys: names, what they cover, when they expire
keylo keys revoke "CI"
```

`--add-to-claude` also connects Keylo to Claude Code with the new key.

## Good habits

- **One key per agent**, so the activity log shows which agent did what, and you can revoke one
  without the others.
- **Cover only what the agent needs.** Anything else asks you first.
- **Let keys expire** (`--expires-days`). An expired key stops working.
- **Add rules** to the secrets an agent can reach, so they only go to the right sites and programs.
  See [Egress and command rules](/docs/egress-and-command-rules/).

## How keys are stored

The key is shown once, when you make it. Keylo keeps only a SHA-256 hash of it, so its settings file
can't be used to recover the key. Access keys don't sync: a key works only on the computer where you
made it.

## "Always ask" environments

A secret from an environment marked **always ask** (usually prod) asks you every time, whatever the
key covers. See [Linked vaults](/docs/linked-vaults/#environments-dev-uat-prod).
