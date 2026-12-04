---
title: Keylo shell
description: Run an AI agent in a sandbox, with only the secrets it needs.
---

An agent you start runs as **you**. It can read anything you can: your SSH keys, your cloud logins,
your exported environment variables. `keylo shell` runs the agent (or any command) in a sandbox with
far less:

```bash
keylo shell --secret github-token -- claude
keylo shell --category ci --secret deploy/aws-key -- ./agent-task.sh
```

## What the sandbox does

Every protection is **on by default**:

- **Its own short-lived key.** The command gets a new access key that covers only the secrets you
  listed. It's revoked when the command ends. Inside, the command can use those secrets through Keylo,
  but can never show a value, change your vault, or use anything else, even while your own Keylo is
  unlocked.
- **No exported credentials.** Variables like `AWS_SECRET_ACCESS_KEY` and `GITHUB_TOKEN` are removed
  from its environment. (`--keep-env VAR` keeps one; `--no-scrub-env` keeps them all.)
- **No cloud logins.** Common cloud command-line tools see an empty settings folder instead of your
  real `~/.aws`, `~/.config/gcloud` and so on. (`--no-shield-fs` turns this off.)
- **File isolation.** Your credential folders (`~/.ssh`, `~/.aws` and others) are hidden, and Keylo's
  settings, your shell startup files and the repository's git hooks are read-only.
  (`--share PATH` un-hides one; `--no-isolate-fs` turns it off.)
- **Network isolation.** The command can reach only the sites in its secrets' egress rules, any
  `--allow-host HOST`, and a known agent's own API. A secret with no egress rules adds no sites.
  (`--no-isolate-net` turns it off.)
- **Claude Code's own Keylo connection** is limited to the same key.

Turning a protection off prints a red warning and is recorded in the activity log.

## On each system

| | Linux | macOS | Windows |
|---|---|---|---|
| Own key, cleaned environment | Yes | Yes | Yes |
| File isolation | Yes (bubblewrap, or Landlock without it) | Yes (`sandbox-exec`) | Not yet |
| Network isolation | Enforced by the system | Enforced by the system | A proxy that well-behaved programs use; a program can get around it |

Where a protection can't be enforced, the sandbox still starts with everything else and says plainly
what isn't covered. `--isolate-fs` or `--isolate-net` makes that an error instead. On Windows, for
untrusted code, run the agent in WSL2, a container or a separate user account.

## Saved setups

```bash
keylo shell --category ci --save-profile ci-agent -- claude
keylo shell --profile ci-agent
```

`--save-profile NAME` keeps the settings. `--profile NAME`, or plain `keylo shell` in the same
folder, starts them again (running `claude` unless you saved a command).

In the app, the **Agents** page can make and start sandboxes too.

The technical details are in [Command isolation](/docs/security/command-isolation/).
