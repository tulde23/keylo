---
title: Connect your AI apps
description: Connect Claude Code, Claude Desktop, Cursor, VS Code and other AI apps to Keylo.
---

Keylo works with any AI app that supports [MCP](https://modelcontextprotocol.io) (the Model Context
Protocol). The app starts `keylo mcp`, which gives it Keylo's [tools](/docs/mcp-tools/). Each app
gets its own [access key](/docs/access-keys/).

## One click, in the app

Open the **Agents** page and choose **Add**. Pick the app, choose what its key covers,
and Keylo adds itself to that app's settings. Keylo can connect:

- Claude Code
- Claude Desktop
- ChatGPT and Codex
- VS Code (GitHub Copilot)
- GitHub Copilot CLI
- Cursor
- Windsurf
- Google Antigravity
- Gemini CLI
- Kiro
- JetBrains Junie
- LM Studio

Restart the app (in Claude Code, run `/mcp`) to load Keylo's tools.

Connected apps are listed down the left side of the **Agents** page, with your sandboxes below them.

Each app shows its own icon. Keylo finds the app's program on your computer, such as `claude.exe` for
Claude Code or `Cursor.exe` for Cursor, and reads the icon from it. The line under an app's name says
where its icon came from. A plain access key or a sandbox has no program behind it, so it gets a
tile with its initials.

A green dot on an icon means the app is connected right now: its connection to Keylo is running.
Under its name you see **Connected since 9:12**, or when it last used a secret. A strip at the top,
**Connected now**, shows every connected app and running sandbox. Click one to see its details.
**Lock and disconnect agents** is there too (see [See what's running](#see-whats-running)).

A program that isn't an AI app but signs in with your credentials, such as a trading tool, goes on
the **Apps** page instead. See [Apps Keylo starts](/docs/launch-apps/).
A badge marks an app that needs you:

- **Expired**: its key has ended. Connect the app again to give it a new one.
- **Reconnect**: the app's settings point at another copy of Keylo. Choose **Reconnect to this one**.
- **3 days left** (or **Ends today**): its key ends within a week. Its details say so too.
- **Every secret**: its key covers your whole vault. Consider limiting it.

## Claude Code, from a terminal

```bash
keylo keys create "Claude Code" --category dev --add-to-claude      # or --all
```

This makes a key covering the `dev` folder and registers Keylo in Claude Code's user settings. The
settings get a reference to the key (`kylref_…`), not the key itself. To do it by hand, run
`keylo keys create "Claude Code" --category dev` and paste the command it prints:

```bash
claude mcp add keylo --scope user --env KEYLO_ACCESS_KEY=kylref_… --env KEYLO_NO_AMBIENT=1 -- "/path/to/keylo" mcp
```

:::caution
Keep the access key in your **user** settings. Never put it in a project's `.mcp.json`, where it
could be committed.
:::

## Any other MCP app

Choose **Another app** on the Agents page for the settings to copy, or set it up yourself: the
command is `keylo mcp`, with your access key in the `KEYLO_ACCESS_KEY` environment variable.

## Check the connection

The **Agents** page shows which apps are connected and with which key. Running `keylo mcp` in a
terminal explains itself and shows the same.

## See what's running

Each connected app runs its own copy of `keylo mcp` while it's open. To see them, open the **Agents**
page and choose **Running now** (under **This computer**). The list shows every Keylo program
running as you, other than the window you're in:

- **MCP server for agents**: an app's connection to Keylo.
- **keylo run**, **keylo get** and other commands you started in a terminal.
- **Sandbox**: an agent running in [Keylo shell](/docs/keylo-shell/).
- Other Keylo windows, such as an approval window.

Each row says when it started and which app started it (for example Claude Code, Cursor or Windows
Terminal), with its process ID in small print. The list updates every few seconds.

- **Stop** ends one program. **Stop all** ends everything in the list.
- **Lock and disconnect agents** locks Keylo, then stops every MCP server. Agents can't use your
  secrets until you unlock Keylo and restart them.

Keylo asks before it stops anything. It only stops its own programs, run by you.

## Run an agent in a sandbox

For more isolation, choose **A coding agent, in a sandbox** on the Agents page, or use
[Keylo shell](/docs/keylo-shell/) from a terminal.
