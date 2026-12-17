<h1><img src="app/public/keylo.svg" alt="" width="44" align="center">&nbsp;Keylo</h1>

*Secrets for you. Access for your agents.*

[![Latest release](https://img.shields.io/github/v/release/tulde23/keylo?label=release)](https://github.com/tulde23/keylo/releases/latest)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![Platforms](https://img.shields.io/badge/platforms-Windows%20%7C%20macOS%20%7C%20Linux-6D28D9)
[![Docs](https://img.shields.io/badge/docs-keylo.dev-6D28D9)](https://keylo.dev/docs/)
[![Build](https://img.shields.io/github/actions/workflow/status/tulde23/keylo/release.yml?branch=main&label=build)](https://github.com/tulde23/keylo/actions/workflows/release.yml)
[![Security checks](https://img.shields.io/github/actions/workflow/status/tulde23/keylo/security.yml?branch=main&label=security%20checks)](https://keylo.dev/docs/security/#how-the-code-is-checked)
[![OpenSSF Scorecard](https://img.shields.io/ossf-scorecard/github.com/tulde23/keylo?label=openssf%20scorecard)](https://scorecard.dev/viewer/?uri=github.com/tulde23/keylo)
[![Tests](https://img.shields.io/github/actions/workflow/status/tulde23/keylo/tests.yml?branch=main&label=tests)](https://github.com/tulde23/keylo/actions/workflows/tests.yml)
[![CodeQL](https://img.shields.io/github/actions/workflow/status/tulde23/keylo/codeql.yml?branch=main&label=codeql)](https://github.com/tulde23/keylo/actions/workflows/codeql.yml)
[![Sandbox escape tests](https://img.shields.io/github/actions/workflow/status/tulde23/keylo/sandbox-escape.yml?label=sandbox%20escape%20tests)](https://keylo.dev/docs/security/testing/#sandbox-escape-tests)
[![SLSA 2](https://slsa.dev/images/gh-badge-level2.svg)](https://keylo.dev/docs/install/#verify-a-download)
[![Mozilla Observatory](https://img.shields.io/mozilla-observatory/grade/keylo.dev?label=keylo.dev%20headers)](https://developer.mozilla.org/en-US/observatory/analyze?host=keylo.dev)

Keylo keeps your passwords, API keys and one-time codes in an encrypted vault on your computer and
your phone. And it lets AI agents such as Claude Code use those secrets to run commands and call
APIs, without the values passing through the agent: Keylo hands them to the command or request and
hides them in what comes back.

<p align="center"><img src="site/public/images/keylo-mcp-demo.gif" alt="An agent using Keylo: it finds the orders-db secret by name and runs the migrations with it, and when it prints the variable the output shows [keylo:orders-db:connection_string] instead of the value" width="900"></p>

- **For your agents:** an MCP server whose tools use a secret (in a command, or an API call) but never
  return it. Values that show up in output are hidden (exact matches; see the
  [known limits](https://keylo.dev/docs/security/attack-vectors/#known-limits)). Each agent gets its
  own access key; anything else asks you first.
- **For you:** a desktop app, a command line and a phone app. Folders, search, one-time codes, sync
  through your own Google Drive or iCloud Drive folder, and an activity log of every use and change.
- **No account, no server of ours.** Secrets stay on your devices, encrypted under a key your
  operating system or phone hardware protects. Sync stores them end-to-end encrypted in your own
  cloud folder.

## Install

Download the app for Windows, macOS (Apple silicon) or Linux from
**[keylo.dev](https://keylo.dev/#download)** or the
[latest release](https://github.com/tulde23/keylo/releases/latest). Direct links that always get the newest
version: [Windows](https://keylo.dev/download/windows), [macOS](https://keylo.dev/download/macos),
[Linux](https://keylo.dev/download/linux). On Windows you can also use
`winget install tulde23.Keylo` or `choco install keylo`; on a Mac,
`brew install --cask tulde23/keylo/keylo`. Linux has a `.deb`, an `.rpm` and a tarball. Details:
[keylo.dev/docs/install](https://keylo.dev/docs/install/).

## Quick start

```bash
# 1. Add a secret (the value is asked for, never shown)
keylo set github-token --category dev

# 2. Use it in a command; the value is hidden in the output
keylo run --env GITHUB_TOKEN=github-token -- gh repo list

# 3. Give Claude Code its own key for the dev folder
keylo keys create "Claude Code" --category dev --add-to-claude
```

Restart Claude Code (or run `/mcp`). It can now use `github-token`: the value goes to the command,
not to Claude, and is hidden in the output. Other AI
apps connect from the app's **Agents** page.

## Learn more

- [Documentation](https://keylo.dev/docs/): the desktop and phone apps, sync, agents, and the
  [command line](https://keylo.dev/docs/reference/cli/).
- [Browser extension](https://keylo.dev/docs/browser-extension/): fill your logins in
  [Firefox](https://addons.mozilla.org/firefox/addon/keylo/),
  [Chrome and Brave](https://chromewebstore.google.com/detail/keylo/fnfmechocffgfcokphippppedfeajcfa),
  Edge and Safari.
- [Security](https://keylo.dev/docs/security/): how Keylo protects your secrets, and what it can't do.
- [Security testing](https://keylo.dev/docs/security/testing/): the attack tests, sandbox escape tests
  and fuzzing behind those claims, with the latest results and how to run them yourself.
- [Privacy](https://keylo.dev/privacy/) · [Support](https://keylo.dev/support/) ·
  [Report a vulnerability](SECURITY.md)
- Contributing: [CONTRIBUTING.md](CONTRIBUTING.md) (building from source) and
  [ARCHITECTURE.md](ARCHITECTURE.md).

## License

Free and open source under the [MIT License](LICENSE). Use it, change it and share it, at home or at
work. Plain-language summary: [keylo.dev/license](https://keylo.dev/license/).
