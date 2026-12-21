---
title: FAQ
description: Common questions about Keylo, its price, its license, and how it compares.
---

## Is Keylo free?

Yes. Keylo is free, at home or at work, including inside a company. See [License](/license/).

## Is Keylo open source?

Yes. Keylo is open source under the [MIT License](/license/). Anyone can read, check, change and share
the code.

## Do I need an account?

No. There's no Keylo account and no Keylo server. Your secrets stay on your devices.

## Does Keylo collect any data?

No. There's no analytics, tracking or crash reporting. See [Privacy](/privacy/).

## How is Keylo different from a password manager?

A password manager keeps secrets safe from people, but its job ends when it hands you the value.
Once a value is in an AI agent's context, it has leaked, however carefully it was stored. Keylo is a
password manager that also lets agents **use** secrets without Keylo **handing** them the values:
the value goes to the command or request, and is hidden in what comes back (see the
[known limits](/docs/security/attack-vectors/#known-limits)).

## How is it different from tools that inject secrets?

Tools such as `.env` loaders and secret-injection agents fetch the value and hand it to your code or
your agent. That beats a plain-text file, but the agent still gets the value. With Keylo the agent
never does: Keylo runs the command or makes the request, and returns only the result.

## Which AI apps work with Keylo?

Any app that supports MCP. Keylo connects these with one click: Claude Code, Claude Desktop, ChatGPT
and Codex, VS Code (GitHub Copilot), GitHub Copilot CLI, Cursor, Windsurf, Google Antigravity, Gemini
CLI, Kiro, JetBrains Junie and LM Studio. See [Connect your AI apps](/docs/connect-agents/).

## Can I use Keylo for a team?

Keylo is built for one person and their devices and agents. It has no shared vaults, user management
or single sign-on. To share a secret with a team, you can [push it](/docs/linked-vaults/#push-secrets-to-another-vault)
to a team vault such as 1Password, Bitwarden, AWS Secrets Manager or HashiCorp Vault.

## Is there a mobile app?

Yes, for phones and tablets. The Android app is
[on Google Play](https://play.google.com/store/apps/details?id=dev.keylo.app), and the iPhone and iPad
app is in beta. See [Get the app](/docs/mobile-app/#get-the-app).

## Is there a browser extension or autofill?

On your phone, yes: the mobile app fills passwords in other apps and in your browser, on Android and
iPhone. See [Fill passwords in other apps](/docs/mobile-app/#fill-passwords-in-other-apps).

On a computer, the [browser extension](/docs/browser-extension/) fills your logins in Firefox, Chrome,
Edge, Brave and Safari.

## Does Keylo support passkeys?

Yes. On Android 14 and later and iOS 17 and later, Keylo makes and keeps passkeys when a website or
app offers one, and signs you in with them. On a computer, the [browser
extension](/docs/browser-extension/#passkeys) does the same in Chrome, Edge, Brave and Safari. Passkeys sync
between your devices like any secret. They move straight from another password manager on your
phone (Android, and iOS 26 and later), and Bitwarden's JSON export brings them in too. See
[Passkeys](/docs/mobile-app/#passkeys).

## What happens if I lose my computer?

If you [sync](/docs/sync/), your other devices still have your secrets. Otherwise, restore your
latest [backup](/docs/import-export-backup/#backups). Keylo can't recover your secrets for you,
because it never has them.

## What if I forget my master passphrase?

The vault can't be opened without it. Restore from a backup, or from another synced device. To
avoid getting there, print it when you set it: Keylo offers to, and you can
[print your most important passwords](/docs/import-export-backup/#print-a-paper-copy) too.

## Where do I report a bug or a security problem?

See [Support](/support/).
