---
title: Concepts
description: Secrets, names, folders, types, tags, search, the identity check and the activity log.
---

## Secrets and names

A **secret** has a name, a value and optional details: a username, notes, an icon and a color.

A secret lives in a **folder**, and its full name includes the folder path. `Billing/stripe-key` is
the `stripe-key` secret in the `Billing` folder. Two folders can each have their own `api-key`.

Commands and agents refer to secrets like this:

| You write | It means |
|---|---|
| `Billing/stripe-key` | the secret's main value, by its full name |
| `stripe-key` | the same, while no other folder has a `stripe-key` |
| `prod-db:password` | one field of a secret |
| `bank:Member number` | one of its [custom fields](#custom-fields), by name |
| `orders-db@uat` | a [linked secret](/docs/linked-vaults/), from its `uat` environment |
| `orders-db@prod:password` | one field, from one environment |

If a short name matches secrets in two folders, Keylo lists both so you can pick.

Names can be up to 128 characters. Values can be up to 4 MB, and can be text or a file such as a
certificate.

:::note
The command line calls folders **categories** in a few places (`--category`, `keylo categories`).
They're the same thing.
:::

## Secret types

A **type** gives a secret named fields. Fields marked secret are kept like the value: shown only
when you ask, and never to agents. The others are encrypted at rest too, but you can search them, and
agents whose key covers the secret can see them. Don't put a secret in a non-secret field.

| Type | Fields (secret ones in **bold**) |
|---|---|
| Login | username, **password**, websites (one or more), **one-time code** |
| API key | key_id, **secret**, endpoint |
| JWT | **token**, **refresh_token**, issuer, audience, expires, endpoint |
| Password | **password**, url |
| Database | engine, host, port, database, username, **password**, **connection_string** |
| SSH key | username, **private_key**, **passphrase**, host, public_key. Keylo can be your [SSH agent](/docs/ssh-agent/) |
| Secure note | **note** |
| Server | url, username, **password**, admin_url |
| Email account | email, **password**, imap_server, imap_port, smtp_server, smtp_port |
| Software license | **license_key**, licensed_to, product, version, download_url |
| Wireless router | network_name, **password**, security, admin_url, **admin_password** |
| Crypto wallet | **recovery_phrase**, **password**, address, network |
| Document | **contents**, file_name |
| Credit card | **number**, cardholder, expiry, **cvv**, **pin**, brand |
| Bank account | **account_number**, account_holder, bank, routing_number, **iban**, swift, **pin** |
| Identity | first_name, middle_name, last_name, address, and photos: **license_front**, **license_back**, **passport**, **ssn_card** |
| Web profile | full_name, email, phone, company, address_line1, address_line2, city, region, postal_code, country, **notes** |

- The first secret field is the **main** one. `prod-db` on its own means that field.
- A database secret without its own connection string gets one built from its fields (for
  postgres, mysql, sqlserver, mongodb and redis).
- A JWT secret fills in its issuer, audience and expiry from the token when you save it, so you can
  see when it runs out without unlocking it. Keylo reads these without checking the token's signature.
  The password check lists tokens that have expired or will within two weeks.
- A secret with no type has one value and an optional username.
- A website or endpoint typed without `https://` (like `api.example.com`) gets it when you save.
  Addresses on your own network, like `192.168.1.1` or `localhost:8080`, are kept as you typed them,
  since many only work over `http://`.
- You can make your own types in **Settings → Secret types**, on your computer or your phone. They
  sync to your other devices.

## Custom fields

A secret with a type can also have **custom fields**: extra details its type has no place for, like
a member number, a security question or a second PIN. Each has a name and a value. Turn on
**Hidden** for one that's secret, and it's treated like a password: masked until you show it, and
read only after the identity check.

- Add them in the editor with **Add field**, on your computer or your phone. You can rename, hide,
  reorder and remove them there too.
- Their values are kept inside the secret's encrypted value, never with its details. Search finds a
  custom field's name, never its value.
- Refer to one by its name, like a type's field: `bank:Member number`. A type's own field wins when
  the names are the same, so Keylo won't let you add a custom field named like one.
- Names are up to 64 characters, can't contain `:`, and must be different from each other (case
  doesn't matter). A secret can have up to 64 custom fields.
- A secret with no type has one value, so it can't have custom fields. In the editor, **Make it a
  secure note and add a field** changes its type and keeps its value (a login, if it has a
  username). On the phone that button is there for a new secret; for a saved one, change its
  **Type** and enter its value again.
- Importing from another password manager keeps its custom fields this way. See
  [Custom fields](/docs/import-export-backup/#custom-fields).

:::caution
Keylo versions from before custom fields show a secret's custom fields as one extra field named
`_custom`, and an edit there drops them. Update Keylo on all your devices before you edit secrets
that have custom fields.
:::

## Search

One search finds secrets everywhere you look: the desktop app, the phone, the command line
(`keylo list`), agents (`search_secrets`) and the browser extension. It looks at names, folders,
websites, usernames, notes, other non-secret fields and custom field names, never at values. Every word you type has to
match somewhere. It's forgiving:

- **Case, accents, spaces and punctuation don't matter.** `etrade` finds "E\*TRADE", and `cafe` finds
  "Café".
- **Nicknames work.** `amex`, `bofa` and `twitter` find American Express, Bank of America and X, by
  name or by website. A site that shares its login counts too: `youtube` finds your Google login.
- **Small typos are fine.** A word of five letters or more can be one letter off (`githbu`), and a
  word of eight or more, two.
- **Best matches come first:** a match in the name, then the website, the username, then the notes.
- **Did you mean?** When nothing matches, Keylo suggests the closest name. Tap or click it to search
  for that.

`type:login` shows only one type, `cat:work` only one folder, and `tag:1password` only secrets with
that tag. Other words match tags too.

## Tags

Tags are labels on a secret, beside its folder, like `work` or `banking`. A secret can have several,
up to 16. Each imported secret is tagged with the app it came from, like `1password`, and you can add,
rename and remove tags in the app, on your phone and with `keylo tag`. Case doesn't matter: `Work`
and `work` are one tag. See [Tags](/docs/organize/#tags).

## The identity check

Before Keylo shows, copies or exports a value, it checks that it's you, using your operating
system's own check:

| Windows | macOS | Linux | Mobile |
|---|---|---|---|
| Windows Hello (face, fingerprint or PIN) | Touch ID or your password | your password, through polkit | fingerprint, face or screen lock |

On a computer, you choose how often it asks (**Settings → Security profile**, or `keylo config hello`):

- **Once per session** (the default): one check, then Keylo stays unlocked for 15 minutes. Using the
  app extends it.
- **Every time**: a check each time a value is shown, copied or used.
- **Never**: rely on your computer's sign-in alone.

Some things always ask, whatever you choose: showing a value with `keylo get`, and every change to
your folders, rules, access keys or settings. Changes to secrets ask too. Once you approve one from
the command line, more changes to secrets go through without asking for a minute, so you can add
several in a row. See [Unlocking](/docs/security/unlocking/#changes-in-a-row).

## Access keys

An **access key** lets an AI agent or script use some secrets without asking you each time. It
never lets them read a value. See [Access keys](/docs/access-keys/).

An app that signs in with your credentials, such as a trading tool, can instead be started by Keylo.
It gets a key for that run only, and can read the secrets you picked while it runs. See
[Apps Keylo starts](/docs/launch-apps/).

## The activity log

Keylo records every use of a secret and every change to your vault: who did it (you, the app, the
command line, the mobile app, or an agent's key), what, and when. It records names, never values. See it
on the app's **Security → Activity** tab or with `keylo audit --log`. Entries are kept for 90 days by default
(`keylo config audit-days`).

Each entry also names the programs that asked, nearest first: each one's name, process ID and
full path (for example `python.exe`, started by `pwsh.exe`, started by `claude.exe`). When one of
them is an AI agent Keylo knows, such as Claude Code, Codex, Gemini CLI, Cursor or VS Code, the entry
names the agent too. Agents that run on Node.js are named by the script they run, never by its
arguments. Treat this as a strong hint, not proof: a program running as you can rename itself or run
from a renamed copy.

The log stays on each device and isn't synced.

Each entry is sealed: it carries a code computed from the entry and the one before it, with a key
only Keylo on this device can read. So an entry that's changed, removed, reordered or slipped in
breaks the chain, and `keylo log verify` (or `keylo audit --verify`) says where. Entries from before
the seals started, and entries removed by the retention setting, are reported as such. It's
tamper-evident, not tamper-proof: see the [known limits](/docs/security/attack-vectors/#known-limits).
