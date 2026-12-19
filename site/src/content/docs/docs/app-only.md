---
title: App-only secrets
description: Keep cards, bank details and ID documents in the Keylo app, out of reach of agents and the command line.
---

Some secrets should never leave the Keylo app: your passport, a credit card, your bank login. Set them
to **Keylo app only**, and agents, the `keylo` command and headless machines can't see or use them.
You still open, copy and edit them in the app on your computer and your phone. An app-only login
also fills in a browser you [linked to Keylo](/docs/browser-extension/), because each fill is your own
click, like a click in the app.

An app-only secret:

- doesn't show up when an agent searches, even with a key that covers every secret;
- can't be used in `keylo run`, `keylo get` or any other command;
- can't be published to a [headless vault](/docs/servers-and-containers/).

If something asks for one, Keylo refuses with a message like this:

```text
'identity/passport' is set to Keylo app only. Open it in the Keylo app; agents and the command line can't use it.
```

## What's app only by default

**Credit cards**, **bank accounts** and **identity documents** are app only from the start. Every
other type can be used by agents, within their [access keys](/docs/access-keys/).

**Passkeys** are always app only. Nothing can change that: not a folder, the secret, or its type.
A passkey signs you in to websites, so only the Keylo app uses it. See
[Passkeys](/docs/mobile-app/#passkeys).

## Three ways to set it

Keylo checks these in order. The first one that applies decides.

1. **A folder.** Open a folder and choose **Keylo app only**. Every secret in it and its subfolders
   is app only, whatever the secret says. Use this for a folder like `personal/` or `finance/`.
2. **A secret.** On a secret's **Rules** tab, choose **Keylo app only** or **Agents and command line**. This
   overrides its type, either way. On your phone, open the secret and turn **Keylo app only** on or
   off under **Who can use it**.
3. **A type.** In **Settings → Secret types**, turn **App only** on or off for a type. It applies to
   every secret of that type that hasn't chosen for itself.

<figure class="diagram" data-diagram="app-only-order">
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 820 300" role="img" aria-label="Keylo decides in order. If the secret&#x27;s folder or any folder above it is app only, the secret is app only. Otherwise the secret&#x27;s own choice applies, if it made one. Otherwise its type&#x27;s default applies: credit cards, bank accounts and identity documents are app only.">
<defs><marker id="app-only-order-a" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#C4B5FD"/></marker><marker id="app-only-order-r" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#F87171"/></marker><marker id="app-only-order-m" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#8C869B"/></marker></defs>
<rect x="20" y="20" width="220" height="64" rx="10" fill="#1A1527" stroke="#3B2A63" stroke-width="1"/>
<text x="130" y="48" font-size="13" fill="#F4F2FA" text-anchor="middle" font-weight="600">1  A folder above it</text>
<text x="130" y="66" font-size="12" fill="#B8B2C8" text-anchor="middle">set to app only?</text>
<rect x="20" y="118" width="220" height="64" rx="10" fill="#1A1527" stroke="#3B2A63" stroke-width="1"/>
<text x="130" y="146" font-size="13" fill="#F4F2FA" text-anchor="middle" font-weight="600">2  The secret itself</text>
<text x="130" y="164" font-size="12" fill="#B8B2C8" text-anchor="middle">chose one way?</text>
<rect x="20" y="216" width="220" height="64" rx="10" fill="#1A1527" stroke="#3B2A63" stroke-width="1"/>
<text x="130" y="244" font-size="13" fill="#F4F2FA" text-anchor="middle" font-weight="600">3  Its type</text>
<text x="130" y="262" font-size="12" fill="#B8B2C8" text-anchor="middle">app only by default?</text>
<path d="M130,86 L130,114" fill="none" stroke="#C4B5FD" stroke-width="1.6" marker-end="url(#app-only-order-a)"/>
<text x="140" y="104" font-size="12" fill="#D0CBDD" text-anchor="start" stroke="#17151F" stroke-width="4" paint-order="stroke">no</text>
<path d="M130,184 L130,212" fill="none" stroke="#C4B5FD" stroke-width="1.6" marker-end="url(#app-only-order-a)"/>
<text x="140" y="202" font-size="12" fill="#D0CBDD" text-anchor="start" stroke="#17151F" stroke-width="4" paint-order="stroke">no</text>
<rect x="330" y="26" width="230" height="52" rx="10" fill="#14121B" stroke="#2F5E43" stroke-width="1"/>
<text x="445" y="48" font-size="13" fill="#86EFAC" text-anchor="middle" font-weight="600">App only</text>
<text x="445" y="65" font-size="11.5" fill="#86EFAC" text-anchor="middle">no secret inside can opt out</text>
<rect x="330" y="124" width="230" height="52" rx="10" fill="#1D1A27" stroke="#3A3548" stroke-width="1"/>
<text x="445" y="146" font-size="13" fill="#F4F2FA" text-anchor="middle" font-weight="600">Its own choice</text>
<text x="445" y="163" font-size="11.5" fill="#B8B2C8" text-anchor="middle">app only, or agents can use</text>
<rect x="330" y="222" width="230" height="52" rx="10" fill="#1D1A27" stroke="#3A3548" stroke-width="1"/>
<text x="445" y="244" font-size="13" fill="#F4F2FA" text-anchor="middle" font-weight="600">The type&#x27;s default</text>
<text x="445" y="261" font-size="11.5" fill="#B8B2C8" text-anchor="middle">set in Settings → Secret types</text>
<path d="M242,52 L326,52" fill="none" stroke="#C4B5FD" stroke-width="1.6" marker-end="url(#app-only-order-a)"/>
<text x="284" y="44" font-size="12" fill="#D0CBDD" text-anchor="middle" stroke="#17151F" stroke-width="4" paint-order="stroke">yes</text>
<path d="M242,150 L326,150" fill="none" stroke="#C4B5FD" stroke-width="1.6" marker-end="url(#app-only-order-a)"/>
<text x="284" y="142" font-size="12" fill="#D0CBDD" text-anchor="middle" stroke="#17151F" stroke-width="4" paint-order="stroke">yes</text>
<path d="M242,248 L326,248" fill="none" stroke="#C4B5FD" stroke-width="1.6" marker-end="url(#app-only-order-a)"/>
<text x="590" y="60" font-size="12.5" fill="#F4F2FA" text-anchor="start" font-weight="600">App only by default:</text>
<text x="590" y="82" font-size="12" fill="#B8B2C8" text-anchor="start">credit cards</text>
<text x="590" y="100" font-size="12" fill="#B8B2C8" text-anchor="start">bank accounts</text>
<text x="590" y="118" font-size="12" fill="#B8B2C8" text-anchor="start">identity documents</text>
<text x="590" y="170" font-size="12" fill="#B8B2C8" text-anchor="start">Making anything reachable</text>
<text x="590" y="188" font-size="12" fill="#B8B2C8" text-anchor="start">again asks for your</text>
<text x="590" y="206" font-size="12" fill="#B8B2C8" text-anchor="start">identity check.</text>
</svg>
<figcaption>A folder is a floor: once it says app only, nothing inside can opt out.</figcaption>
</figure>

Making something reachable again asks for your identity check, such as Windows Hello or Touch ID.
Moving a secret out of an app-only folder asks too.

## Why it's safe

The setting is part of each secret's [signed policy](/docs/security/signed-policy/), like its egress
and command rules. A program running as you can't quietly make a secret reachable by editing Keylo's
files. If a secret's signed rules don't check out, Keylo treats it as app only.

App-only secrets sync to your other devices and go into backups with their setting, so a secret
that's app only on one device is app only everywhere.

The [mobile app](/docs/mobile-app/) is the Keylo app too, so it shows app-only secrets. You can
change a secret's setting there, after your fingerprint, face or screen lock. Making a secret app only
on your phone applies on your other devices when they sync. Letting agents use it again is a looser
rule, so your other devices hold that change until you
[review it](/docs/sync/#rule-changes-from-your-other-devices). Folders and type defaults
are set on your computer.

## What it can't do

App only is enforced by Keylo: the app, the `keylo` command, the MCP server and headless publishing.
It can't stop malware that already runs as you and reads the vault directly while it's unlocked. A
[master passphrase](/docs/security/unlocking/) helps there. See
[Threat model](/docs/security/attack-vectors/) for the full picture.
