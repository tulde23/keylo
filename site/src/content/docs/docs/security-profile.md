---
title: Security profile
description: Choose how careful Keylo is, from Relaxed to Paranoid, in one step, and choose whether the keylo command and AI agents can use your secrets at all.
---

A security profile sets how often Keylo asks it's you, all at once. There are four levels, each with
its own shield in the bottom corner of the app:

| Level | Shield | For |
|---|---|---|
| **Relaxed** | green, one notch | A home computer only you use. Asks the least. |
| **Balanced** | blue, two notches | Most people. Keylo's defaults. |
| **Careful** | orange, three notches | Shorter unlocks, and agents need more approvals. |
| **Paranoid** | red, four notches | Shared or work computers. Asks every time. |

Choose one in **Settings → Security profile**. The first time you open Keylo, setup asks you. On
Windows and macOS, setup then offers a [master passphrase](/docs/security/encryption/), with
Windows Hello or Touch ID unlock on top. You can skip that step and add one later. If you already
used Keylo, a card on the start page offers a profile once. Nothing changes until you pick a level.

## What each level sets

| Setting | Relaxed | Balanced | Careful | Paranoid |
|---|---|---|---|---|
| Ask for Windows Hello / Touch ID | Once per session | Once per session | Once per session | Every time |
| One unlock lasts | 1 hour | 15 minutes | 5 minutes | Each use |
| Changes without asking (the keylo command) | 10 minutes | 1 minute | Always ask | Always ask |
| Clear the clipboard | After 1 minute | After 30 seconds | After 15 seconds | After 10 seconds |
| Activity kept | 90 days | 90 days | 1 year | Forever |
| Shortcuts start apps | Without asking | After asking | After asking | After asking |
| [Remember an approval for a program](/docs/fewer-prompts/#remember-an-approval-for-a-program) | Off | Off | Off | Off |
| [SSH agent](/docs/ssh-agent/#when-keylo-asks): an approval lasts | Until Keylo locks | The session | The session | One signature |
| New access keys: agent changes (POST, PUT…) | Allowed | Allowed | Ask each time | Ask each time |
| New access keys expire | Never | Never | After 90 days | After 30 days |
| "Always allow" in approvals | Shown | Shown | Shown | Hidden |
| [Keep 2FA codes separate](/docs/one-time-codes/#keep-2fa-codes-separate) | Off | Off | Off | On |

Every level keeps your secrets encrypted, unlocks with Windows Hello or Touch ID, locks when your
screen locks or Keylo quits, and asks you before an agent gets a secret it hasn't had.

**Keep 2FA codes separate** stops Keylo from saving a one-time code in a login that has a password.
It has its own switch on the same page. See
[Where to keep 2FA codes](/docs/one-time-codes/#where-to-keep-2fa-codes).

Your master passphrase isn't part of a profile. Set it in **Settings → Passphrase & unlock**.

## Custom

You can still change any setting yourself, under **Fine-tune** on the same page. When your settings
don't match a level, your profile is **Custom**, with a gray shield. Keylo shows what differs from the
closest level, and **Back to Balanced** (or whichever is closest) puts that level's settings back.

When you choose a looser setting, Keylo says what it opens you up to before you save. See
[Fewer prompts](/docs/fewer-prompts/).

## Changing your profile

A stricter level asks for Windows Hello or Touch ID, as any settings change does. A looser level
always asks for it, even if Keylo is set to never ask. So something running on your computer can't
quietly make Keylo less careful.

## Across your devices

When you [sync](/docs/sync/), the profile you choose on one device is offered to your others. Each
device asks before it changes anything:

- **On a computer**, a window says which device changed the profile. **Apply here** asks for
  Windows Hello or Touch ID, as any settings change does. **Keep this device's** leaves it as it is.
- **On a phone**, the offer shows at the top of **Settings → Security profile**. A looser level asks
  for your fingerprint or face before it applies.

If the new profile asks less often, or lets more programs use your secrets, the window says so.
Apply it only if you made that change. A device that took over your sync can offer a profile, but
it can't apply one anywhere without you.

How you use Keylo goes along from a computer. A phone only shares its level.

## How will you use Keylo?

On the same page, choose what Keylo is for:

- **Passwords and logins:** websites, cards, notes and codes. The keylo command, agents and apps
  can't use your secrets.
- **Passwords plus developer keys:** adds API keys, the keylo command, the [SSH agent](/docs/ssh-agent/)
  and links to other vaults.
  Agents and apps still can't.
- **All of it, including AI agents:** everything Keylo does. This is the default.

What you leave out is refused, not just hidden. If an agent, an app you start with Keylo, a sandbox
or the keylo command tries to use a secret, Keylo says no, with a short message saying why and where
to change it. Each refusal is listed in **Activity**. A few commands always work: `keylo version`,
`keylo status`, `keylo lock` and `keylo update`.

The browser extension and your phone's autofill work with every choice.

Keylo also hides the pages you left out: **Agents** and **Apps** at the top, and in Settings,
**Access keys**, **Vault providers**, **SSH agent**, **Headless access** and **Command line**.

## On your phone

Keylo on your phone has its own settings, in **Settings → Security profile**. The levels are the
same, and a level you pick on one device is [offered to the others](#across-your-devices). On the
phone, a level sets when Keylo locks and when a copied value is cleared:

| Level | Locks | Clears copies | Biometrics only | Keep 2FA codes separate |
|---|---|---|---|---|
| Relaxed | After 5 minutes | After 1 minute | No | Off |
| Balanced | After 1 minute | After 30 seconds | No | Off |
| Careful | At once | After 15 seconds | Yes | Off |
| Paranoid | At once | After 10 seconds | Yes | On |

With biometrics only, your phone's passcode or screen lock no longer opens Keylo. If your
fingerprints or face change, you'd need a backup or sync to get your secrets back. So setup offers
only Relaxed and Balanced. Make a backup first, then pick Careful or Paranoid in Settings.

On a tablet, **Settings → Security profile** looks like it does on your computer: the four levels
side by side, and a table of what the chosen one sets. If you change a setting yourself, the level
shows as **Custom**, with a button to go back to the closest level. Tap **Fine-tune** to change the
settings one by one.
