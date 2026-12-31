---
title: Panic button
description: Think an account, a device or your vault was exposed? Cut off access, remove your other devices, replace the vault key and change the passwords that matter most, in order.
---

Use the panic button when you think something was exposed: an email account, one password, a lost
phone or computer, or your whole vault. Open it from **Security → Panic button**.

It works in three steps.

<figure class="diagram" data-diagram="panic-steps">
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 820 250" role="img" aria-label="The panic button in three steps. Cut off access now: every access key revoked, agents and sandboxes stopped; the vault key is replaced, under a new passphrase, when you lock. Remove other devices: the devices left get a new sync key. Change passwords: a ranked list, most important first, each with a change-password link.">
<defs><marker id="panic-steps-a" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#C4B5FD"/></marker><marker id="panic-steps-r" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#F87171"/></marker><marker id="panic-steps-m" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#8C869B"/></marker></defs>
<rect x="20" y="20" width="240" height="130" rx="10" fill="#241B3A" stroke="#6D28D9" stroke-width="1.5"/>
<text x="140" y="64" font-size="14" fill="#F4F2FA" text-anchor="middle" font-weight="600">1  Cut off access</text>
<text x="140" y="82" font-size="12" fill="#B8B2C8" text-anchor="middle">every access key revoked</text>
<text x="140" y="99" font-size="12" fill="#B8B2C8" text-anchor="middle">agents and sandboxes stopped</text>
<text x="140" y="117" font-size="12" fill="#B8B2C8" text-anchor="middle">new vault key when you lock</text>
<rect x="290" y="20" width="240" height="130" rx="10" fill="#1A1527" stroke="#3B2A63" stroke-width="1"/>
<text x="410" y="64" font-size="14" fill="#F4F2FA" text-anchor="middle" font-weight="600">2  Remove devices</text>
<text x="410" y="82" font-size="12" fill="#B8B2C8" text-anchor="middle">the devices left get</text>
<text x="410" y="99" font-size="12" fill="#B8B2C8" text-anchor="middle">a new sync key</text>
<text x="410" y="117" font-size="12" fill="#B8B2C8" text-anchor="middle">stolen phone: nothing new</text>
<rect x="560" y="20" width="240" height="130" rx="10" fill="#14121B" stroke="#2F5E43" stroke-width="1"/>
<text x="680" y="64" font-size="14" fill="#86EFAC" text-anchor="middle" font-weight="600">3  Change passwords</text>
<text x="680" y="82" font-size="12" fill="#86EFAC" text-anchor="middle">ranked: email, bank, cards…</text>
<text x="680" y="99" font-size="12" fill="#86EFAC" text-anchor="middle">a change-password link each</text>
<text x="680" y="117" font-size="12" fill="#86EFAC" text-anchor="middle">check them off as you go</text>
<path d="M262,85 L286,85" fill="none" stroke="#C4B5FD" stroke-width="1.6" marker-end="url(#panic-steps-a)"/>
<path d="M532,85 L556,85" fill="none" stroke="#C4B5FD" stroke-width="1.6" marker-end="url(#panic-steps-a)"/>
<rect x="20" y="178" width="780" height="52" rx="10" fill="#14121B" stroke="#6B5A22" stroke-width="1"/>
<text x="410" y="199" font-size="12" fill="#FCD34D" text-anchor="middle">It stops access from now on. A copy already taken still opens with the old passphrase,</text>
<text x="410" y="217" font-size="12" fill="#FCD34D" text-anchor="middle">so changing the passwords at the sites is the step that protects you.</text>
</svg>
<figcaption>Cut off, remove devices, then change passwords in order. Only the last step undoes a leak.</figcaption>
</figure>

## Preview the plan first

You can see what you'd change without cutting anything off. Pick what might be exposed (say, your
Gmail address) and choose **Preview the plan**. Keylo asks you to confirm it's you, because it
compares your passwords, then shows the ranked list from step 3. Nothing is revoked, locked or
removed.

Use it ahead of time to:

- Check the order, and fix any account that's the wrong kind. Kinds you pick are kept.
- Spot accounts that fell to **Other** because Keylo couldn't tell what they are. Adding the website
  to the login fixes that too.
- Try the **Change password** links.

## 1. Cut off access

Pick what you think was exposed, then choose **Cut off access now** and confirm it's you. Keylo:

- Revokes every access key, so agents, sandboxes and [apps Keylo started](/docs/launch-apps/) lose
  access right away.
- Stops agents' Keylo connections (their MCP servers) and running sandboxes.
- Ends the short window in which changes from the `keylo` command skip the prompt.
- Pauses publishing to [servers](/docs/servers-and-containers/) until you publish again.

The computer you're on stays unlocked so you can keep going. **When you lock, Keylo replaces its
vault key.** You choose a new passphrase, Keylo encrypts every secret again with a new key, and then
it locks. If Keylo locks some other way first (your screen locks, the session runs out, or you quit
Keylo), it asks for the new passphrase right after you unlock. Windows Hello or Touch ID unlock is
turned off, because it unlocked the old key, and your
[emergency code](/docs/reference/configuration/#emergency-code) stops working. Set them up again in
**Settings → Passphrase & unlock**, and shred the old code.

## 2. Remove your other devices

If you [sync](/docs/sync/), the panic button lists your other devices, all checked. Choose
**Remove from sync**. The devices you keep get a new sync key, so a lost or stolen device can't read
anything saved after. The password for copies of deleted secrets changes too, and the copies on your
devices move to the new one. You can add a device back later with a join code.

To help you decide, each device shows how many secrets it read in the last 30 days, and when it last
read one. If you said one password was exposed, it shows how often each device read that secret.
This comes from the activity each device [shared](/docs/sync/#shared-activity), so a device that
keeps its activity to itself, or that someone took over, can leave reads out.

## 3. Change these passwords

Keylo lists the passwords to change, most important first. What comes first depends on what was
exposed:

- **An email account:** the email account itself, then accounts that sign in with that address.
  Whoever has your email can reset their passwords. Banks, credit cards and investing come before
  shopping and social sites. Accounts that don't show an email address, but are the kind that could
  be reset through one, come after those.
- **One password:** that account, then every other secret that uses the same password.
- **A device or your whole vault:** everything, ranked by what kind of account it is.

Within that order, an account moves up when it has no one-time code (a password alone gets in), when
its password is over a year old, or when other secrets share its password.

Each row says why it's there and has a **Change password** button. It opens the site's
change-password page, using the address sites publish for this (`/.well-known/change-password`) or
a known page for big sites. Change the password on the site, save the new one in Keylo, and check the
row off. Keylo remembers your progress.

API keys, SSH keys and similar are listed under **Replace these keys too**. Make a new one where it
was issued, save it in Keylo, then delete the old one there.

### Account kinds

Keylo sorts accounts into a fixed set of kinds: email, password manager, banking, credit card,
investing, phone carrier, government and ID, health, work, shopping, social, developer and other.
Card and bank account secrets get their kind from their type. Logins get it from their website, using
a built-in list of well-known sites, or from words in their name or folder. Each login's **Details** tab shows its kind
under **Account**, and where Keylo got it. If Keylo gets one wrong, pick the right kind there
or from the menu on a plan row. **Let Keylo decide** goes back to Keylo's choice. You can't add your
own kinds: the ranking depends on knowing what each one is.

The same box shows the secret's change-password page. If Keylo doesn't know it, or knows the wrong
one, choose **Set your own** and enter the address (it must start with `https://`). **Use the usual
one** goes back to Keylo's. Kinds and pages sync to your other devices and go into backups.

## What it can't undo

Replacing keys stops access from now on. It can't take back what was already copied:

- A copy of your vault file still opens with your old passphrase, and shows what it held then.
- An old [backup](/docs/import-export-backup/#backups) still opens with its password.
- A password someone already read is theirs.

That's why step 3 matters most. When you're done, make a new backup and choose **I'm done**.

## On a phone or tablet

Keylo on your phone has the panic button too, under **Settings → Panic button**. On an iPad or Android
tablet, it's under **Security → Panic button**. Pick
what was exposed, then **Preview the plan** or **Start the plan**. You get the same ranked list of
passwords to change, with the same account kinds and **Change password** links, and **Lock now**. Check
each one off as you go, and choose **I'm done** at the end.

A phone or tablet doesn't do steps 1 and 2: cutting off agents and replacing the vault key happen on
your computer. If your computer may be affected, press the panic button there too.
