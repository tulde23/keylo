---
title: Doctor
description: Find secrets saved more than once, out-of-date copies and look-alikes, and tidy them up without losing anything.
---

Doctor finds secrets that are really the same thing, so you can keep one. It also finds look-alikes
that are different accounts, so you can tell them apart, and logins that autofill can't offer
because they have no website. Open it from **Security → Doctor**, then
choose **Check for duplicates**.

## How Doctor matches

Doctor never goes by name alone:

- **Logins** match when they're for the same site and the same username. `www.github.com` and
  `github.com/login` count as the same site. Case and spaces in the username don't matter. A login
  saved with no username matches the site's account when there's only one, since it's most likely
  that account.
- **Other secrets**, like API keys and tokens, match when their values are the same.
- **A saved copy of a link** is a secret saved in Keylo with the same name as a
  [linked secret](/docs/linked-vaults/). Keylo doesn't open the other vault to compare them, so it
  only suggests these.

Values stay hidden. Keylo compares them on this device without showing them, and only tells you
"Same", "Different" or when each one last changed. The check asks for your identity check first,
because it reads every value.

<figure class="diagram" data-diagram="doctor-flow">
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 820 318" role="img" aria-label="Doctor checks each secret. Logins with the same site and username: the same password is safe to combine, a different one is worth a look. Other secrets with the same value are safe to combine. The same name but a different account is kept apart, with clearer names. Combining keeps one: fields only the others have are copied, their passwords go to its earlier passwords, rules move to it, and the others are deleted.">
<defs><marker id="doctor-flow-a" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#C4B5FD"/></marker><marker id="doctor-flow-r" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#F87171"/></marker><marker id="doctor-flow-m" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#8C869B"/></marker></defs>
<rect x="20" y="20" width="200" height="52" rx="10" fill="#1D1A27" stroke="#3A3548" stroke-width="1"/>
<text x="120" y="42" font-size="13" fill="#F4F2FA" text-anchor="middle" font-weight="600">Login</text>
<text x="120" y="59" font-size="11.5" fill="#B8B2C8" text-anchor="middle">same site + username</text>
<rect x="20" y="128" width="200" height="52" rx="10" fill="#1D1A27" stroke="#3A3548" stroke-width="1"/>
<text x="120" y="150" font-size="13" fill="#F4F2FA" text-anchor="middle" font-weight="600">Other secret</text>
<text x="120" y="167" font-size="11.5" fill="#B8B2C8" text-anchor="middle">same value</text>
<rect x="20" y="236" width="200" height="52" rx="10" fill="#1D1A27" stroke="#3A3548" stroke-width="1"/>
<text x="120" y="258" font-size="13" fill="#F4F2FA" text-anchor="middle" font-weight="600">Same name</text>
<text x="120" y="275" font-size="11.5" fill="#B8B2C8" text-anchor="middle">different account</text>
<rect x="270" y="8" width="180" height="36" rx="10" fill="#14121B" stroke="#2F5E43" stroke-width="1"/>
<text x="360" y="30" font-size="12" fill="#86EFAC" text-anchor="middle">same password</text>
<rect x="270" y="52" width="180" height="36" rx="10" fill="#14121B" stroke="#6B5A22" stroke-width="1"/>
<text x="360" y="74" font-size="12" fill="#FCD34D" text-anchor="middle">different password</text>
<rect x="500" y="8" width="150" height="36" rx="10" fill="#14121B" stroke="#2F5E43" stroke-width="1"/>
<text x="575" y="30" font-size="12" fill="#86EFAC" text-anchor="middle">Safe to combine</text>
<rect x="500" y="52" width="150" height="36" rx="10" fill="#14121B" stroke="#6B5A22" stroke-width="1"/>
<text x="575" y="74" font-size="12" fill="#FCD34D" text-anchor="middle">Worth a look</text>
<rect x="500" y="136" width="150" height="36" rx="10" fill="#14121B" stroke="#2F5E43" stroke-width="1"/>
<text x="575" y="158" font-size="12" fill="#86EFAC" text-anchor="middle">Safe to combine</text>
<rect x="500" y="244" width="150" height="36" rx="10" fill="#14121B" stroke="#2A2635" stroke-width="1"/>
<text x="575" y="266" font-size="12" fill="#D0CBDD" text-anchor="middle">Keep apart</text>
<path d="M222,40 L266,27" fill="none" stroke="#C4B5FD" stroke-width="1.6" marker-end="url(#doctor-flow-a)"/>
<path d="M222,52 L266,70" fill="none" stroke="#C4B5FD" stroke-width="1.6" marker-end="url(#doctor-flow-a)"/>
<path d="M452,26 L496,26" fill="none" stroke="#C4B5FD" stroke-width="1.6" marker-end="url(#doctor-flow-a)"/>
<path d="M452,70 L496,70" fill="none" stroke="#C4B5FD" stroke-width="1.6" marker-end="url(#doctor-flow-a)"/>
<path d="M222,154 L496,154" fill="none" stroke="#C4B5FD" stroke-width="1.6" marker-end="url(#doctor-flow-a)"/>
<path d="M222,262 L496,262" fill="none" stroke="#C4B5FD" stroke-width="1.6" marker-end="url(#doctor-flow-a)"/>
<text x="360" y="254" font-size="12" fill="#D0CBDD" text-anchor="middle" stroke="#17151F" stroke-width="4" paint-order="stroke">clearer names</text>
<rect x="676" y="20" width="130" height="268" rx="10" fill="#241B3A" stroke="#6D28D9" stroke-width="1.5"/>
<text x="741" y="108" font-size="13" fill="#F4F2FA" text-anchor="middle" font-weight="600">Combine</text>
<text x="741" y="126" font-size="11.5" fill="#B8B2C8" text-anchor="middle">keeps one</text>
<text x="741" y="142" font-size="11.5" fill="#B8B2C8" text-anchor="middle">copies fields</text>
<text x="741" y="159" font-size="11.5" fill="#B8B2C8" text-anchor="middle">old passwords</text>
<text x="741" y="176" font-size="11.5" fill="#B8B2C8" text-anchor="middle">to history</text>
<text x="741" y="192" font-size="11.5" fill="#B8B2C8" text-anchor="middle">rules move</text>
<text x="741" y="209" font-size="11.5" fill="#B8B2C8" text-anchor="middle">others deleted</text>
<path d="M652,26 L672,40" fill="none" stroke="#8C869B" stroke-width="1.6" marker-end="url(#doctor-flow-m)"/>
<path d="M652,70 L672,80" fill="none" stroke="#8C869B" stroke-width="1.6" marker-end="url(#doctor-flow-m)"/>
<path d="M652,154 L672,154" fill="none" stroke="#8C869B" stroke-width="1.6" marker-end="url(#doctor-flow-m)"/>
</svg>
<figcaption>Doctor matches on what a secret is, never its name alone. Values are compared without being shown.</figcaption>
</figure>

## What it finds

| Group | What it means |
|---|---|
| Safe to combine | Same login with the same password, or the same value. Combining keeps the value and deletes the extra names. |
| Worth a look | Same login, but the passwords differ, so one may be out of date. Or a saved copy of a link. |
| Keep apart | They look alike, but they're different accounts, like two Slack logins for different workspaces. |

The **Doctor** badge on the left shows how many groups are waiting.

Each row shows the secrets in a group as separate tags, with the folder dimmed and the secret's own
name in bold, and how many secrets the group holds. The mark between the names says how they relate:
**=** for the same value, **≈** for a copy or an older version, and **≠** for different accounts.

## Combine, rename or leave them

Click a group to open it in a wide dialog, so several secrets fit side by side.

On your phone or tablet, open Doctor from **Security → Doctor** on a tablet or **Settings →
Doctor** on a phone, then tap a group or **Compare**. A tablet shows the same table as your
computer. A phone shows what they share once, then a card for each secret with only what differs.
Everything below works the same way there; tap where it says click.

You'll see why Keylo matched them, the secrets side by side
(differences are highlighted), and what uses each one: agents, apps, the headless vault and
sandboxes. Pick the one to keep, then:

- **Combine** keeps the one you picked and deletes the others.
- Where they differ, like the username or the password, click **Use this** under the one whose
  value you want. The one you keep gets it, and a password it replaces goes to its earlier
  passwords.
- To rename one of them, click the pencil next to its name, type the new name and press Enter.
  Its rules follow the new name.
- For look-alikes Keylo thinks are different accounts, **They're one account: combine** lets you
  combine them anyway.
- **Preview** shows what the one you keep will look like afterwards, before anything changes: its
  username, every website, notes, rules, and which earlier passwords it keeps. What changes is
  highlighted. Passwords and codes stay hidden.
- **Not duplicates** tells Doctor to stop suggesting that group.
- For look-alikes, **Rename both** gives them clearer names, like "Slack (acme)" and "Slack
  (friends)". Their rules follow the new names. **Leave as is** stops Doctor suggesting them.

### Combine the safe ones together

**Review the safe ones** lists every safe group before anything changes, with the name each one
keeps and the names it deletes. Untick any group to leave it alone, then choose **Combine**. It works
the same on your computer, phone and tablet.

- Groups in one folder start ticked.
- Groups across different folders start unticked. The same value in two folders is often on purpose,
  such as one for each app. Tick them if you're sure.
- Each group keeps its suggested secret: not one named like a copy (`-copy`, `copy of`, `(2)`,
  `(conflict …)`), then the one most rules use, then the one used most, then the newest. To keep a
  different one, open that group from the list instead.

A script that asks for a deleted name stops finding it, so check the names first.

### Combine secrets you pick

Doctor only suggests secrets that look alike. If you know two secrets are one account, combine them
yourself: on the Secrets page, choose **Select**, pick them, then **More** → **Merge…**. On your phone
or tablet, tap **Select**, tick them, then **Merge**. They open side by side, as Doctor's groups do:
pick the one to keep, choose whose username or password wins, and check **Preview** first.

They can be different types. Then only fields both types have are copied, and the others' main value
goes into the kept one's earlier passwords.

### What combining does

When you combine:

- Fields only the others have, like one-time codes, notes or site rules, are copied to the one you
  keep.
- Websites add up. If they were saved on different pages of the same site, like
  `signin.aws.amazon.com` and `console.aws.amazon.com`, the one you keep lists them all, so autofill
  still offers it on each.
- Notes add up too. If both have notes, the others' notes are added below yours, marked with the
  name they came from.
- If their passwords differ, the others' passwords are kept in the survivor's **earlier passwords**.
  Open the secret's **History** tab and choose **Earlier passwords…** to see or copy them.
- Agent, app, headless and sandbox rules that named the others now point to the one you keep.
- If one of them was set to [Keylo app only](/docs/app-only/), the one you keep is too.
- The combine is one entry in **Security → Activity**.

There's no undo: the others are deleted. Their passwords live on in the survivor's earlier
passwords. A [backup](/docs/import-export-backup/#backups) made before you start is the way back.

## Logins with no website

Autofill on your phone and in your browser offers a login only on its website. A login saved without
one is never offered, and you can only find it by name. Doctor lists these under **Logins with no
website** each time it checks.

Keylo suggests a website from each login's name or folder, using the sites it knows: "Chase" or
"Chase checking" becomes `chase.com`, "E-Trade" becomes `etrade.com`, and "Bofa" becomes
`bankofamerica.com`. Logins with a suggestion are ticked for you.

- Change any website that's wrong, or type one where there's no suggestion.
- Untick the ones to leave alone.
- Click **Add websites** to add them all at once. Each login keeps its password, folder and rules;
  only the website changes.

On your phone, **Settings → Passwords** lists them too. See
[the mobile app](/docs/mobile-app/#check-your-passwords).

## 2FA codes next to passwords

When [Keep 2FA codes separate](/docs/one-time-codes/#keep-2fa-codes-separate) is on, Doctor lists
important logins that keep their one-time code in the same login as the password: email,
money, password managers, cloud admin consoles, domains and DNS, code hosting, and cloud storage. If
someone gets into Keylo, they have both. A login with a passkey for its site isn't listed, and neither
is one you marked **Not important**.

For each one you can:

- **Use a passkey**: add one on the site and save it in Keylo. It replaces the password and the code.
- **Remove the code from Keylo**: after you set the account up in an authenticator app. Keylo asks you
  to confirm that the other app shows working codes first, because once the code is gone, Keylo can't
  make it.
- **Not important**: Keylo stops listing it.
- Or leave it. It's your choice.

See [Where to keep 2FA codes](/docs/one-time-codes/#where-to-keep-2fa-codes).

## Imports use the same matching

When you import from another password manager, Keylo checks each row the same way before anything
is written. A login you already have is skipped, even under another name. A different account is
added under a clearer name, never over yours. See
[the import review](/docs/import-export-backup/#the-review).
