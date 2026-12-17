---
title: Fewer prompts
description: Make Keylo ask less often, starting with the ways that cost you nothing, and what each looser setting opens you up to.
---

A prompt means something is about to use a secret. If you see so many that you approve them without
reading, they stop protecting you. So it's worth making Keylo ask less, in the right place.

## Why an app keeps asking

Keylo decides each time a `keylo` command runs. What it knows about who's asking sets how often you
see a prompt:

| Who's asking | What happens |
|---|---|
| You, in a terminal | One check covers `keylo run` in all your terminals for 15 minutes. `keylo get`, which shows a value, asks every time |
| An app you started from Keylo | Doesn't ask for the secrets you gave it while Keylo is unlocked |
| An app started any other way | Asks for every use, even while Keylo is unlocked |
| An AI agent with an access key | Doesn't ask for what its key covers. Anything else asks |

If an app you use every day keeps asking, it's almost always the third row.

## Start the app from Keylo

This is the best fix, and it gives nothing away. [Add the app](/docs/launch-apps/#add-an-app) on the
**Apps** page, pick the secrets it needs, and start it there. It gets its own key for that run, so
Keylo knows which app is asking.

Let Keylo change the app's shortcuts too, so your usual icon starts it the same way. When an app
updates, its installer often puts its own shortcuts back. Keylo notices and points them at itself
again. See [Shortcuts](/docs/launch-apps/#shortcuts).

## Looser settings, and what they open you up to

These are in **Settings → Security profile**, under Fine-tune. Keylo shows the same warnings there
before you save, and `keylo config` prints them.

| Setting | What you get | What it opens you up to |
|---|---|---|
| **Session length** over an hour | One check lasts longer | Someone at your computer, or a program running as you, has longer to use your secrets after one unlock |
| **Shortcuts start apps without asking** | No prompt when a shortcut starts an app | While Keylo is unlocked, any program running as you can start your apps. Each app still gets only its own secrets |
| **Remember an approval for a program** | Approve an app once, not for every use | For those minutes, another program running as you could pose as the approved app and use the same secrets |
| **Never** ask | No prompts at all | Any program running as you, AI agents included, can use or read your secrets. Only your computer sign-in protects them |

"A program running as you" means anything you run: an app you installed, a script, a browser add-on's
helper, or malware. These settings don't let anyone in from outside. They decide how much a bad
program could do once it's on your computer.

We don't recommend **Never**. The other three are reasonable on a computer only you use.

## Remember an approval for a program

Use this for an app you can't start from Keylo. It's off until you turn it on:

- **App:** **Settings → Security profile → Remember an approval for a program**.
- **Terminal:** `keylo config program-read-minutes 10` (0 to 15; 0 turns it off).

The prompt then names the program and the time. After you approve, that program can use the same
secrets again until the time is up.

<figure class="diagram" data-diagram="program-approval">
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 820 250" role="img" aria-label="You approve Fluxon using two secrets. For 10 minutes the same running Fluxon can use those two without asking. Another secret, another program, Fluxon restarted, or Keylo locked asks again.">
<defs><marker id="program-approval-a" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#C4B5FD"/></marker><marker id="program-approval-r" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#F87171"/></marker><marker id="program-approval-m" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#8C869B"/></marker></defs>
<rect x="20" y="84" width="200" height="66" rx="10" fill="#1D1A27" stroke="#3A3548" stroke-width="1"/>
<text x="120" y="113" font-size="13.5" fill="#F4F2FA" text-anchor="middle" font-weight="600">Fluxon asks for</text>
<text x="120" y="131" font-size="12" fill="#B8B2C8" text-anchor="middle">work/key and work/id</text>
<rect x="290" y="84" width="200" height="66" rx="10" fill="#241B3A" stroke="#6D28D9" stroke-width="1.5"/>
<text x="390" y="113" font-size="13.5" fill="#F4F2FA" text-anchor="middle" font-weight="600">You approve once</text>
<text x="390" y="131" font-size="12" fill="#B8B2C8" text-anchor="middle">remembered for 10 minutes</text>
<path d="M222,117 L286,117" fill="none" stroke="#C4B5FD" stroke-width="1.6" marker-end="url(#program-approval-a)"/>
<rect x="560" y="14" width="240" height="44" rx="10" fill="#14121B" stroke="#2F5E43" stroke-width="1"/>
<text x="680" y="32" font-size="12.5" fill="#86EFAC" text-anchor="middle" font-weight="600">Fluxon, same two secrets</text>
<text x="680" y="49" font-size="11.5" fill="#86EFAC" text-anchor="middle">goes through</text>
<rect x="560" y="74" width="240" height="34" rx="10" fill="#14121B" stroke="#6B5A22" stroke-width="1"/>
<text x="680" y="95" font-size="12" fill="#FCD34D" text-anchor="middle">another secret: asks</text>
<rect x="560" y="116" width="240" height="34" rx="10" fill="#14121B" stroke="#6B5A22" stroke-width="1"/>
<text x="680" y="137" font-size="12" fill="#FCD34D" text-anchor="middle">another program, or an agent: asks</text>
<rect x="560" y="158" width="240" height="34" rx="10" fill="#14121B" stroke="#6B5A22" stroke-width="1"/>
<text x="680" y="179" font-size="12" fill="#FCD34D" text-anchor="middle">Fluxon restarted or updated: asks</text>
<rect x="560" y="200" width="240" height="34" rx="10" fill="#14121B" stroke="#6B5A22" stroke-width="1"/>
<text x="680" y="221" font-size="12" fill="#FCD34D" text-anchor="middle">Keylo locked, or time is up: asks</text>
<path d="M492,100 L525,100 L525,36 L556,36" fill="none" stroke="#C4B5FD" stroke-width="1.6" marker-end="url(#program-approval-a)"/>
<path d="M492,117 L525,117 L525,91 L556,91" fill="none" stroke="#8C869B" stroke-width="1.6" marker-end="url(#program-approval-m)"/>
<path d="M492,117 L525,117 L525,133 L556,133" fill="none" stroke="#8C869B" stroke-width="1.6" marker-end="url(#program-approval-m)"/>
<path d="M492,117 L525,117 L525,175 L556,175" fill="none" stroke="#8C869B" stroke-width="1.6" marker-end="url(#program-approval-m)"/>
<path d="M492,117 L525,117 L525,217 L556,217" fill="none" stroke="#8C869B" stroke-width="1.6" marker-end="url(#program-approval-m)"/>
</svg>
<figcaption>One approval covers one running program and the secrets you approved, nothing else.</figcaption>
</figure>

It's kept narrow on purpose:

- **Only that running program.** Keylo checks its process, when it started, where it is and that its
  file hasn't changed. Closing the program ends the approval.
- **Only the secrets you approved.** Another secret asks.
- **Only while Keylo stays unlocked.** Locking Keylo ends it. So does your session running out.
- **Never for** programs Keylo recognizes as AI agents, shells such as PowerShell or Bash, 2FA codes,
  or environments marked **always ask**. It also does nothing when Keylo is set to ask every time.
- **Your command rules still apply.** A secret limited to certain programs isn't remembered for
  others.

Approving a program this way also starts your Keylo session, as any unlock does, if none was open.

### The weak spot

Keylo learns which program is asking from your operating system. A program running as you can
interfere with that: on Windows it can choose which program it seems to come from, and it may be able
to run code inside the approved one. A key from **Start the app from Keylo** doesn't have this
problem in the same way, because the app has to hold the key.

Every use is still in **Activity**, with the program that asked. Look there if something seems off.

## Put it back

Choose a level in **Settings → Security profile**. Every level turns off **Remember an approval for a
program**. **Relaxed** is the only one that lets shortcuts start apps without asking.
