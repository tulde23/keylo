---
title: Access keys
description: Give each agent its own key, scoped to the secrets it needs.
---

An **access key** identifies an agent or script (it starts with `kyl_`) and sets which secrets it may
use **without asking you**.

- **Selected folders and secrets:** everything in the folders you choose, including subfolders and
  secrets added later, plus any secrets you pick one by one. With nothing chosen, every use asks.
- **Every secret:** including ones added later. Convenient, but a leaked key can use anything.

Keys are **use-only**. They let an agent run a command or call an API with a secret. They never let
it read, copy or export a value, even with `keylo get`.

<figure class="diagram" data-diagram="key-scope">
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 820 330" role="img" aria-label="An access key for Claude Code covers the dev folder, including secrets added later, plus stripe/test-key. Other secrets ask you first; a prod environment marked always ask asks every time.">
<defs><marker id="key-scope-a" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#C4B5FD"/></marker><marker id="key-scope-r" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#F87171"/></marker><marker id="key-scope-m" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#8C869B"/></marker></defs>
<rect x="560" y="20" width="240" height="120" rx="10" fill="#241B3A" stroke="#6D28D9" stroke-width="1.5"/>
<text x="680" y="59" font-size="13.5" fill="#F4F2FA" text-anchor="middle" font-weight="600">Claude Code</text>
<text x="680" y="77" font-size="12" fill="#B8B2C8" text-anchor="middle">key kyl_… (shown once)</text>
<text x="680" y="94" font-size="12" fill="#B8B2C8" text-anchor="middle">covers: dev/ and stripe/test-key</text>
<text x="680" y="111" font-size="12" fill="#B8B2C8" text-anchor="middle">expires in 30 days</text>
<text x="20" y="30" font-size="13" fill="#F4F2FA" text-anchor="start" font-weight="600">Your vault</text>
<rect x="20" y="44" width="260" height="30" rx="10" fill="#14121B" stroke="#2A2635" stroke-width="1"/>
<text x="34" y="63" font-size="12" fill="#D0CBDD" text-anchor="start" font-family="JetBrains Mono, monospace">dev/github-token</text>
<rect x="296" y="44" width="200" height="30" rx="10" fill="#14121B" stroke="#2F5E43" stroke-width="1"/>
<text x="396" y="63" font-size="12" fill="#86EFAC" text-anchor="middle">uses it without asking</text>
<rect x="20" y="82" width="260" height="30" rx="10" fill="#14121B" stroke="#2A2635" stroke-width="1"/>
<text x="34" y="101" font-size="12" fill="#D0CBDD" text-anchor="start" font-family="JetBrains Mono, monospace">dev/npm-token</text>
<rect x="296" y="82" width="200" height="30" rx="10" fill="#14121B" stroke="#2F5E43" stroke-width="1"/>
<text x="396" y="101" font-size="12" fill="#86EFAC" text-anchor="middle">uses it without asking</text>
<rect x="20" y="120" width="260" height="30" rx="10" fill="#14121B" stroke="#2A2635" stroke-width="1"/>
<text x="34" y="139" font-size="12" fill="#D0CBDD" text-anchor="start" font-family="JetBrains Mono, monospace">dev/sentry-dsn  (added later)</text>
<rect x="296" y="120" width="200" height="30" rx="10" fill="#14121B" stroke="#2F5E43" stroke-width="1"/>
<text x="396" y="139" font-size="12" fill="#86EFAC" text-anchor="middle">uses it without asking</text>
<rect x="20" y="158" width="260" height="30" rx="10" fill="#14121B" stroke="#2A2635" stroke-width="1"/>
<text x="34" y="177" font-size="12" fill="#D0CBDD" text-anchor="start" font-family="JetBrains Mono, monospace">stripe/test-key</text>
<rect x="296" y="158" width="200" height="30" rx="10" fill="#14121B" stroke="#2F5E43" stroke-width="1"/>
<text x="396" y="177" font-size="12" fill="#86EFAC" text-anchor="middle">picked one by one</text>
<rect x="20" y="196" width="260" height="30" rx="10" fill="#14121B" stroke="#2A2635" stroke-width="1"/>
<text x="34" y="215" font-size="12" fill="#D0CBDD" text-anchor="start" font-family="JetBrains Mono, monospace">stripe/live-key</text>
<rect x="296" y="196" width="200" height="30" rx="10" fill="#14121B" stroke="#6B5A22" stroke-width="1"/>
<text x="396" y="215" font-size="12" fill="#FCD34D" text-anchor="middle">asks you first</text>
<rect x="20" y="234" width="260" height="30" rx="10" fill="#14121B" stroke="#2A2635" stroke-width="1"/>
<text x="34" y="253" font-size="12" fill="#D0CBDD" text-anchor="start" font-family="JetBrains Mono, monospace">bank/login</text>
<rect x="296" y="234" width="200" height="30" rx="10" fill="#14121B" stroke="#6B5A22" stroke-width="1"/>
<text x="396" y="253" font-size="12" fill="#FCD34D" text-anchor="middle">asks you first</text>
<rect x="20" y="272" width="260" height="30" rx="10" fill="#14121B" stroke="#2A2635" stroke-width="1"/>
<text x="34" y="291" font-size="12" fill="#D0CBDD" text-anchor="start" font-family="JetBrains Mono, monospace">orders-db@prod</text>
<rect x="296" y="272" width="200" height="30" rx="10" fill="#14121B" stroke="#5E2F2F" stroke-width="1"/>
<text x="396" y="291" font-size="12" fill="#FCA5A5" text-anchor="middle">asks you every time</text>
<path d="M506,48 L520,48 L520,186 L506,186" fill="none" stroke="#86EFAC" stroke-width="1.5"/>
<path d="M556,110 L524,117" fill="none" stroke="#8C869B" stroke-width="1.6" marker-end="url(#key-scope-m)"/>
<text x="560" y="176" font-size="12" fill="#B8B2C8" text-anchor="start">Even a covered secret can only be</text>
<text x="560" y="194" font-size="12" fill="#B8B2C8" text-anchor="start">used, never read: no tool returns</text>
<text x="560" y="212" font-size="12" fill="#B8B2C8" text-anchor="start">a value.</text>
<text x="560" y="252" font-size="12" fill="#B8B2C8" text-anchor="start">&quot;Always ask&quot; environments (usually</text>
<text x="560" y="270" font-size="12" fill="#B8B2C8" text-anchor="start">prod) ask every time, whatever</text>
<text x="560" y="288" font-size="12" fill="#B8B2C8" text-anchor="start">the key covers.</text>
</svg>
<figcaption>One key per agent. A folder in the key&#x27;s scope includes secrets you add to it later.</figcaption>
</figure>

A key also sets what happens when the agent calls an API to **change** something (any request but
`GET` or `HEAD`):

- **Allow:** changes work like reads. This is the default.
- **Ask me each time:** you see the whole request (the address and what it sends) and allow that one
  request. The next change asks again.
- **Block:** the key is read-only.

## Make a key

**App:** the **Agents** page, then **Add** (or **Settings → Access keys**).

**Terminal:**

```bash
keylo keys create "Claude Code" --category dev --secret stripe/test-key --expires-days 30
keylo keys create "CI" --all
keylo keys create "Research" --all --changes block   # read-only
keylo keys changes "Claude Code" ask                 # ask before each change
keylo keys                    # list keys: names, what they cover, changes, when they expire
keylo keys revoke "CI"
```

`--add-to-claude` also connects Keylo to Claude Code with the new key.

**Settings → Access keys** also lists temporary keys: one for each sandbox, and one for each run of an
[app Keylo starts](/docs/launch-apps/). Each is revoked when its sandbox or app ends.

## Good habits

- **One key per agent**, so the activity log shows which agent did what, and you can revoke one
  without the others.
- **Cover only what the agent needs.** Anything else asks you first.
- **Ask before changes** for an agent that reads web pages, issues or email. Text it reads can try to
  steer it. See [Agent access](/docs/security/agent-access/#what-the-broker-doesnt-stop-prompt-injection).
- **Let keys expire** (`--expires-days`). An expired key stops working.
- **Add rules** to the secrets an agent can reach, so they only go to the right sites and programs.
  See [Egress and command rules](/docs/egress-and-command-rules/).
- **Keep personal secrets app only.** No key reaches a secret set to
  [Keylo app only](/docs/app-only/), even one that covers every secret.

## How keys are stored

The key is shown once, when you make it. Keylo keeps only a SHA-256 hash of it, so its settings file
can't be used to recover the key. Access keys don't sync: a key works only on the computer where you
made it.

When Keylo connects an app for you, the app's settings get a reference to the key (`kylref_…`), not
the key itself. Keylo keeps the key sealed for your account and looks it up when the app starts
Keylo. A copied settings file is useless on another computer or after you revoke the key.

## One-time codes

A key that covers a login doesn't cover its one-time code. Under **2FA codes**, allow the logins whose
code the agent may ask for. Keylo still asks you each time it uses one, and the agent gets the current
code, never the setup key. See [Agents and codes](/docs/one-time-codes/#agents-and-codes).

## "Always ask" environments

A secret from an environment marked **always ask** (usually prod) asks you every time, whatever the
key covers. See [Linked vaults](/docs/linked-vaults/#environments-dev-uat-prod).
