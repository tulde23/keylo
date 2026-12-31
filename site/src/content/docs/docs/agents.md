---
title: How agents use secrets
description: AI agents use your secrets through Keylo, without Keylo handing them the values.
---

AI coding agents, such as Claude Code, Cursor or Copilot, run commands and call APIs for you. Those
need credentials, and the usual ways of giving them leak:

- **`.env` files** sit in plain text next to your code. Agents read them, repeat them and sometimes
  commit them.
- **Pasting a key into the chat** puts it in the conversation, its logs, and the AI provider's servers.
- **Environment variables** reach every program you start, and an agent that runs `env` prints them
  all. They're also the first thing a malicious package collects when it runs its install script.
- **Command output** often repeats tokens back (`curl -v`, debug logs, error messages), straight into
  the agent's context.

Keylo gives the secret to the **command**, never to the **agent**.

![An agent using Keylo's MCP server: it finds the orders-db secret by name, runs the migrations with the connection string in DATABASE_URL, and when it prints the variable the output shows [keylo:orders-db:connection_string] instead of the value](/images/keylo-mcp-demo.gif)

## An example

You've saved your database login in Keylo as `prod-db`. You ask Claude Code to run your migrations,
`npm run migrate`, which reads the `DATABASE_URL` environment variable.

1. **The agent finds the secret by name.** Keylo's `search_secrets` tool returns `prod-db`, its type
   and field names, and whether the agent's key lets it use it. Never the value.
2. **The agent asks Keylo to run the command**, and says which variable gets which secret:
   `{"DATABASE_URL": "prod-db:connection_string"}`.
3. **Keylo checks the agent's access key.** If `prod-db` isn't covered, Keylo asks you first.
4. **Keylo runs the command** with the value in `DATABASE_URL`. If the value shows up in the output,
   Keylo replaces it with `[keylo:prod-db]` before the agent sees it.
5. **Keylo records the use** in the activity log, with the agent's name and the programs that
   asked (for example `node` running Claude Code, started from your terminal). A request Keylo
   refuses (you said no, or a rule doesn't allow it) is recorded too.

<figure class="diagram" data-diagram="agents-flow">
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 820 384" role="img" aria-label="The agent finds prod-db by name, asks Keylo to run npm run migrate with DATABASE_URL set from it; Keylo checks the key, starts the command with the value, and returns the output with the value replaced by [keylo:prod-db]. The use is logged.">
<defs><marker id="agents-flow-a" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#C4B5FD"/></marker><marker id="agents-flow-r" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#F87171"/></marker><marker id="agents-flow-m" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#8C869B"/></marker></defs>
<rect x="20" y="10" width="180" height="40" rx="10" fill="#1D1A27" stroke="#3A3548" stroke-width="1"/>
<text x="110" y="35" font-size="13.5" fill="#F4F2FA" text-anchor="middle" font-weight="600">Agent</text>
<rect x="320" y="10" width="180" height="40" rx="10" fill="#241B3A" stroke="#6D28D9" stroke-width="1.5"/>
<text x="410" y="35" font-size="13.5" fill="#F4F2FA" text-anchor="middle" font-weight="600">Keylo</text>
<rect x="620" y="10" width="180" height="40" rx="10" fill="#1D1A27" stroke="#3A3548" stroke-width="1"/>
<text x="710" y="35" font-size="13.5" fill="#F4F2FA" text-anchor="middle" font-weight="600">npm run migrate</text>
<line x1="110" y1="52" x2="110" y2="378" stroke="#2E2A3B" stroke-width="1.5" stroke-dasharray="4 4"/>
<line x1="410" y1="52" x2="410" y2="378" stroke="#2E2A3B" stroke-width="1.5" stroke-dasharray="4 4"/>
<line x1="710" y1="52" x2="710" y2="378" stroke="#2E2A3B" stroke-width="1.5" stroke-dasharray="4 4"/>
<path d="M112,84 L406,84" fill="none" stroke="#C4B5FD" stroke-width="1.6" marker-end="url(#agents-flow-a)"/>
<text x="260" y="76" font-size="12" fill="#D0CBDD" text-anchor="middle" stroke="#17151F" stroke-width="4" paint-order="stroke">1  search_secrets(&quot;database&quot;)</text>
<path d="M408,110 L114,110" fill="none" stroke="#C4B5FD" stroke-width="1.6" marker-end="url(#agents-flow-a)"/>
<text x="260" y="128" font-size="12" fill="#D0CBDD" text-anchor="middle" stroke="#17151F" stroke-width="4" paint-order="stroke">prod-db, its fields; never a value</text>
<path d="M112,176 L406,176" fill="none" stroke="#C4B5FD" stroke-width="1.6" marker-end="url(#agents-flow-a)"/>
<text x="260" y="166" font-size="12" fill="#D0CBDD" text-anchor="middle" stroke="#17151F" stroke-width="4" paint-order="stroke">2  run npm run migrate with</text>
<text x="260" y="196" font-size="11.5" fill="#B8B2C8" text-anchor="middle" font-family="JetBrains Mono, monospace" stroke="#17151F" stroke-width="4" paint-order="stroke">DATABASE_URL = prod-db:connection_string</text>
<rect x="420" y="210" width="200" height="48" rx="10" fill="#1A1527" stroke="#3B2A63" stroke-width="1"/>
<text x="520" y="230" font-size="12.5" fill="#F4F2FA" text-anchor="middle" font-weight="600">3  Key covers prod-db?</text>
<text x="520" y="247" font-size="11.5" fill="#B8B2C8" text-anchor="middle">if not, Keylo asks you</text>
<path d="M412,288 L706,288" fill="none" stroke="#C4B5FD" stroke-width="1.6" marker-end="url(#agents-flow-a)"/>
<text x="560" y="280" font-size="12" fill="#D0CBDD" text-anchor="middle" stroke="#17151F" stroke-width="4" paint-order="stroke">4  starts it, value in DATABASE_URL</text>
<path d="M708,314 L414,314" fill="none" stroke="#C4B5FD" stroke-width="1.6" marker-end="url(#agents-flow-a)"/>
<text x="560" y="332" font-size="12" fill="#D0CBDD" text-anchor="middle" stroke="#17151F" stroke-width="4" paint-order="stroke">output</text>
<path d="M408,344 L114,344" fill="none" stroke="#C4B5FD" stroke-width="1.6" marker-end="url(#agents-flow-a)"/>
<text x="260" y="336" font-size="12" fill="#D0CBDD" text-anchor="middle" stroke="#17151F" stroke-width="4" paint-order="stroke">output, value shown as [keylo:prod-db]</text>
<text x="420" y="372" font-size="11.5" fill="#B8B2C8" text-anchor="start">5  the use is written to the activity log</text>
</svg>
<figcaption>The value travels from Keylo to the command. The agent only ever gets names, fields and output.</figcaption>
</figure>

There's no tool that returns a value. An agent can use a secret, but Keylo never hands it the value.
The command it runs does get the value, so put [command rules](/docs/egress-and-command-rules/) on
secrets an agent can use. Redaction hides exact values in output, not a value a program changes or
writes to a file; see the [known limits](/docs/security/attack-vectors/#known-limits).

## Calling an API

When the agent needs a web API rather than a command, it uses `call_with_secrets`. It gives Keylo the
request and names the secret to add, for example as a bearer token. Keylo makes the request, returns
the response with the secret removed, and logs it.

## Files

Some programs read a credential from a file: a Google service-account JSON, a kubeconfig, a PEM key,
a `.p12` certificate. For these, Keylo writes the value to a temporary file only you can read, sets
the variable to its path, and deletes the file when the command ends.

```bash
keylo run --file GOOGLE_APPLICATION_CREDENTIALS=google-sa -- gcloud auth activate-service-account
```

Agents use the `files` option of `run_with_secrets` the same way.

Prefer a file for anything shaped like one, even when a program could also take it as a variable.
Every process a command starts inherits its environment variables, including a dependency's install
script, and worms that spread through package registries harvest exactly those. A file's path is
less useful to them, and the file is gone when the command ends. If you pass a PEM key, a
service-account JSON or a kubeconfig as a variable, Keylo still runs the command and adds a note
suggesting `--file` (or `files`).

To keep exposure small:

- Give a command only the secrets it needs, and only for that command (`keylo run`, not a shell you
  export variables into).
- Use [command rules](/docs/egress-and-command-rules/) so a secret goes only to the program meant
  for it, and [site rules](/docs/egress-and-command-rules/) so it can only be sent where it belongs.
- Install dependencies without secrets in the environment, and run untrusted code in
  [`keylo shell`](/docs/keylo-shell/).

## Approvals

When an agent wants a secret its key doesn't cover, Keylo opens an approval window that shows the
agent's key, the secrets, the exact command and the reason the agent gave. You choose:

- **Deny**: the agent is told no, and asked not to retry.
- **Allow once**: allows this exact command (for an API call, this method and address) until your
  Keylo session ends (15 minutes by default). A different command or address asks again.
- **Always allow**: the secrets are added to the agent's key.

Keylo also asks, even within the key, after an agent's session has read something it can't vouch
for (an API response, a download, or content the agent reports) and then tries a change, a new
site or command, or a new secret. The window says why, and offers **Allow and trust again**. See
[After untrusted input](/docs/security/agent-access/#after-untrusted-input-keylo-asks).

Allowing needs your identity check. The buttons wait a moment before they respond, so a stray click
can't answer, and a request nobody answers is denied. When the agent gave no reason, the window says
so.

### When an agent uses the `keylo` command

Some agents skip MCP and run `keylo run`, `keylo get` or `keylo set` in their shell. Keylo notices
(see [Commands an agent starts](/docs/security/unlocking/#commands-an-agent-starts)) and opens the
same approval window, with the command and the agent's reason:

```bash
keylo run --env API_KEY=my-app/api-key --reason "start the dev server" -- npm run dev
```

- An agent has to give `--reason`. Without one, Keylo refuses before it asks you, and tells the
  agent to add one. Commands you type in your own terminal don't need it.
- For `keylo set`, the window says whether the agent **adds** a secret or **overwrites** one you
  already have. The value never appears in the window.
- For `keylo get`, the window warns that the agent will see the value.
- Allowing covers that one command. The next one asks again, and there's no **Always allow**: for an
  agent you trust with a secret every time, give it an [access key](/docs/access-keys/).

## What agents can't do

- Read a value. No tool returns one.
- Use a secret outside their key without your approval.
- Use a secret from an "always ask" environment (such as prod) without your approval, every time.
- Use a login's [one-time code](/docs/one-time-codes/#agents-and-codes) unless you allowed that code
  by name, and then only with your approval each time. They never get its setup key.
- Make a change, reach a new site or command, or use a new secret after reading untrusted input,
  without your approval.
- See their own access key from inside a command.
- Change anything in Keylo: secrets, folders, rules, keys or settings.

## What Keylo can't stop

Hiding values in output catches **accidents**, not a program that's trying to leak. A command that
receives a secret has the real value, and could send it somewhere or scramble it so Keylo doesn't
recognize it. That's why Keylo also limits **where** a secret can go:

- [Site and command rules](/docs/egress-and-command-rules/) say which sites and programs a secret
  may be given to. Anything else is refused before the value is read.
- [Keylo shell](/docs/keylo-shell/) runs an agent in a sandbox with only the secrets it needs.

Don't approve a command you don't understand. The technical details are in
[Agent access](/docs/security/agent-access/).
