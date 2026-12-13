# Agent access: keys, scopes, and approvals

Keylo lets tools and AI agents (Claude Code via the MCP server, or `keylo run` in a script) use secrets without a {{verifier}} prompt — but on a tight leash.

## Access keys are use‑only

An **access key** (presented in the `KEYLO_ACCESS_KEY` environment variable) lets a tool *use* secrets in an action Keylo performs for it: run a command with the value injected as an environment variable or file (`run_with_secrets`), or send an HTTP request with the value injected into a header or parameter (`call_with_secrets`). It can **never read a value back** — printing, copying, or exporting always needs you in person. Keylo stores only the key's SHA‑256 hash; the token itself is shown once and never saved.

So even a fully compromised agent with a broad key can run commands or make requests that *use* a secret, but can't exfiltrate the raw value through Keylo. The command's output and the request's response are both passed through a redactor that replaces any secret value with `[keylo:name]`, as it is or in a common encoding (base64, hex, percent-encoded, JSON-escaped). A value transformed some other way (reversed, hashed, compressed, split up) gets past it.

One limit worth stating: an action the key covers (or that you approve) receives the real value, so a command or API call aimed at an attacker's destination would carry it. Scope, approvals, and the audit log — not redaction — are what bound that. Keylo adds two optional **destination gates** on top, each enforced **before the value is read**:

- **API egress allowlist** (`keylo set|edit NAME --allow api.github.com`): `call_with_secrets` will only send that secret to a listed destination (host, optional path, optional methods) and denies any other, so a value smuggled into a request to another host never leaves. A `{{placeholder}}` left in the URL host can't match a rule, so that fails closed too.
- **Command allowlist** (`keylo set|edit NAME --allow-command aws`): the run path — `run_with_secrets`, and `keylo run` when an access key authorizes it — will only hand that secret to a listed program, and only as a single invocation — no pipe, `;`, `&&`, redirect or `$(…)` that could divert the value — so `aws s3 ls; curl evil` is rejected rather than allowed on its first word. See the **command-isolation** topic.

Both gates are **opt‑in and per‑secret**, and both can also be set as a **folder floor** that every secret inside inherits (`keylo folder allow PATH …` / `keylo folder allow-command PATH …`, or the folder's Access control in the app): a secret can add to the floor but can't escape it.

## Scope is the main dial

- **Scope: selected** — the key covers only the categories and individual secrets you listed. Least privilege.
- **Scope: all** — the key covers every secret. Convenient, but a leaked or misused key can run *anything*. The score flags an all‑scope key as a tradeoff worth revisiting.

Create a scoped, expiring key:

```
keylo keys create <name> --category <c>... --expires-days 30
```

**Expiry** bounds the damage window if a key leaks or a tool is retired. A key with no expiry lingers forever; the score notes this.

## Approvals and the production guard

When a tool asks for a secret its key doesn't cover, Keylo can prompt you for a one‑off approval (gated by {{verifier}}). "Always allow" adds that secret to the key's scope.

For per‑environment links (dev/uat/**prod**), an environment marked **always‑ask** forces a prompt on every use **regardless of what a key covers** — so a broad key still can't release production secrets unattended. The score flags a production‑named environment that isn't set to always‑ask:

```
keylo provider env <provider> set prod <profile> <region> --ask
```

## Changes: allow, ask or block

A key also sets what happens when an agent calls an API to **change** something (any method but GET or HEAD). **Ask each time** shows you the whole request and allows that one request; **block** makes the key read-only. Use it for agents that read web pages, issues or email: text they read can try to steer them, and Keylo can't tell a request the agent meant from one it was tricked into.

```
keylo keys changes <name> ask
```

## Apps Keylo starts

An app that signs in with your credentials (a trading tool, say) can be started by Keylo instead of keeping a password in its settings: `keylo launch <name>`, or its shortcuts once Keylo has changed them. Each start asks you with {{verifier}}, checks the program is the same file you approved, and gives the app a key for that run only. That key is the one kind that can read values (`keylo get`, `keylo otp`), for what it covers, and only where the secret's command allowlist also lists the app's program. It is revoked when the app closes. Add one in **Apps → Add an app**, or `keylo apps add`.
