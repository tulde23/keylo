# Agent access: keys, scopes, and approvals

Keylo lets tools and AI agents (Claude Code via the MCP server, or `keylo run` in a script) use secrets without a {{verifier}} prompt — but on a tight leash.

## Access keys are run‑only

An **access key** (presented in the `KEYLO_ACCESS_KEY` environment variable) lets a tool *run a command with* secrets injected as environment variables. It can **never read a value back** — printing, copying, or exporting always needs you in person. Keylo stores only the key's SHA‑256 hash; the token itself is shown once and never saved.

So even a fully compromised agent with a broad key can run commands that *use* a secret, but can't exfiltrate the raw value through Keylo. Output is also passed through a redactor that replaces any secret value with `[keylo:name]`.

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
