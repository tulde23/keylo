# The presence gate: {{verifier}}

Before Keylo reveals, copies, or runs a secret, it asks **{{verifier}}**. This is a *presence check* — proof that a person is at the keyboard right now — and it's the layer you meet most often.

**Important:** a presence check is **not** encryption. Once the vault is open, the values are readable by the OS key or your session; {{verifier}} just gates the moment of use. Its job is to stop a passer‑by, or a background program, from quietly using secrets while you're logged in. For protection against a *stolen disk*, see *At‑rest protection* (the master passphrase).

## The three modes

- **Session** (default) — verify once, then Keylo trusts you for the session length (default 15 min). Balanced: one prompt covers a burst of work, and the window closes on its own.
- **Always** — verify on *every* value access. Maximum friction, maximum assurance; good on a shared or high‑value machine.
- **Never** — no prompt; rely on the OS login alone. Convenient, but any process running as you can use any secret with no approval. The score flags this as a real tradeoff.

Change it with `keylo config hello session|always|never`.

## The session window

In Session mode, **session length** is how long one unlock lasts. Longer = fewer prompts, but a bigger window in which a walk‑up or an in‑session program can use secrets without re‑authenticating. On a shared machine, keep it short (`keylo config session-minutes 15`). Keylo also **re‑locks when your screen locks**, so walking away ends the session regardless of the timer.

Shortening the window takes effect immediately — a session already open longer than the new limit is rejected.
