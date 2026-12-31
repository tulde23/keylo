# At‑rest protection: {{store}}

"At rest" means: your machine is off or your disk is in someone else's hands. What stops them reading your secrets?

Keylo has two sealing models. Which one you have depends on your platform and how the store was set up.

## OS‑key sealed vault (the desktop default)

On {{os}}, **{{store}}** (`keylo.db`) is sealed with a key held by the operating system and released only to your logged‑in account:

- **Windows** — DPAPI, tied to your Windows login.
- **macOS** — a random key in your login Keychain.
- **Linux (desktop)** — a key in the desktop keyring (Secret Service).

The sealing key never leaves the OS keystore, so a copied disk alone is useless without your account. The weakness: anything already running **as you**, on your unlocked machine, can ask the OS to unseal it. That's what the presence gate and short sessions defend against — see *The presence gate*.

### The master passphrase (second factor)

On Windows and macOS you can add a **master passphrase** on top of the OS key (`keylo passphrase set`). Keylo derives a key from it with **Argon2id** (OWASP baseline parameters) and wraps the vault key with both. Then opening the vault needs *your OS login* **and** *the passphrase* — so a stolen, still‑logged‑in laptop, or a cloned disk, can't be opened by the OS key alone.

This is the "master password vs. just the OS login" tradeoff the score flags:

| | OS‑key only | + master passphrase |
|---|---|---|
| Cold stolen disk | safe (needs your account) | safe |
| Stolen, logged‑in machine | vault can be unsealed | still needs the passphrase |
| Forgot the secret | nothing to forget | lose the passphrase → lose the vault (keep a backup) |
| Friction | silent unlock | prompt to unlock a new session |

It's optional and a real tradeoff — more safety, more friction, and a passphrase you must not lose. The score treats "no master passphrase" as a reasonable default, not a failure.

With a passphrase, you can also make an **emergency code** in Settings → Passphrase & unlock: a printed code that opens the vault once if you forget the passphrase and {{verifier}} unlock stops working too. It wraps the vault key a third way (150 random bits, HKDF and AES‑256‑GCM, under the OS key too), works only on this computer, and is cancelled when it's used, replaced, or when the passphrase changes. Making one is optional; the score only notes when there's none.

## Passphrase vault (`vault.json`, headless/Linux)

On a headless Linux box, or over SSH on macOS, there's no desktop keystore to hold a key, so Keylo uses a **passphrase‑wrapped file vault**: AES‑256‑GCM with the vault key derived by **PBKDF2‑HMAC‑SHA256 (600,000 iterations)**. Here the passphrase *is* the seal — there's no OS key underneath. At‑rest safety rests entirely on the passphrase's strength, so choose a strong one. The score notes when a vault's iteration count is below the current baseline (re‑saving or changing the passphrase re‑wraps it at full strength).
