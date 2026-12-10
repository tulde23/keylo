# Quantum readiness

A large enough quantum computer would break today's **public-key** cryptography (RSA, elliptic curves such as X25519, P-256 and Ed25519). It would not break **symmetric** cryptography with 256-bit keys: the best known attack only halves the effective strength, leaving about 128 bits, which is still out of reach.

The worry is "record now, decrypt later": someone copies your disk or records your network traffic today and keeps it until such a computer exists. So what matters is which of Keylo's protections rely on public-key steps.

## Quantum-resistant today

- **Vault encryption** — every value in {{store}} is sealed with AES-256-GCM under a random 256-bit key; sub-keys come from HKDF-SHA256. The master passphrase is stretched with Argon2id.
- **Backups** — Argon2id, then AES-256-GCM.
- **Sync** — per-device files are sealed with AES-256-GCM under a 256-bit vault key that you move between devices yourself (the join code). There is no public-key exchange to attack.
- **Keylo's own HTTPS** — update checks and downloads, and `call_with_secrets` requests, use TLS with the hybrid **X25519MLKEM768** key exchange (classical X25519 plus ML-KEM-768, the NIST post-quantum standard). Most large providers (Cloudflare, Google, AWS) support it; with a server that doesn't, the connection falls back to classical X25519, which is not quantum-resistant. Links to other vaults (1Password, AWS Secrets Manager and the rest) go through those vendors' own command-line tools and their TLS, not Keylo's.

## Not yet

- **{{verifier}} unlock.** The key that opens the vault with {{verifier}} comes from a classical public-key operation inside your device's security chip (an RSA signature with Windows Hello, a P-256 key agreement with Touch ID). A future quantum computer could reproduce it from public material, so a copy of your disk taken today, together with your {{os}} login (which also protects the vault key), could later be opened **without your master passphrase**. The passphrase itself isn't weakened, and the vault still needs your {{os}} login. If this is in your threat model, turn off **Unlock with {{verifier}}** in Settings and unlock with the passphrase; the score marks this as worth a look while it's on.
- **Update signatures.** Updates are signed with Ed25519 (minisign). Forging one needs a quantum computer at the time of the attack, so nothing recorded today helps an attacker. Keylo plans to move to a hybrid signature (Ed25519 plus ML-DSA) well before that's practical.

## Out of Keylo's hands

SSH keys and other credentials you store in Keylo are whatever their issuers made them (often Ed25519 or RSA). Keylo stores them safely but can't change the algorithms they use. Modern OpenSSH already uses a post-quantum key exchange for its connections.
