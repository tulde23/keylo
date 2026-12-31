---
title: Post-quantum
description: Which of Keylo's protections would survive a large quantum computer, and which wouldn't yet.
---

A large enough quantum computer would break today's **public-key** cryptography (RSA, and elliptic
curves such as X25519, P-256 and Ed25519). It would not break **symmetric** cryptography with 256-bit
keys: the best known attack halves the effective strength, leaving about 128 bits, still out of reach.

The worry is "record now, decrypt later": someone copies your disk or records your traffic today and
keeps it until such a computer exists. So what matters is which protections rely on public-key steps.

## Quantum-resistant today

- **The vault**: AES-256-GCM under a random 256-bit key, with HKDF-SHA256 sub-keys. The master
  passphrase is stretched with Argon2id.
- **Backups**: Argon2id, then AES-256-GCM.
- **Sync**: device files are encrypted with AES-256-GCM under a 256-bit vault key. When you approve
  a device, the key is sent to it encrypted with **X25519 plus ML-KEM-768**, so a recorded copy can't
  be opened later. Device files are signed with Ed25519: a future quantum computer could forge a
  signature, but that's an attack at that time, not on data recorded today.
- **Unlock with a security key**: the key that opens the vault comes from HMAC-SHA-256 inside the
  security key, over a salt stored in the vault. Nothing on the disk is protected by public-key
  cryptography, so a copied disk gives a quantum computer nothing to work on. (The key's PIN
  protocol uses ECDH P-256 over the USB connection, so that part would need someone recording the
  connection itself while you unlock.)
- **Keylo's own HTTPS**: update checks and downloads, and `call_with_secrets` requests, use TLS with
  the hybrid **X25519MLKEM768** key exchange (classical X25519 plus ML-KEM-768, the NIST post-quantum
  standard). With a server that doesn't support it, the connection falls back to classical X25519.
  Linked vaults go through the vendors' own tools and their TLS.

## Not yet

- **Unlock with Touch ID, and Windows Hello without a TPM.** The key that opens the vault this way
  comes from a classical public-key operation inside your device's security chip (an RSA signature
  with Windows Hello, a P-256 key agreement with Touch ID). A future quantum computer could reproduce
  it from public material, so a disk copied today, together with your OS sign-in, could later be
  opened **without your master passphrase**. If that's in your threat model, turn off **Unlock with
  Windows Hello / Touch ID** and type the passphrase. The security score marks this.

  On Windows with a TPM 2.0, the Hello key also needs a secret
  [sealed to the TPM](/docs/security/encryption/) with a symmetric key (AES-128 in the standard
  storage key). A copied disk doesn't include it, and no public key protects it, so a quantum
  computer gains nothing there. Grover's algorithm leaves AES-128 about 64-bit strong, which still
  needs the physical chip. The security score counts this as quantum-resistant.
- **Policy signatures** use the same chips (RSA, P-256) and Ed25519. Forging one needs a quantum
  computer at the time of the attack, so nothing recorded today helps.
- **Update signatures** use Ed25519 (minisign). Same as above: a forgery needs a quantum computer at
  the time. A move to a hybrid signature (Ed25519 plus ML-DSA) is planned well before that's practical.
- **The Secure Enclave key** on iPhone is P-256 (ECIES), with the same caveat as Touch ID.
  The Android Keystore key is symmetric (AES-256-GCM).

## Out of Keylo's hands

SSH keys and other credentials you store in Keylo are whatever their issuers made them (often
Ed25519 or RSA). Keylo stores them safely but can't change their algorithms.
