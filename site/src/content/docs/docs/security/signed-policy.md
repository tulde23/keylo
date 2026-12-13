---
title: Signed policy
description: Why a change to Keylo's rules that wasn't made through Keylo, with you present, has no effect.
---

Secret **values** are in the encrypted vault, but Keylo's **policy** (access keys, folder and secret
rules, sandbox setups) is data that any program running as you could rewrite. Malware or a script
could add its own access key (it only has to write the hash of a token it made up), widen a folder's
egress, or turn off a sandbox protection.

Keylo signs its policy with a key that needs **you**, so an edit made behind its back has no effect.

## What's signed

| File | Holds |
|---|---|
| `config.json` | access keys (hashes) and their scopes, the identity-check mode, session length, change window, providers |
| `categories.json` | folders' egress and command rules (restyling a folder needs no approval) |
| `sandboxes.json` | saved sandbox setups, including any protection turned off |
| `secret-policy.json` | each secret's egress rules, command rules and environment flags |

Each gets a detached signature in `<file>.sig`, over the file's exact bytes with a domain tag (so a
signature for one file can't be replayed on another) and a counter, and a last approved copy in
`<file>.good`.
Two files are unsigned by design: `revocations.json`, which can only **remove** access (the worst an
attacker can do with it is revoke your keys, which is audited), and `state.json`, for housekeeping
that changes without you. While protection is on, each revocation is also kept in the vault's record
next to the counters, so deleting `revocations.json` doesn't bring a revoked key back (after a panic
cutoff, say).

A folder's rules are found under every spelling of its name: an extra `PROD` entry with no rules,
next to the signed `prod`, can't hide `prod`'s egress, command or app-only rules.

## The signing key

| System | Key | Needs |
|---|---|---|
| Windows | a TPM-backed Windows Hello key (`KeyCredentialManager`), RSA, separate from the unlock key | your PIN, fingerprint or face |
| macOS | a Secure Enclave P-256 key with user presence | Touch ID or your password |
| Linux, macOS file vault | an HMAC key protected by the system ("basic") | nothing extra |

The public key used to verify comes from the platform's key store, not a file, so an attacker can't
swap in their own. Each approval certifies a short-lived Ed25519 key (120 seconds), which signs the
change; the presence prompt you already see for a policy change **is** the signature, so nothing
asks twice.

**Basic** protection stops scripts, agents and hand edits that don't target Keylo, but not malware
aimed at Keylo, which could use the same system-protected key. The security score shows which level
you have.

## When a file was changed outside Keylo

On every load Keylo verifies the signature. If it's missing or wrong, Keylo uses the last approved
copy. If there's none, it uses its **most restrictive default**: no access keys honored, folder rules
treated as deny-all, every sandbox protection on. Then:

- the change is recorded in the activity log;
- the app shows a banner ("Keylo's settings were changed outside Keylo") with **Review**, and the
  command line prints a warning;
- **Review** shows what changed. **Accept** (one approval) signs it; **Discard** goes back to the last
  approved version.

<figure class="diagram" data-diagram="policy-load">
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 820 270" role="img" aria-label="On load, Keylo checks a policy file&#x27;s signature. Valid: it&#x27;s used. Missing or wrong: Keylo uses the last approved copy, or its most restrictive default, logs it and shows a banner. Review then Accept signs the change; Discard returns to the approved copy.">
<defs><marker id="policy-load-a" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#C4B5FD"/></marker><marker id="policy-load-r" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#F87171"/></marker><marker id="policy-load-m" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#8C869B"/></marker></defs>
<rect x="20" y="30" width="200" height="60" rx="10" fill="#14121B" stroke="#2A2635" stroke-width="1"/>
<text x="120" y="56" font-size="12.5" fill="#F4F2FA" text-anchor="middle" font-family="JetBrains Mono, monospace">categories.json</text>
<text x="120" y="73" font-size="11.5" fill="#B8B2C8" text-anchor="middle" font-family="JetBrains Mono, monospace">+ categories.json.sig</text>
<rect x="270" y="30" width="190" height="60" rx="10" fill="#1A1527" stroke="#3B2A63" stroke-width="1"/>
<text x="365" y="56" font-size="13.5" fill="#F4F2FA" text-anchor="middle" font-weight="600">Signature valid?</text>
<text x="365" y="74" font-size="11.5" fill="#B8B2C8" text-anchor="middle">checked on every load</text>
<rect x="510" y="20" width="290" height="40" rx="10" fill="#14121B" stroke="#2F5E43" stroke-width="1"/>
<text x="655" y="44" font-size="12" fill="#86EFAC" text-anchor="middle">yes: the rules are used</text>
<rect x="510" y="76" width="290" height="76" rx="10" fill="#14121B" stroke="#6B5A22" stroke-width="1"/>
<text x="655" y="102" font-size="13.5" fill="#FCD34D" text-anchor="middle" font-weight="600">no: the last approved copy</text>
<text x="655" y="119" font-size="11.5" fill="#FCD34D" text-anchor="middle">(.good), or the most restrictive</text>
<text x="655" y="136" font-size="11.5" fill="#FCD34D" text-anchor="middle">default: no keys, deny-all rules</text>
<path d="M222,60 L266,60" fill="none" stroke="#C4B5FD" stroke-width="1.6" marker-end="url(#policy-load-a)"/>
<path d="M462,50 L506,41" fill="none" stroke="#C4B5FD" stroke-width="1.6" marker-end="url(#policy-load-a)"/>
<path d="M462,72 L506,100" fill="none" stroke="#F87171" stroke-width="1.6" stroke-dasharray="5 4" marker-end="url(#policy-load-r)"/>
<rect x="510" y="186" width="290" height="64" rx="10" fill="#1D1A27" stroke="#3A3548" stroke-width="1"/>
<text x="655" y="214" font-size="12.5" fill="#F4F2FA" text-anchor="middle" font-weight="600">Banner: settings changed outside Keylo</text>
<text x="655" y="231" font-size="11.5" fill="#B8B2C8" text-anchor="middle">Review, then Accept (signs it) or Discard</text>
<path d="M655,154 L655,182" fill="none" stroke="#C4B5FD" stroke-width="1.6" marker-end="url(#policy-load-a)"/>
<text x="20" y="140" font-size="12" fill="#B8B2C8" text-anchor="start">The approval you already give for a</text>
<text x="20" y="158" font-size="12" fill="#B8B2C8" text-anchor="start">rule change is the signature, made by</text>
<text x="20" y="176" font-size="12" fill="#B8B2C8" text-anchor="start">Windows Hello or the Secure Enclave.</text>
</svg>
<figcaption>An edit made behind Keylo&#x27;s back never widens access: at worst Keylo falls back to its most restrictive settings.</figcaption>
</figure>

```bash
keylo policy                    # what protects Keylo's settings, and any outside changes
keylo policy review config      # see a change
keylo policy accept config      # approve it
keylo policy discard config     # drop it
keylo policy protect            # turn signing on
keylo policy off                # turn signing off (asks you to approve)
```

The same flow covers honest cases where a signature can't verify: a reset Windows Hello PIN, a new
Mac, or a restored backup.

## Protection stays on

Once protection is on, Keylo keeps a record of it **inside the vault**, in the same sealed store as
your secrets (`CredentialStore`), not in a file beside the policy. The record holds the protection
level and, per document, the highest counter signed so far.

- **Deleting the key doesn't turn it off.** If the Windows Hello or Touch ID key is gone, or every
  `.sig` and `.good` file is deleted, the record still says protection is on. The documents read as
  changed outside Keylo, and the most restrictive defaults apply until you review them. Deleting
  things fails closed.
- **Turning it off is deliberate.** `keylo policy off` asks you to approve, with the change named.
  Only then does Keylo remove the signatures, good copies, sync ledger, the record and the
  presence key.
- **Old copies don't come back.** Each signature covers a counter that only goes up, and the vault
  keeps the highest one per document. Putting back an older `config.json` with its old, valid
  signature (say, from before you revoked an access key) is caught: its counter is below the high-water
  mark, so it reads as changed outside Keylo.

The record is as strong as the vault's own protection: with a master passphrase or Windows Hello
unlock, stronger than the system data protection the files use. Signatures from before counters
existed still verify until the first new signature of that document.

## Sync

Folder rules and secret rules sync between your devices. A rule you change in Keylo needs your
approval on that device. What happens when it reaches your other devices depends on its direction:

- **Tighter** (a new or narrower allowlist, app only turned on): it applies as it arrives, with no
  review.
- **Looser** (a wider or removed allowlist, a folder's rules removed, app only turned off): it waits
  for a review on each device, in the same **Review** flow as a change made outside Keylo. The rules
  last approved on that device apply meanwhile, and a secret that waits is refused to agents.

<figure class="diagram" data-diagram="policy-sync">
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 820 230" role="img" aria-label="You change a rule in Keylo on device A and approve it there. It syncs in a device file signed by device A, which device B checks against the signed list of devices. On device B a change that tightens the rules applies as it arrives; a change that loosens them waits for your review there, and the rules last approved on B apply meanwhile. An edit made outside Keylo is never sent.">
<defs><marker id="policy-sync-a" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#C4B5FD"/></marker><marker id="policy-sync-r" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#F87171"/></marker><marker id="policy-sync-m" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#8C869B"/></marker></defs>
<rect x="20" y="60" width="220" height="70" rx="10" fill="#1D1A27" stroke="#3A3548" stroke-width="1"/>
<text x="130" y="82" font-size="13.5" fill="#F4F2FA" text-anchor="middle" font-weight="600">Device A</text>
<text x="130" y="100" font-size="12" fill="#B8B2C8" text-anchor="middle">you change a rule in Keylo</text>
<text x="130" y="118" font-size="12" fill="#B8B2C8" text-anchor="middle">and approve it there</text>
<rect x="300" y="60" width="200" height="70" rx="10" fill="#14121B" stroke="#2A2635" stroke-width="1"/>
<text x="400" y="83" font-size="13.5" fill="#F4F2FA" text-anchor="middle" font-weight="600">Your sync folder</text>
<text x="400" y="100" font-size="11.5" fill="#B8B2C8" text-anchor="middle">signed by device A,</text>
<text x="400" y="117" font-size="11.5" fill="#B8B2C8" text-anchor="middle">sealed with the vault key</text>
<rect x="560" y="20" width="240" height="64" rx="10" fill="#14121B" stroke="#2F5E43" stroke-width="1"/>
<text x="680" y="48" font-size="13.5" fill="#86EFAC" text-anchor="middle" font-weight="600">Tighter rules</text>
<text x="680" y="66" font-size="11.5" fill="#86EFAC" text-anchor="middle">apply as they arrive on B</text>
<rect x="560" y="104" width="240" height="80" rx="10" fill="#14121B" stroke="#6B5A22" stroke-width="1"/>
<text x="680" y="124" font-size="13.5" fill="#FCD34D" text-anchor="middle" font-weight="600">Looser rules</text>
<text x="680" y="141" font-size="11.5" fill="#FCD34D" text-anchor="middle">wait for your review on B;</text>
<text x="680" y="158" font-size="11.5" fill="#FCD34D" text-anchor="middle">the rules last approved</text>
<text x="680" y="174" font-size="11.5" fill="#FCD34D" text-anchor="middle">there apply meanwhile</text>
<path d="M242,95 L296,95" fill="none" stroke="#C4B5FD" stroke-width="1.6" marker-end="url(#policy-sync-a)"/>
<text x="269" y="86" font-size="12" fill="#D0CBDD" text-anchor="middle" stroke="#17151F" stroke-width="4" paint-order="stroke">sync</text>
<path d="M502,88 L556,56" fill="none" stroke="#C4B5FD" stroke-width="1.6" marker-end="url(#policy-sync-a)"/>
<path d="M502,104 L556,140" fill="none" stroke="#8C869B" stroke-width="1.6" stroke-dasharray="5 4" marker-end="url(#policy-sync-m)"/>
<text x="20" y="172" font-size="12" fill="#B8B2C8" text-anchor="start">Edits made outside Keylo are never sent.</text>
<text x="20" y="190" font-size="12" fill="#B8B2C8" text-anchor="start">Files not signed by an approved device are ignored.</text>
</svg>
<figcaption>A device you trust can tighten rules everywhere at once. Loosening them needs you on each device.</figcaption>
</figure>

A change made outside Keylo needs a review on the device where it happened, and it's never sent.
Sync never deletes `categories.json` while folders have rules.

How a device tells: each device's file in the sync folder is encrypted with the vault key
(AES-256-GCM) and signed with that device's own Ed25519 key. A device reads a file only if the
signed list of approved devices (the roster) vouches for its key; see [Sync](/docs/security/encryption/#sync).
Why hold looser rules at all, then? A device on the roster could be one malware running as you took
over. Its key can't tell, so it can tighten your rules everywhere but not loosen them.

When a tighter rule arrives, Keylo notes its exact content in `policy-synced.bin`, kept under the
system's data protection, and checks the rule against it on every load, as it checks a signature.
The ledger carries a counter too, and the vault keeps its highest value, so an older copy of the
ledger put back vouches for nothing. So:

- a folder or secret rule edited by hand after it arrived is caught, as before;
- on the device where the hand edit happened, the banner shows, and sync keeps sending the last
  version Keylo made;
- when two devices change rules at the same time, the usual
  [merge rules](/docs/sync/#when-two-devices-change-the-same-secret) apply.

**The trade-off.** The device's sync keys (`sync-trust.bin`) and `policy-synced.bin` are protected
at the **basic** level (the system's data protection, not Windows Hello or Touch ID). With sync on,
malware running as you that targets Keylo could use them on that device: write a ledger entry that
vouches for a loosened rule there, or sign a device file whose tighter rules then apply on your
other devices. Looser rules from that device still wait for a review on every other one. Access keys
and sandbox setups never sync, so they keep full Windows Hello or Touch ID protection. Without sync,
nothing changes.

## Turning it on

Signing turns on with the first signed change, with `keylo policy protect`, or with **Protect** on the
app's banner. Until then, the score shows your policy as unprotected.

## Not covered

- Getting you to approve a prompt. The prompt names the change: read it.
- Malware injected into the running Keylo app while you use it.
- Deleting files, the Hello credential or the vault: that's a denial of service (Keylo fails closed),
  not a widening.
- Malware that gets you to approve `keylo policy off`. The prompt says what it turns off.
