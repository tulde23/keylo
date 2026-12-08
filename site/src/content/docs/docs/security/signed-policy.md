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
signature for one file can't be replayed on another), and a last approved copy in `<file>.good`.
Two files are unsigned by design: `revocations.json`, which can only **remove** access (the worst an
attacker can do with it is revoke your keys, which is audited), and `state.json`, for housekeeping
that changes without you.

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
```

The same flow covers honest cases where a signature can't verify: a reset Windows Hello PIN, a new
Mac, or a restored backup.

## Sync

Folder rules and secret rules sync between devices, but each device signs with its own key. A rule
that arrives from another device stays unsigned on this one, so the affected secret **fails closed**
(agents can't use it) until you review and accept it here. A policy change made on another device
never takes effect here without you.

<figure class="diagram" data-diagram="policy-sync">
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 820 172" role="img" aria-label="A rule changed on device A is signed with A&#x27;s key and synced. On device B it arrives unsigned, so the affected secret fails closed until you review and accept it on B, which signs it with B&#x27;s key.">
<defs><marker id="policy-sync-a" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#C4B5FD"/></marker><marker id="policy-sync-r" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#F87171"/></marker><marker id="policy-sync-m" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#8C869B"/></marker></defs>
<rect x="20" y="40" width="220" height="70" rx="10" fill="#1D1A27" stroke="#3A3548" stroke-width="1"/>
<text x="130" y="62" font-size="13.5" fill="#F4F2FA" text-anchor="middle" font-weight="600">Device A</text>
<text x="130" y="80" font-size="12" fill="#B8B2C8" text-anchor="middle">you change a rule;</text>
<text x="130" y="98" font-size="12" fill="#B8B2C8" text-anchor="middle">signed with A&#x27;s key</text>
<rect x="300" y="40" width="200" height="70" rx="10" fill="#14121B" stroke="#2A2635" stroke-width="1"/>
<text x="400" y="71" font-size="13.5" fill="#F4F2FA" text-anchor="middle" font-weight="600">Your sync folder</text>
<text x="400" y="89" font-size="12" fill="#B8B2C8" text-anchor="middle">encrypted device files</text>
<rect x="560" y="30" width="240" height="90" rx="10" fill="#14121B" stroke="#6B5A22" stroke-width="1"/>
<text x="680" y="54" font-size="13.5" fill="#FCD34D" text-anchor="middle" font-weight="600">Device B</text>
<text x="680" y="72" font-size="12" fill="#FCD34D" text-anchor="middle">arrives unsigned here:</text>
<text x="680" y="89" font-size="12" fill="#FCD34D" text-anchor="middle">the secret fails closed</text>
<text x="680" y="106" font-size="12" fill="#FCD34D" text-anchor="middle">until you Accept on B</text>
<path d="M242,75 L296,75" fill="none" stroke="#C4B5FD" stroke-width="1.6" marker-end="url(#policy-sync-a)"/>
<text x="269" y="66" font-size="12" fill="#D0CBDD" text-anchor="middle" stroke="#17151F" stroke-width="4" paint-order="stroke">sync</text>
<path d="M502,75 L556,75" fill="none" stroke="#C4B5FD" stroke-width="1.6" marker-end="url(#policy-sync-a)"/>
<text x="529" y="66" font-size="12" fill="#D0CBDD" text-anchor="middle" stroke="#17151F" stroke-width="4" paint-order="stroke">sync</text>
<text x="560" y="150" font-size="12" fill="#B8B2C8" text-anchor="start">Accept signs it with B&#x27;s own key.</text>
<text x="20" y="150" font-size="12" fill="#B8B2C8" text-anchor="start">Each device signs with its own key; keys never sync.</text>
</svg>
<figcaption>A rule change from another device is held, not applied, until you approve it on this one.</figcaption>
</figure>

## Turning it on

Signing turns on with the first signed change, with `keylo policy protect`, or with **Protect** on the
app's banner. Until then, the score shows your policy as unprotected.

## Not covered

- Getting you to approve a prompt. The prompt names the change: read it.
- Malware injected into the running Keylo app while you use it.
- Deleting files or the Hello credential: that's a denial of service (Keylo fails closed), not a
  widening.
