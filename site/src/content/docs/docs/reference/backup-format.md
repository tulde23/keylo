---
title: Backup format
description: The exact layout of a Keylo backup file, and a small tool that opens one without Keylo.
---

Your backup is yours, so its format is public. With the password, anyone can write a program that
opens one. This page is all they need, and [keylo-recover](#open-a-backup-without-keylo) is proof.

To make or restore a backup in Keylo, see [Backups](/docs/import-export-backup/#backups).

## Open a backup without Keylo

**keylo-recover** is one Python file that opens a backup with no Keylo code and no network. Use it if
you can't run Keylo, or to check a backup yourself.

1. Install [Python](https://www.python.org/downloads/) 3.9 or later, then run
   `python -m pip install cryptography`.
2. Download [`keylo_recover.py`](/download/recover). It comes with every Keylo release, so
   you can [check the download](/docs/install/#verify-a-download). It's short, and you can
   [read it first](https://github.com/tulde23/keylo/tree/main/tools/keylo-recover).
3. Run it, and type the backup's password when it asks:

   ```bash
   # What's inside, without values
   python keylo_recover.py my-backup.keylo

   # One secret, with its values
   python keylo_recover.py my-backup.keylo --show "work/github"

   # One secret's value, saved to a file
   python keylo_recover.py my-backup.keylo --save "work/cert" cert.p12

   # Everything, as plain text
   python keylo_recover.py my-backup.keylo --json all.json
   ```

Keep a copy of the tool next to your backups, and you can open them even without this site.

:::caution
`--json` writes every secret as plain text. Delete the file as soon as you're done, and don't save it
in a synced folder.
:::

To try it first, use the [sample backup](https://github.com/tulde23/keylo/raw/main/tools/keylo-recover/sample.keylo).
It holds made-up secrets, and its password is `correct horse battery staple`.

## The file

A backup has a readable header, then the encrypted content. All numbers are little-endian.

<figure class="diagram" data-diagram="backup-layout">
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 820 236" role="img" aria-label="A backup file from start to end: KEYLOBK1, 8 bytes; the version, 1 byte, 2; the Argon2id cost, 12 bytes; a random salt, 16 bytes; a random nonce, 12 bytes; then the content, encrypted with AES-256-GCM; and a 16-byte tag. The first 49 bytes are the header: readable, but any change to it is caught. The password, salt and cost make the key with Argon2id. The content is compressed JSON.">
<defs><marker id="backup-layout-a" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#C4B5FD"/></marker><marker id="backup-layout-r" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#F87171"/></marker><marker id="backup-layout-m" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#8C869B"/></marker></defs>
<rect x="20" y="50" width="110" height="56" rx="10" fill="#1D1A27" stroke="#3A3548" stroke-width="1"/>
<text x="75" y="74" font-size="13" fill="#F4F2FA" text-anchor="middle" font-weight="600">KEYLOBK1</text>
<text x="75" y="91" font-size="11.5" fill="#B8B2C8" text-anchor="middle">8 bytes</text>
<rect x="132" y="50" width="82" height="56" rx="10" fill="#1D1A27" stroke="#3A3548" stroke-width="1"/>
<text x="173" y="74" font-size="13" fill="#F4F2FA" text-anchor="middle" font-weight="600">version</text>
<text x="173" y="91" font-size="11.5" fill="#B8B2C8" text-anchor="middle">1 byte</text>
<rect x="216" y="50" width="88" height="56" rx="10" fill="#1D1A27" stroke="#3A3548" stroke-width="1"/>
<text x="260" y="74" font-size="13" fill="#F4F2FA" text-anchor="middle" font-weight="600">cost</text>
<text x="260" y="91" font-size="11.5" fill="#B8B2C8" text-anchor="middle">12 bytes</text>
<rect x="306" y="50" width="88" height="56" rx="10" fill="#1D1A27" stroke="#3A3548" stroke-width="1"/>
<text x="350" y="74" font-size="13" fill="#F4F2FA" text-anchor="middle" font-weight="600">salt</text>
<text x="350" y="91" font-size="11.5" fill="#B8B2C8" text-anchor="middle">16 bytes</text>
<rect x="396" y="50" width="88" height="56" rx="10" fill="#1D1A27" stroke="#3A3548" stroke-width="1"/>
<text x="440" y="74" font-size="13" fill="#F4F2FA" text-anchor="middle" font-weight="600">nonce</text>
<text x="440" y="91" font-size="11.5" fill="#B8B2C8" text-anchor="middle">12 bytes</text>
<rect x="486" y="50" width="224" height="56" rx="10" fill="#241B3A" stroke="#6D28D9" stroke-width="1.5"/>
<text x="598" y="74" font-size="13" fill="#F4F2FA" text-anchor="middle" font-weight="600">encrypted content</text>
<text x="598" y="91" font-size="11.5" fill="#B8B2C8" text-anchor="middle">any length</text>
<rect x="712" y="50" width="84" height="56" rx="10" fill="#241B3A" stroke="#6D28D9" stroke-width="1.5"/>
<text x="754" y="74" font-size="13" fill="#F4F2FA" text-anchor="middle" font-weight="600">tag</text>
<text x="754" y="91" font-size="11.5" fill="#B8B2C8" text-anchor="middle">16 bytes</text>
<text x="20" y="34" font-size="12" fill="#D0CBDD" text-anchor="start">Header, 49 bytes: readable, but any change is caught</text>
<text x="486" y="34" font-size="12" fill="#D0CBDD" text-anchor="start">AES-256-GCM</text>
<rect x="20" y="158" width="440" height="56" rx="10" fill="#1A1527" stroke="#3B2A63" stroke-width="1"/>
<text x="240" y="182" font-size="13" fill="#F4F2FA" text-anchor="middle" font-weight="600">Password + salt + cost</text>
<text x="240" y="199" font-size="11.5" fill="#B8B2C8" text-anchor="middle">Argon2id makes the 32-byte key</text>
<rect x="486" y="158" width="310" height="56" rx="10" fill="#14121B" stroke="#2F5E43" stroke-width="1"/>
<text x="641" y="182" font-size="13" fill="#86EFAC" text-anchor="middle" font-weight="600">Compressed JSON</text>
<text x="641" y="199" font-size="11.5" fill="#86EFAC" text-anchor="middle">every secret, folder, type and icon</text>
<path d="M462,186 L482,186" fill="none" stroke="#C4B5FD" stroke-width="1.6" marker-end="url(#backup-layout-a)"/>
<path d="M598,108 L598,154" fill="none" stroke="#C4B5FD" stroke-width="1.6" marker-end="url(#backup-layout-a)"/>
<text x="640" y="136" font-size="12" fill="#D0CBDD" text-anchor="middle" stroke="#17151F" stroke-width="4" paint-order="stroke">decrypts to</text>
</svg>
<figcaption>The header is readable so the key can be made again. Names, notes and values are all inside the encrypted part.</figcaption>
</figure>

| Bytes | Size | What it is |
|---|---|---|
| 0 | 8 | `KEYLOBK1`, in ASCII |
| 8 | 1 | The version: `2` |
| 9 | 4 | Argon2id memory, in KiB (`19456`) |
| 13 | 4 | Argon2id passes (`2`) |
| 17 | 4 | Argon2id lanes (`1`) |
| 21 | 16 | Salt, random for each backup |
| 37 | 12 | Nonce, random for each backup |
| 49 | any | The content, encrypted with AES-256-GCM |
| last 16 | 16 | The AES-GCM tag |

To open it:

1. Make a 32-byte key with **Argon2id** (version 1.3, `0x13`) from the password, the salt and the cost
   in the header. The password is its UTF-8 bytes, exactly as typed.
2. Decrypt the content with **AES-256-GCM**, using the key and the nonce. The whole header, bytes 0 to
   48, is the associated data, so a changed header fails too.
3. Unpack the result with gzip. What's left is JSON in UTF-8.

If step 2 fails, either the password is wrong or the file is damaged. There's no way to tell which.

Keylo refuses a cost outside these limits, and other readers should too: memory from 19456 to 65536,
passes from 2 to 8, lanes from 1 to 4. That stops an edited file from tying up your computer. Keylo
also stops at 512 MB of unpacked content.

### Version 1

Early versions of Keylo wrote version `1`. It's the same except for the key, which comes from
**PBKDF2-HMAC-SHA256**. One 4-byte number at byte 9 holds its rounds, from 600000 to 1000000. The salt
is then at byte 13, the nonce at 29 and the content at 45. Keylo still opens these.

## The content

```json
{
  "createdAt": "2026-12-17T09:00:00.000000-05:00",
  "secrets": [
    {
      "name": "work/example",
      "category": "work",
      "username": "alex@example.com",
      "type": "login",
      "fields": { "url": "https://example.com", "totp": "on" },
      "value": "eyJwYXNzd29yZCI6Ii4uLiJ9"
    }
  ],
  "categories": { "work": { "icon": "Shield24" } },
  "icons": {},
  "types": []
}
```

| Key | What it holds |
|---|---|
| `createdAt` | When the backup was made |
| `secrets` | Every secret (below) |
| `categories` | Folders by path: `icon`, `color`, `egress` (site rules), `commands` (command rules) and `appOnly` |
| `icons` | Uploaded icons, as PNG files in base64 |
| `types` | Your own secret types: `id`, `name` and their `fields` |
| `accounts` | What you set for an account in the password check, by secret name |

### A secret

Only `name` and `value` are always there.

| Key | What it holds |
|---|---|
| `name` | The full name, with its folders: `work/example` |
| `category` | The folder part of the name |
| `type` | The secret's type, such as `login` or `api_key`. None for a plain secret |
| `username`, `notes` | As you see them in Keylo |
| `fields` | Fields that aren't secret, such as `url`. Several websites are one per line |
| `value` | The secret part, in base64 (below) |
| `tags`, `icon`, `color` | As you see them in Keylo |
| `egress`, `commands` | Its site and command rules |
| `visibility` | `app` for [Keylo app only](/docs/app-only/), or `agents` |

### A value

Decode `value` from base64. What's inside depends on the secret:

- **With a type:** a JSON object of its secret fields, such as `{"password": "…", "totp": "…"}`. Each
  is text. `totp` is the setup key for one-time codes, and a photo is a `data:image/` address. In
  `fields`, such a field only says `on`.
- **Without a type:** the value itself, as text or as the bytes of a file.

If a value with a type isn't JSON, it's that type's main field.

Two keys in the JSON object aren't fields:

- `_history` holds earlier passwords. It's text that holds a JSON list, and each item has `field`,
  `value`, `saved` (when it was replaced) and sometimes `from` (the secret it came from).
- `_fields_hash` stands in when no secret field is filled. Ignore it.

A [linked secret](/docs/linked-vaults/) has the type `link`. Its `fields` say where it points. The
value stays in the other vault, so it isn't in the backup.

## Will it change?

A reader should ignore keys it doesn't know, since Keylo may add some. If the file's layout ever
changes, the version byte changes too, and Keylo keeps opening the older ones.

On every change to Keylo, our tests open the sample backup and a new one with keylo-recover, so this
page and the app can't drift apart unnoticed.
