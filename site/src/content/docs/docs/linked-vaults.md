---
title: Linked vaults
description: Use secrets that live in 1Password or AWS Secrets Manager, read live, never copied into Keylo.
---

A **linked secret** points at an item in another vault: **1Password** or **AWS Secrets Manager**.
Keylo stores only where it points. The value is read from that vault each time it's used, so changes
and rotations there apply at once.

To you and your agents, a link works like any other secret: the same names, fields, approvals,
hiding of values and activity log.

Keylo talks to both vaults through their own command-line tools. It never handles your sign-in for
them.

A link stays on the device where you made it. [Sync](/docs/sync/) doesn't copy it to your other
devices, since they may not have the vault's tool or be signed in to it. To use the item on another
computer, link it there too.

<figure class="diagram" data-diagram="linked">
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 820 230" role="img" aria-label="Keylo stores only where a linked secret points, such as prod-db pointing at prod/db in AWS. On each use Keylo asks the aws or op command-line tool, signed in as you, for the value, and hands it to the command. The value isn&#x27;t saved in Keylo&#x27;s vault.">
<defs><marker id="linked-a" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#C4B5FD"/></marker><marker id="linked-r" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#F87171"/></marker><marker id="linked-m" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#8C869B"/></marker></defs>
<rect x="20" y="60" width="170" height="70" rx="10" fill="#1D1A27" stroke="#3A3548" stroke-width="1"/>
<text x="105" y="91" font-size="13.5" fill="#F4F2FA" text-anchor="middle" font-weight="600">You or an agent</text>
<text x="105" y="109" font-size="12" fill="#B8B2C8" text-anchor="middle">use prod-db</text>
<rect x="240" y="50" width="220" height="90" rx="10" fill="#241B3A" stroke="#6D28D9" stroke-width="1.5"/>
<text x="350" y="75" font-size="13.5" fill="#F4F2FA" text-anchor="middle" font-weight="600">Keylo</text>
<text x="350" y="92" font-size="11.5" fill="#B8B2C8" text-anchor="middle">stores only the pointer:</text>
<text x="350" y="109" font-size="11.5" fill="#B8B2C8" text-anchor="middle">prod-db → aws: prod/db</text>
<text x="350" y="125" font-size="11.5" fill="#B8B2C8" text-anchor="middle">same rules, approvals, log</text>
<rect x="510" y="20" width="290" height="56" rx="10" fill="#1D1A27" stroke="#3A3548" stroke-width="1"/>
<text x="655" y="44" font-size="12.5" fill="#F4F2FA" text-anchor="middle" font-weight="600">aws or op command-line tool</text>
<text x="655" y="61" font-size="11.5" fill="#B8B2C8" text-anchor="middle">your own sign-in</text>
<rect x="510" y="110" width="290" height="56" rx="10" fill="#1A1527" stroke="#3B2A63" stroke-width="1"/>
<text x="655" y="134" font-size="12.5" fill="#F4F2FA" text-anchor="middle" font-weight="600">AWS Secrets Manager, 1Password</text>
<text x="655" y="151" font-size="11.5" fill="#B8B2C8" text-anchor="middle">where the value lives</text>
<path d="M192,95 L236,95" fill="none" stroke="#C4B5FD" stroke-width="1.6" marker-end="url(#linked-a)"/>
<path d="M462,70 L506,52" fill="none" stroke="#C4B5FD" stroke-width="1.6" marker-end="url(#linked-a)"/>
<text x="484" y="50" font-size="12" fill="#D0CBDD" text-anchor="middle" stroke="#17151F" stroke-width="4" paint-order="stroke">read</text>
<path d="M655,78 L655,106" fill="none" stroke="#C4B5FD" stroke-width="1.6" marker-end="url(#linked-a)"/>
<path d="M506,150 L462,120" fill="none" stroke="#8C869B" stroke-width="1.6" stroke-dasharray="5 4" marker-end="url(#linked-m)"/>
<text x="380" y="162" font-size="12" fill="#D0CBDD" text-anchor="start" stroke="#17151F" stroke-width="4" paint-order="stroke">value, each use</text>
<text x="20" y="200" font-size="12" fill="#B8B2C8" text-anchor="start">The value goes straight to the command and is never written to keylo.db, so a rotation there applies at once.</text>
</svg>
<figcaption>A linked secret behaves like any other: same names, rules, approvals, redaction and activity log.</figcaption>
</figure>

## Link an item

- **App:** **Import → From a vault…** in the top bar. Choose the vault, search, then pick one item or
  several.
- **Terminal:**

  ```bash
  keylo link --search github
  keylo link gh --item "GitHub" --field password
  ```

## 1Password

1. Install the 1Password CLI (`op`):
   - Windows: `winget install AgileBits.1Password.CLI`
   - macOS: `brew install 1password-cli`
   - Linux: see [1Password's instructions](https://developer.1password.com/docs/cli/get-started/)
2. In the 1Password app, turn on **Settings → Developer → Integrate with 1Password CLI**.

1Password asks you to approve Keylo's access. To search just one account, set it in
**Settings → Vault providers → 1Password**.

## AWS Secrets Manager

1. Install the AWS CLI v2 (`winget install Amazon.AWSCLI`, `brew install awscli`, or
   [AWS's instructions](https://aws.amazon.com/cli/)).
2. Sign in as you normally do: a profile in `~/.aws` (SSO, roles and access keys all work).

```bash
keylo link prod-db --provider aws --item prod/db --profile work --region us-east-1
keylo run --env PGPASSWORD=prod-db:password -- psql -h db.internal
```

- A secret that holds JSON becomes one field per key, so an RDS secret gives `prod-db:username`,
  `prod-db:password` and so on.
- If your SSO session has expired, Keylo says so. Run `aws sso login --profile NAME`.
- AWS charges per secret and per API call. A linked secret makes one call each time it's used.

### Environments: dev, uat, prod

When the same secret lives in several AWS accounts, set up **environments** once on each computer
(**Settings → Vault providers → AWS → Environments**, or the terminal):

```bash
keylo provider env aws set dev  acme-dev   us-east-1
keylo provider env aws set prod acme-prod  us-east-1    # starts as "always ask"
keylo provider env aws default dev
```

Then link the secret per environment, and choose one when you use it:

```bash
keylo link orders-db --provider aws --item orders/db --environment dev
keylo run --env DB=orders-db@prod:password -- ./migrate
```

An environment marked **always ask** (on by default for names like "prod") asks you every time a
secret from it is used, whatever an agent's key covers.

### AWS permissions

To link, Keylo needs `secretsmanager:ListSecrets`, `secretsmanager:DescribeSecret` and
`secretsmanager:GetSecretValue`. To push, it also needs `secretsmanager:CreateSecret`,
`secretsmanager:PutSecretValue` and `secretsmanager:TagResource` on `keylo/*`. Secrets encrypted with
your own KMS key also need `kms:Decrypt` (and `kms:GenerateDataKey` to push).

## Push secrets to another vault

**Push** copies a Keylo secret into 1Password or AWS Secrets Manager, for sharing with a team or a
server. The copy is separate: later changes in Keylo need another push.

```bash
keylo provider set 1password vault Private
keylo push 1password github-token
keylo push aws --category prod --yes
```

In the app, open a secret and choose **Push to…**. Keylo shows where it will go before anything is
sent. Pushing again updates the item Keylo created, and never touches one it didn't create.
