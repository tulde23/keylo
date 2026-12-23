---
title: Linked vaults
description: Use secrets that live in 1Password, Bitwarden, AWS, Azure, Google Cloud, HashiCorp Vault or Doppler. Link them, read live, or import a copy into Keylo.
---

A **linked secret** points at an item in another vault. Keylo works with:

- **1Password**
- **Bitwarden**
- **AWS Secrets Manager**
- **Azure Key Vault**
- **Google Cloud Secret Manager**
- **HashiCorp Vault**
- **Doppler**

Keylo stores only where it points. The value is read from that vault each time it's used, so changes
and rotations there apply at once.

To you and your agents, a link works like any other secret: the same names, fields, approvals,
hiding of values and activity log.

Keylo talks to each vault through its own command-line tool. It never handles your sign-in for
them.

<figure class="diagram" data-diagram="linked">
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 820 230" role="img" aria-label="Keylo stores only where a linked secret points, such as prod-db pointing at prod/db in AWS. On each use Keylo asks the vault&#x27;s own command-line tool (aws, op, bw, az, gcloud, vault or doppler), signed in as you, for the value, and hands it to the command. The value isn&#x27;t saved in Keylo&#x27;s vault.">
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
<text x="655" y="44" font-size="12.5" fill="#F4F2FA" text-anchor="middle" font-weight="600">the vault&#x27;s command-line tool</text>
<text x="655" y="61" font-size="11.5" fill="#B8B2C8" text-anchor="middle">aws, op, bw, az… · your own sign-in</text>
<rect x="510" y="110" width="290" height="56" rx="10" fill="#1A1527" stroke="#3B2A63" stroke-width="1"/>
<text x="655" y="134" font-size="12.5" fill="#F4F2FA" text-anchor="middle" font-weight="600">1Password, AWS, Azure, Doppler…</text>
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

A link stays on the device where you made it. [Sync](/docs/sync/) doesn't copy it to your other
devices, since they may not have the vault's tool or be signed in to it. To use the item on another
computer, link it there too.

## Link an item

- **App:** **Import → From a vault…** in the top bar. Choose the vault and search. Results are
  grouped by the vault's folders: pick items one at a time, a whole folder, or all of them, then
  click **Link**. A vault whose tool isn't installed, or that's missing a setting, shows as
  **not set up** and can't be picked.
- **Terminal:**

  ```bash
  keylo link --search github
  keylo link gh --item "GitHub" --field password
  ```

  Add `--provider ID` for a vault other than 1Password: `bitwarden`, `aws`, `azure`, `gcp`, `vault`
  (HashiCorp Vault) or `doppler`.

## Import instead of linking

To copy items into Keylo instead, pick them the same way and click **Import**. Keylo reads each item
once and saves it as an ordinary secret, so it no longer needs the other vault. Changes made there
later don't follow, which is what linking is for.

- An item with a password becomes a login, with its username, website, notes and one-time code key.
  Its other fields come along as its [custom fields](/docs/concepts/#custom-fields), the secret
  ones hidden.
  An item with one other secret value becomes an API key. Anything else becomes a secure note with
  each field written out.
- Imports go through the same steps as importing a file: items you already have are left as they
  are, and each new secret is tagged with where it came from (`1password`, `bitwarden`…).
- By default they go into a folder named after the vault, with each of the vault's folders inside.
  Choose another folder to put them there instead.
- One approval covers the whole import. Large imports show their progress, and **Stop** keeps what's
  been imported so far.
- 1Password gives only an item's current one-time code, not its key, so those codes need setting up
  again. The summary at the end lists anything that was left out.
- An environment marked **Always ask** can only be linked, not imported.

Before you link, set the vault up in **Settings → Vault providers** (or `keylo provider set`). Click
**Check setup** to see whether its tool is installed and signed in. If it isn't, Keylo tells you the
command to run.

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

Environments work with AWS and [Doppler](#doppler). When the same secret lives in several AWS accounts, set up **environments** once on each computer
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

## Bitwarden

1. Install the Bitwarden CLI (`bw`):
   - Windows: `winget install Bitwarden.CLI`
   - macOS: `brew install bitwarden-cli`
   - Linux: `npm install -g @bitwarden/cli`, or see
     [Bitwarden's instructions](https://bitwarden.com/help/cli/)
2. Sign in once: `bw login`.
3. Unlock it: `bw unlock`. It prints a session key. Set `BW_SESSION` to that key, then start Keylo
   (or run `keylo`) from that same terminal.

```bash
keylo link github --provider bitwarden --item "GitHub"
```

- Logins give `username`, `password`, `totp` (the current one-time code, never its setup key) and
  `website`. Cards, identities
  and SSH keys give their own fields. Notes and custom fields come through too.
- If Bitwarden is locked, Keylo says so. Run `bw unlock` again.
- To push, set a folder: `keylo provider set bitwarden folder Keylo`. Keylo makes it if it's
  missing.

## Azure Key Vault

1. Install the Azure CLI (`winget install Microsoft.AzureCLI`, `brew install azure-cli`, or
   [Microsoft's instructions](https://learn.microsoft.com/cli/azure/install-azure-cli)).
2. Sign in: `az login`.
3. Choose your key vault: `keylo provider set azure vault_name acme-kv`. If you use more than one
   subscription, set `subscription` too.

```bash
keylo link stripe --provider azure --item stripe-key
keylo link --search db --provider azure --vault-name acme-prod-kv
```

- A secret that holds JSON becomes one field per key, as with AWS.
- To link or push, your account needs the **Key Vault Secrets User** role (read) or **Key Vault
  Secrets Officer** role (push), or matching access policies.

## Google Cloud Secret Manager

1. Install the Google Cloud CLI (`winget install Google.CloudSDK`, `brew install --cask gcloud-cli`,
   or [Google's instructions](https://cloud.google.com/sdk/docs/install)).
2. Sign in: `gcloud auth login`.
3. Choose your project: `keylo provider set gcp project acme-prod`.

```bash
keylo link orders-db --provider gcp --item orders-db
```

- Keylo reads the latest version each time.
- A secret that holds JSON becomes one field per key.
- To link, your account needs the **Secret Manager Secret Accessor** role. To push, it also needs
  **Secret Manager Admin** (or the create and add-version permissions).

## HashiCorp Vault

1. Install the Vault CLI (`winget install Hashicorp.Vault`,
   `brew tap hashicorp/tap && brew install hashicorp/tap/vault`, or
   [HashiCorp's instructions](https://developer.hashicorp.com/vault/install)).
2. Tell Keylo where your server is: `keylo provider set vault address https://vault.example.com:8200`.
   If you use HCP Vault or Vault Enterprise, set `namespace` too.
3. Sign in: `vault login -address=https://vault.example.com:8200`. Keylo uses the token the CLI
   saves.

```bash
keylo link orders-db --provider vault --item apps/orders/db
```

- Keylo works with the key/value (KV version 2) engine. It uses the `secret` mount unless you set
  `mount`.
- Each key in the secret becomes a field, such as `orders-db:password`.

## Doppler

1. Install the Doppler CLI:
   - Windows: `scoop bucket add doppler https://github.com/DopplerHQ/scoop-doppler.git`, then
     `scoop install doppler`
   - macOS: `brew install dopplerhq/cli/doppler`
   - Linux: see [Doppler's instructions](https://docs.doppler.com/docs/install-cli)
2. Sign in: `doppler login`.
3. Choose a project and config:

   ```bash
   keylo provider set doppler project backend
   keylo provider set doppler config dev
   ```

```bash
keylo link stripe --provider doppler --item STRIPE_KEY
```

Doppler's configs (dev, stg, prd) work as [environments](#environments-dev-uat-prod). Set one up for
each config, then link a secret per environment:

```bash
keylo provider env doppler set dev  dev
keylo provider env doppler set prod prd     # starts as "always ask"
keylo link stripe --provider doppler --item STRIPE_KEY --environment dev
keylo run --env STRIPE_KEY=stripe@prod -- ./deploy
```

An environment can also name its own project, if prod lives in a different one:
`keylo provider env doppler set prod prd backend-prod`.

## Push secrets to another vault

**Push** copies a Keylo secret into another vault, for sharing with a team or a server. It works with
every vault above. The copy is separate: later changes in Keylo need another push.

```bash
keylo provider set 1password vault Private
keylo push 1password github-token
keylo push aws --category prod --yes
```

In the app, open a secret and choose **More** (**…**), then **Push to…**. Keylo shows where it will go before anything is
sent. Pushing again updates the item Keylo created, and never touches one it didn't create.

| Vault | Where pushed secrets go |
| --- | --- |
| 1Password | The vault you set, as Login or Password items tagged `keylo` |
| Bitwarden | The folder you set, as Login items |
| AWS Secrets Manager | `keylo/NAME`, tagged `keylo:managed` |
| Azure Key Vault | `keylo-NAME` in your key vault, tagged `keylo-managed` |
| Google Cloud Secret Manager | `keylo-NAME` in your project, labeled `keylo-managed` |
| HashiCorp Vault | `keylo/NAME` in the mount, marked `keylo-managed` |
| Doppler | `KEYLO_NAME` in your project and config |

You can change the prefix (`keylo/`, `keylo-`, `KEYLO_`) with the `prefix` setting. Doppler has no
tags, so the prefix is what keeps Keylo's secrets apart from yours: a push updates a Doppler secret
with the same name.

Values never go on a command line, where other programs could see them. Keylo hands them to each
tool on its input. The AWS and Azure tools can't read a value that way, so Keylo writes it to a
private temporary file, which it erases right after.
