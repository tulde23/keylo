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
