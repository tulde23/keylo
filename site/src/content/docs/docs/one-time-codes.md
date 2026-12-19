---
title: One-time codes
description: Keep a site's two-factor setup key with its login, and get the current code in the app, the terminal, your phone or tablet, or an agent's command.
---

Many sites offer two-factor sign-in with an authenticator app. They show a QR code, and usually a
"can't scan it?" setup key next to it. Keylo can keep that key with the login and make the codes,
like an authenticator app.

## Add the setup key

- **App:** edit the login and choose **Add a one-time code**. Pick a provider Keylo can set it up with (such as AWS IAM), or **Custom…** and paste the key or the `otpauth://` link.
- **Mobile:** the same, in the login's **One-time code** field.
- **Terminal:** `keylo otp github --set`. Keylo asks for the key, checks it, and shows the first code
  so you can finish the setup on the site.

## Get a code

- **App:** open the login and choose **Show code**, or copy it.
- **Mobile:** open the login. The current code shows with a countdown. On Android, Keylo also fills
  a site's code field: tap **Code for** the login under the field and confirm it's you. See
  [Fill passwords in other apps](/docs/mobile-app/#on-android).
- **Terminal:** `keylo otp github`, or `keylo otp github --clip` to copy it.
- **In a command:** `github:totp` means the current code. For example,
  `keylo run --env GITHUB_OTP=github:totp -- ./deploy.sh`.
- **For an agent:** an agent gets a code only when you allow that login's code by name, and Keylo
  asks you each time it uses one. It gets the current code, never the setup key. See
  [Agents and codes](#agents-and-codes).
- **In an app that signs in for you:** have Keylo start it, and the app runs `keylo otp NAME` when it
  needs a code. See [Apps Keylo starts](/docs/launch-apps/).

## Set up AWS sign-in codes for you

`keylo mfa setup NAME --provider aws` creates and turns on a virtual MFA device for an AWS IAM user,
and saves its key in the login, in one step.

## Where to keep 2FA codes

Keeping a login's code next to its password is handy: one place, one tap. The cost is that anyone who
gets into Keylo has both, so the second factor stops being a second lock. For most sites that's a fair
trade. For the accounts that can reset or reach everything else, it usually isn't.

Keylo treats these as important:

- **Email**, which can reset the password of almost every other account.
- **Money**: banks, cards and investing.
- **Password managers**.
- **Cloud admin**: AWS, Azure and Google Cloud consoles.
- **Domains and DNS**: registrars such as GoDaddy, Namecheap and Cloudflare.
- **Code hosting**: GitHub, GitLab, Bitbucket and Azure DevOps.
- **Cloud storage** you might sync Keylo through, such as Dropbox.

Keylo works this out from the login's website, or the kind you chose on its page. A login you mark
**Not important** is never counted.

For those accounts, the better choices, best first:

1. **A passkey.** Sign in to the site, add a passkey, and save it in Keylo with the
   [browser extension](/docs/browser-extension/#passkeys) or [your phone](/docs/mobile-app/#passkeys).
   A passkey can't be phished, and it replaces both the password and the code.
2. **An authenticator app** on your phone. Set the account up there first, check it shows working
   codes, then remove the code from Keylo.
3. **Keep it in Keylo**, if the convenience is worth it to you. It's your choice.

### Doctor lists them

[Doctor](/docs/doctor/#2fa-codes-next-to-passwords) lists important logins that keep their code next
to their password. A login that already has a passkey for its site isn't listed. On your phone,
**Settings → Passwords** lists them too.

### Remove a code

- **App:** in Doctor, choose **Remove the code from Keylo**. Keylo reminds you to set up the other app
  first.
- **Mobile:** in **Settings → Passwords**, tap **Remove** beside the login under **One-time code next
  to the password**.
- **Terminal:** `keylo otp github --remove`.

The password, website and everything else stay. Earlier copies of the code in the login's history go
too. The password check then stops listing the login as having no one-time code: its code is in your
authenticator app.

### Keep 2FA codes separate

Turn on **Keep 2FA codes separate** in **Settings → Security profile** (or `keylo config
keep-codes-separate on`), and Keylo won't save a one-time code in a login that has a password. It's
off by default, and on at the [Paranoid](/docs/security-profile/) level. When it's on:

- Adding a code to a login with a password is refused in the app, on your phone and with `keylo`, and
  Keylo says why.
- `keylo mfa setup` checks first, before it creates anything at the provider.
- [Imports](/docs/import-export-backup/) bring in the login without its code, and tell you which ones
  they left out.
- Doctor doesn't copy a code into a login with a password when it combines duplicates.
- Codes you already saved stay. Doctor lists the important ones.

Turning it off is a looser setting, so it always asks for Windows Hello, Touch ID or your passphrase.

### Agents and codes

A code is a second factor, so Keylo guards it more than the password:

- An access key that covers a login doesn't cover its code. You allow a login's code by name: when
  an agent asks with `request_access` for `github:totp`, or under **2FA codes** when you change a key.
- Even then, Keylo asks you every time an agent uses a code. There's no "Always allow" for codes.
- An agent gets the current code only. The setup key never goes to an agent, also for logins
  [linked](/docs/linked-vaults/) from 1Password or Bitwarden.
- [Apps Keylo starts](/docs/launch-apps/) still read the codes their run covers, because they sign in
  for you.

## Good to know

- Keylo supports time-based codes (TOTP) with SHA-1, SHA-256 or SHA-512, 6 to 8 digits, and any
  time period. That's what almost every site uses. Counter-based codes (HOTP) aren't supported.
- The setup key is a secret field: encrypted, shown only when editing, and synced and backed up like
  any other secret.
- Keeping a password and its second factor in the same place is convenient, but anyone who gets into
  Keylo has both. See [Where to keep 2FA codes](#where-to-keep-2fa-codes).
