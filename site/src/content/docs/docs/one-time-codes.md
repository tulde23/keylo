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
- **Mobile:** open the login. The current code shows with a countdown.
- **Terminal:** `keylo otp github`, or `keylo otp github --clip` to copy it.
- **In a command or for an agent:** `github:totp` means the current code. For example,
  `keylo run --env GITHUB_OTP=github:totp -- ./deploy.sh`. An agent gets a fresh code without ever
  seeing the key.
- **In an app that signs in for you:** have Keylo start it, and the app runs `keylo otp NAME` when it
  needs a code. See [Apps Keylo starts](/docs/launch-apps/).

## Set up AWS sign-in codes for you

`keylo mfa setup NAME --provider aws` creates and turns on a virtual MFA device for an AWS IAM user,
and saves its key in the login, in one step.

## Good to know

- Keylo supports time-based codes (TOTP) with SHA-1, SHA-256 or SHA-512, 6 to 8 digits, and any
  time period. That's what almost every site uses. Counter-based codes (HOTP) aren't supported.
- The setup key is a secret field: encrypted, shown only when editing, and synced and backed up like
  any other secret.
- Keeping a password and its second factor in the same place is convenient, but anyone who gets into
  Keylo has both. For your most important accounts, you may want a separate authenticator app.
