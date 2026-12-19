# Store listing text

Copy these into the Chrome Web Store, Microsoft Edge Add-ons and Firefox Add-ons (AMO) forms.
Images are in `images/` (made by `make-images.py`). Permission reasons are in `permissions.md`.

## Basics

| Field | Value |
|---|---|
| Name | Keylo (from the manifest) |
| Short description / summary | Fill logins and passkeys from Keylo, only on the site each is saved for, and suggest strong passwords. Needs the Keylo desktop app. (131 characters: from the manifest in Chrome and Edge; paste it as the AMO summary, which allows 250) |
| Category | Chrome: **Make Chrome Yours → Privacy & Security** (or Productivity → Tools). Edge: **Productivity**. AMO: **Privacy & Security** |
| Language | English (United States) |
| Website / homepage | https://keylo.dev |
| Support URL | https://keylo.dev/support/ |
| Privacy policy URL | https://keylo.dev/privacy/ |
| Source code | https://github.com/tulde23/keylo (MIT License) |
| Single purpose (Chrome, Edge) | Keylo fills, saves and suggests website logins and passkeys from the Keylo password manager app on the user's own computer. |
| Mature content | No |
| Price | Free, no in-app purchases |

## Detailed description

Chrome allows up to 16,000 characters, Edge 250 to 10,000. This is about 1,600.

```text
Keylo is a free, open-source password manager for your computer and phone. This extension fills your Keylo logins in the browser.

Keylo offers a login only on the site it's saved for, and fills only when you click. A lookalike site, a different domain or an insecure page gets nothing. That's your main protection against phishing.

What it does
• Fill logins: click the Keylo button in a sign-in field, or press Ctrl+Shift+L (Cmd+Shift+L on a Mac). Your one-time code goes in too, if the login has one.
• Suggest strong passwords on sign-up and change-password forms, following the site's rules. Keylo saves the new password before you submit, so it's never lost.
• Save after you sign in: when you sign in with a password Keylo doesn't have yet, it offers to save or update it.
• Passkeys: save and use passkeys on sites that support them, kept in Keylo.
• Search all your logins from the toolbar and copy a username or password.
• Logins and passkeys only, for now: credit cards stay in the Keylo app, where you can copy them.

How it keeps you safe
• Your passwords stay in the Keylo app on your computer, encrypted. The extension doesn't keep them.
• Each browser is linked once: the extension and the app show the same code, and you approve it with Windows Hello, Touch ID or your system password.
• The extension has no server, no account and no analytics. It talks only to the Keylo app on the same computer.
• Every fill is recorded in Keylo's Activity.

You need the Keylo desktop app (Windows, macOS or Linux). Get it free at https://keylo.dev. Then click the Keylo button in your toolbar and choose "Link this browser".

Keylo is open source under the MIT License: https://github.com/tulde23/keylo
```

## Notes for reviewers

Paste into Chrome's "Additional information" / test instructions, Edge's "Notes for certification"
and AMO's "Notes to reviewer".

```text
Keylo is a password manager. The extension holds no passwords: it talks to the Keylo desktop app over native messaging (host "dev.keylo.browser"), which the app registers when it starts.

To test:
1. Install Keylo from https://keylo.dev/#download (Windows, macOS or Linux) and open it. Create a vault when asked.
2. In Keylo, add a Login (for example for https://github.com/login) with any username and password.
3. Click the Keylo button in the browser toolbar and choose "Link this browser". Check the code matches the one in the Keylo app and approve it.
4. Open the sign-in page. Click the Keylo button in the username field and pick the login.

All code is in the package, unminified, with no remote code, eval or bundler. Source: https://github.com/tulde23/keylo/tree/main/browser (the package is browser/extension plus browser/manifest.firefox.json for Firefox, built by browser/package.sh). Privacy policy: https://keylo.dev/privacy/
```

## Data use disclosures

The extension reads sign-in forms and sends them, with the page's address, to the Keylo app on the
same computer. Nothing goes to us or any server. Mozilla counts data sent to a native app as
handled outside the browser, so we disclose it everywhere, the same way.

### Chrome Web Store: Privacy practices tab

- **Single purpose:** as above.
- **Permission justifications:** `permissions.md`.
- **Are you using remote code?** No, I am not using remote code.
- **What user data do you plan to collect?** Tick:
  - **Authentication information** (passwords, usernames and one-time codes: filled into, or read
    from, sign-in forms the user sends, to offer saving them)
  - **Website content** (the sign-in form's fields, labels and buttons)
  - **Web history** (the address of the page with the form, to find that site's logins; not kept)
  Leave the others unticked (personally identifiable info, health, financial, personal
  communications, location, user activity).
- **Certify** all three: not sold to third parties; not used or transferred for purposes unrelated
  to the single purpose; not used or transferred to determine creditworthiness or for lending.
- **Privacy policy URL:** https://keylo.dev/privacy/

### Microsoft Edge Add-ons

- **Does your extension access, collect or transmit personal information?** Yes. Use the same text:
  it handles authentication information and website content, sends them only to the Keylo app on
  the same computer, and never to a server.
- **Privacy policy URL:** https://keylo.dev/privacy/
- **Website / support:** https://keylo.dev and https://keylo.dev/support/
- **Search terms** (up to 7): password manager, passwords, passkeys, autofill, login, 2FA, security

### Firefox Add-ons (AMO)

- The manifest declares `data_collection_permissions.required`: `authenticationInfo`,
  `browsingActivity` and `websiteContent`. Firefox shows these when someone adds the extension.
- **Privacy policy:** paste the "The browser extension" section of https://keylo.dev/privacy/ into
  the add-on's Privacy Policy field (AMO wants the text, not only a link), or link to it.
- **License:** MIT License.
- **Does it require payment, an account or other software?** Tick **Requires other software** (the
  Keylo desktop app). No payment, no account.
