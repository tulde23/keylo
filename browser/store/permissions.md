# Permissions, and why Keylo needs each one

Paste these into each store's form: the Chrome Web Store's **Privacy practices** tab, Edge Add-ons'
**Properties / Privacy** page, and the AMO reviewer notes. Each one is under 1,000 characters.

The same permissions are in `browser/extension/manifest.json` (Chrome, Edge, Brave, Safari) and
`browser/manifest.firefox.json` (Firefox). The audit below was done in December 2026 against the
code in `browser/extension/`.

## Single purpose

> Keylo fills, saves and suggests website logins and passkeys from the Keylo password manager app on
> the user's own computer.

## nativeMessaging

> Keylo keeps passwords in the Keylo desktop app, not in the browser. The extension uses native
> messaging to talk to that app, through the small "keylo" helper the app installs and registers for
> Keylo's extension ids only. Every fill, save and passkey request goes to the app on the same
> computer, which checks the page's site and asks the user to unlock when needed. Nothing is sent over
> the internet.

Used in `keylo.js` (`chrome.runtime.sendNativeMessage`).

## Host access: all websites (content scripts on `https://*/*` and `http://*/*`)

> A password manager has to work on any site the user has an account with, and we can't know those
> sites in advance. The content scripts find sign-in, sign-up and password-change fields, show the
> Keylo button in them, and fill them when the user clicks. They read only the form: its fields,
> labels, buttons, heading and where it sends to, and the username and password the user sends, so
> Keylo can offer to save them. They also offer Keylo when a site asks for a passkey. Plain http pages
> are included because routers, printers and other devices on the user's own network often sign in
> over http; Keylo fills there only after the user approves it in the desktop app.

The passkey scripts (`passkey-page.js`, `passkey-bridge.js`) run only on `https` pages and on
`localhost`, where browsers allow passkeys. `fields.js`, `keylo.js` and `inline.js` run on all
`https` and `http` pages.

## activeTab

> When the user clicks the Keylo toolbar button, its right-click menu or its keyboard shortcut, Keylo
> fills or suggests a password in the page they're on. activeTab lets it do that even where the user
> has limited the extension's site access (Chrome's "On click" setting, Firefox's per-site
> permissions).

## scripting

> If the page's form is in a frame where Keylo's content script isn't running (for example after the
> user changed the extension's site access), Keylo injects its fill function into that one frame to
> fill the login the user picked. It injects only code that ships inside the extension, never code
> from anywhere else.

Used in `keylo.js` (`chrome.scripting.executeScript` with the bundled `fillForm` function).

## storage

> Keeps the token that links this browser to the user's Keylo app, the sites where the user chose
> "Never" for saving logins, and, for up to two minutes in the browser's memory (storage.session),
> a login the user just sent while Keylo offers to save it. No passwords are kept in the browser.

## contextMenus

> Adds "Suggest a password" and "Fill a login", under "Keylo", to the right-click menu of text fields.

## Remote code

> No. All of Keylo's code is in the package. It loads no scripts from the internet and uses no eval
> or new Function. Its source is public, unminified, at https://github.com/tulde23/keylo/tree/main/browser.

## What was removed or narrowed

Nothing was unused: every permission above is called in the code. Alternatives we considered:

- **Optional host permissions** (ask per site): a password manager would have to ask on every site
  before it could even show its button, and fills in frames from other sites would fail. Users who
  want this can already limit site access in the browser, and activeTab keeps fills working on click.
- **Dropping `http://*/*`**: it would stop fills on routers and other devices on the user's own
  network, which Keylo supports with an approval in the app. Match patterns can't express "private
  addresses only".
- **`tabs`**: not requested. Keylo reads only the active tab's address, which content scripts and
  activeTab already allow.
- **Firefox private windows**: Firefox doesn't run the extension there unless the user allows it. When
  it does, Keylo doesn't keep the "Never" list for sites visited in a private window.
