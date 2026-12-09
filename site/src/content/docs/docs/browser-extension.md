---
title: Browser extension
description: Fill your Keylo logins in Chrome, Edge and Brave, only on the site each one is saved for, through the Keylo app on your computer.
---

The Keylo extension fills your saved logins in Chrome, Edge and Brave. It offers a login only on the
site it's saved for, and fills only when you click. Your one-time code goes in too, if the login has
one.

The extension doesn't keep your passwords. It asks the Keylo app on your computer each time, and the
app decides what goes out. So the Keylo app has to be installed, and open, for the extension to work.

Your phone doesn't need the extension. Keylo fills logins there through the phone's own autofill. See
[Mobile app](/docs/mobile-app/).

## How it works

When you click **Fill**, the extension asks a small helper, the `keylo` command that came with Keylo.
The browser starts it for Keylo's extension only. The helper passes the request to the Keylo app.
The app checks that this browser is linked and that the login belongs to the page. Then it sends the
username and password back to fill the form.

<figure class="diagram" data-diagram="browser-path">
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 820 300" role="img" aria-label="The page asks the Keylo extension. The extension asks keylo, the helper the browser starts for Keylo&#x27;s extension only. keylo passes the request to the Keylo app over a local channel, after checking it&#x27;s the Keylo app installed beside it. The app checks the link token and that the login belongs to the page, and asks you to unlock if needed. The username and password go back the same way, into the page only.">
<defs><marker id="browser-path-a" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#C4B5FD"/></marker><marker id="browser-path-r" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#F87171"/></marker><marker id="browser-path-m" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#8C869B"/></marker></defs>
<rect x="10" y="10" width="300" height="170" rx="14" fill="none" stroke="#A78BFA" stroke-width="1.5" stroke-dasharray="7 5"/>
<text x="24" y="32" font-size="12.5" fill="#C4B5FD" text-anchor="start" font-weight="600">Your browser</text>
<rect x="30" y="44" width="120" height="64" rx="10" fill="#1D1A27" stroke="#3A3548" stroke-width="1"/>
<text x="90" y="72" font-size="13" fill="#F4F2FA" text-anchor="middle" font-weight="600">Sign-in page</text>
<text x="90" y="89" font-size="11.5" fill="#B8B2C8" text-anchor="middle">github.com</text>
<rect x="170" y="44" width="124" height="64" rx="10" fill="#1D1A27" stroke="#3A3548" stroke-width="1"/>
<text x="232" y="72" font-size="13" fill="#F4F2FA" text-anchor="middle" font-weight="600">Keylo</text>
<text x="232" y="89" font-size="11.5" fill="#B8B2C8" text-anchor="middle">extension</text>
<rect x="350" y="44" width="150" height="64" rx="10" fill="#1D1A27" stroke="#3A3548" stroke-width="1"/>
<text x="425" y="64" font-size="13" fill="#F4F2FA" text-anchor="middle" font-weight="600">keylo</text>
<text x="425" y="81" font-size="11.5" fill="#B8B2C8" text-anchor="middle">the helper the</text>
<text x="425" y="98" font-size="11.5" fill="#B8B2C8" text-anchor="middle">browser starts</text>
<rect x="560" y="30" width="240" height="92" rx="10" fill="#241B3A" stroke="#6D28D9" stroke-width="1.5"/>
<text x="680" y="63" font-size="14" fill="#F4F2FA" text-anchor="middle" font-weight="600">Keylo app</text>
<text x="680" y="82" font-size="12" fill="#B8B2C8" text-anchor="middle">your vault, your prompts,</text>
<text x="680" y="99" font-size="12" fill="#B8B2C8" text-anchor="middle">Activity</text>
<path d="M152,66 L166,66" fill="none" stroke="#C4B5FD" stroke-width="1.6" marker-end="url(#browser-path-a)"/>
<path d="M296,66 L346,66" fill="none" stroke="#C4B5FD" stroke-width="1.6" marker-end="url(#browser-path-a)"/>
<text x="331" y="40" font-size="12" fill="#D0CBDD" text-anchor="middle" stroke="#17151F" stroke-width="4" paint-order="stroke">Fill</text>
<path d="M502,66 L556,66" fill="none" stroke="#C4B5FD" stroke-width="1.6" marker-end="url(#browser-path-a)"/>
<text x="529" y="38" font-size="12" fill="#D0CBDD" text-anchor="middle" stroke="#17151F" stroke-width="4" paint-order="stroke">local</text>
<path d="M556,92 L502,92" fill="none" stroke="#8C869B" stroke-width="1.6" marker-end="url(#browser-path-m)"/>
<path d="M346,92 L296,92" fill="none" stroke="#8C869B" stroke-width="1.6" marker-end="url(#browser-path-m)"/>
<path d="M166,92 L152,92" fill="none" stroke="#8C869B" stroke-width="1.6" marker-end="url(#browser-path-m)"/>
<text x="30" y="136" font-size="12" fill="#B8B2C8" text-anchor="start">Values come back for one fill,</text>
<text x="30" y="154" font-size="12" fill="#B8B2C8" text-anchor="start">go into the page, and aren’t kept.</text>
<rect x="350" y="196" width="450" height="92" rx="10" fill="#1A1527" stroke="#3B2A63" stroke-width="1"/>
<text x="575" y="220" font-size="13" fill="#F4F2FA" text-anchor="middle" font-weight="600">The app checks, every time</text>
<text x="575" y="238" font-size="12" fill="#B8B2C8" text-anchor="middle">the request is from keylo beside it, for Keylo’s extension</text>
<text x="575" y="256" font-size="12" fill="#B8B2C8" text-anchor="middle">this browser is linked (its token)</text>
<text x="575" y="273" font-size="12" fill="#B8B2C8" text-anchor="middle">the login belongs to this page’s site; unlock if needed</text>
<path d="M680,124 L680,192" fill="none" stroke="#8C869B" stroke-width="1.6" marker-end="url(#browser-path-m)"/>
<rect x="10" y="196" width="300" height="92" rx="10" fill="#14121B" stroke="#2A2635" stroke-width="1"/>
<text x="160" y="220" font-size="13" fill="#D0CBDD" text-anchor="middle" font-weight="600">Linking, once per browser</text>
<text x="160" y="238" font-size="12" fill="#D0CBDD" text-anchor="middle">the extension and Keylo show</text>
<text x="160" y="256" font-size="12" fill="#D0CBDD" text-anchor="middle">the same code; you approve it</text>
<text x="160" y="273" font-size="12" fill="#D0CBDD" text-anchor="middle">in Keylo with your identity check</text>
</svg>
<figcaption>The page never talks to Keylo. The Keylo app decides what goes out, one fill at a time.</figcaption>
</figure>

The values travel only for that one fill. They aren't kept in the browser, and the page never talks
to Keylo itself.

## Add the extension

The extension isn't in the browser stores yet. To try it now:

1. Download `keylo-VERSION-browser-chrome.zip` from the
   [latest release](https://github.com/tulde23/keylo/releases/latest) and unzip it into a folder that
   can stay where it is.
2. Open the extensions page: `chrome://extensions`, `edge://extensions` or `brave://extensions`.
3. Turn on **Developer mode**, choose **Load unpacked**, and pick the unzipped folder.
4. Pin the Keylo button to the toolbar, so it's easy to reach.

Keylo sets up each browser it finds when the app starts, so the extension can reach it. If the
extension says it can't reach Keylo, open the Keylo app once, or run `keylo browser connect`. Then
restart the browser.

## Link your browser

The first time, you link the browser to Keylo. You do this once for each browser profile.

1. Click the Keylo button in the toolbar and choose **Link this browser**.
2. The extension shows a short code, like `KQP-427`. The Keylo app opens and asks
   **Link Google Chrome?** with a code.
3. Check that the two codes match. Then choose **Link** and confirm with Windows Hello, Touch ID or
   your system password.

If the codes don't match, choose **Don't link**. Something other than your browser is asking.

Keylo keeps a list of linked browsers in **Settings → Browser**, with when each was last used. Choose
**Unlink** to cut one off. It has to be linked again before it can fill anything.

## Fill a login

On a sign-in page, use any of these:

- **The Keylo button** in the toolbar lists this site's logins. Choose **Fill**.
- **The Keylo icon** in the username or password field opens the same list right there.
- **The shortcut** `Ctrl+Shift+L` (`Cmd+Shift+L` on a Mac) fills the site's login right away when
  there's only one. If there are several, it opens the list.

If the login has a [one-time code](/docs/one-time-codes/), Keylo fills the current code into the
page's code field too. On a sign-in that asks for the code on its own page, fill again there.

If Keylo is locked, the extension says so. Choose **Unlock**, and Keylo asks for your identity check.
If you set Keylo to ask every time, it asks before each fill too.

The toolbar button also makes a strong password for you to copy. It doesn't save it yet: add it to
Keylo once you've used it.

## How site matching protects you

A phishing page can look exactly like your bank. It can't have your bank's address. Keylo offers a
login only on a page whose address belongs to the same site as the login's saved website:

- `github.com` fills on `github.com` and on `gist.github.com`.
- It never fills on `github.com.evil.io`, `evilgithub.com` or `github.co`.
- Sites that host other people's pages are kept apart. A login for `you.github.io` never fills on
  `someone-else.github.io`.
- The page must use `https`. Plain `http` is allowed only on your own computer (`localhost`), for
  sites you're building.
- A login saved with a port, like `https://example.com:8443`, fills only on that port.
- An IP address, like `192.168.1.10`, matches only itself.

Keylo checks this in the app, not just in the extension. So even a changed extension can't get a
login for a site it doesn't belong to. If Keylo doesn't offer a login on a page where you expected
it, stop and check the address.

Keylo uses the same rules on your phone, so a login fills in the same places everywhere.

## What you'll see in Activity

Each fill shows in **Activity** as **You · Google Chrome** (or your browser's name), with the login
it used. Linking and unlinking a browser show there as settings changes.

## App-only secrets

A login set to [Keylo app only](/docs/app-only/) still fills in a linked browser. The fill is your own
click, like a click in the Keylo app. Agents and the `keylo` command still can't use it.

## Permissions, and why

| Permission | Why the extension needs it |
|---|---|
| Talk to programs on your computer (`nativeMessaging`) | To reach the Keylo app, through the `keylo` helper. |
| Read and change sites (on `https` pages and `localhost`) | To find sign-in fields and show the Keylo icon in them. It reads no page content beyond the form fields. |
| The active tab, and running a script in it (`activeTab`, `scripting`) | To fill the form on the page you're on, when you ask. |
| Storage (`storage`) | To keep this browser's link token. Nothing else is stored. |

The extension doesn't send anything anywhere else. It has no servers, no analytics and no network
access of its own.

## Safeguards

- **Only your click fills.** The extension fills only on a real click or key press from you. A page
  can't fake one.
- **The menu is out of the page's reach.** The list under the Keylo icon is part of the extension,
  not the page, so the page can't read it or click it for you.
- **No hidden fills.** If a page covers or hides the Keylo menu to trick you into clicking it, the
  extension won't fill (Chrome, Edge and Brave can tell).
- **The page must stay put.** If the tab moves to another site between your click and the fill, Keylo
  doesn't fill.
- **No fills in automated browsers.** If the browser is controlled by an AI agent or a test tool,
  the extension won't fill.
- **Top frame only.** It fills the page itself, never a frame embedded in it.
- **Only Keylo's extension.** The Keylo app answers only Keylo's own extension, through the `keylo`
  command installed beside it, and only with a valid link.

## Turn it off

- **Unlink a browser:** **Settings → Browser → Unlink** in the Keylo app.
- **Stop a browser from starting `keylo`:** **Settings → Browser**, then **Turn off** next to the
  browser. Or run `keylo browser disconnect chrome`. It stays off until you choose **Set up** or run
  `keylo browser connect chrome`.
- **Remove the extension** from the browser's extensions page.

See `keylo browser` in the [CLI reference](/docs/reference/cli/).

## Not yet

This is the first version. It doesn't yet:

- offer to save or update a password after you sign in;
- fill a new password into a sign-up form;
- fill logins that live in [another vault](/docs/linked-vaults/), or fill inside embedded frames;
- sign in with passkeys in the browser;
- come from the browser stores, or for Firefox and Safari. A Firefox build is in the release for
  testing.
