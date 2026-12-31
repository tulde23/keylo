---
title: Browser extension
description: Fill your Keylo logins and get strong new passwords in Chrome, Edge, Brave, Firefox and Safari, only on the site each login is saved for, through the Keylo app on your computer.
---

The Keylo extension fills your saved logins in Chrome, Edge, Brave and Firefox, and in Safari on a Mac. It offers a login only on the
site it's saved for, and fills only when you click. Your one-time code goes in too, if the login has
one. On a sign-up form, it suggests a strong password and saves it in Keylo before you submit. It
can also fill in a new [email alias](#use-a-new-email-alias), so each site gets its own address.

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

Safari doesn't start helpers. There, the extension comes inside Keylo.app, and a small part of Keylo
that Safari runs (an app extension) passes each request to the Keylo app. It checks first that the
app answering is the Keylo it came in, and the Keylo app answers only that app extension.

## Add the extension

### Safari on a Mac

The extension comes with Keylo, so there's nothing to download.

1. Install Keylo and open it once.
2. In Safari, choose **Safari → Settings**, then **Extensions**, and turn on **Keylo**.
3. Let it work on websites: choose **Edit Websites…** and set **Other websites** to **Allow**.
   Otherwise Safari asks on each site, and the Keylo mark doesn't show in fields until you allow it.

Then [link Safari](#link-your-browser) from the Keylo button in the toolbar. Safari needs version
18.4 or later.

If the Keylo button says Keylo isn't open while it is, open Keylo's **Settings → Browser**. When
macOS blocks Keylo from the folder Safari reaches it through, the **Safari** row says so. Click
**Fix**, and choose **Allow** if macOS asks. This can happen after someone chose **Don't Allow**
when macOS asked whether Keylo may access data from other apps.

### Chrome, Edge and Brave

1. Open Keylo in your browser's store:
   - Chrome or Brave: [Keylo in the Chrome Web Store](https://chromewebstore.google.com/detail/keylo/fnfmechocffgfcokphippppedfeajcfa),
     then choose **Add to Chrome** (Brave's button says **Add to Brave**).
   - Edge: [Keylo in Edge Add-ons](https://microsoftedge.microsoft.com/addons/detail/keylo/knkphfnnkjpmhlhbhnbdafmlhhfjgdjd), then choose **Get**.
2. Pin the Keylo button to the toolbar, so it's easy to reach.

To try a newer build before it reaches the store, load it yourself:

1. Download [`keylo-VERSION-browser-chrome.zip`](/download/browser-chrome) from the latest release
   and unzip it into a folder that can stay where it is.
2. Open the extensions page: `chrome://extensions`, `edge://extensions` or `brave://extensions`.
3. Turn on **Developer mode**, choose **Load unpacked**, and pick the unzipped folder.
4. Pin the Keylo button to the toolbar.

A copy you load yourself doesn't update itself. Load the new zip after each release, or switch to the
store version. Each copy is linked on its own.

### Updates

The store version updates itself. Browsers check for updates every few hours, and each store
reviews a new version first, which can take a few days. To update now, open your browser's
extensions page, turn on **Developer mode** and choose **Update**. Firefox: **Check for Updates** in
the gear menu on `about:addons`. Safari's extension updates with the Mac app.

The Keylo app updates on its own schedule, so for a while one can be newer than the other. That's
fine almost always. When one is too old for the other, the Keylo button says which to update:
**Update the Keylo extension** or **Update the Keylo app**.

Keylo sets up each browser it finds when the app starts, so the extension can reach it. If the
extension says **Keylo isn't set up in this browser yet**, open the Keylo app once, or run
`keylo browser connect`. Then restart the browser and choose **Try again**.

### Firefox

Open [Keylo on Firefox Add-ons](https://addons.mozilla.org/firefox/addon/keylo/) and choose
**Add to Firefox**. Mozilla signs it, and Firefox keeps it up to date. It needs Firefox 140 or later.

To try a newer build, load it yourself. It stays until Firefox restarts:

1. Download `keylo-VERSION-browser-firefox.zip` from the
   [latest release](https://github.com/tulde23/keylo/releases/latest) and unzip it.
2. Open `about:debugging#/runtime/this-firefox` and choose **Load Temporary Add-on…**.
3. Pick `manifest.json` in the unzipped folder.

If the Keylo mark doesn't show in sign-in fields, open `about:addons`, choose Keylo, and check that
**Access your data for all websites** is on in its **Permissions** tab.

## Link your browser

The first time, you link the browser to Keylo. You do this once for each browser profile.

1. Click the Keylo button in the toolbar and choose **Link this browser**.
2. The extension shows a short code, like `KQP-427`. The Keylo app opens and asks
   **Link Google Chrome?** with a code.
3. Check that the two codes match. Then choose **Link** and confirm with Windows Hello, Touch ID or
   your system password.

If the codes don't match, choose **Don't link**. Something other than your browser is asking.

The code works for 5 minutes. Choose **Cancel** in the extension to stop waiting. If the code
expires, choose **Try again** for a new one.

Keylo keeps a list of linked browsers in **Settings → Browser**, with when each was last used. Choose
**Unlink** to cut one off. It has to be linked again before it can fill anything.

Removing the extension doesn't tell Keylo, so its link stays in the list. It can't be used, because
its token went with the extension. When you add the extension again and link it, Keylo offers to
replace the earlier link for that browser. A link not used for 30 days is marked **Not used
lately**: unlink it if that browser no longer has the extension.

## The Keylo popover

On a sign-in page, the Keylo mark (the Keylo logo) sits inside the username or password field. Click it, or press
`↓` in the field, and Keylo's popover opens right under it. The mark shows even when the Keylo app isn't open, or
this browser isn't linked yet: clicking it starts Keylo, or offers **Link this browser**. A small dot on
the mark means Keylo isn't open, isn't linked yet, or is locked.

The mark stays out of the site's way. It moves aside for the site's own buttons in the field (like
**Show**), sits on the left in right-to-left languages, and hides when the field scrolls out of view.
A field too small to hold it gets the mark just outside, while you're in the field. On a site with
no saved login, the mark shows faintly while you're in the field, so you can still search.

You don't have to click the mark. When you click or tab into an empty sign-in field on a site where you
have a saved login, the popover opens by itself. It just lists your logins. Nothing is filled, and
no Windows Hello or Touch ID prompt appears until you choose one. If Keylo is locked, it opens with
**Unlock**, which asks only when you click it. Start typing or press `Esc`, and it closes until you
leave the field. It doesn't open when the site moves the cursor into a field on its own, or on a
page Keylo flagged as a lookalike. To open it only from the mark, click the Keylo button in the
toolbar, choose **⋯**, and turn off **Show my logins when I click in a sign-in field**.

- **The site, checked.** The green pill at the top names the site Keylo checked. Only logins saved
  for that site are listed, so a lookalike page shows none.
- **Best match first.** The login you used last on this site is at the top and highlighted. A
  **2FA** tag means Keylo fills the one-time code too.
- **One click fills.** The username, password and code go in together. Keylo may ask for Windows
  Hello, Touch ID or your system password first, as the app does. While it waits, the popover says
  **Confirm with Windows Hello in Keylo…**. The prompt is always in Keylo, never on the page.
- **Keyboard.** `↑` and `↓` choose a login, `Enter` fills it, and `Esc` closes the popover.
- **Search.** **Search** finds any of your logins by name, username or site. It's the same forgiving
  search as the app: nicknames like `amex` and small typos still find the login (see
  [Search](/docs/concepts/#search)). A search result is never filled on a page it isn't saved for. You can only copy its username or password: click the result or press `Enter` to copy the password, or use the buttons beside it. Keylo puts
  it on the clipboard and clears it after the usual time (30 seconds unless you changed it).
- **Light and dark** follow your system, in the same colors as the Keylo app.

The popover also tells you when Keylo is locked (**Unlock with Windows Hello**), when this browser
isn't linked yet (it shows the link code), when there's no login for the site (with **Search your
logins**), and when the Keylo app isn't open (it starts Keylo for you; **Open Keylo** tries again if
it doesn't start). If something else goes wrong, it says what happened, with **Try again**.

The toolbar button opens the same popover for the tab you're on. On a tab that isn't a website, like
a new tab, it says so, and you can still search for a login and copy it.

## Fill a login

On a sign-in page, use any of these:

- **The Keylo mark** in the username or password field opens the popover. Choose a login.
- **The Keylo button** in the toolbar opens the same list.
- **Right-click** a field and choose **Keylo**, then **Fill a login**. This works on any field, even
  one Keylo didn't recognize.
- **The shortcut** `Ctrl+Shift+L` (`Cmd+Shift+L` on a Mac) fills the site's login right away when
  there's only one. If there are several, it opens the list. If the browser won't open it, a note on
  the page asks you to click the Keylo button instead.

If the login has a [one-time code](/docs/one-time-codes/), Keylo fills the current code into the
page's code field too. On a sign-in that asks for the code on its own page, fill again there.

If Keylo is locked, the popover says so. Choose **Unlock**, and Keylo asks for your identity check.
If you set Keylo to ask every time, it asks before each fill too.

## Suggest a new password

On a sign-up or change-password form, Keylo suggests a strong password. Spotting a sign-up field
doesn't always work, so there are four ways to get one, and three of them work on any field:

1. **In the field.** When Keylo spots a new-password field, the Keylo mark in it opens the
   suggestion. If Keylo isn't sure whether a field is for signing in or signing up, the popover
   offers both.
2. **Right-click** any field and choose **Keylo**, then **Suggest a password**.
3. **The shortcut** `Ctrl+Shift+G` (`Cmd+Shift+G` on a Mac) opens the suggestion under the field
   you're in. If you're not in a field, a note on the page says to click in one first.
4. **The toolbar button.** Choose **New password**, then **Fill into this field** (the field you last
   clicked in on the page) or **Copy**. If you haven't clicked in a field yet, it offers only
   **Copy**. Keylo clears the clipboard after the usual time.

The popover shows the password, how strong it is, and a button for another one. **Use this password**
fills it into the field and into the confirm field next to it. **Copy** puts it on the clipboard.

Keylo spots a new-password field when:

- the site marks it (`autocomplete="new-password"`);
- the form has two password fields (new and confirm), or three (current, new and confirm);
- the field's name or label, or the form's buttons and heading, say things like **Create account**,
  **Sign up**, **Register**, **Join** or **Confirm password**;
- it appears later, in a step-by-step form or a single-page app;
- it sits inside a web component with an open shadow root;
- it switches between text and password with a show/hide button.

Keylo follows the site's rules, so the password is accepted the first time. It keeps the field's
length limits and the site's `passwordrules` (which characters are required or allowed). If the field
has a `pattern`, Keylo tries a few passwords until one fits. If none does, it says so.

You can change both shortcuts on your browser's shortcut page (`chrome://extensions/shortcuts`).

### Never lose a new password

The moment Keylo fills a suggested password, it saves it in Keylo as a draft login for the site,
before you submit the form. If the sign-up fails or the page reloads, the password is still in
Keylo. The popover says **Saved to Keylo as a draft**.

- The draft is a Login in the **Drafts** folder, named after the site (like `Drafts/example.com`).
  Its website is the page's address. If the page's username or email field has something in it,
  that's saved too.
- Its notes say which browser suggested it, and when. Another suggestion on the same site updates
  the same draft.
- When you send the form and the password works, Keylo offers to keep it (see
  [Save a login after you sign in](#save-a-login-after-you-sign-in)). It moves out of Drafts, with
  the username. Saving the draft shows in **Activity**.

Keylo saves the draft through the app, like any secret you add. If it can't save the draft, for
example because Keylo is locked, the popover stays open and says so. Choose **Unlock and save**, or
**Copy** the password so you don't lose it.

## Use a new email alias

An email alias is an address that forwards to your inbox. Give each site its own, and you can tell
who shared or leaked it, and turn that one off without changing your real address. Keylo makes one
for you when you sign up, through an alias service you already use:

- [Addy.io](https://addy.io)
- [SimpleLogin](https://simplelogin.io)
- [Fastmail](https://www.fastmail.com) (Masked Email)
- [Firefox Relay](https://relay.firefox.com)
- [DuckDuckGo Email Protection](https://duckduckgo.com/email/)

<figure class="diagram" data-diagram="email-alias-path">
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 820 200" role="img" aria-label="On a sign-up page, the Keylo extension asks the Keylo app for a new email alias. The app holds the alias service&#x27;s API key and asks you first. It sends the key and the site&#x27;s name to the alias service, which makes the address. Only the new address comes back to the extension, which fills it into the email field.">
<defs><marker id="email-alias-path-a" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#C4B5FD"/></marker><marker id="email-alias-path-r" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#F87171"/></marker><marker id="email-alias-path-m" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#8C869B"/></marker></defs>
<rect x="10" y="10" width="300" height="120" rx="14" fill="none" stroke="#A78BFA" stroke-width="1.5" stroke-dasharray="7 5"/>
<text x="24" y="32" font-size="12.5" fill="#C4B5FD" text-anchor="start" font-weight="600">Your browser</text>
<rect x="30" y="44" width="120" height="64" rx="10" fill="#1D1A27" stroke="#3A3548" stroke-width="1"/>
<text x="90" y="72" font-size="13" fill="#F4F2FA" text-anchor="middle" font-weight="600">Sign-up page</text>
<text x="90" y="89" font-size="11.5" fill="#B8B2C8" text-anchor="middle">example.com</text>
<rect x="170" y="44" width="124" height="64" rx="10" fill="#1D1A27" stroke="#3A3548" stroke-width="1"/>
<text x="232" y="72" font-size="13" fill="#F4F2FA" text-anchor="middle" font-weight="600">Keylo</text>
<text x="232" y="89" font-size="11.5" fill="#B8B2C8" text-anchor="middle">extension</text>
<rect x="350" y="30" width="200" height="92" rx="10" fill="#241B3A" stroke="#6D28D9" stroke-width="1.5"/>
<text x="450" y="63" font-size="14" fill="#F4F2FA" text-anchor="middle" font-weight="600">Keylo app</text>
<text x="450" y="82" font-size="12" fill="#B8B2C8" text-anchor="middle">holds the API key,</text>
<text x="450" y="99" font-size="12" fill="#B8B2C8" text-anchor="middle">asks you first</text>
<rect x="610" y="30" width="190" height="92" rx="10" fill="#1D1A27" stroke="#3A3548" stroke-width="1"/>
<text x="705" y="64" font-size="13" fill="#F4F2FA" text-anchor="middle" font-weight="600">Alias service</text>
<text x="705" y="81" font-size="11.5" fill="#B8B2C8" text-anchor="middle">Addy.io, SimpleLogin,</text>
<text x="705" y="98" font-size="11.5" fill="#B8B2C8" text-anchor="middle">Fastmail, Relay, Duck</text>
<path d="M152,66 L166,66" fill="none" stroke="#C4B5FD" stroke-width="1.6" marker-end="url(#email-alias-path-a)"/>
<path d="M296,66 L346,66" fill="none" stroke="#C4B5FD" stroke-width="1.6" marker-end="url(#email-alias-path-a)"/>
<path d="M552,66 L606,66" fill="none" stroke="#C4B5FD" stroke-width="1.6" marker-end="url(#email-alias-path-a)"/>
<text x="579" y="56" font-size="12" fill="#D0CBDD" text-anchor="middle" stroke="#17151F" stroke-width="4" paint-order="stroke">key, site</text>
<path d="M606,92 L552,92" fill="none" stroke="#8C869B" stroke-width="1.6" marker-end="url(#email-alias-path-m)"/>
<text x="579" y="112" font-size="12" fill="#D0CBDD" text-anchor="middle" stroke="#17151F" stroke-width="4" paint-order="stroke">address</text>
<path d="M346,92 L296,92" fill="none" stroke="#8C869B" stroke-width="1.6" marker-end="url(#email-alias-path-m)"/>
<path d="M166,92 L152,92" fill="none" stroke="#8C869B" stroke-width="1.6" marker-end="url(#email-alias-path-m)"/>
<text x="30" y="160" font-size="12" fill="#B8B2C8" text-anchor="start">Only the new address comes back to the page.</text>
<text x="30" y="178" font-size="12" fill="#B8B2C8" text-anchor="start">The API key never leaves the Keylo app.</text>
</svg>
<figcaption>The extension asks; the Keylo app makes the alias with the key and sends back only the address.</figcaption>
</figure>

**Connect the service once.** In the Keylo app, open **Settings**, then **Browser**, and find
**Email aliases**. Choose your service, then the secret that holds its API key, or choose **New
secret for the key…** and paste the key. The section says where to find the key for each service.
For Addy.io, also enter the domain your aliases end in, like `anonaddy.me`. Then choose **Connect**
and approve it. **Test the key** checks the key without making an alias (DuckDuckGo has no way to do
that). **Turn off** stops making aliases and leaves the key in Keylo.

**Use it.** When the extension suggests a new password on a sign-up form, the popover also shows
**Use a new email alias**. Choose it, and Keylo asks the service for a new address for the site and
fills it into the form's email field (and its confirm field, if there is one). If the form has no
email field Keylo can find, it says so. If the address can't be filled, Keylo shows it with **Copy**.
Each click makes one new address, so the button goes away once it has made one.

The API key never reaches your browser. The Keylo app makes the request with the key and sends the
extension only the new address. Like filling a login, it needs your identity check, or an unlocked
session. Keylo won't do it on an insecure (`http`) page, and on a [flagged page](#warnings-about-lookalike-sites)
only after you approve it in Keylo's window. A key secret Keylo makes for you can only be sent to that
service (a [site rule](/docs/egress-and-command-rules/)). If you pick a secret with site rules of its
own, they must allow the service.

Keylo tells the service which site the alias is for, so you can find it in the service's list later.
Each new alias shows in **Activity** on the key secret, like **Made an email alias for example.com in
Google Chrome**.

## Save a login after you sign in

When you sign in, sign up or change a password with a password you typed, Keylo offers to save it
once the page moves on. Its window opens at the top right of the page:

- **Save** when Keylo has no login for this site and username. It's named after the site, like
  `github.com`, or `github.com (work@example.com)` when that's taken.
- **Update** when Keylo's login for this username has another password. The old one stays in the
  login's history.
- **Keep it** when you used a password Keylo suggested. The draft becomes a login.
- **Not now** (or **×**) closes it. **Never for this site** stops the offer there. Choose **Undo**
  right after if you didn't mean it. Keylo doesn't offer when it already has the password.

The offer doesn't take the focus from the page, so pressing `Enter` on the next page never saves by
mistake.

To see the sites where you chose **Never**, click the Keylo button in the toolbar, then **⋯**.
Choose **Remove** next to a site to get the offer there again.

Keylo compares the password with your saved ones inside the app. Saving asks for your identity check
unless you've used it recently. On a two-step sign-in, Keylo remembers the username from the first
step. The password stays in the browser's memory for two minutes at most, never on disk, and Keylo
never offers on a flagged page.

## Passkeys

When a site offers to make a passkey, Keylo's window opens at the top right of the page instead of
the browser's. Choose **Save in Keylo** and confirm with Windows Hello (or your Mac or Linux identity
check). The window says **Saved in Keylo**, then closes. Keylo saves it in your **Passkeys** folder
and syncs it to your other devices, so it works on your phone too.

If Keylo already has a passkey for that account, the button says **Save a new one**. Saving makes a
new passkey, and the site may stop accepting the old one.

When a site asks you to sign in with a passkey and Keylo has one for it, the same window lists them.
Pick one and confirm it's you. A passkey made on your phone works here too.

Choose **×** or **Cancel**, or press `Esc`, to close Keylo's window. The site then shows its other
ways to sign in.

- **Use another option** opens the browser's own window, for a passkey on this device, a phone or a
  security key. Keylo stays out of the way when it has no passkey for the site, isn't running, or
  this browser isn't linked, and when the site asks specifically for a security key or a phone.
- **Suggestions in a field.** Some sites offer passkeys right in the username field. Your Keylo
  passkeys show in the Keylo mark's popover there, beside the browser's own suggestions.
- **Every use asks for your identity check,** whatever your settings say. A passkey tells the site
  you were checked.
- **A page gets passkeys only for its own site.** Keylo takes the site from the browser's address
  for the tab, never from the page. A lookalike page can't use your real site's passkey.
- **Passkeys are always app-only.** Agents, the `keylo` command and `keylo run` never see them.

Passkeys work on `https` pages, and on `http://localhost` for testing.

## Sign-in forms in frames

Some pages show a sign-in form inside a frame: a box that holds a page of its own, often from another
site. A shop's checkout might show its payment company's sign-in, or a bank might use a sign-in
service. Keylo works there too: the mark appears in the frame's fields, and filling, one-time codes,
suggested passwords and saving after you sign in all work.

- **The frame's own site decides.** Keylo offers only the logins saved for the frame's site, the
  same rule as on any page.
- **The toolbar button finds the form,** even when it's in a frame. App Store Connect's sign-in is one
  example. If the page has more than one, Keylo picks the one you last clicked in.
- **Keylo's window opens beside the frame,** not inside it, so a small frame doesn't squeeze it.
  When there's no room beside it, it opens at the top right of the page. Click anywhere else, press
  Esc or choose **×** to close it.
- **A frame from the page's own site** (`login.shop.com` inside `shop.com`) fills like the page
  itself.
- **A frame from another site asks first.** Keylo shows both sites ("This sign-in form is from
  paymentco.com, inside shop.com") and fills only once you choose **Fill**. A fake page can wrap a
  real sign-in frame to look trustworthy, so check that you expect the page to use that site.
- **Don't ask again** fills that pair of sites without asking from then on. Keylo lists the pairs in
  **Settings → Browser**, where **Ask again** removes one. It covers only that frame site inside
  that page site, not the frame inside any other page.
- **Passkeys** work in a frame from the page's own origin (the same address up to the first `/`). In
  a frame from anywhere else, the browser's own passkey window handles them.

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
- A few big companies use one sign-in on several sites, like Microsoft (`live.com`,
  `microsoft.com`, `office.com`), Google (`google.com`, `youtube.com`) and Apple (`apple.com`,
  `icloud.com`). Keylo keeps its own short list of these. A login saved for one is offered on the
  others too, over `https` only, after the logins saved for that site, and marked **from** its own
  site.

Keylo checks this in the app, not just in the extension. So even a changed extension can't get a
login for a site it doesn't belong to. If Keylo doesn't offer a login on a page where you expected
it, stop and check the address.

Keylo uses the same rules on your phone, so a login fills in the same places everywhere.

### Which pages Keylo fills

- **`https` pages:** yes, with the site matching above.
- **Your own computer** (`localhost`, `127.0.0.1`), over plain `http`: yes, for sites you're building.
- **Devices on your home or office network** over plain `http`, like a router at `192.168.1.1` or a
  printer at `printer.local`: only after you approve it in the Keylo app, each time (see below). Anyone
  on your network could see what's sent.
- **Any other plain `http` page:** never. Keylo never fills passwords on insecure pages, and doesn't
  offer to.
- **A form that sends to an insecure address:** never. Before it fills, Keylo checks where the form
  sends what you type. If that's a plain `http` address, Keylo refuses ("This form sends your
  password to an insecure address"). It also refuses a form that sends to a lookalike of one of
  your sites. A form that sends to another ordinary `https` site, like a company's sign-in service,
  is fine.

## Warnings about lookalike sites

Keylo also warns you when a page looks like it's pretending to be one of your sites. It compares the
page with the sites of your own logins. Their names never leave Keylo.

- **The address hides its real site.** In `https://accounts.google.com@hacker.com`, everything
  before the `@` is decoration. The real site is `hacker.com`.
- **One of your sites in someone else's address,** like `google.com.login-secure.xyz` or
  `accounts-google.xyz`.
- **A name one or two letters off,** like `gooogle.com`, or the same name spelled with lookalike
  characters: `g00gle.com`, `rnicrosoft.com`, or letters from another alphabet that look the same.
- **A bare internet address** (like `203.0.113.9`) instead of a site name.
- **Plain `http` on your own network** (see above).

On such a page, the Keylo logo in the field gets a red frame, and the popover shows a red warning, like
**Careful: this isn't google.com. You're on hacker.com.**

Keylo then refuses every password action there: filling a login, copying from search, and filling
or saving a suggested password. The popover lists the logins it would have offered, greyed and marked
**Blocked**. If you're sure, choose one, then **Fill “its name” anyway…**. The Keylo app opens its own window,
**This site may not be who it says it is**, with the real site in large type. **Don't fill** is the
default. If you choose to go ahead, Keylo asks for your identity check every time, and allows only
that one action on that one page, for a minute. Both answers show in **Activity**, like **Filled on
a flagged site (hacker.com, looks like google.com)**.

You can only approve this in the Keylo app, never in the page or the popover alone. On a page where
it can't be approved at all, like an address that hides its real site, the popover only says Keylo
won't fill there.

## What you'll see in Activity

Each fill shows in **Activity** as **You · Google Chrome** (or your browser's name), with the login
it used. So do passwords copied from the popover, drafts Keylo saves, email aliases it makes,
passkeys made and used, logins saved or updated after you sign in, and your answers on flagged pages. A fill into a sign-in frame
from another site says so, with the page's site. Linking and unlinking a browser show there as settings changes.

## App-only secrets

A login set to [Keylo app only](/docs/app-only/) still fills in a linked browser. The fill is your own
click, like a click in the Keylo app. Agents and the `keylo` command still can't use it.

## Permissions, and why

| Permission | Why the extension needs it |
|---|---|
| Talk to programs on your computer (`nativeMessaging`) | To reach the Keylo app, through the `keylo` helper (in Safari, through the app extension inside Keylo.app). |
| Read and change sites (all `https` and `http` pages) | To find sign-in and sign-up fields and show the Keylo mark in them, and to offer Keylo when a site asks for a passkey. It reads no page content beyond the form fields, their labels and the form's buttons and heading, and, when you send a form with a password, its username and password, so Keylo can offer to save them. On plain `http` pages it fills only your own computer, or your network's devices after you approve it in Keylo. |
| The active tab, and running a script in it (`activeTab`, `scripting`) | To fill the form on the page you're on, when you ask. |
| Context menus (`contextMenus`) | For **Suggest a password** and **Fill a login**, under **Keylo**, when you right-click a field. |
| Storage (`storage`) | To keep this browser's link token, and the sites where you chose **Never** for saving logins. While Keylo offers to save a login you just sent, it holds it in the browser's memory for up to two minutes; it's gone when you answer, close the tab or quit the browser. |

The extension doesn't send anything anywhere else. It has no servers, no analytics and no network
access of its own.

## Safeguards

- **Only your click fills.** The extension fills only on a real click or key press from you. A page
  can't fake one.
- **Search never fills.** A login found by search can only be copied, through the Keylo app.
- **Flagged pages need your approval in Keylo.** On a lookalike page, or plain `http` on your
  network, nothing goes ahead unless you approve it in the Keylo app with your identity check, each
  time.
- **The menu is out of the page's reach.** The list under the Keylo icon is part of the extension,
  not the page, so the page can't read it or click it for you.
- **No hidden fills.** If a page covers or hides the Keylo menu to trick you into clicking it, the
  extension won't fill (Chrome, Edge and Brave can tell).
- **The page must stay put.** If the tab moves to another site between your click and the fill, Keylo
  doesn't fill.
- **No fills in automated browsers.** If the browser is controlled by an AI agent or a test tool,
  the extension won't fill.
- **Frames fill only their own site's logins.** A sign-in frame from another site than the page is
  filled only after you confirm it, or for a pair of sites you said not to ask about again.
- **Only Keylo's extension.** The Keylo app answers only Keylo's own extension, through the `keylo`
  command installed beside it (in Safari, the app extension inside Keylo.app), and only with a valid
  link.

## Turn it off

- **Unlink a browser:** **Settings → Browser → Unlink** in the Keylo app.
- **Ask again about a sign-in frame:** **Settings → Browser → Sign-in frames from other sites**, then
  **Ask again**.
- **Offer to save on a site again:** click the Keylo button in the toolbar, then **⋯**, and choose
  **Remove** next to the site.
- **Stop a browser from starting `keylo`:** **Settings → Browser**, then **Turn off** next to the
  browser. Or run `keylo browser disconnect chrome`. It stays off until you choose **Set up** or run
  `keylo browser connect chrome`.
- **Remove the extension** from the browser's extensions page.

See `keylo browser` in the [CLI reference](/docs/reference/cli/).

## Send feedback

Click the Keylo button in the toolbar, then **⋯** and **Send feedback**. It opens
[Support](/support/#send-feedback): report a problem, suggest an idea, ask a question or email us.

## What Keylo can't see

- **Frames without an address of their own.** A frame a page writes itself (`about:blank` or
  `srcdoc`) has no site for Keylo to check, so Keylo stays out of it.
- **Closed shadow roots.** Some web components hide their fields completely (a closed shadow root).
  The page's own scripts can reach them, but Keylo can't. Fields in open shadow roots work.

## Not yet

This is the first version. It doesn't yet:

- save this site onto another login you pick;
- fill credit cards. Copy a card's details from the Keylo app;
- fill logins that live in [another vault](/docs/linked-vaults/);
- use passkeys inside frames from another origin than the page;
- connect to Opera or Vivaldi. They can add the extension from the Chrome Web Store, but Keylo doesn't
  set them up to reach the Keylo app.
