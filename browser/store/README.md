# Putting Keylo in the browser stores

Everything for the first submissions to the Chrome Web Store (Chrome, Brave, Opera, Vivaldi),
Microsoft Edge Add-ons and Firefox Add-ons (AMO). Safari needs no store: its extension ships inside
the signed Keylo.app.

| File | What it is |
|---|---|
| `listing.md` | Name, descriptions, category, URLs, reviewer notes and the data-use answers for each store |
| `permissions.md` | Why each permission is needed, ready to paste |
| `images/` | Store icons, promo tiles and 1280×800 screenshots (`make-images.py` makes them again) |

Each release has the packages (download them from the release on GitHub):

| File | Upload to |
|---|---|
| `keylo-<v>-browser-chrome-store.zip` | Chrome Web Store **and** Edge Add-ons (no manifest `key`) |
| `keylo-<v>-browser-firefox.zip` | Firefox Add-ons |
| `keylo-<v>-browser-chrome.zip` | Nowhere: it's the copy people load unpacked (it keeps the `key`) |

## Extension ids: one place

The Keylo app only answers Keylo's own extension, and the `keylo` helper is registered for a fixed
list of ids. The list is in `crates/keylo-core/src/browser.rs`:

```rust
pub const CHROME_EXTENSION_ID: &str = "dhkipcgiinpgfnokinhdppcnnpcajein"; // loaded unpacked
pub const CHROME_WEB_STORE_ID: Option<&str> = None; // paste the Chrome Web Store's id
pub const EDGE_ADDONS_ID: Option<&str> = None;      // paste Edge Add-ons' id
```

Firefox keeps `browser@keylo.dev` (`browser/manifest.firefox.json`), so it needs nothing here.

When you have a store id, change `None` to `Some("the32letterid")`, open a PR, and let it release.
A test checks each id is 32 letters from a to p. When the new Keylo app starts on someone's computer,
it rewrites the browser registrations with the new list, so the store copy can reach it.

**The store copy can't reach Keylo until a Keylo release with its id is out.** So upload first,
get the id, release, and only then send the listing for review (step order below).

### Chrome: keep the current id, or take a new one

The Chrome Web Store doesn't accept a `key` in the manifest, so a store upload normally gets a new
id. You can keep `dhkipcgiinpgfnokinhdppcnnpcajein` instead: on the **first** upload only, the
store takes the extension's private key as a file named `key.pem` at the zip's root.

- **Recommended: take the new id.** Paste it into `CHROME_WEB_STORE_ID`. The private key never
  leaves your vault, Edge works the same way anyway (it always assigns its own id), and the code
  already allows both ids side by side.
- **Or keep the id (by hand, only you):** unzip `keylo-<v>-browser-chrome-store.zip` into a folder
  that isn't synced or backed up, save the private key from your Keylo vault there as `key.pem`,
  zip the folder's contents (manifest.json and key.pem at the root), upload it, then delete the
  folder and both zips for good. Leave `CHROME_WEB_STORE_ID` as `None`. Later uploads don't need
  the key again.

## Before you start

1. Check that the newest release's zips have the version you want, and that keylo.dev/privacy/ and
   keylo.dev/support/ are live (this PR updates the privacy page).
2. Have `listing.md`, `permissions.md` and `images/` open.

## Chrome Web Store

1. **Account.** Go to https://chrome.google.com/webstore/devconsole, sign in with the Google
   account that will own Keylo (turn on 2-Step Verification first), accept the agreement and pay the
   one-time **$5** fee. Fill in the publisher name ("Admonis LLC" or "Keylo") and verify the
   contact email. Verifying keylo.dev as your publisher domain is optional but adds a checkmark.
2. **Upload.** Choose **New item** and upload `keylo-<v>-browser-chrome-store.zip`.
3. **Get the id.** The item's id shows at once (dashboard, and the item's URL). Paste it into
   `CHROME_WEB_STORE_ID`, unless you kept the old id with `key.pem`.
4. **Store listing tab.** Description, category and language from `listing.md`. Images:
   `images/icon-128.png` (store icon), the screenshots (`images/screenshot-*.png`, 1280×800), and
   `images/promo-small-440x280.png` (small promo tile; needed to be featured) and
   `images/promo-marquee-1400x560.png` (marquee, optional). Homepage and support URLs from
   `listing.md`.
5. **Privacy practices tab.** Single purpose, a reason for each permission (`permissions.md`),
   "No" to remote code, the data-use boxes and the three certifications (`listing.md`), and the
   privacy policy URL.
6. **Distribution.** Public, all regions, free.
7. **Test instructions** (Account or the submit screen): paste the reviewer notes from `listing.md`.
8. **Wait for the Keylo release** with the new id (step 3), then choose **Submit for review**.
   Reviews take from a day to a few weeks, longer for "all sites" access.

Brave, Opera and Vivaldi install from the Chrome Web Store with no extra step. (Keylo sets up Chrome,
Edge, Brave and Chromium to reach the app; Opera and Vivaldi aren't set up yet.)

### Verified uploads (turned on)

The Chrome Web Store takes only uploads signed with Keylo's own key, so a stolen Google account
alone can't publish a version of Keylo. The private key is only in Keylo, as
`keylo/chrome-web-store-signing-key` (keep an offline backup too: without it, updates are blocked
until Google support helps). Its public half, the one the store was given, is
`chrome-store-public-key.pem`.

Upload a signed `.crx` instead of the zip:

```sh
browser/store/sign-crx.sh path/to/keylo-<v>-browser-chrome-store.zip
```

Keylo asks you to approve, writes the key to a private temporary file for Chrome's packer, and
deletes it when the packer exits. The script checks the result is signed by that public key, with a
signature that verifies, and prints where `keylo-<v>-browser-chrome-store.crx` is. Without a zip it
packages this checkout first.

Releases are signed in GitHub too: the same key is the `CWS_CRX_PRIVATE_KEY` secret in the
**release** environment, where the app's own update-signing key already lives. `browser-extension.yml`
writes it to a private file, signs with `CRX_KEY_FILE=… sign-crx.sh` (OpenSSL, no browser), runs the
same check, uploads the `.crx`, and deletes the key file. A stolen Google account or API token alone
still can't publish a version; that takes the release environment's secrets as well.

## Microsoft Edge Add-ons

1. **Account.** Register at https://partner.microsoft.com/dashboard/microsoftedge/public/login
   with a Microsoft account (free). Pick an individual or company account; a company account asks
   for business verification, which takes a few days.
2. **New extension.** Choose **Create new extension** and upload
   `keylo-<v>-browser-chrome-store.zip` (the same file as Chrome).
3. **Availability.** Public, all markets.
4. **Properties.** Category **Productivity**, privacy policy URL, website and support URLs
   (`listing.md`). Answer "Yes" to personal information and use the data-use text in `listing.md`.
5. **Store listings** (English). Description from `listing.md`, logo `images/logo-300.png`,
   screenshots `images/screenshot-*.png` (1280×800, up to 6), small promo
   `images/promo-small-440x280.png`, large promo `images/promo-marquee-1400x560.png`, search
   terms from `listing.md`.
6. **The id.** Edge shows the extension's id (32 letters a to p) on the extension's overview page
   once the package is in. If it only appears after publishing, install Keylo from Edge Add-ons and
   read it on `edge://extensions`. Paste it into `EDGE_ADDONS_ID` and release.
7. **Submit**, with the reviewer notes from `listing.md` in **Notes for certification**. If Edge
   shows the id only after publishing, say in the notes that the desktop app is needed, and expect
   that a reviewer's copy may not connect until the next Keylo release.

## Firefox Add-ons (AMO)

1. **Account.** Sign in at https://addons.mozilla.org/developers/ with a Mozilla account (free) and
   accept the developer agreement.
2. **Submit a New Add-on.** Choose **On this site** (listed). Upload
   `keylo-<v>-browser-firefox.zip`. The id `browser@keylo.dev` comes from the manifest, so
   nothing changes in Keylo. For compatibility, tick **Firefox** only, not **Firefox for Android**:
   Android has no native messaging, so it couldn't reach Keylo. (That's also why `web-ext lint`
   gives its one warning, about Firefox for Android versions.)
3. **Source code?** No: nothing is minified or bundled.
4. **Describe it.** Name, summary, description, categories (**Privacy & Security**), support URL,
   homepage, license **MIT**, privacy policy and "Requires other software" from `listing.md`.
   Icon `images/icon-64.png` (AMO also takes the manifest's icons). Screenshots
   `images/screenshot-*.png`.
5. **Notes to reviewer** from `listing.md`, then submit. Most add-ons are approved within a day or
   two; a password manager may get a manual review.

### After the first Firefox upload: let each release go to AMO

1. On AMO, **Tools → Manage API Keys**, generate a key.
2. In GitHub, **Settings → Environments → release → Environment secrets**, add
   `AMO_JWT_ISSUER` (the "JWT issuer") and `AMO_JWT_SECRET` (the "JWT secret").
3. Each extension change is then sent to AMO for review (`browser-extension.yml`, job
   **firefox**), with an app release or on its own. A failure there never undoes a release.
4. Optional: set the repository variable `AMO_CHANNEL` to `unlisted` to have Mozilla sign each
   release for download from GitHub (`keylo-<v>-browser-firefox.xpi`) instead. Versions are unique
   across both channels, so pick one.

## After the listings are live

1. **The website.** In `site/src/pages/index.astro`, point `BROWSER_EXTENSION` at the store pages
   (or a `keylo.dev/download/` redirect in `site/public/_redirects`), and in
   `site/src/content/docs/docs/browser-extension.md` and `install.md` replace "coming soon" with
   the store links.
2. **Updates to all three stores.** Automatic, through `.github/workflows/browser-extension.yml`:
   - A push to main that changes only the extension doesn't build the app. It's packaged as
     `<latest release>.<run>` (like 2.5.153.4), sent to the Chrome Web Store, Edge Add-ons and
     Firefox Add-ons, and the commit is tagged `extension-v<version>` so it isn't sent again
     (`.github/extension-changed.sh`).
   - An app release whose `browser/extension/` changed starts it with the release's version.
   - Run it by hand (Actions → browser-extension → Run workflow) with a version and its commit to
     resend a release.

   Safari's copy updates with the Mac app. The workflow needs, in the **release** environment:
   - Chrome: secret `CWS_CRX_PRIVATE_KEY` (the signing key above); an OAuth client in Google Cloud
     with the Chrome Web Store API turned on, and a refresh token for the
     `https://www.googleapis.com/auth/chromewebstore` scope: secrets `CWS_CLIENT_ID`,
     `CWS_CLIENT_SECRET`, `CWS_REFRESH_TOKEN`, `CWS_PUBLISHER_ID`; variable `CWS_ITEM_ID` (the
     store id).
   - Edge: Partner Center → Microsoft Edge → **Publish API** → create API credentials. Secrets
     `EDGE_CLIENT_ID`, `EDGE_API_KEY`; variable `EDGE_PRODUCT_ID` (the product id shown there).
   A store with something missing is skipped with a notice.
3. Only upload a version once its manifest changes were released: the zip's version is the
   release's version, and each store refuses a version it already has.
