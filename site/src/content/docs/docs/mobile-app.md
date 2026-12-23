---
title: 'Keylo Vault: the mobile app'
description: Keylo Vault for Android, iPhone and iPad. Your secrets on your phone or tablet, behind your fingerprint or face.
---

**Keylo Vault** is Keylo for your phone and tablet. It keeps your logins, keys, cards, notes and one-time codes
in an encrypted vault on the device, and can [sync with your other devices](/docs/sync/): your
computers, and your other phones and tablets.

:::note[iPhone and iPad beta]
The Android app is on Google Play. The iPhone and iPad app is still in beta. See [Get the app](#get-the-app).
:::

<div class="phone-shots">

![The mobile app's list: a search box, a Folders button and type filters above your secrets](../../../assets/screens/phone-list.png)

![A login open in the mobile app: its password hidden, and the current one-time code with a countdown](../../../assets/screens/phone-detail.png)

</div>

## Get the app

- **Android:** install [Keylo from Google Play](https://play.google.com/store/apps/details?id=dev.keylo.app).
- **iPhone and iPad:** the beta runs through Apple's **TestFlight** app. To ask for an invite, email
  [support@keylo.dev](mailto:support@keylo.dev?subject=iPhone%20beta%20invite) with your Apple
  account's email address. When it arrives, open it on your device and choose **Accept**, then **Install**.

Updates arrive through Google Play, the App Store and TestFlight like any other app. Keylo also checks
once a day, a few seconds after it opens. When there's a newer version, a note above your secrets
says so: tap it to update, or close it to skip that version. To check now, open **Settings → Feedback &
about** and tap **Check for updates**. On Android, Google Play's update screen opens and installs the
update. On iPhone and iPad, Keylo's App Store page opens. Turn off **Check automatically** there to
stop the daily check. A TestFlight beta isn't in the App Store, so check for its
updates in the TestFlight app.

## Getting started

1. Open Keylo and choose **Create my vault**.
2. Confirm with your fingerprint, face or screen lock.

Your phone or tablet needs a screen lock (a PIN, pattern, password or passcode). Keylo keeps its key behind it,
so it won't open without one. If you don't have one, Keylo shows you how to set it up.

Then a short setup asks four things. Tap **Not now** to skip a step, or **Back** (or Android's Back)
to return to the one before. **Finish later** leaves setup: everything is in **Settings**, and
**Settings → Set up Keylo again** runs it again.

- **Unlock with your fingerprint or face** (Face ID or Touch ID on iPhone and iPad). Keylo unlocks with
  it whenever your device has one set up, and with your screen lock otherwise. If there's none yet,
  this step shows you where to add it.
- **How careful should Keylo be?** Relaxed or Balanced: when Keylo locks and when a copied
  password is cleared. Careful and Paranoid are in Settings. See [Security profile](/docs/security-profile/#on-your-phone).
- **Fill passwords in other apps.** Opens the phone's AutoFill setting so you can choose Keylo, and
  shows when it's on. On Android, if Chrome still uses Google's password manager, setup asks you to
  change one setting in Chrome too.
- **Where are your passwords now?** In Keylo on your computer ([sync](/docs/sync/)), in another
  password manager ([import](#import-from-another-password-manager), straight from the app or from a
  file), or nowhere yet (add your first one). It also reminds you to make a [backup](#back-up-and-restore): nobody can recover a lost vault.

## What you can do

- **Add secrets** with **+** (in an empty vault, tap **Add your first secret**). Pick a type (Login, API key, Credit card and the rest), a name, a
  folder, the fields and notes. Tap **Folder** to choose one from your folder tree, or type a new
  name like `work/billing` to make it.
- **Make a strong password**: under a password field, tap **Make a strong one**. Choose a random
  password (with or without symbols) or a passphrase of words, and how long. Tap the dice for
  another. To make one without saving a secret, go to **Settings → Password generator**.
- **Search** names, folders, websites, usernames and other non-secret fields from the box at the top.
  Values are never searched. Folders that match show first: tap one to open it. Search is forgiving,
  the same as on your computer: see [Search](/docs/concepts/#search). One or two letters match only
  names and fields that contain them. A match that's spelled a little differently says
  **similar spelling**.
- **Browse folders** with **Folders**. A panel opens from the bottom with all your folders and how many
  secrets each holds. Type in its box to filter them. Tap the **×** on the folder button to see
  everything again.
- **Filter by type**: tap **Types** under the search box to show one type, like every passkey. The
  types you have the most of come first. Tap the **×** on the type button to see every type again.
  On a tablet, your three most used types also sit beside it.
  You can also type `type:passkey` in the search box.
- **Move several secrets at once**: tap **Select** above the list (or press and hold a secret), tick
  the ones you want, or tap **Select all**. Then tap **Move to folder…** and choose a folder, or type
  a new one. They keep their names. For example, show every passkey with **Types**, select all, and
  move them into one folder. If a rule for agents names one of them, Keylo asks for your
  fingerprint, face or screen lock first.
- **Merge secrets**: tick two or more that are really one account, then tap **Merge**. They show side
  by side: pick the one to keep, then **Combine**. See
  [Combine secrets you pick](/docs/doctor/#combine-secrets-you-pick).
- **Filter by tag**: your tags are listed under the types, each with how many secrets have it. Tap
  one to show only those secrets, and tap it again to clear it.
- **Tags**: open a secret to add tags under **Tags**. Type one and tap Done (a comma works too), or
  tap a tag's **×** to remove it. Tap a tag to see every secret that has it. See
  [Tags](/docs/organize/#tags).
- **Pinned and recent**: open a secret and tap the pin at the top to keep it at the top of your list.
  The secrets you opened last show under **Recent**. Both are kept on this device only.
- **Open a secret** to see its fields. It has three tabs, as on your computer: **Details** (its
  fields, notes, tags and dates), **Rules** (who can use it) and **History** (its earlier passwords
  and what happened to it). Secret fields stay hidden until you choose **Reveal**. A website has
  **Open** beside **Copy**.
- **Copy** a field. A copied password or code is removed from the clipboard after 30 seconds, if
  it's still there, and never goes to your other devices.
- **One-time codes**: a login with a one-time code shows the current code and a countdown.
- **Password history**: when a login's password changes (you update it after signing in, or an
  import brings a newer one), the old one is kept. Open the login's **History** tab: each earlier
  password with when it was replaced, then each time it was used or changed. They stay hidden until you tap
  **Reveal**, and you can copy one like any password.
- **ID photos**: an Identity shows its photos (a driver's license front and back, a passport, a Social
  Security card) as cards. Tap **Show** to see them, then tap a photo to see it full screen: pinch or
  double-tap to zoom. To add one, edit the secret and tap a photo card:
  take a photo with the camera or choose one from your photos. Tap **Change** to replace or remove it.
  Photos are shrunk to a size that's easy to read and quick to sync.
- **App only**: when your vault syncs with a computer, open a secret's **Rules** tab and turn
  **Keylo app only** on or off. The tab also lists the sites and commands it's limited to, which you
  set on your computer. Keylo asks for your fingerprint, face or screen lock first. You still open and copy an app-only secret
  here as usual. See [App only](/docs/app-only/).
- **Edit** or **Delete** a secret. When you edit, a saved password stays as it is unless you type a
  new one. Tap **Show current** to see it.
- **Custom fields**: when you edit a secret with a type, tap **Add field** to add a
  [custom field](/docs/concepts/#custom-fields), like a member number. Give it a name and a value,
  and turn on **Hidden** if it's secret. You can rename, reorder or remove them there too. They show
  on the secret's **Details** tab after its other fields, a hidden one kept hidden until you tap
  **Show**.
- **Lock** Keylo at any time with the lock at the top of your list, or **Lock now** at the top of
  **Settings**. Keylo then waits for you to tap **Unlock**.

## On a tablet

On an iPad or Android tablet, Keylo looks and works like Keylo on your computer: the same tabs, the
same labels, in the same places. If you know one, you know the other.

- **Along the top:** the **Secrets**, **Folders** and **Security** tabs, and the **New**, **Import**,
  **Lock** and **Settings** buttons.
- **Along the bottom:** how many secrets and folders you have, whether sync is on, and Keylo's
  version.

Held upright, the folders shrink to a strip of icons (tap **›** for their names), and a secret's
details slide in over the list. Tap outside them to close them. In a narrow split screen, Keylo
uses the phone layout.

### Secrets

- **On the left:** your folders, each with its icon and color and how many secrets it holds. Tap one
  to show its secrets.
- **In the middle:** search, your **Pinned** and **Recent** secrets, and your list. Search finds
  folders too: tap one to open it.
- **On the right:** the secret you tapped, as on your computer: **Edit**, the pin, and **⋯** for
  **Move to folder…** and **Delete…**. Each field has **Show** and **Copy**. Tap its icon to change
  its icon and color. Tap **×** to close it.

### Folders

**Folders** lists all your folders, with folders inside others indented under them. Tap **⌄** to hide
what's inside one, type in **Filter folders** to find one, or tap **New folder**. Secrets that aren't
in any folder are under **Not in a folder**.

Tap a folder to open its panel, on the right (or over the list, when the tablet is upright):

- **Its icon**: tap it to pick an icon and color. Folders inside it use the same look until you give
  them their own.
- **Description**: type a note about what the folder holds.
- **The pin**: pin it to the top of Secrets.
- **⋯**: **Add a sub-folder**, **Rename**, **Move to…** or **Delete…**.
- **What's in it**: its folders and secrets. Tap one to open it.

With a folder open, **New** adds the secret to that folder.

### Security

**Security** has the same pages as on your computer. Pick one on the left:

- **Overview**: how Keylo is protected on this device.
- **Passwords**: weak, reused and old passwords. See [Check your passwords](#check-your-passwords).
- **Doctor**: secrets saved twice and stale copies, side by side, with **Use this**, **Preview** and
  renaming, as on your computer. See [Doctor](/docs/doctor/#combine-rename-or-leave-them).
- **Activity**: every use and change, with search, filters, a chart of the last days, and a timeline
  you can group by day, secret or who. See [Activity](#activity).
- **Password generator**: make a random password or a passphrase, pick its length, and copy it.
- **Panic button**: when something was exposed, the passwords to change, most important first. See
  [Panic button](/docs/panic-button/#on-a-phone-or-tablet).

### Settings

**Settings** lists its sections on the left, in the same order as on your computer: **Security
profile**, **Unlock & locking**, **Appearance**, **Secret types**, **Autofill**, **Sync**, **Backup &
import** and **Feedback & about**.

- **Security profile** shows the four levels side by side and a table of what the chosen one sets.
  Tap **Fine-tune** to change a setting yourself. See [Security profile](/docs/security-profile/#on-your-phone).
- **Appearance** shows **Light or dark** and the color **Theme** as preview tiles. Tap one to use it.

### Icons and colors

Secrets show the same icons and colors as on your computer: a secret's own, or else its folder's
(see [Organize your vault](/docs/organize/)), or else its type's.

- **A secret**: open it and tap its icon.
- **A folder**: on a tablet, open it from **Folders** and tap its icon. On a phone, open it, tap
  **Folder settings**, then **Icon and color**. Folders inside it use the same look until you give
  them their own.
- **A type**: see [Secret types](#secret-types).

Pick an icon and a color, or **Default** to show the folder's or type's again, then tap **Save** at
the top. Or use your own picture, as on your computer:

- **Choose a picture** from your photos, and crop it square.
- **Use the website's icon**: for a secret with a web address, or a folder whose secrets have one.
  Keylo contacts the website only when you tap this.
- **Paste an image address** (it must start with `https://`) and tap **Use**.

Keylo shrinks the picture to a small icon. Your changes, pictures included, reach your other devices
when they [sync](/docs/sync/).

### Secret types

A type gives a secret its fields, like a card number and expiry date for a credit card. Go to
**Settings → Secret types**.

- **Make your own**: tap **New type**. Give it a name, an icon and a color, and its fields. Each field
  has a label and a kind: text, username, web address, number, password, secret text, one-time code
  or photo. A type needs at least one secret field.
- **Change one of yours**: tap it. Renaming a field keeps what your secrets hold in it. Removing a field
  hides it.
- **Delete one of yours**: tap it, then **Delete this type**. You can't delete a type while secrets use
  it: change their type first.
- **Built-in types** keep their fields. Tap one to change its icon and color.

Your types sync to your other devices, the same as types you make on your computer.

## Fill passwords in other apps

Keylo can fill sign-in forms in other apps and in your browser.

### On Android

1. Open **Settings → Autofill → Fill passwords in other apps** (or tap **Choose Keylo** during setup). Android
   asks which autofill service to use.
2. Choose **Keylo**. If Android opens its Settings app instead, find **Autofill service** (under
   **Passwords** or **System**, depending on your phone) and choose Keylo there.
3. If you use Chrome: Chrome fills with Google's password manager until you tell it otherwise, even
   with Keylo chosen in Android. Tap **Use Keylo in Chrome** in **Settings → Autofill** (or **Open Chrome
   settings** during setup), then choose **Autofill using another service**. Or, in Chrome, open
   **Settings → Autofill services**.

Then, when you tap a username or password field, the logins saved for that website or app show
under it: the login's name, with the username below. When two logins have the same name, the
folder shows too. On a keyboard that shows suggestions (like
Gboard on Android 11 and later), they show in the keyboard's suggestion strip instead. Tap one: Keylo
fills it. To use another login, tap **Fill with Keylo** (or **Another login from Keylo**)
and search. Keylo remembers your choice for that site or app next time. A login saved for
`github.com` also shows on the site's other addresses, like `gist.github.com`. On shared hosts,
each owner's pages are their own site: a login for `you.github.io` never shows on `someone.github.io`.
Keylo's suggestions stay up while you type, so you can still pick one after you start typing.

Keylo checks who's asking before it offers anything:

- A website counts only in a browser Keylo can verify: one on Android's list of trusted browsers
  (Chrome, Firefox, Edge, Samsung Internet, Brave, DuckDuckGo and others), checked by its signing
  certificate. Any other app is matched as an app, whatever web address it shows. In a browser
  that isn't on the list, search for the login.
- An app is matched by its own logins (an `androidapp://` address) or by the one you picked there
  before. Keylo remembers that pick for the app and its signing certificate, so a look-alike app
  with the same name doesn't get it.
- A login can also show because the app's name looks like its website (`com.github.android` and
  `github.com`), or because Keylo knows the app's website (Bank of America's app is
  `com.infonow.bofa`). Any app can pick such a name, so it shows as **Possible match**, and Keylo
  won't fill it in one tap: check that the app is the real one, then pick it in the list.

One account that signs in on more than one site, like a work login used on `office.com` and your
company's sign-in page, can list every site: edit the login and tap **Add another website**. It's
offered on each of them, on Android and iPhone.

Some sites share one sign-in, like Microsoft's `live.com` and `microsoft.com`, Google's `youtube.com`
and `google.com`, or Apple's `icloud.com` and `apple.com`. Keylo knows the common ones, so a login
saved for one is offered on the others too, below logins saved for that site.

- If you unlocked Keylo within your lock time (see [Locking](#locking)), it fills right away,
  without asking again and without opening a screen. Otherwise it asks for your fingerprint, face or
  screen lock first, and that unlock lasts for your lock time, so the next fill (or opening Keylo)
  doesn't ask again. With a profile that locks immediately (Careful or Paranoid), Keylo asks for every
  fill and locks again when it's done.
- Only **Login** and **Password** secrets are offered and filled. API keys, databases, Wi-Fi, cards
  and other types aren't, even when they have a password.
- To show logins by name before you unlock, Keylo keeps their names, usernames and websites on this
  phone, encrypted with a key from the phone's secure hardware. It never keeps passwords there, and
  leaves out [app-only](/docs/app-only/) secrets: those show only after you unlock.
  To turn this off, open **Settings → Autofill** and turn off **Suggest before unlocking**. Then only
  **Fill with Keylo** shows.
- When Keylo is locked, its fill screen says so and names the site. Confirm it's you to see your
  logins for it.
- After you sign in somewhere new, Android may offer to **save** the login to Keylo (Android 9 and
  later). You can name it and choose a folder. A login from an `http://` page, like your router's,
  is saved with `http://`, so it's offered there again. Android doesn't tell apps the page's port,
  so add it yourself if the address needs one (edit the login's website).
- If you signed in with a new password and Keylo already has a login for that site and username,
  the save screen offers **Update password**: the new password goes into that login, and the old one
  stays in its [password history](#what-you-can-do). If you have more than one such login, pick the
  one to update. **Save as a new login** keeps both. If the password is already saved, Keylo says so
  and changes nothing.
- **One-time codes**: when a site asks for a code from your authenticator, the logins for that site
  that have a code show under the field, like **Code for GitHub**. Tap one and confirm it's you:
  Keylo fills the current code. Keylo makes the code only then; it's never in the suggestion. Tap
  **One-time code from Keylo** to search for another login. Keylo recognizes fields that ask for a
  one-time code, or are named like one and take 6 to 8 characters.
- When nothing is saved for the site or app, Keylo's list shows the logins closest to it by name
  instead of an empty list. Pick one on a website and Keylo offers to save that website to the login,
  so it shows up right under the form next time. Or tap **New login for** the site: give it a name and
  username, keep the strong password Keylo made (or make another), and tap **Save and fill**.
- In Chrome, choose **Autofill using another service** in Chrome's settings, so Chrome lets Keylo
  fill (step 3 above).

#### Fill cards

Keep your cards in Keylo as **Credit card** secrets. On a checkout form, tap the card number field and
choose **Fill a card from Keylo**. Confirm it's you, then pick a card: Keylo fills the number, the name
on the card, the expiry date and the security code.

- Cards are [app-only](/docs/app-only/), so their names don't show under the form. You pick the card
  in Keylo, where each shows its brand and last four digits.
- Keylo fills the expiry the way each form asks for it: one box like `04/29`, or separate month and
  year boxes or lists.
- Add new cards in Keylo. It doesn't offer to save a card you type into a form.
- In Chrome, **Autofill using another service** hands cards and addresses to Keylo too, so Chrome
  stops filling the cards it saved itself. Add those cards to Keylo first.
- Card filling is on Android for now.

#### Google Pay and Google's saved cards

Keylo doesn't change how you pay with Google Pay or Google Wallet. A **Google Pay** button in an
app or on a checkout page doesn't go through autofill, so it works the same with Keylo turned on.

What changes is Chrome. Chrome fills forms from one place at a time:

| In Chrome's settings | Passwords and cards in forms | Passkeys |
|---|---|---|
| **Autofill using another service** | from Keylo. Cards saved in Chrome or your Google Account don't show. | Keylo and Google |
| **Autofill with Google** | from Google. Keylo's logins and cards don't show in Chrome. | Keylo and Google |

To keep both, pick one way:

- **Move your cards to Keylo.** Add the cards you use online as **Credit card** secrets, and choose
  **Autofill using another service** in Chrome. Keylo fills your logins and cards everywhere.
- **Leave Chrome on Google.** Chrome keeps filling your Google cards and passwords. Keylo still fills
  in your other apps, and Android still offers it for passkeys in Chrome: tap **Save another way** or
  **Sign in another way** and choose **Keylo**.

In Android's **Passwords & passkeys** settings, you can also turn on **Google** under **Additional
services** while Keylo is your preferred service. Google's passkeys and saved sign-ins then show
next to Keylo's when an app or website asks for them.

#### Fill names and addresses

Keep your name, email, phone and address in a [Web profile](/docs/organize/#web-profile). When you
tap a field in a contact or address form in your browser, your profiles show under it, like
**Home · Alex Sample**. Tap one and Keylo fills the whole form. It doesn't ask you to unlock: a
profile's details aren't secrets.

In other apps, profiles show this way only once you've filled a login from Keylo in that app.
Anywhere else, you see **Fill a profile from Keylo**: unlock, then pick the profile. That way an app
you don't know can't read your name, email and address from the suggestions.

- Keylo remembers which profile you picked for each form and offers just that one next time. To
  recognize the form, it keeps a hash of the form's fields and site, never the site's name, encrypted
  on this phone.
- Its **Private notes** are never filled.
- Profiles in an [app-only](/docs/app-only/) folder aren't offered.
- **Suggest before unlocking** in **Settings → Autofill** turns this off, along with the logins shown
  by name.
- Only on Android for now. The iPhone fills logins only.

### On iPhone and iPad

1. Open the Settings app, then **General → AutoFill & Passwords** (on iOS 17, **Passwords →
   Password Options**). In Keylo, **Settings → Autofill → Fill passwords in other apps** takes you
   there.
2. Turn on **Keylo**.

Then, when you tap a sign-in field in an app or in Safari, your logins for that website show above
the keyboard, like **alex · Keylo**. Tap one and confirm with Face ID, Touch ID or your passcode:
Keylo fills it. To use another login, tap the key above the keyboard, choose **Keylo**, and search.

- A login is suggested on its whole site: one saved for `github.com` also shows on `gist.github.com`.
  A login with more than one website is suggested on each.
- When you pick a login from Keylo's list on a site it isn't saved for, Keylo suggests it above the
  keyboard there from then on, and offers to save the site to the login.
- When nothing is saved for the site, Keylo's list shows the logins closest to it by name.
- Sites that share one sign-in (like `live.com` and `microsoft.com`) suggest each other's logins.
- If you turn Keylo on after opening it, open Keylo again once, so iOS gets your logins.
- Your suggestions stay current: Keylo updates them whenever it syncs, when you open it, and each
  time you fill from Keylo. A login you add on your computer is suggested once your phone syncs.
- With Apple's Passwords also turned on, the key asks which one to use each time. Turn Passwords off
  in **AutoFill & Passwords** to go straight to Keylo.

- Keylo asks it's you every time, and locks again when it's done.
- Only **Login** and **Password** secrets are offered.
- To show your logins above the keyboard, Keylo gives iOS each login's username and website. It
  never gives iOS a password, and leaves out [app-only](/docs/app-only/) secrets. To turn this off,
  open **Settings → Autofill** and turn off **Suggest before unlocking**. Then choose Keylo from the
  key each time.
- The iPhone doesn't let other apps save new logins as you sign in. Add them in Keylo.
- Apple Pay works the same with Keylo turned on: it doesn't go through AutoFill. Safari keeps
  filling the cards it saved, since Keylo fills cards on Android only for now.
- Open Keylo once after you update it, before you use AutoFill.

### When a login isn't offered

If you know you have a login but Keylo doesn't offer it:

- **It has no website.** Autofill matches by website, so a login saved without one is never
  offered. **Settings → Passwords** lists these and suggests a website from the name, like
  `chase.com` for "Chase". Tap **Add suggested websites** to add them all at once. On your computer,
  [Doctor](/docs/doctor/#logins-with-no-website) does the same.
- **It's saved for another address.** Edit the login and tap **Add another website**, or pick it from
  Keylo's list on that site and choose **Save and fill**.
- **It's new or just changed.** On Android, suggestions update after Keylo syncs or opens. On iPhone,
  they also update whenever you fill from Keylo.
- **It's an app.** Pick the login in Keylo's list once. Keylo remembers it for that app.
- **It's [app-only](/docs/app-only/).** Those show only after you unlock, in Keylo's own list.

## Passkeys

A passkey signs you in to a website or app without a password. Your phone proves it's you with your
fingerprint, face or screen lock. Keylo can keep your passkeys with your other secrets, on Android 14
and later and iOS 17 and later.

**On Android**

1. Choose Keylo as your autofill service ([On Android](#on-android) above). On Android 14 and later,
   that one setting, Android's **Preferred service**, covers passkeys too. To keep another service
   as your preferred one (like Google, to keep Chrome filling your Google cards), turn on Keylo under
   **Additional services** instead: Keylo then offers passkeys, but doesn't fill passwords or cards.
2. When a website or app offers to make a passkey, choose **Keylo**. Confirm it's you, pick a folder
   (**Passkeys** unless you change it) and tap **Save passkey**.
3. Next time you sign in, Android lists your passkeys for that site, like **ada@example.com · Keylo**.
   Tap one and confirm it's you.

**On iPhone**

1. Turn on Keylo in **AutoFill & Passwords** ([On iPhone and iPad](#on-iphone-and-ipad) above). That covers passkeys too.
2. When a website or app offers to make a passkey, choose **Keylo** if your iPhone asks where to save
   it. Confirm it's you with Face ID. Keylo saves it in the **Passkeys** folder.
3. Next time you sign in, your iPhone offers the passkey from Keylo. Tap it and confirm it's you. You
   can also choose **Other options**, then **Keylo**, to see that site's passkeys and logins.

- Passkeys are always [app-only](/docs/app-only/). Agents, the `keylo` command and headless machines
  can never use them.
- A passkey works only on the site it was made for and its subdomains. Keylo checks the address
  your browser reports before it signs in.
- An app gets a site's passkey only if the site lists the app as its own (its
  [Digital Asset Links](https://developers.google.com/digital-asset-links) file, which Keylo reads
  from the site). If it doesn't, Keylo asks: **Keylo can't confirm that this app belongs to the
  site**. Tap **It's the real app** only if you got the app from that site and trust it. Keylo
  remembers your answer for that app and site.
- Passkeys sync to your other devices like any secret, so a passkey you made on Android signs in on
  your iPhone too, and in your browser on a computer through the
  [Keylo extension](/docs/browser-extension/#passkeys).
- Moving from another password manager? On Android and on iOS 26 and later, passkeys come straight
  across from another app (see [Move between apps](#move-between-apps-on-your-phone)). Bitwarden's
  JSON export brings them in too. See
  [Import](/docs/import-export-backup/#import-from-another-password-manager).
- You can't type in a passkey by hand: websites and apps make them. Delete one in Keylo like any
  secret, and remove it from the website's security settings too.
- To list your passkeys before you unlock, Keylo gives your phone each passkey's website and
  username. It never gives your phone's system the passkey itself.

## Shortcuts and links

Long-press Keylo's icon on Android for **Search**, **Add a secret** and **Check passwords**.

Keylo also opens these links. You can use them from the iPhone's Shortcuts app, an assistant, or
another app:

| Link | Opens |
|---|---|
| `keylo://search?q=github` | Your list, searching for "github" |
| `keylo://new` | A new secret |
| `keylo://check` | Check passwords |
| `keylo://backup` | Backup |
| `keylo://autofill` | Settings |

A link only opens a screen. Keylo still asks you to unlock first, and a link never gets a password
or code back. Assistants can't read your secrets.

## Check your passwords

**Settings → Passwords** (on a tablet, **Security → Passwords**) looks for weak passwords, passwords you use for more than one secret,
and passwords you haven't changed in over a year. These are the ones **to fix**. Card numbers,
security codes, PINs and bank account numbers aren't rated as passwords.

It also makes **suggestions**: logins that don't have a [one-time code](/docs/one-time-codes/), and
secrets you haven't used in over a year, in case you no longer need them. Under **One-time code next
to the password**, it lists important accounts, such as email and banks, whose code is in the same
login as the password. Tap one to open it, or **Remove** to remove the code, after you've set it up in
an authenticator app. See [Where to keep 2FA codes](/docs/one-time-codes/#where-to-keep-2fa-codes).

It reads every password, so it asks for your fingerprint, face or screen lock first. One check covers
**Passwords** and **Doctor** for a couple of minutes while Keylo stays unlocked. The check runs on
your device, and nothing is sent anywhere. Tap a result to open that secret.

It also suggests a website for logins with **no website**, which autofill never offers. Keylo suggests a website from
each name or folder ("Chase" becomes `chase.com`). Tap **Add suggested websites** to add them all, or
tap a login to set its website yourself.

## Clean up duplicates

**Settings → Doctor** (on a tablet, **Security → Doctor**) finds secrets saved more than once, old
copies and look-alikes. For each group, keep one: Keylo suggests the original over a name like
`wifi-copy`. Nothing changes until you choose. See [Doctor](/docs/doctor/).

## Back up and restore

If Keylo is only on your phone, a backup is how you get your secrets back when you lose it.
**Settings → Backup** makes one encrypted file with all your secrets, locked with a password you
choose. Then pick where it goes:

- **Save to this device** (on iPhone and iPad, **Save to Files**) asks you to pick a folder, like
  Downloads or a folder in Files, and saves the file there.
- **Share** opens your phone's share sheet: Google Drive, iCloud Drive, email or another app.

Either way it's the same encrypted file. A copy only on your phone is lost with the phone, so keep
one somewhere else too. After you make a backup, Keylo shows it under **The backup you just made**,
so you can save or share it again. It's the same kind of backup as on your computer, so it restores
there too. See [Backups](/docs/import-export-backup/#backups).

- The password needs at least 10 characters. Keylo can't recover it, so print it or write it down:
  **Print the password**, under **The backup you just made**, prints it on its own page. Until both
  password fields match, the buttons are dimmed and say what's missing.
- Making a backup asks for your fingerprint, face or screen lock.
- **Restore a backup** opens a backup file, from this device or your computer. Keylo shows what's in it
  first. It adds what's missing, and replaces what you already have only if you choose to.
- If you don't sync and haven't made a backup in 30 days, your list shows a reminder.

**Settings → Paper copy** prints your most important passwords to keep in a safe. See
[Print a paper copy](/docs/import-export-backup/#print-a-paper-copy).

## Import from another password manager

**Settings → Import from another app** has two ways in:

- **From an app**: straight from another password manager on your phone (see
  [Move between apps](#move-between-apps-on-your-phone)).
- **From a file**: tap **Choose a file** for an export from 1Password, Bitwarden, Proton Pass,
  Dashlane, Enpass, mSecure, RoboForm, AliasVault, LastPass, KeePassXC, Apple Passwords, Google
  Password Manager, Chrome, Edge, Brave or Firefox, or a KeePass database. **Which files
  work?** lists the kinds.

Check the list, then tap the import button at the bottom of the screen, like **Add 12 secrets**.

- Items keep the export's folders. From 1Password, export as **1PUX**: each vault becomes a folder,
  and cards, notes and other items keep their kind.
- From KeePass, KeePassXC or KeePassDX, choose the database itself (the `.kdbx` file), then enter
  its master password or choose its key file. Keylo only reads it. Groups become folders, and
  one-time codes and KeePassXC's passkeys come along. See
  [KeePass databases](/docs/import-export-backup/#import-from-another-password-manager).
- If the export has no folders, logins go in a folder for their kind of site, like Banking or Email,
  each with an icon for its kind.
  To put everything without a folder in one place instead, choose **Folder for items that don't
  have one** before you pick the file.
- A row with only notes, like a 1Password secure note in a CSV export, comes in as a note. A row
  with a website or username but no password comes in as a login without a password, so you can
  add the password later.
- Everything you import is tagged with where it came from, like `1password`. A secret's tags show
  on its page, where you can change them. Tap a tag, or search for `tag:1password`, to find them all.

Keylo checks each item against your vault by site, username and
value, not just the name, and the list says what happens to each one:

- **Already here**: you have it (it shows under your own name for it). It's left alone.
- **Password changed**: you have this login, with another password. Yours stays, unless you turn on
  **Update N changed passwords**. Then the export's password goes into your login, and your old one
  stays in its [password history](#what-you-can-do).
- A login for another account is added under a clearer name, never over yours.

The button says what you'll get, like **Add 3 secrets, update 1 password**, and when it's done Keylo
tells you how many it added and updated. See [Import from another password manager](/docs/import-export-backup/#import-from-another-password-manager)
for where each app keeps its export.

:::caution
The export file holds every password in plain text. Delete it when you're done.
:::

## Move between apps on your phone

Your phone can move logins straight from one password manager to another, with no file in between.
Logins, passkeys, one-time codes and notes come across, with their folders. Both apps must support it.

**Into Keylo**

- Android: open **Settings → Import from another app → Choose an app**. Android lists the password
  managers that can share, like Chrome's saved passwords (Google Password Manager) and 1Password.
  Pick one and confirm in that app. Keylo shows what it found before
  anything is added.
- iPhone (iOS 26 and later): in Apple Passwords or another password manager, choose **Export**, then
  pick **Keylo**. Once you unlock, Keylo opens **Import** with what it found.

Coming from another password manager? Bring everything in here, then
[sync](#sync-your-devices) to your computer and tablet. You won't need an export file. See
[The easiest way: start on your phone](/docs/import-export-backup/#the-easiest-way-start-on-your-phone).

**Out of Keylo**

- Android: in the other password manager, choose to import from another app, then pick **Keylo**.
  Keylo asks you to confirm it's you and shows what it will send. Tap **Send to** and the app's name.
- iPhone (iOS 26 and later): open **Settings → Send to another app**, confirm it's you, then pick
  the app in your iPhone's list.

Keylo keeps its own copy when it sends. Only logins, passkeys and notes go: cards, keys and other
types stay in Keylo, and it tells you how many. Use an [encrypted backup](#back-up-and-restore) to
move everything to another Keylo.

## Sync your devices

Your phone can join devices that already sync, or start syncing on its own. You don't need a
computer.

**Join devices that already sync**

1. On a device that syncs, open **Settings → Sync**, choose **Add a device**, then show the code.
2. On your phone or tablet, open **Settings → Sync** and choose **Join my other
   devices**. Scan the QR code, or type the code. Choose the same folder and tap **Join**.
3. Your phone shows **Waiting for approval**. The device that showed the code asks you to approve
   it. Once you do, your phone notices within seconds and your secrets arrive.

**Start syncing on your phone**

1. Open **Settings → Sync** and choose **Start syncing here**.
2. Choose an empty folder: in Google Drive on Android, or in the Files app (iCloud Drive or Google
   Drive) on iPhone and iPad. On Android you can make a new folder from the picker.
3. Give the phone a name and tap **Start syncing**.

**Add a device from your phone**

1. On your phone, open **Settings → Sync**, then **Add a device → Join code**. Confirm
   with your fingerprint, face or screen lock. The phone shows a QR code and the code as text, with
   **Copy**.
2. On the new device, scan the QR code or type the code, and choose the same folder.
3. Keep your phone on the sync screen. As soon as the new device joins, your phone asks you to
   approve it. Tap **Approve** and confirm it's you. It gets your secrets on its next sync.

The code works once, for one device, for a day. Only the device that showed it can approve the
device that uses it.

Once your phone syncs, its sync screen lists your devices. From there you can:

- **Approve a device.** A device that joined with your phone's code, or one that updated Keylo,
  asks to be approved. Confirm with your fingerprint, face or screen lock.
- **Remove a device.** It stops getting anything new, and Keylo makes a new key for the devices left.
  Confirm with your fingerprint, face or screen lock.
- **Review rule changes.** See [below](#review-rule-changes-from-your-other-devices).
- **See the password for copies of deleted secrets.** Before sync deletes secrets on every device,
  Keylo saves a copy of them. Tap **Copies of deleted secrets → Password** and confirm with your
  fingerprint, face or screen lock. It's the same password on all your devices, and it changes when a
  device is removed. **Copy** clears it from the clipboard after your usual time.
- **Stop syncing on this device.** Your secrets stay on the phone.

See [Sync](/docs/sync/) for the details.

### Review rule changes from your other devices

When another device makes the rules for a secret or folder looser (it lets a secret go to more sites
or tools, or turns off **only in the Keylo app**), your phone doesn't apply that on its own. It keeps
the stricter rules and waits for you. A secret whose rules wait is blocked here until you choose.

**Settings → Sync** shows how many changes wait, and the sync screen shows **Rule changes to
review**. Tap **Review** to see each change: which secret or folder, what changes, which device sent
it, and when. Then:

- **Apply** takes the looser rules. Confirm with your fingerprint, face or screen lock. Apply only a
  change you made yourself.
- **Reject** (folder rules only) puts back the folder rules you last approved here. Your other
  devices get them on the next sync.
- **A secret's change** has no Reject. Keep it held: it stays blocked here until you apply it, or
  change its rules in Keylo on your computer.

Tighter rules always apply at once. See [Sync](/docs/sync/) for why Keylo asks.

## When a secret changed in two places

If you change the same field of a secret on your phone and on your computer before they sync, Keylo
keeps both versions. (Changes to different fields are merged.) Your list shows a banner, and **Settings → Sync conflicts** lists them. For each one, tap **View** to see a
version, then **Keep this** on the one you want. The other is deleted on every device. See
[Sync](/docs/sync/#when-two-devices-change-the-same-secret).

## Locking

Keylo is always locked when it starts. It locks again when it leaves the screen for longer than
you chose in **Settings → Unlock & locking → Lock Keylo**: immediately, or after 1, 5 or 15 minutes
(1 minute by default). The lock at the top of your list, or **Lock now** at the top of Settings, locks
it at once. Then Keylo waits for you to tap **Unlock** instead of asking right away.

- Keylo locks on time even if you don't go back to it: the key is dropped from memory while it's in
  the background.
- On iPhone and iPad, Keylo also locks as soon as iOS pauses it in the background, usually within
  a minute. A paused app can't lock itself later, so Keylo doesn't keep the key through it.
- Keylo's screen stays hidden when you leave it. On Android, it doesn't show in the recent-apps
  preview, screenshots or screen recordings. On iPhone, a cover hides it in the app switcher.

### Fingerprint, face and your screen lock

By default, Keylo's key opens with your fingerprint or face, or with your phone's PIN, pattern or
passcode. That fallback is on purpose: if your fingerprint stops working, or you add a new face, you
don't lose your vault.

The trade-off: someone who knows your screen lock can open Keylo, the same way they could open your
phone. Adding a new fingerprint or face also keeps Keylo working, so anyone who can add one (with
your screen lock) can open it too. Keep your screen lock private, and use a long PIN or a password.

### Require biometrics

Turn on **Require biometrics** in **Settings → Unlock & locking** to close that gap. Keylo then opens only with your
fingerprint or face (Face ID or Touch ID on iPhone and iPad), never your screen lock or passcode.
Keylo makes a new key in the device's secure hardware that only biometrics can open, so the setting
holds even if someone knows your passcode.

- You confirm with your fingerprint or face to turn it on or off.
- It needs a fingerprint or face already set up. On Android, it needs Android 11 or later and a
  fingerprint or face your phone rates as strong.
- **The catch:** if you add or remove a fingerprint or face, or biometrics stop working, Keylo on
  this device can't be opened again, not even by you. The lock screen then offers the
  [ways back](#if-your-vault-cant-open): bring your secrets back from a backup file or by syncing
  with your other devices. Make a backup before you turn it on.

### If your vault can't open

If the vault is missing, damaged, or this phone's key is gone (for example, the screen lock was
removed), the lock screen says so instead of offering **Create my vault**. It offers:

- **Restore from sync**: a new vault that gets your secrets back from your other devices. If this
  phone already synced, it happens on the next sync. Otherwise, join again with a code.
- **Restore from a backup file**: a new vault, then pick your backup.
- **Start a new vault**: an empty vault.

The old vault file is kept on the phone as `keylo.db.damaged-<time>`, never deleted. See
[When the vault can't open](/docs/reference/troubleshooting/#when-the-vault-cant-open).

## How it protects your secrets

- The vault's key is kept in the device's security chip: the **Android Keystore** (hardware-backed)
  or the iPhone's **Secure Enclave**. It's released only after your fingerprint, face or screen lock.
- Secrets are encrypted with AES-256-GCM: the values, and the name, folder, type, username, notes
  and other fields too.
- Copied values are removed from the clipboard after their time even when Keylo is in the
  background or closed (Android), and they never go to your other devices.
- Photos you add to a secret, from the camera or your photo library, aren't left in Keylo's cache.
  Your original photo stays in your library.
- The vault isn't included in device backups. To move to a new device, use [sync](/docs/sync/) or a
  [Keylo backup](#back-up-and-restore).
- Keylo keeps an activity log of every change on mobile. See [Activity](#activity).

## Activity

**Settings → Activity** (on a tablet, **Security → Activity**) lists what happened on this phone, newest first, in plain sentences like "You added
personal/home": each secret you showed, copied, filled or signed in with, each one you added, edited
or deleted, and each setting. It shows names only, never values.

If you [sync](/docs/sync/), you can choose **This phone** or **All devices**. All devices adds what
your other devices shared, marked with each device's name. An entry from an AI agent on another
device names it, such as **Claude Code**. Pull down to refresh after a sync. On top,
Keylo warns you when another device read many secrets at once, or read them at an hour it usually
doesn't.

Your other devices see this phone's activity too, encrypted so only your devices can read it. To stop
that, turn on **Keep activity on this phone** at the bottom of the screen. It also removes what this
phone already shared, at the next sync. See [Shared activity](/docs/sync/#shared-activity).

## Settings

On a phone, **Settings** opens with **Lock now** at the top, then short groups:

- **Check**: Passwords, Doctor and Activity.
- **Organize**: Folders, Secret types and the Password generator.
- **You**: Security profile, Unlock & locking, Autofill and Appearance.
- **Data**: Sync, Backup, Import from another app, and Send to another app.
- **Help**: Feedback & about, and Set up Keylo again.

The **Panic button** sits on its own, in red, at the bottom. When secrets changed in two places,
**Sync conflicts** shows first. On a tablet, the sections are on the left.

Settings, Activity, Sync, Backup, Passwords, Doctor, Folders, Panic button, Import, Secret types, Sync
conflicts and Rule changes each have an **ⓘ** at the top right. Tap it for a short note on what the
screen is for, with a link to its part of this guide.

| Setting | What it does |
|---|---|
| Security profile | Relaxed, Balanced, Careful or Paranoid: sets the four settings below in one step. See [Security profile](/docs/security-profile/#on-your-phone) |
| Lock Keylo | How long Keylo can be off screen before it locks |
| Clear copied values | 10 seconds, 15 seconds, 30 seconds (the default), 1 minute or 2 minutes |
| Require biometrics | Open Keylo with your fingerprint or face only, never your screen lock. Off by default. See [Require biometrics](#require-biometrics) |
| Keep one-time codes separate | Don't save a one-time code in a login that has a password. Off by default; on at Paranoid. See [Where to keep 2FA codes](/docs/one-time-codes/#keep-2fa-codes-separate) |
| Fill passwords in other apps | Android: choose Keylo as the phone's autofill service. iPhone: turn on Keylo in AutoFill & Passwords |
| Use Keylo in Chrome | Android, once Keylo fills: whether Chrome lets it. Opens Chrome's autofill settings, where you choose **Autofill using another service** |
| Suggest before unlocking | Show your logins under a form (Android) or above the keyboard (iPhone), and offer your Web profiles in your browser and apps you've filled before (Android), before you unlock. On by default |
| Passwords | Weak, reused and old passwords, logins without a one-time code, important logins with the code next to the password, and logins with no website. See [Check your passwords](#check-your-passwords) |
| Doctor | Secrets saved twice, old copies and look-alikes. See [Clean up duplicates](#clean-up-duplicates) |
| Password generator | Make a random password or passphrase and copy it. Nothing is saved |
| Panic button | Something was exposed? The passwords to change, most important first. See [Panic button](/docs/panic-button/#on-a-phone-or-tablet) |
| Activity | What happened on this phone, and with sync on your other devices. See [Activity](#activity) |
| Backup | Make an encrypted backup, or restore one. Shows when you last made one |
| Paper copy | Print your most important passwords to keep in a safe |
| Import from another app | Bring in passwords from another app on your phone, or from an export file |
| Secret types | Make your own types, change their fields, and change any type's icon and color. See [Secret types](#secret-types) |
| Send to another app | iOS 26 and later: send your logins, passkeys and notes to another password manager |
| Sync conflicts | Shows when a secret changed in two places (only when there are some) |
| Theme | The desktop app's color themes: Quiet violet (the default), Graphite, Ocean, Evergreen, Ember, Rose, Teal, Gold, Plum or Sand. With sync, it applies on all your devices. |
| Light or dark | Match your device (the default), light or dark |
| Sync | Start [sync](/docs/sync/) or join it, show a code to add a device, see your devices, approve or remove them, review rule changes, see the password for copies of deleted secrets. A red count means rule changes wait for review |
| Vault key | Shows where the key is kept on this device |
| Version | Under **About**: Keylo's version and, in brackets, its build number, like `0.1.0 (19)`. Give both when you report a problem |
| Send feedback | Under **About**: report a problem, suggest an idea, ask a question or email us, with your version and device filled in. On Android, **Rate Keylo** opens Keylo's page in Google Play. See [Support](/support/) |

## What the mobile app doesn't do (yet)

- It doesn't work with AI agents. Agents, access keys, sandboxes and the `keylo` command are on your
  computer.
- It has no linked vaults (1Password, AWS and the rest). Links stay on the computer that made them.
- It doesn't export to plain-text CSV. To move to another password manager on the same phone, see
  [Move between apps](#move-between-apps-on-your-phone). To keep a copy, use a
  [backup](#back-up-and-restore).
- You make a whole folder app only and choose which types are app only by default in the desktop
  app.
