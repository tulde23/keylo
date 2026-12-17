---
title: Apps Keylo starts
description: Let a program on your computer, such as a trading tool that signs in for you, use the credentials it needs while it runs, without keeping them in its own settings.
---

Some programs sign in to a service for you. A trading tool might log in to your broker, type a
one-time code and pull your positions. These apps need your password and two-factor codes, and they
usually keep them in a settings file.

Keylo can start the app instead. While it runs, the app asks Keylo for what it needs. When it
closes, its access ends.

## The Apps page

In the desktop app, open **Apps** in the top bar. Your apps show up like a desktop: each one is an
icon with its name under it.

- **Click** an app to open its panel, which slides in from the right. It shows the program it
  starts, what it can use, when you last used it and the `keylo launch` command. **Start**,
  **Change** and **Remove** are there too. Press Esc, the close button or an empty spot on the
  desktop to close it.
- **Double-click** an app to start it. If it's already running, double-click just opens its panel.
  To run a second copy, choose **Start another** there.
- **Use the keyboard:** the arrow keys move between apps, and Enter starts the selected one (or opens
  its panel if it's running).
- A green dot under an icon means the app is running. The **dock** along the bottom shows every app
  that's running. Click one there to open its panel.
- An **Updated** badge means the program changed since you approved it. A **Missing** badge means
  Keylo can't find the program any more. Choose **Change** to point Keylo at it again.

The panel ends with the app's **Activity**, newest first: each time it started (and that you
approved it), each secret it used, each time it closed and its key ended, and changes you made to
it. A colored dot shows the kind: green for a start, your theme color for a use, amber when its
program changed, gray when it closed. **Open in Activity** shows the full log, already searched for
the app.

Each icon is the program's own. Keylo reads it when you add the app and saves a copy in its data
folder, so a program that moved or was uninstalled keeps its icon. Keylo reads it again when the
program changes. On Windows the icon comes from the app's shortcut or its program file, on macOS
from the app bundle, and on Linux from its menu entry and icon theme. An app with no icon gets a
tile with its initials.

Use the buttons at the top right to switch between **Desktop** and **List**, and to pick small,
medium or large icons. Keylo remembers your choice. The list shows your apps beside the selected
app's details and recent activity.

When you haven't added an app yet, the page shows a few programs found on your computer. Pick one to
start adding it, or choose **Browse…** to find the program file yourself.

## Add an app

On the **Apps** page, choose **Add an app**. It's all on one screen:

1. **Pick the app** from the apps installed on your computer. Type in the filter to find it. If it's
   not listed, choose **Choose the program file…**.
2. **Choose what it can use.** Pick folders or single secrets, or every secret.
3. **Choose what happens to API calls that change something:** allow them, ask you each time, or
   block them (read-only).
4. **Command rules.** If a secret only goes to certain programs, Keylo offers to add the app to that
   list. See [Your other rules still apply](#your-other-rules-still-apply).
5. **Shortcuts.** Keylo lists the shortcuts that start the app and can change them to start it
   through Keylo.

Choose **Add app** and approve once with Windows Hello, Touch ID or your system password. That saves
everything.

From a terminal:

```sh
keylo apps installed dough
keylo apps add Doughjo --program Doughjo --secret brokers/etrade --allow-commands --shortcuts
```

`--program` takes a path, or the name of an installed app.

## Start it

- **From its shortcuts**, once Keylo has changed them.
- **From Keylo:** double-click the app on the **Apps** page, or click it and choose **Start**.
- **From a terminal:** `keylo launch Doughjo`. Arguments after `--` go to the app.

Starting an app in Keylo doesn't ask: your click is the approval. A shortcut or `keylo launch` in a
terminal asks you to approve each start with Windows Hello, Touch ID or your system password, because
any program could start it that way. (To let shortcuts skip it, see [Shortcuts](#shortcuts).)

<figure class="diagram" data-diagram="launch-paths">
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 820 300" role="img" aria-label="Double-clicking an app in Keylo starts it without asking, because the click is your approval and Keylo keeps the run&#x27;s token in its own memory. A shortcut asks first unless you turned on Shortcuts start apps without asking. keylo launch in a terminal, or from an agent, always asks. While the app runs, its secrets go through without asking while Keylo is unlocked; once Keylo locks, the next request asks you to unlock.">
<defs><marker id="launch-paths-a" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#C4B5FD"/></marker><marker id="launch-paths-r" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#F87171"/></marker><marker id="launch-paths-m" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#8C869B"/></marker></defs>
<rect x="20" y="20" width="230" height="64" rx="10" fill="#241B3A" stroke="#6D28D9" stroke-width="1.5"/>
<text x="135" y="48" font-size="13" fill="#F4F2FA" text-anchor="middle" font-weight="600">Double-click in Keylo</text>
<text x="135" y="65" font-size="11.5" fill="#B8B2C8" text-anchor="middle">the click is your approval</text>
<rect x="300" y="20" width="220" height="64" rx="10" fill="#1A1527" stroke="#3B2A63" stroke-width="1"/>
<text x="410" y="48" font-size="12.5" fill="#F4F2FA" text-anchor="middle" font-weight="600">Run token, kept in</text>
<text x="410" y="65" font-size="12" fill="#B8B2C8" text-anchor="middle">Keylo&#x27;s memory only</text>
<path d="M252,52 L296,52" fill="none" stroke="#C4B5FD" stroke-width="1.6" marker-end="url(#launch-paths-a)"/>
<path d="M522,52 L566,52" fill="none" stroke="#C4B5FD" stroke-width="1.6" marker-end="url(#launch-paths-a)"/>
<rect x="570" y="20" width="230" height="64" rx="10" fill="#14121B" stroke="#2F5E43" stroke-width="1"/>
<text x="685" y="56" font-size="13" fill="#86EFAC" text-anchor="middle" font-weight="600">Starts, no prompt</text>
<rect x="20" y="110" width="230" height="64" rx="10" fill="#1D1A27" stroke="#3A3548" stroke-width="1"/>
<text x="135" y="138" font-size="13" fill="#F4F2FA" text-anchor="middle" font-weight="600">A shortcut</text>
<text x="135" y="155" font-size="11.5" fill="#B8B2C8" text-anchor="middle">any program can run one</text>
<rect x="300" y="110" width="220" height="64" rx="10" fill="#1A1527" stroke="#3B2A63" stroke-width="1"/>
<text x="410" y="138" font-size="12.5" fill="#F4F2FA" text-anchor="middle" font-weight="600">Setting on, and Keylo</text>
<text x="410" y="155" font-size="12" fill="#B8B2C8" text-anchor="middle">unlocked and open?</text>
<path d="M252,142 L296,142" fill="none" stroke="#C4B5FD" stroke-width="1.6" marker-end="url(#launch-paths-a)"/>
<path d="M522,142 L566,142" fill="none" stroke="#C4B5FD" stroke-width="1.6" marker-end="url(#launch-paths-a)"/>
<rect x="570" y="110" width="230" height="64" rx="10" fill="#14121B" stroke="#6B5A22" stroke-width="1"/>
<text x="685" y="138" font-size="13" fill="#FCD34D" text-anchor="middle" font-weight="600">Asks you first</text>
<text x="685" y="155" font-size="11.5" fill="#FCD34D" text-anchor="middle">unless the setting is on</text>
<rect x="20" y="200" width="230" height="64" rx="10" fill="#1D1A27" stroke="#3A3548" stroke-width="1"/>
<text x="135" y="228" font-size="13" fill="#F4F2FA" text-anchor="middle" font-weight="600">Terminal, MCP, an agent</text>
<text x="135" y="245" font-size="11.5" fill="#B8B2C8" text-anchor="middle">keylo launch</text>
<path d="M252,232 L566,232" fill="none" stroke="#C4B5FD" stroke-width="1.6" marker-end="url(#launch-paths-a)"/>
<rect x="570" y="200" width="230" height="64" rx="10" fill="#14121B" stroke="#6B5A22" stroke-width="1"/>
<text x="685" y="236" font-size="13" fill="#FCD34D" text-anchor="middle" font-weight="600">Always asks</text>
<text x="20" y="290" font-size="12" fill="#B8B2C8" text-anchor="start">While it runs: its secrets go through while Keylo is unlocked. Once Keylo locks, the next request asks you to unlock.</text>
</svg>
<figcaption>Only a start you make in Keylo skips the prompt. Anything another program can do asks first.</figcaption>
</figure>

The app then runs with a key that works only for that run. The key ends when the app closes. The app
never stores a password, and nothing it saved on disk can sign in later.

## How the app asks for secrets

The app runs with its key in `KEYLO_ACCESS_KEY`, its name in `KEYLO_APP`, and the full path of
`keylo` in `KEYLO_EXE`. It calls `keylo` for what it needs, when it needs it:

| The app needs | It runs | Does the app see the value? |
| --- | --- | --- |
| A one-time code | `keylo otp brokers/etrade` | Only the 6-digit code |
| A password or other field | `keylo get brokers/etrade:password` | Yes |
| Several values at once | `keylo get apple/key apple/key-id apple/issuer --json` | Yes, as one JSON object |
| To hand a secret to another program | `keylo run --env TOKEN=api-key -- tool` | No, the other program gets it |
| An API call | `keylo call POST https://api.example.com/orders --auth api-key --body '{...}'` | No, Keylo makes the call |

Prefer `keylo call` when the service has an API. The app gets the response, and the secret never
enters the app at all.

When the app needs several values together, like a build that signs with a key, its ID and its
issuer, read them in one `keylo get … --json`. That's one approval for all of them, not one each,
which matters most when the app wasn't started through Keylo and every read asks.

While Keylo is unlocked, the app gets the secrets you gave it without asking you. If Keylo is
locked (you locked it, your screen locked, the session ran out, or you quit Keylo), the next request
asks you to unlock, and the ones after it go through again. (After Keylo restarts, that first request
asks whether the app may keep its access: see [When you quit or restart Keylo](#when-you-quit-or-restart-keylo).) Keylo doesn't keep a copy for the app: a
value the app already read stays in the app's memory, so locking only affects what it asks for next.

An app can use only the secrets you gave it. If it asks for any other secret, Keylo refuses: there's
no prompt. When the app was started from a shortcut, Keylo also shows the reason in a window, for
example "Keylo blocked Doughjo: it doesn't have access to brokers/etrade." To allow it, edit the app
on the **Apps** page and add the secret or its folder.

A secret the app was given in an "always ask" environment (such as `prod`) still asks you each time,
and so does an API call that changes something when the app is set to ask.

### Example: Python

```python
import os, subprocess

def keylo(*args):
    return subprocess.run(["keylo", *args], capture_output=True, text=True, check=True).stdout.strip()

if "KEYLO_ACCESS_KEY" not in os.environ:
    raise SystemExit("Start me through Keylo: keylo launch Doughjo")

password = keylo("get", "brokers/etrade:password")
code = keylo("otp", "brokers/etrade")
```

### Example: Node

```js
import { execFileSync } from "node:child_process";
const keylo = (...args) => execFileSync("keylo", args, { encoding: "utf8" }).trim();

const code = keylo("otp", "brokers/etrade");
const positions = keylo("call", "https://api.example.com/positions", "--auth", "brokers/api-token");
```

### Example: C#

```csharp
using System.Diagnostics;

static string Keylo(params string[] args)
{
    var info = new ProcessStartInfo(Environment.GetEnvironmentVariable("KEYLO_EXE") ?? "keylo") { RedirectStandardOutput = true };
    foreach (var a in args) info.ArgumentList.Add(a);
    using var p = Process.Start(info)!;
    var output = p.StandardOutput.ReadToEnd().Trim();
    p.WaitForExit();
    return output;
}

var code = Keylo("otp", "brokers/etrade");
```

## Your other rules still apply

Adding an app doesn't override anything:

- **Command rules.** A secret with a [command rule](/docs/egress-and-command-rules/#command-rules)
  goes only to the programs on that list. That includes the app reading it itself. To let the app
  read it, its program has to be on the list. **Add an app** offers to add it, or use
  `--allow-commands`.
- **Egress rules.** `keylo call` only sends a secret to the sites its
  [egress rule](/docs/egress-and-command-rules/#egress-rules) allows.
- **Changes.** An API call that changes something follows the app's setting: allow, ask or block.
- **Keylo app only** secrets stay out of reach.
- **"Always ask" environments** still ask every time.

## When you quit or restart Keylo

Quitting the Keylo app locks Keylo. An app you started from Keylo keeps running, and its access waits
for Keylo to come back:

- **Keylo restarts or updates.** The next time the app asks for a secret, Keylo asks you once:
  "Keylo restarted while Doughjo was running. Let it keep using its secrets until it closes?" Say
  yes, and that also unlocks Keylo, so the app's next requests go through without asking, as before.
  Say no, and the app has to ask each time until you start it again from Keylo.
- **Keylo stays closed.** Each request asks you. After you approve one, Keylo remembers it for that
  app for 5 minutes while Keylo stays unlocked, so the app's next requests in that time go through.
  This covers only the secrets you gave the app, and only while its program hasn't changed. Change
  the time with `keylo config app-read-minutes N` (0 to 60, and 0 asks every time).

Keylo can only bring the app's access back if the app is still the same running program it started.
If the app closed meanwhile, start it from Keylo again.

## When the app updates

Keylo pins the app's program by its location and a fingerprint of the file. If the file changes, the
next start says so and asks you to approve the new version. A different program with the same name
can't start in the app's place. To approve an update without starting the app, run
`keylo apps approve Doughjo`.

## Shortcuts

On Windows, Keylo changes the app's shortcuts on the desktop, in the Start menu and pinned to the
taskbar. On Linux, it changes the app's menu entry, writing your own copy when the entry belongs to
the system. Each shortcut keeps its icon and folder. macOS has no shortcuts Keylo can change, so start
the app with `keylo launch`.

- `keylo apps shortcuts Doughjo` lists them.
- `--rewrite` changes them, and `--restore` puts them back.
- Removing the app puts them back too.

A shortcut asks you to approve each start, as `keylo launch` does. Any program on your computer can
run what a shortcut runs, so a shortcut can't count as your approval the way a click in Keylo does.

To let shortcuts start apps without asking, turn on **Settings → Security profile → Shortcuts start apps
without asking**, or run `keylo config shortcut-start no-ask`. It's off by default. When it's on and
Keylo is unlocked and open, a shortcut starts the app without asking. That also means any program
running as you could start your apps that way. Each app still gets only its own secrets, and a
changed program still asks. Shortcuts Keylo changed before this setting existed keep asking: run
`keylo apps shortcuts Doughjo --restore` and then `--rewrite` to update them.

Shortcuts shared by every user on the computer can only be changed by an administrator. Keylo tells
you which ones it couldn't change.

On Windows, the app also runs under the same taskbar ID as its shortcuts. Its window then shares a
button with its pinned shortcut, instead of appearing as a second Doughjo next to it. Keylo uses the
ID the app's installer gave its shortcuts, or makes one when there's none. Putting a shortcut back
puts back its own ID too.

**When an update resets them.** Many installers make their shortcuts anew when the app updates, and
those start the app directly. Started that way, the app has no key and asks for every secret. Keylo
checks the shortcuts it changed when it starts, every few minutes after that, and when an app asks
directly, and points them back at itself. It doesn't touch shortcuts you never let it change. If one
can't be changed back, the app's panel says so. To have a shortcut start the app directly for good, use
`--restore`.

If an app you added asks for a secret after it was started some other way, the prompt says that's why
it's asking. See [Fewer prompts](/docs/fewer-prompts/).

Taskbar pins can keep their old target until you sign out or restart Explorer. If you pinned the app
again by hand and the pin starts it directly once more, run `keylo apps shortcuts Doughjo --rewrite`.

## What it doesn't protect

- **The app holds what it reads.** A password from `keylo get` is in the app's memory until it
  closes. Use `keylo call` where you can.
- **Programs the app starts** inherit its key, and can use the same secrets while the app runs.
- **Other programs running as you** can read the app's memory. That's how every operating system
  works for programs run by the same user.

## Remove an app

Click it on the **Apps** page and choose **Remove**, or run `keylo apps remove Doughjo`. Its shortcuts are
put back and a run in progress loses access right away.
