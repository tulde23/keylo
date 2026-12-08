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

Each start asks you to approve it. The app then runs with a key that works only for that run. The
key ends when the app closes. The app never stores a password, and nothing it saved on disk can sign
in later.

## How the app asks for secrets

The app runs with its key in `KEYLO_ACCESS_KEY`, its name in `KEYLO_APP`, and the full path of
`keylo` in `KEYLO_EXE`. It calls `keylo` for what it needs, when it needs it:

| The app needs | It runs | Does the app see the value? |
| --- | --- | --- |
| A one-time code | `keylo otp brokers/etrade` | Only the 6-digit code |
| A password or other field | `keylo get brokers/etrade:password` | Yes |
| To hand a secret to another program | `keylo run --env TOKEN=api-key -- tool` | No, the other program gets it |
| An API call | `keylo call POST https://api.example.com/orders --auth api-key --body '{...}'` | No, Keylo makes the call |

Prefer `keylo call` when the service has an API. The app gets the response, and the secret never
enters the app at all.

An app can use only the secrets you gave it. If it asks for any other secret, Keylo refuses: there's
no prompt. When the app was started from a shortcut, Keylo also shows the reason in a window, for
example "Keylo blocked Doughjo: it doesn't have access to brokers/etrade." To allow it, edit the app
on the **Apps** page and add the secret or its folder.

A secret the app was given in an "always ask" environment (such as `prod`) still asks you each time.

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

Shortcuts shared by every user on the computer can only be changed by an administrator. Keylo tells
you which ones it couldn't change.

On Windows, the app also runs under the same taskbar ID as its shortcuts. Its window then shares a
button with its pinned shortcut, instead of appearing as a second Doughjo next to it. Keylo uses the
ID the app's installer gave its shortcuts, or makes one when there's none. Putting a shortcut back
puts back its own ID too.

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
