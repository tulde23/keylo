//! The `keylo` usage screen: the commands grouped into sections and rendered with color, so a
//! command reads apart from its options. Plain text when color is off (see [`crate::color`]).

use keylo_core::platform;

use crate::color;

struct Entry {
    /// The command and any subcommand keywords, e.g. `keys create`.
    cmd: &'static str,
    /// The arguments and options, shown dimmed, e.g. `NAME [--all] [--expires-days N]`.
    args: &'static str,
    /// One-line description; `{v}` is replaced with the platform verifier (e.g. Windows Hello).
    desc: &'static str,
}

struct Section {
    title: &'static str,
    entries: &'static [Entry],
}

const fn e(cmd: &'static str, args: &'static str, desc: &'static str) -> Entry {
    Entry { cmd, args, desc }
}

const SECTIONS: &[Section] = &[
    Section {
        title: "SECRETS",
        entries: &[
            e("list", "[search...] [--category C] [--json]", "List secrets, best match first. Search matches name, website, username, notes and fields; case, spaces and punctuation don't matter, nicknames (amex, bofa) and small typos still find it (type:login, cat:dev, tag:1password narrow it)"),
            e("categories", "", "List categories with counts"),
            e("services", "[filter]", "List known services and the sites they use (GitHub, Stripe, AWS…), for use with --service / --allow-service"),
            e("folder allow", "PATH RULE... | --service ID... | --clear", "Site rules for a whole folder: limits every secret in it (and its subfolders) to the listed sites. --service fills in a known service's hosts. 'keylo folder show PATH' prints what applies"),
            e("folder allow-command", "PATH RULE... | --command-service ID... | --clear", "Command rules for a whole folder: limits every secret in it (and its subfolders) to the listed commands (run_with_secrets). --command-service fills in a known service's CLI. A floor its secrets can add to but not escape"),
            e("folder show", "PATH", "A folder's description, its own site and command rules, and the rules its secrets get from the folders above it"),
            e("folder describe", "PATH [TEXT] | --clear", "A short description of a folder (up to 280 characters), shown in the app and to agents: don't put secrets in it. Without TEXT, prints it"),
            e("types", "", "List secret types and their fields"),
            e("get", "NAME [--clip] [--out FILE] [--field F] [--both] [--reason TEXT]", "Print the value (a typed secret's main field, or --field F: one of its type's fields or a custom field's name). An AI agent must give --reason: Keylo's approval window shows it"),
            e("get", "NAME NAME... --json [--reason TEXT]", "Read several values with one approval (one prompt, not one each), printed as one JSON object keyed by the names as you gave them. Use name:field for a field and name@env for an environment"),
            e("otp", "NAME [--clip] | NAME --set | NAME --remove [--yes]", "A login's current two-factor code; --set stores its setup key; --remove deletes the code from the login and keeps everything else (set it up in your authenticator app first). With keep-codes-separate on, --set is refused for a login that has a password. An agent gets a code only if its key allows that login's code by name, and each use asks you"),
            e("set", "NAME [--category C] [--username U] [--notes N] [--file FILE] [--reason TEXT]", "Add or overwrite (value is prompted, piped, or read from FILE). The approval says which. An AI agent must give --reason"),
            e("set", "NAME --type T [--field F=V]... [--category C] [--notes N] [--reason TEXT]", "Add a typed secret (the main secret field is prompted)"),
            e("edit", "NAME [--rename NEW] [--category C] [--username U] [--notes N] [--field F=V]...", ""),
            e("set|edit", "NAME --allow RULE... | --allow-service ID... | --allow-clear", "Site rules: limit where call_with_secrets may send the secret. RULE is host[/path] with optional methods, e.g. 'api.github.com', '*.github.com', 'GET,POST api.github.com/repos/'. --allow-service fills in a known service's hosts (see 'keylo services')"),
            e("set|edit", "NAME --allow-command RULE... | --command-service ID... | --allow-command-clear", "Command rules: limit which commands run_with_secrets may hand the secret to. RULE is a program name with optional leading args, e.g. 'aws', 'git push'. A limited secret only runs as a single command (no pipes or chaining), started directly rather than through a shell, by a program name on PATH. The program is pinned to where it resolved when you set the rule (a move asks you again), a copy planted ahead of it on PATH is refused, and options that make it run another program (git -c, ssh -o ProxyCommand, npm --script-shell…) are refused. --command-service fills in a known service's CLI (see 'keylo services')"),
            e("mv", "FROM TO [--overwrite] [--dry-run]", "Move or rename a secret to a new full path (TO ending in '/' or naming a folder keeps its name). A FROM ending in '/' (or that is a folder) moves the folder and everything under it. Access-key grants, pins, the headless set, sandbox profiles and folder rules follow; refs outside Keylo (keylo: refs, fluxon.yaml) don't"),
            e("mv", "NAME... FOLDER/ [--overwrite] [--dry-run]", "Move several secrets into a folder. --dry-run lists the moves and the references they'd rewrite; --overwrite replaces a secret already at a new path"),
            e("rm", "NAME [--yes]", "Delete a secret"),
        ],
    },
    Section {
        title: "TAGS",
        entries: &[
            e("tag list", "[--json]", "Every tag with how many secrets have it (also: keylo tags). Find a tag's secrets with keylo list tag:NAME"),
            e("tag show", "NAME", "A secret's tags"),
            e("tag add", "NAME TAG...", "Add tags to a secret. Tags ignore case (Work and work are one tag; the first spelling is kept). A secret has up to 16 tags of up to 40 characters, 256 bytes in all: they're stored together in one Windows Credential Manager attribute"),
            e("tag rm", "NAME TAG...", "Remove tags from a secret"),
            e("tag add|rm", "TAG... --secret NAME... --category C...", "Add or remove tags on several secrets at once: each --secret, and every secret in each --category folder"),
            e("tag set", "NAME [TAG...]", "Replace a secret's tags (none: remove them all)"),
            e("tag rename", "OLD NEW", "Rename a tag on every secret that has it (a secret that has both keeps one)"),
            e("tag delete", "TAG [--yes]", "Remove a tag from every secret that has it. The secrets stay"),
        ],
    },
    Section {
        title: "RUN A COMMAND",
        entries: &[
            e("run", "--env VAR=NAME [--file VAR=NAME]... [--reveal] [--reason TEXT] -- CMD [ARGS] | --check", "Run CMD with secrets as environment variables; --file writes one to a temp file and sets VAR to its path (use it for a file's contents, such as a PEM key or a service-account JSON: variables are inherited by every program CMD starts). Secret values are redacted from the output, as they are and base64-, hex-, URL- or JSON-encoded; --reveal shows them (warned and audited; never for an access key). --check confirms each value arrives without running anything. Started by an AI agent (or with no terminal), it never rides your unlock: Keylo's approval window shows the secrets, the command and the reason, and asks for a fresh check. An AI agent must give --reason; without one Keylo refuses"),
            e("", "", "NAME:FIELD maps one field (prod-db:password), or a custom field by its name (bank:Member number); NAME@ENV picks a per-environment link"),
            e("shell", "[--all | --secret S... --category C...] [--keep-env VAR...] [--no-scrub-env] [--no-shield-fs] [--no-isolate-fs] [--share PATH...] [--no-isolate-net] [--allow-host HOST...] [--profile NAME] [--save-profile NAME] [-- CMD [ARGS]]", "Run CMD (an agent, a build) in a sandbox, with its own short-lived key that can use the listed secrets but never show or change them, and that never rides your unlock. Its environment is cleaned of credentials such as cloud tokens (--keep-env VAR keeps one; --no-scrub-env keeps them all), and cloud tools see none of your logins (--no-shield-fs). File isolation hides your credential folders (bubblewrap on Linux, sandbox-exec on macOS; on Windows an AppContainer, a preview you turn on with --isolate-fs, which can't run AI agents, shells or PowerShell yet). Your shell startup files, agent settings and hooks, git hooks and config, PATH folders and Keylo's own files stay read-only, even with --no-isolate-fs; a change it can't block is undone when the sandbox ends. --share PATH shows a hidden path, or lets the sandbox write to it. Network isolation allows only the sites in the secrets' rules, --allow-host and a known agent's own API (enforced by the kernel on Linux, macOS, and Windows with --isolate-fs; otherwise a proxy a program can get around). Both are on by default (on Windows, file isolation needs --isolate-fs). --no-isolate-fs and --no-isolate-net turn one off, shown in red and logged; --isolate-fs and --isolate-net make a missing sandbox an error"),
            e("", "", "--save-profile NAME keeps these settings; --profile NAME (or a plain `keylo shell` in that folder) starts them again, running claude unless a command was saved"),
        ],
    },
    Section {
        title: "TWO-FACTOR",
        entries: &[
            e("mfa setup", "NAME --provider aws", "Provision a login's one-time code via a provider (AWS IAM creates + enables an MFA device)"),
        ],
    },
    Section {
        title: "LINKED VAULTS",
        entries: &[
            e("link", "NAME --item ITEM [--provider ID] [--vault V] [--account A] [--field F] [--category C]", "Link to an item in another vault (read live, never copied). ID: 1password (default), bitwarden, aws, azure, gcp, vault (HashiCorp Vault) or doppler"),
            e("link", "--search QUERY [--provider ID] [--account A]", "Find items to link. Where to look comes from the provider settings, or from options for this search: aws --profile P --region R, azure --vault-name V, gcp --project P, vault --address URL --mount M, doppler --project P --config C"),
            e("link", "NAME --provider aws|doppler --item SECRET --environment ENV [--env-name ENV=OTHER-NAME]...", "Link per environment: NAME@dev, NAME@prod… each from its own AWS account or Doppler config"),
            e("push", "PROVIDER [NAME...] [--category C] [--all] [--yes]", "Copy secrets into another vault (any provider above)"),
            e("provider", "list | status ID | set ID KEY VALUE", "Inspect and configure providers"),
            e("provider env", "aws|doppler [list | set ENV A B [--ask|--no-ask] | remove ENV | default ENV]", "Environments (dev, uat, prod…) for per-environment links. A and B: for aws a profile and region, for doppler a config and project (blank: the environment's name and the project setting)"),
        ],
    },
    Section {
        title: "ACCESS KEYS",
        entries: &[
            e("keys", "", "List access keys (let tools use secrets without {v})"),
            e("keys create", "NAME [--all | --category C... --secret S...] [--expires-days N] [--changes allow|ask|block] [--add-to-claude]", "Create an access key with a chosen scope. --changes sets what happens when an agent calls an API with any method but GET or HEAD: allow it (the default), ask you each time, showing the whole request, or block it (read-only)"),
            e("keys changes", "NAME allow|ask|block", "Change what a key does with API calls that change something"),
            e("keys revoke", "NAME", "Revoke an access key"),
        ],
    },
    Section {
        title: "APPS KEYLO STARTS",
        entries: &[
            e("apps", "[--json]", "List the apps Keylo starts with access to chosen secrets"),
            e("apps installed", "[FILTER] [--json]", "The apps installed on this computer, from the system's own list (Start menu and installed programs on Windows, Applications on macOS, desktop entries on Linux)"),
            e("apps add", "NAME --program PATH|APP [--all | --secret S... --category C...] [--changes allow|ask|block] [--allow-commands] [--shortcuts]", "Add an app: its program (a path, or the name of an installed app) is pinned by a fingerprint of the file. --allow-commands adds it to the command rules of its secrets that leave it out (otherwise it can't read those itself). --shortcuts changes its shortcuts to start it through Keylo"),
            e("apps set", "NAME [--program PATH|APP] [--rename NEW] [--all | --secret S... --category C...] [--changes allow|ask|block] [--allow-commands]", "Change an app. Giving any of --all, --secret or --category replaces what it may use"),
            e("apps shortcuts", "NAME [--rewrite | --restore]", "List the shortcuts that start an app; --rewrite starts them through Keylo (same icon and folder), --restore puts them back"),
            e("apps approve", "NAME", "Approve a new version of an app's program (after an update) without starting it"),
            e("apps remove", "NAME", "Remove an app: its shortcuts are put back, and a run in progress loses access"),
            e("launch", "NAME [-- ARGS]", "Start an app with a key for this run only (asks {v} first; a changed program asks you to approve the new version). Starting it from the Keylo app doesn't ask: the click is your approval. The app reads values with keylo get / keylo otp, hands them to programs with keylo run and calls APIs with keylo call, without asking while Keylo is unlocked; once Keylo locks, the next one asks you to unlock. The key ends when the app closes"),
            e("call", "[METHOD] URL --auth SECRET [--scheme bearer|basic|header|query] [--auth-name NAME] [--username U] [--header 'Name: value']... [--query K=V]... [--use PLACEHOLDER=SECRET]... [--body TEXT|JSON] [--reason TEXT]", "Call an API with a secret Keylo adds (an app it started, or another holder of an access key). The caller never sees the secret; egress allowlists, the key's change setting and approvals apply, as for call_with_secrets"),
        ],
    },
    Section {
        title: "BACKUP",
        entries: &[
            e("backup", "FILE [--force] [--password-stdin]", "Encrypted, password-protected backup of everything"),
            e("restore", "FILE [--overwrite] [--dry-run] [--password-stdin]", "Restore a backup (existing secrets skipped unless --overwrite)"),
            e("recover", "[--new-vault [--yes]]", "When the vault is missing, damaged or its key is gone: what happened and the ways back. --new-vault starts a new, empty vault and keeps the old file aside (never deleted); then 'keylo sync' or 'keylo restore FILE' brings your secrets back"),
            e("", "", "Bulk import and plain-text export live in the Keylo app (behind its identity check), not the CLI."),
        ],
    },
    Section {
        title: "SYNC",
        entries: &[
            e("sync", "[status | code]", "Sync now with your other devices (a shared folder; see status)"),
            e("sync create", "FOLDER [--name N]", "Start syncing: a new vault in a folder your devices share"),
            e("sync join", "FOLDER [--name N]", "Join from another device (asks for the code), then wait for approval"),
            e("sync code", "", "Make a one-time join code for a new device (works for 24 hours)"),
            e("sync approve", "[DEVICE]", "Approve a device that asked to join ({v})"),
            e("sync remove", "DEVICE", "Remove a device, or turn one down; the others switch to a new key ({v})"),
            e("sync", "rename NAME | leave", "Rename this device, or stop syncing on it"),
            e("sync backup-password", "", "Show the password for the copies sync saves before deleting secrets; it changes when a device is removed ({v})"),
            e("sync", "--delete-missing [--yes N]", "Review secrets deleted here that sync holds back, then delete them everywhere"),
            e("sync", "--restore-missing", "Bring back secrets deleted here that aren't synced, from the sync folder"),
        ],
    },
    Section {
        title: "BROWSER",
        entries: &[
            e("browser", "[status]", "Which browsers can start keylo for the Keylo extension, and which are linked"),
            e("browser connect", "[BROWSER...]", "Register keylo with browsers (chrome, edge, brave, chromium, firefox; default: every one installed). The Keylo app does this when it starts"),
            e("browser disconnect", "[BROWSER...]", "Remove it from browsers (default: all). Unlink a browser in the app: Settings > Browser"),
        ],
    },
    Section {
        title: "SSH AGENT",
        entries: &[
            e("ssh-agent", "[status]", "Where Keylo's SSH agent listens, and whether it's answering. Turn it on in the app: Settings > SSH agent"),
            e("ssh-agent relay", "[--known-hosts PATH]", "Pass one connection between stdin/stdout and the agent. WSL uses it, through socat, to reach the agent on Windows (--known-hosts: the distribution's known_hosts, so the agent can check which server it signs in to)"),
        ],
    },
    Section {
        title: "HEADLESS / SSH",
        entries: &[
            e("headless", "[status]", "Secrets chosen for headless/SSH use, and whether each is current"),
            e("headless add", "NAME... [--sync]", "Choose secrets, or folders (ending in '/': every secret in them), to publish to the headless vault (--sync: auto-update)"),
            e("headless remove", "NAME...", "Drop secrets from the headless set"),
            e("headless sync", "NAME [--off]", "Turn keep-in-sync on (or off) for a chosen secret"),
            e("headless publish", "[--to FOLDER | --ssh HOST [--port N] [--dir DIR] | --local] [--passphrase-file FILE] [--new-passphrase]", "Write the chosen secrets into the headless vault (asks a passphrase). --to writes it into a folder another machine reads (WSL, a container's mount); --ssh sends it to a server with your SSH keys (into ~/.local/share/Keylo, or --dir); either is remembered. --local goes back to this machine. --passphrase-file reads the passphrase from a file, for scripts; --new-passphrase replaces the vault with one under a new passphrase"),
        ],
    },
    Section {
        title: "SIGNED POLICY",
        entries: &[
            e("policy", "[status] [--json]", "What protects Keylo's settings, and any changed outside Keylo (those have no effect until approved)"),
            e("policy review", "DOCUMENT|SECRET", "Show an outside change: a diff for a settings file, the stored rules for a secret"),
            e("policy accept", "DOCUMENT|SECRET", "Approve an outside change ({v}) so it takes effect"),
            e("policy discard", "DOCUMENT", "Drop an outside change and go back to the last approved version"),
            e("policy protect", "[--force]", "Sign Keylo's settings with your approval ({v})"),
            e("policy off", "[--yes]", "Turn settings protection off ({v}); deleting its files or key doesn't"),
        ],
    },
    Section {
        title: "VAULT · SESSION",
        entries: &[
            e("unlock | lock | status | version", "", "Unlock or lock the vault, show status, print the version"),
            e("unlock", "--emergency-code [--password-stdin]", "Unlock a vault with a master passphrase using your printed emergency code instead, when you forget the passphrase and Windows Hello / Touch ID unlock stops working too. The code works once: make a new one in the Keylo app right after (Settings → Passphrase & unlock → Emergency code)"),
            e("audit", "[--verbose] [--json]", "Security score: 0-100, with what helps and what to fix"),
            e("audit", "--log [--changes | --uses] [--devices] [--limit N] [--json]", "The audit log: every use of a secret and every change to the vault (add, edit, delete, import, folders, rules, access keys, settings, sync), newest last. Names only, never values. --devices adds your other synced devices' activity, as the last sync read it, each marked with its device"),
            e("audit", "--verify [--json]", "Check that the audit log wasn't changed outside Keylo: each entry is sealed into a chain, so a changed, removed, reordered or added entry shows. Same as 'keylo log verify'"),
            e("audit", "--readers [--secret NAME] [--days N] [--json]", "Which of your synced devices read secrets (or NAME) in the last N days (default 30), most reads first. Other devices' reads come from the activity they shared"),
            e("audit", "--alerts [--json]", "Bursts of reads, and reads at hours a device doesn't usually use, on your other synced devices this week"),
            e("audit", "--explain TOPIC", "Read a help topic (overview, at-rest, presence-gate, agent-access, command-isolation, exposure, attack-vectors)"),
            e("passphrase", "set | change | remove", "Master passphrase for the vault, on top of your OS account (needed on a copied disk). Set and change also replace the vault key, and turn off Windows Hello / Touch ID unlock until you set it up again; set, change and remove all cancel your emergency code"),
            e("config", "hello session|always|never | session-minutes N | change-window-minutes N | app-read-minutes N | program-read-minutes N | clipboard-seconds N | audit-days N|forever | shortcut-start ask|no-ask | keep-codes-separate on|off", "Change settings. change-window-minutes: after you approve a change to a secret with {v}, more changes to secrets go through without asking for N minutes (default 1, 0 asks every time). app-read-minutes: when an app you started from Keylo has to ask before it reads a secret (the Keylo app isn't running), approving one read lets that app read its own secrets without asking for N minutes, while Keylo stays unlocked (default 5, 0 asks every time). program-read-minutes: after you approve a program that wasn't started from Keylo, the same running program can use the same secrets without asking for N minutes, while Keylo stays unlocked (0 to 15, default 0: every use asks). Never for AI agents, shells, 2FA codes or \"always ask\" environments. Another program running as you could pose as the approved one in that time, so starting the app from Keylo is safer. shortcut-start: whether an app's shortcuts start it without asking while Keylo is unlocked and the Keylo app is open (default ask; with no-ask, any program on this computer could start your apps that way). keep-codes-separate: refuse to save a 2FA code in a login that has a password, everywhere (the app, phone, keylo and imports, which leave the code out and say so); codes already saved stay, and Doctor in the Keylo app lists the important ones (default off; on in the Paranoid profile). Changes to allowlists, access keys and settings always ask"),
            e("update", "[--check] [--yes]", "Check for a newer Keylo and install it"),
            e("log", "[--lines N] [--level error|warn|info] [--follow] [--json] | --path | --clear", "Keylo's diagnostic log: recent errors and warnings from the app, this command and the MCP servers (never secret values). --follow keeps printing new entries"),
            e("log verify", "[--json]", "Check the audit log's seals: that no entry was changed, removed, reordered or added outside Keylo since it started sealing them (exit code 1 if one was)"),
            e("mcp", "", "The MCP server for AI agents"),
            e("feedback", "", "Where to report a problem, suggest an idea, ask a question or email us, with links that fill in your Keylo version and system"),
        ],
    },
];

pub fn usage_text() -> String {
    let p = platform::current();
    let v = p.verifier_name();
    let mut out = String::new();
    out.push_str(&format!(
        "{} {} local secrets in {}\n",
        color::brand_bold("keylo"),
        color::dim("—"),
        p.store_name()
    ));
    out.push_str(&color::dim(
        "A secret's NAME is its folder path, e.g. aws/api-key; a bare leaf works too when unique.\n",
    ));

    // Width of the command column so descriptions line up within a section.
    for section in SECTIONS {
        out.push('\n');
        out.push_str(&color::bold(&color::cyan(section.title)));
        out.push('\n');
        for en in section.entries {
            let line = if en.args.is_empty() {
                format!("  {}", color::brand_bold(en.cmd))
            } else if en.cmd.is_empty() {
                format!("    {}", color::dim(en.args))
            } else {
                format!("  {} {}", color::brand_bold(en.cmd), color::dim(en.args))
            };
            out.push_str(&line);
            out.push('\n');
            if !en.desc.is_empty() {
                let desc = en.desc.replace("{v}", &v);
                out.push_str(&format!("      {}\n", color::dim(&desc)));
            }
        }
    }
    out
}
