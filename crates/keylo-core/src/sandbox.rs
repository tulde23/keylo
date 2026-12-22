//! Environment isolation for `keylo shell` (sandbox Phase 2). A sandboxed agent receives its secrets
//! through the broker, so it has no reason to inherit the credential-bearing environment variables you
//! have exported in your own shell (AWS keys, a GitHub token, a database URL…). Stripping them shrinks
//! what a confused or prompt-injected agent can reach without going through Keylo at all.
//!
//! This is a best-effort, cross-platform layer, not a kernel boundary: it covers secrets carried in
//! the *environment*, not files on disk (`~/.ssh`, `~/.aws`) or the network. Those are later phases and
//! are per-OS. Keylo's own plumbing and the agent's own auth are never scrubbed, so the agent still runs.

/// Whether `name` looks like a credential-bearing environment variable worth stripping from a
/// sandboxed child. Matched by a well-known name or a telltale suffix, case-insensitively.
///
/// Never scrubbed: Keylo's own variables (`KEYLO_*`), and the agent's own model auth (`ANTHROPIC_*`,
/// `CLAUDE_CODE_OAUTH_TOKEN`) — stripping those would stop the agent from authenticating. Other
/// `CLAUDE*` variables get no pass: a token that isn't the agent's model auth (e.g. a parent Claude
/// Code session's `CLAUDE_CODE_MESSAGING_TOKEN`) is stripped like any other.
pub fn is_credential_env(name: &str) -> bool {
    let n = name.to_ascii_uppercase();
    if n.starts_with("KEYLO_") || n.starts_with("ANTHROPIC_") || n == "CLAUDE_CODE_OAUTH_TOKEN" {
        return false;
    }
    const SUFFIXES: &[&str] = &[
        "_TOKEN",
        "_SECRET",
        "_SECRET_KEY",
        "_API_KEY",
        "_APIKEY",
        "_ACCESS_KEY",
        "_ACCESS_KEY_ID",
        "_PASSWORD",
        "_PASSWD",
        "_PASSPHRASE",
        "_PASS",
        "_PWD",
        "_CREDENTIALS",
        "_PRIVATE_KEY",
    ];
    // Credential values that don't carry a telltale suffix.
    const NAMES: &[&str] = &[
        "AWS_ACCESS_KEY_ID",
        "AWS_SECRET_ACCESS_KEY",
        "AWS_SESSION_TOKEN",
        "GOOGLE_APPLICATION_CREDENTIALS",
        "GITHUB_TOKEN",
        "GH_TOKEN",
        "GITLAB_TOKEN",
        "DATABASE_URL",
        "PGPASSWORD",
        "MYSQL_PWD",
        "REDIS_URL",
        "DOCKER_AUTH_CONFIG",
        "NPM_TOKEN",
        "VERCEL_TOKEN",
        "NETLIFY_AUTH_TOKEN",
        "CLOUDFLARE_API_TOKEN",
        "DIGITALOCEAN_ACCESS_TOKEN",
        "HEROKU_API_KEY",
        "STRIPE_SECRET_KEY",
    ];
    SUFFIXES.iter().any(|s| n.ends_with(s)) || NAMES.iter().any(|x| n == *x)
}

/// From the parent environment's variable names, the ones to strip for a sandboxed child — every
/// credential-looking name except those the caller chose to keep (`--keep-env`, case-insensitive).
pub fn scrub_list<'a>(names: impl Iterator<Item = &'a str>, keep: &[String]) -> Vec<String> {
    names
        .filter(|n| is_credential_env(n))
        .filter(|n| !keep.iter().any(|k| k.eq_ignore_ascii_case(n)))
        .map(str::to_string)
        .collect()
}

// ---------------------------------------------------------------------------- credential-store shield

/// Cross-platform **credential-store shield** (sandbox Phase 3, best-effort). Many CLIs read their
/// credentials from a location named by an environment variable; pointing those at an empty sandbox
/// directory makes them find *nothing* instead of your real `~/.aws`, `~/.config/gcloud`, etc. — so a
/// sandboxed agent can't quietly reuse your cloud logins. Returns `(var, value)` pairs to set in the
/// child, where each value is a path inside `dir`.
///
/// This is cooperative, **not a kernel boundary**: a tool that ignores these variables and reads an
/// absolute path, or the agent reading a credential file directly, is not stopped — that needs real
/// filesystem isolation (bubblewrap on Linux; see [`bwrap_command`]). It covers the common, cooperative
/// case with no risk of breaking the agent's own config (which lives elsewhere).
pub fn credential_store_env(dir: &std::path::Path) -> Vec<(String, String)> {
    let at = |p: &str| dir.join(p).to_string_lossy().into_owned();
    vec![
        ("AWS_SHARED_CREDENTIALS_FILE".into(), at("aws/credentials")),
        ("AWS_CONFIG_FILE".into(), at("aws/config")),
        ("AZURE_CONFIG_DIR".into(), at("azure")),
        ("CLOUDSDK_CONFIG".into(), at("gcloud")),
        ("DOCKER_CONFIG".into(), at("docker")),
        ("GH_CONFIG_DIR".into(), at("gh")),
        ("KUBECONFIG".into(), at("kube/config")),
    ]
}

// ---------------------------------------------------------------------------- Linux bubblewrap (opt-in)

/// The credential directories under `$HOME` that [`bwrap_command`] overlays with empty tmpfs, so the
/// sandboxed child genuinely can't read them (a real kernel boundary, not a redirect). A denylist of
/// well-known locations: the rest of `$HOME` stays visible so the agent's own config still works.
pub const SECRET_HOME_DIRS: &[&str] =
    &[".ssh", ".aws", ".config/gcloud", ".kube", ".docker", ".azure", ".gnupg", ".config/gh", ".netrc", ".npmrc"];

/// The files in Keylo's data folder that carry **policy**: access keys and the identity-check mode
/// (`config.json`), folder command/egress floors (`categories.json`), each secret's rules, custom types,
/// the store choice, the presence session and change window, sync and headless settings, command pins,
/// and the signatures that vouch for them. Inside a sandbox the **whole data folder** is read-only
/// except what the sandboxed `keylo` writes ([`crate::sandbox_landlock::WRITABLE_DATA_FILES`] and
/// [`crate::sandbox_landlock::WRITABLE_DATA_DIRS`]), so an agent can neither change these nor create
/// one you never had (a `sync.json` pointing your vault at its folder, say). This list names them for
/// messages and the docs.
pub const PROTECTED_DATA_FILES: &[&str] = &[
    "config.json",
    "categories.json",
    "sandboxes.json",
    "secret-policy.json",
    "revocations.json",
    "types.json",
    "store.txt",
    "session.bin",
    "change-window.bin",
    "touchid.bin",
    "sync.json",
    "sync-trust.bin",
    "policy-synced.bin",
    "command-pins.bin",
    "headless.json",
    "security-profile.json",
    "panic-plan.json",
];

/// Places under `$HOME` where an agent could plant code that **you** run later: shell startup files,
/// the global git config, login autostart, session environment, direnv's approvals. Read-only inside
/// the sandbox. A denylist of the known persistence spots, like [`SECRET_HOME_DIRS`].
pub const PERSISTENCE_HOME_PATHS: &[&str] = &[
    ".bashrc",
    ".bash_profile",
    ".bash_login",
    ".bash_logout",
    ".bash_aliases",
    ".profile",
    ".zshrc",
    ".zprofile",
    ".zshenv",
    ".zlogin",
    ".zlogout",
    ".oh-my-zsh/custom",
    ".config/fish",
    ".tmux.conf",
    ".config/tmux",
    ".gitconfig",
    ".config/git",
    ".config/autostart",
    ".config/systemd",
    ".config/environment.d",
    ".config/plasma-workspace/env",
    ".pam_environment",
    ".xprofile",
    ".xsessionrc",
    ".xinitrc",
    ".config/direnv",
    ".local/share/direnv/allow",
    "Library/LaunchAgents",
];

/// Agent settings under `$HOME` that **grant permissions, run commands, add MCP servers or steer every
/// session**: Claude Code's settings, hooks, commands, agents, skills and plugins, Codex's
/// `config.toml`, Gemini CLI's settings and trusted folders, Cursor's MCP list, hooks and CLI
/// permissions, and editor extensions (code your editor runs). Read-only inside the sandbox. The
/// agents' **state** (history, sessions, caches, their own sign-in) is not listed and stays writable,
/// so they keep working. Claude Code's `~/.claude.json` mixes both; see [`CLAUDE_STATE_FILE`].
pub const AGENT_HOME_CONFIG: &[&str] = &[
    ".claude/settings.json",
    ".claude/settings.local.json",
    ".claude/hooks",
    ".claude/commands",
    ".claude/agents",
    ".claude/skills",
    ".claude/plugins",
    ".claude/output-styles",
    ".claude/CLAUDE.md",
    ".codex/config.toml",
    ".codex/AGENTS.md",
    ".gemini/settings.json",
    ".gemini/trustedFolders.json",
    ".gemini/extensions",
    ".gemini/commands",
    ".gemini/GEMINI.md",
    ".cursor/mcp.json",
    ".cursor/hooks.json",
    ".cursor/cli-config.json",
    ".cursor/commands",
    ".cursor/extensions",
    ".vscode/extensions",
    ".vscode-insiders/extensions",
    ".vscode-oss/extensions",
    ".windsurf/extensions",
    ".vscode-server/extensions",
    ".vscode-server/data/Machine",
    ".cursor-server/extensions",
];

/// Claude Code's `~/.claude.json`: its running state (rewritten on every start) *and* your user-level
/// MCP servers, each project's allowed tools and trust. Inside a sandbox running Claude Code it stays
/// writable (Claude Code doesn't work without saving its state), and Keylo puts the security fields
/// back afterwards (see [`crate::sandbox_sweep::claude_json_guard`]); for any other program it is
/// read-only.
pub const CLAUDE_STATE_FILE: &str = ".claude.json";

/// Project-level agent and editor settings, relative to the working folder and to every repository
/// the sandbox protects: hooks, permissions, MCP server lists, and editor tasks that run on open.
pub const PROJECT_AGENT_CONFIG: &[&str] = &[
    ".claude/settings.json",
    ".claude/settings.local.json",
    ".claude/hooks",
    ".claude/commands",
    ".claude/agents",
    ".claude/skills",
    ".mcp.json",
    ".cursor/mcp.json",
    ".cursor/hooks.json",
    ".cursor/environment.json",
    ".cursor/commands",
    ".gemini/settings.json",
    ".gemini/commands",
    ".codex/config.toml",
    ".vscode/settings.json",
    ".vscode/tasks.json",
    ".vscode/launch.json",
    ".vscode/mcp.json",
];

/// Editors whose user settings (`settings.json`, `tasks.json`, `mcp.json`, `keybindings.json`) can run
/// commands or start MCP servers.
pub const EDITOR_PRODUCTS: &[&str] = &["Code", "Code - Insiders", "VSCodium", "Cursor", "Windsurf"];
const EDITOR_USER_FILES: &[&str] = &["settings.json", "tasks.json", "mcp.json", "keybindings.json"];

/// Folders the repository scan doesn't descend into (dependencies, build output, OS folders).
const SCAN_SKIP: &[&str] = &["node_modules", "target", "Library", "Applications", "vendor", "dist", "build", "venv", "__pycache__", "snap", "go"];

/// The editors' user-settings files under `home` (`~/.config/<editor>/User` on Linux,
/// `~/Library/Application Support/<editor>/User` on macOS).
pub fn editor_settings(home: &str, macos: bool) -> Vec<String> {
    let home = home.trim_end_matches('/');
    let base = if macos { "Library/Application Support" } else { ".config" };
    EDITOR_PRODUCTS
        .iter()
        .flat_map(|p| EDITOR_USER_FILES.iter().map(move |f| format!("{home}/{base}/{p}/User/{f}")))
        .collect()
}

/// Whether `program` is Claude Code (`claude`, `/path/to/claude`, `claude.exe`).
pub fn is_claude(program: &str) -> bool {
    let file = program.rsplit(['/', '\\']).next().unwrap_or(program);
    let stem = file.strip_suffix(".exe").unwrap_or(file);
    stem.eq_ignore_ascii_case("claude")
}

/// A folder lister: `(name, is_dir, is_symlink)` per entry, symlinks not followed.
pub type ListDir<'a> = &'a dyn Fn(&str) -> Vec<(String, bool, bool)>;

/// Filesystem lookups the protection planner needs, so it stays pure and unit-testable.
pub struct FsView<'a> {
    /// The path with symlinks resolved and whether it's a directory, `None` if nothing is there
    /// ([`probe_path`]).
    pub probe: &'a dyn Fn(&str) -> Option<(String, bool)>,
    /// A small text file's contents (`.git` files, `commondir`).
    pub read: &'a dyn Fn(&str) -> Option<String>,
    /// A folder's entries: `(name, is_dir, is_symlink)`, symlinks not followed ([`list_dir`]).
    pub list: ListDir<'a>,
}

/// The real [`FsView::read`]: a file of at most 64 KiB, as text.
pub fn read_small(path: &str) -> Option<String> {
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() > 64 * 1024 {
        return None;
    }
    std::fs::read_to_string(path).ok()
}

/// The real [`FsView::list`].
pub fn list_dir(path: &str) -> Vec<(String, bool, bool)> {
    std::fs::read_dir(path)
        .map(|it| {
            it.flatten()
                .filter_map(|e| {
                    let ft = e.file_type().ok()?;
                    Some((e.file_name().to_string_lossy().into_owned(), ft.is_dir(), ft.is_symlink()))
                })
                .collect()
        })
        .unwrap_or_default()
}

/// What the sandbox needs to know to work out what to protect. Paths are absolute.
pub struct ProtectInputs<'a> {
    pub home: &'a str,
    /// The sandbox's working folder (resolved). Protection never depends on where the child later
    /// `cd`s: everything is worked out from absolute paths before it starts.
    pub cwd: &'a str,
    /// `--share` paths: absolute, `~/`-prefixed or relative to `home`. A protected path at or below a
    /// share stays writable.
    pub shares: &'a [String],
    /// `PATH` entries (relative ones are ignored: they can't be protected and aren't searched by Keylo).
    pub path_dirs: &'a [String],
    /// Programs the sandbox itself depends on: Keylo's own binaries and the sandbox helper (`bwrap`).
    pub binaries: &'a [String],
    /// The agent's command; its file name picks agent-specific defaults ([`CLAUDE_STATE_FILE`]).
    pub program: &'a str,
    /// Other repositories to protect ([`find_repos`]); the working folder's own is found here.
    pub repos: &'a [String],
    /// macOS layout (editor settings, Homebrew prefixes, app bundles).
    pub macos: bool,
}

/// Whether `outer` is `inner` or one of its ancestors (paths without a trailing `/`).
pub fn covers(outer: &str, inner: &str) -> bool {
    outer == "/" || inner == outer || inner.starts_with(&format!("{outer}/"))
}

/// `path` with `.` and `..` resolved lexically and no trailing `/` (symlinks untouched).
pub fn normalize(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            s => parts.push(s),
        }
    }
    format!("/{}", parts.join("/"))
}

/// A `--share` value as an absolute path: absolute as is, `~/x` and `x` under `home`.
pub fn share_path(home: &str, share: &str) -> String {
    let home = home.trim_end_matches('/');
    if share.starts_with('/') {
        normalize(share)
    } else {
        normalize(&format!("{home}/{}", share.strip_prefix("~/").unwrap_or(share)))
    }
}

/// `path` with symlinks resolved as far as it exists: the nearest existing ancestor is resolved and
/// the missing rest appended. A path that will be *created* is matched by the kernel at its real
/// location, so a rule for a missing `~/x` under a symlinked folder must name the real folder.
pub fn resolve_lenient(path: &str, probe: &dyn Fn(&str) -> Option<(String, bool)>) -> String {
    let path = normalize(path);
    let mut head = path.clone();
    let mut tail: Vec<String> = Vec::new();
    loop {
        if let Some((real, _)) = probe(&head) {
            let real = real.trim_end_matches('/').to_string();
            return if tail.is_empty() {
                real
            } else {
                tail.reverse();
                format!("{}/{}", if real == "/" { "" } else { real.as_str() }, tail.join("/"))
            };
        }
        match head.rfind('/') {
            Some(0) | None => return path,
            Some(i) => {
                tail.push(head[i + 1..].to_string());
                head.truncate(i);
            }
        }
    }
}

/// The repository containing `dir`: the nearest folder at or above it with a `.git` (a folder, or a
/// worktree's `.git` file).
pub fn enclosing_repo(dir: &str, probe: &dyn Fn(&str) -> Option<(String, bool)>) -> Option<String> {
    let mut d = normalize(dir);
    loop {
        let git = if d == "/" { "/.git".to_string() } else { format!("{d}/.git") };
        if probe(&git).is_some() {
            return Some(d);
        }
        match d.rfind('/') {
            Some(0) if d.len() > 1 => d = "/".to_string(),
            Some(i) if i > 0 => d.truncate(i),
            _ => return None,
        }
    }
}

/// The parts of the repository at `root` that run code when **you** use git there later: its hooks
/// and its config (`core.hooksPath`, `core.fsmonitor`, aliases and filters run programs), for a plain
/// repository, a linked worktree (a `.git` file naming its folder, whose `commondir` holds the shared
/// hooks and config) and each submodule under `.git/modules`.
pub fn git_protected(root: &str, fs: &FsView) -> Vec<String> {
    let root = normalize(root);
    let dotgit = format!("{}/.git", if root == "/" { "" } else { root.as_str() });
    let (git_dir, common) = match (fs.probe)(&dotgit) {
        Some((_, true)) => (dotgit.clone(), dotgit.clone()),
        Some((_, false)) => {
            let Some(target) = (fs.read)(&dotgit).and_then(|t| t.lines().find_map(|l| l.strip_prefix("gitdir:").map(|s| s.trim().to_string()))) else {
                return Vec::new();
            };
            let git_dir = if target.starts_with('/') { normalize(&target) } else { normalize(&format!("{root}/{target}")) };
            let common = match (fs.read)(&format!("{git_dir}/commondir")) {
                Some(c) if c.trim().starts_with('/') => normalize(c.trim()),
                Some(c) if !c.trim().is_empty() => normalize(&format!("{git_dir}/{}", c.trim())),
                _ => git_dir.clone(),
            };
            (git_dir, common)
        }
        None => return Vec::new(),
    };
    let mut out = vec![format!("{common}/hooks"), format!("{common}/config")];
    if git_dir != common {
        out.push(format!("{git_dir}/config.worktree"));
    }
    for (name, is_dir, _) in (fs.list)(&format!("{common}/modules")) {
        if is_dir {
            out.push(format!("{common}/modules/{name}/hooks"));
            out.push(format!("{common}/modules/{name}/config"));
        }
    }
    out
}

/// Repositories under `home`, found by a bounded walk (at most `max_depth` levels, `max_repos`
/// repositories and a few thousand folders; hidden folders, dependency and build folders and
/// symlinks skipped). A planted hook in **another** repository runs the next time you commit there,
/// so the sandbox protects those it finds too. Bounded, so it can miss a deeply nested one; on macOS
/// a pattern rule covers every repository regardless ([`macos_pattern_rules`]).
pub fn find_repos(home: &str, list: ListDir, max_depth: usize, max_repos: usize) -> Vec<String> {
    const MAX_DIRS: usize = 4000;
    let home = normalize(home);
    let mut repos = Vec::new();
    let mut queue = std::collections::VecDeque::from([(home, 0usize)]);
    let mut seen = 0usize;
    while let Some((dir, depth)) = queue.pop_front() {
        seen += 1;
        if seen > MAX_DIRS || repos.len() >= max_repos {
            break;
        }
        let entries = list(&dir);
        if entries.iter().any(|(n, _, _)| n == ".git") {
            repos.push(dir);
            continue; // a repository's own folders are its business, not separate repositories
        }
        if depth >= max_depth {
            continue;
        }
        let mut subdirs: Vec<&String> =
            entries.iter().filter(|(n, is_dir, is_link)| *is_dir && !*is_link && !n.starts_with('.') && !SCAN_SKIP.contains(&n.as_str())).map(|(n, _, _)| n).collect();
        subdirs.sort();
        for n in subdirs {
            queue.push_back((format!("{}/{n}", if dir == "/" { "" } else { dir.as_str() }), depth + 1));
        }
    }
    repos
}

/// The paths the sandbox makes **read-only** (absolute, not resolved; the backend resolves them):
/// startup and autostart files, agent and editor settings at home and in each protected repository
/// and the working folder, every protected repository's hooks and git config, `PATH` folders (and the
/// real files their symlinks point to), and the programs the sandbox depends on. A path at or below a
/// share stays writable. Keylo's own data folder is handled separately (read-only as a whole).
pub fn protected_paths(inp: &ProtectInputs, fs: &FsView) -> Vec<String> {
    let home = normalize(inp.home);
    let cwd = normalize(inp.cwd);
    let mut shares: Vec<String> = Vec::new();
    for s in inp.shares {
        let p = share_path(&home, s);
        if let Some((real, _)) = (fs.probe)(&p) {
            shares.push(normalize(&real));
        }
        shares.push(p);
    }
    let shared = |p: &str| -> bool {
        let real = (fs.probe)(p).map(|(r, _)| normalize(&r));
        shares.iter().any(|s| covers(s, p) || real.as_deref().is_some_and(|r| covers(s, r)))
    };
    let mut out: Vec<String> = Vec::new();
    let mut push = |p: String| {
        let p = normalize(&p);
        if !out.contains(&p) && !shared(&p) {
            out.push(p);
        }
    };
    for rel in PERSISTENCE_HOME_PATHS.iter().chain(AGENT_HOME_CONFIG) {
        push(format!("{home}/{rel}"));
    }
    if !is_claude(inp.program) {
        push(format!("{home}/{CLAUDE_STATE_FILE}"));
    }
    for p in editor_settings(&home, inp.macos) {
        push(p);
    }
    // Repositories: the working folder's own, then the others found.
    let mut roots: Vec<String> = Vec::new();
    if let Some(r) = enclosing_repo(&cwd, fs.probe) {
        roots.push(r);
    }
    for r in inp.repos {
        let r = normalize(r);
        if !roots.contains(&r) {
            roots.push(r);
        }
    }
    let mut project_dirs = roots.clone();
    if !project_dirs.contains(&cwd) && cwd != home {
        project_dirs.push(cwd.clone());
    }
    for root in &roots {
        for p in git_protected(root, fs) {
            push(p);
        }
    }
    for dir in &project_dirs {
        let base = if dir == "/" { "" } else { dir.as_str() };
        for rel in PROJECT_AGENT_CONFIG {
            push(format!("{base}/{rel}"));
        }
    }
    // PATH folders: a program planted there shadows a real one the next time *you* run it. Not one
    // that holds $HOME or the working folder (that would freeze the workspace), nor one inside the
    // working folder (a project's own tools, e.g. node_modules/.bin).
    let workspace = (!covers(&cwd, &home)).then_some(cwd.as_str());
    for d in inp.path_dirs.iter().filter(|d| d.starts_with('/')) {
        let d = normalize(d);
        if covers(&d, &home) || covers(&d, &cwd) || workspace.is_some_and(|w| covers(w, &d)) {
            continue;
        }
        // A Homebrew bin folder: its links point into the prefix, which holds the real programs.
        if inp.macos {
            for prefix in ["/opt/homebrew", "/usr/local"] {
                if d == format!("{prefix}/bin") || d == format!("{prefix}/sbin") {
                    push(prefix.to_string());
                }
            }
        }
        // The real files its symlinks point to (e.g. ~/.local/bin/claude -> ~/.local/share/claude/…).
        for (name, _, is_link) in (fs.list)(&d).into_iter().take(512) {
            if !is_link {
                continue;
            }
            if let Some((real, false)) = (fs.probe)(&format!("{d}/{name}")) {
                let real = normalize(&real);
                if !covers(&d, &real) && !covers(&real, &home) && !workspace.is_some_and(|w| covers(w, &real)) {
                    push(real);
                }
            }
        }
        push(d);
    }
    // Keylo's binaries and the sandbox helper, at the path given and resolved; a macOS app bundle whole.
    for b in inp.binaries {
        push(b.clone());
        if let Some((real, false)) = (fs.probe)(b) {
            if inp.macos {
                if let Some(i) = real.find(".app/Contents/") {
                    push(real[..i + 4].to_string());
                }
            }
            push(real);
        }
    }
    out
}

/// The folders to **pin in place** so no protected path can be swapped out by renaming a folder
/// above it (`mv ~/.config ~/.old && mkdir -p ~/.config/autostart`): every existing folder strictly
/// between `home` and each of `paths` (resolved). A pinned folder can still be written *into*; it
/// just can't be renamed, removed or replaced. Shallowest first.
pub fn ancestor_pins(home: &str, paths: &[String], probe: &dyn Fn(&str) -> Option<(String, bool)>) -> Vec<String> {
    let home_real = probe(home).map(|(r, _)| normalize(&r)).unwrap_or_else(|| normalize(home));
    let mut pins: Vec<String> = Vec::new();
    for p in paths {
        let real = resolve_lenient(p, probe);
        let mut d = real.clone();
        while let Some(i) = d.rfind('/') {
            d.truncate(i);
            if d.is_empty() || !covers(&home_real, &d) || d == home_real {
                break;
            }
            if matches!(probe(&d), Some((r, true)) if normalize(&r) == d) && !pins.contains(&d) {
                pins.push(d.clone());
            }
        }
    }
    pins.sort_by_key(|p| (p.matches('/').count(), p.clone()));
    pins
}

/// Everything a backend needs to enforce write protection.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WriteGuard {
    /// Paths to make read-only ([`protected_paths`]).
    pub protect: Vec<String>,
    /// Folders to pin in place ([`ancestor_pins`]).
    pub pins: Vec<String>,
    /// Keylo's data folder: read-only as a whole...
    pub data_dir: Option<String>,
    /// ...but for these paths in it, which the sandboxed `keylo` writes (absolute).
    pub data_writable: Vec<String>,
}

/// Builds the argv that runs `inner` under **bubblewrap** (`bwrap`) on Linux: `$HOME` and the working
/// directory stay read-write and the system is read-only. When `hide_secrets` is set (file isolation,
/// on by default), each well-known credential directory is hidden behind an empty tmpfs so the agent
/// can't read `~/.ssh`, `~/.aws`, etc.; `shares` are paths to leave visible. When `unshare_net` is set
/// (the Linux kernel-enforced network limit), the child gets a fresh network namespace — *no* network
/// but loopback, which bwrap configures — and `bind_socket` (the egress proxy's UNIX socket) is
/// bind-mounted in so the in-netns forwarder can still reach the proxy. The child always gets its own
/// PID namespace, so it can't see, signal or trace your other processes, and nothing it starts
/// outlives it. Pure and unit-testable; the caller runs it only on Linux with `bwrap` present.
///
/// `probe` resolves what's at a path: `Some((real_path, is_dir))` with symlinks followed, or `None` if
/// nothing is there. A directory is hidden behind an empty tmpfs, a file such as `~/.netrc` by binding
/// `/dev/null` over it read-only, and the mount goes on the **resolved** path, so a dotfile-managed
/// `~/.ssh -> ~/dotfiles/ssh` hides the real directory rather than just the link. A missing path, or
/// one that resolves outside everything the sandbox mounts (e.g. a link into `/mnt/c` on WSL), is
/// skipped: it's not visible inside, and bwrap can't mount over it. [`probe_path`] is the real probe.
#[allow(clippy::too_many_arguments)]
pub fn bwrap_command(
    bwrap: &str,
    home: &str,
    inner: &[String],
    shares: &[String],
    hide_secrets: bool,
    unshare_net: bool,
    bind_socket: Option<&str>,
    probe: &dyn Fn(&str) -> Option<(String, bool)>,
    pin_dir: Option<&str>,
    protect: &[String],
) -> Vec<String> {
    let guard = WriteGuard { protect: protect.to_vec(), data_dir: pin_dir.map(str::to_string), ..WriteGuard::default() };
    bwrap_command_guarded(bwrap, home, inner, shares, hide_secrets, unshare_net, bind_socket.as_slice(), probe, &guard, &[])
}

/// [`bwrap_command`] with the full [`WriteGuard`], plus files to `mask`: each is replaced by an empty
/// `/dev/null` inside the sandbox (after the read-only binds, so it can sit in a protected folder). The
/// sandbox key lock masks its probe this way (see [`crate::sandbox_lock`]).
///
/// Mount order matters: `$HOME`, then the pinned folders (each bound onto itself, which makes it a
/// mount point that can't be renamed or removed: `EBUSY`), then Keylo's data folder read-only with its
/// writable files bound back, then each protected path read-only (its own mount, so it can be neither
/// written nor deleted nor replaced by a rename), then the masks and the hidden credential folders.
#[allow(clippy::too_many_arguments)]
pub fn bwrap_command_guarded(
    bwrap: &str,
    home: &str,
    inner: &[String],
    shares: &[String],
    hide_secrets: bool,
    unshare_net: bool,
    bind_sockets: &[&str],
    probe: &dyn Fn(&str) -> Option<(String, bool)>,
    guard: &WriteGuard,
    mask: &[String],
) -> Vec<String> {
    const SYSTEM_DIRS: [&str; 8] = ["/usr", "/bin", "/sbin", "/lib", "/lib64", "/etc", "/opt", "/var"];
    let home_t = home.trim_end_matches('/');
    // Keylo's data folder, resolved, when it exists (it's bound in even if outside $HOME, e.g. /tmp).
    let data_real = guard.data_dir.as_deref().and_then(probe).filter(|(_, is_dir)| *is_dir).map(|(p, _)| p);
    let under = |p: &str, root: &str| p == root || p.starts_with(&format!("{root}/"));
    let home_real = probe(home_t).map(|(r, _)| r).unwrap_or_else(|| home_t.to_string());
    let in_home = |p: &str| under(p, home_t) || under(p, &home_real);
    let system = |p: &str| SYSTEM_DIRS.iter().any(|d| under(p, d));
    let visible = |p: &str| in_home(p) || system(p) || data_real.as_deref().is_some_and(|d| under(p, d));
    let mut a: Vec<String> = vec![bwrap.to_string()];
    let mut push = |args: &[&str]| a.extend(args.iter().map(|s| s.to_string()));
    // Read-only system, a private /proc, /dev and /tmp, then $HOME and the CWD read-write.
    for d in SYSTEM_DIRS {
        push(&["--ro-bind-try", d, d]);
    }
    push(&["--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp"]);
    push(&["--bind", home, home]);
    push(&["--chdir", "."]);
    // Pinned folders under $HOME, shallowest first (before anything is mounted inside them).
    for pin in &guard.pins {
        if let Some((real, true)) = probe(pin).filter(|(real, _)| in_home(real)) {
            push(&["--bind", &real, &real]);
        }
    }
    // Keylo's data folder: read-only as a whole (so nothing can be added to it, and it can't be
    // renamed or replaced), with the files the sandboxed `keylo` writes bound back read-write.
    if let Some(d) = &data_real {
        push(&["--ro-bind", d, d]);
        for w in &guard.data_writable {
            if let Some((real, _)) = probe(w).filter(|(real, _)| under(real, d)) {
                push(&["--bind", &real, &real]);
            }
        }
    }
    // Protected paths read-only. Already read-only system folders need no extra mount.
    for p in &guard.protect {
        if let Some((real, _)) = probe(p).filter(|(real, _)| visible(real) && !system(real)) {
            push(&["--ro-bind", &real, &real]);
        }
    }
    for m in mask {
        if let Some((real, false)) = probe(m).filter(|(real, _)| visible(real)) {
            push(&["--ro-bind", "/dev/null", &real]);
        }
    }
    // Hide each credential directory behind an empty tmpfs (a file behind /dev/null), unless shared.
    if hide_secrets {
        for rel in SECRET_HOME_DIRS {
            let path = format!("{home_t}/{rel}");
            if shares.iter().any(|s| s == &path || s == rel) {
                continue;
            }
            match probe(&path) {
                Some((real, true)) if visible(&real) => push(&["--tmpfs", &real]),
                Some((real, false)) if visible(&real) => push(&["--ro-bind", "/dev/null", &real]),
                _ => {}
            }
        }
    }
    push(&["--die-with-parent", "--unshare-pid", "--unshare-ipc", "--unshare-uts"]);
    if unshare_net {
        push(&["--unshare-net"]);
    }
    // Bind the sockets in (the egress proxy's, the SSH agent's) AFTER the /tmp tmpfs so they aren't
    // masked (bwrap creates parent dirs).
    for sock in bind_sockets {
        push(&["--bind", sock, sock]);
    }
    push(&["--"]);
    a.extend(inner.iter().cloned());
    a
}

/// The real filesystem probe for [`bwrap_command`]: the path with symlinks resolved and whether it's a
/// directory, or `None` if nothing (or a dangling link) is there.
pub fn probe_path(path: &str) -> Option<(String, bool)> {
    let real = std::fs::canonicalize(path).ok()?;
    let is_dir = std::fs::metadata(&real).ok()?.is_dir();
    Some((real.to_string_lossy().into_owned(), is_dir))
}

/// Makes this process unreadable to other processes of yours: on Linux it marks itself non-dumpable,
/// so its `/proc/<pid>/environ` and memory are off limits to a same-user process (`keylo shell` holds
/// the sandbox's key and your unscrubbed environment). A no-op elsewhere.
pub fn harden_process() {
    #[cfg(target_os = "linux")]
    unsafe {
        libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
    }
}

// ---------------------------------------------------------------------------- macOS sandbox-exec (opt-in)

/// The macOS DNS resolver's UNIX socket. The kernel-net profile denies it, so the agent can't resolve
/// (or tunnel data through) DNS itself — the egress proxy resolves allowed hosts on its behalf, the
/// same as Linux's network-less namespace.
pub const MACOS_DNS_SOCKET: &str = "/private/var/run/mDNSResponder";

/// Folders (under `$HOME`) holding sockets that would let a sandboxed process act outside the sandbox:
/// container engines (a container can mount your files and reach any network), and the 1Password SSH
/// agent. A UNIX socket isn't a file read, so hiding a folder doesn't stop a `connect` to a socket in
/// it; the macOS profile denies connecting to these, to the sockets in the hidden credential folders
/// (`~/.gnupg`'s agent, Docker's `~/.docker/run`), and to any `docker.sock`/`podman.sock` anywhere.
pub const MACOS_DENIED_SOCKET_DIRS: &[&str] = &[
    ".colima",
    ".orbstack",
    ".rd",
    ".lima",
    ".local/share/containers",
    "Library/Containers/com.docker.docker",
    "Library/Group Containers/2BUA8C4S2C.com.1password",
    ".1password",
];

/// Escapes a path for an SBPL string literal (backslash and quote).
fn sbpl_str(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

/// A macOS `sandbox-exec` profile (SBPL). It allows everything by default, then:
///
/// - when `hide_secrets` is set (file isolation), **denies reading** each well-known credential
///   directory under `home`: the macOS analogue of [`bwrap_command`]'s tmpfs overlay. `shares`
///   (absolute paths or `SECRET_HOME_DIRS`-relative names) stay readable.
/// - when `proxy_port` is set (the network limit), **denies all outbound network** except a TCP
///   connection to the egress proxy on `localhost:<port>` and local UNIX sockets (minus the DNS
///   resolver), the macOS analogue of Linux's `--unshare-net`. A raw socket off the allowlist, UDP and
///   DNS lookups are refused by the kernel.
/// - always: **no Launch Services opens** (`open`, which would start an app *outside* the sandbox),
///   and no connecting to container-engine or agent sockets ([`MACOS_DENIED_SOCKET_DIRS`]), which
///   would hand a process inside the sandbox a helper outside it.
///
/// The sandbox matches *resolved* paths, so `resolve` (symlinks followed; [`probe_path`] in practice)
/// lets a symlinked credential dir (`~/.ssh -> ~/dotfiles/ssh`) be denied at its real location too.
///
/// SBPL is last-match-wins, so each allow carve-out comes after the deny it narrows. Pure and
/// unit-testable; the caller runs it only on macOS.
pub fn macos_sandbox_profile(
    home: &str,
    shares: &[String],
    hide_secrets: bool,
    proxy_port: Option<u16>,
    resolve: &dyn Fn(&str) -> Option<(String, bool)>,
) -> String {
    let home = home.trim_end_matches('/');
    let mut p = String::from("(version 1)\n(allow default)\n");
    let deny = |p: &mut String, path: &str| {
        p.push_str(&format!("(deny file-read* (subpath \"{}\"))\n", sbpl_str(path)));
    };
    let mut socket_dirs: Vec<String> = MACOS_DENIED_SOCKET_DIRS.iter().map(|rel| format!("{home}/{rel}")).collect();
    if hide_secrets {
        for rel in SECRET_HOME_DIRS {
            let path = format!("{home}/{rel}");
            if shares.iter().any(|s| s == &path || s == rel) {
                continue;
            }
            socket_dirs.push(path.clone());
            deny(&mut p, &path);
            if let Some((real, _)) = resolve(&path) {
                if real != path {
                    deny(&mut p, &real);
                }
            }
        }
    }
    if let Some(port) = proxy_port {
        p.push_str("(deny network-outbound)\n");
        // Local IPC over UNIX sockets keeps working (agents, git, language servers)...
        p.push_str("(allow network-outbound (remote unix-socket))\n");
        // ...except the DNS resolver, so DNS isn't a side channel around the proxy.
        p.push_str(&format!("(deny network-outbound (remote unix-socket (path-literal \"{MACOS_DNS_SOCKET}\")))\n"));
        // The single route out: the egress proxy on loopback.
        p.push_str(&format!("(allow network-outbound (remote ip \"localhost:{port}\"))\n"));
    }
    // Sockets that lead out of the sandbox (after the unix-socket allow above, so they win).
    for d in &socket_dirs {
        let real = resolve(d).map(|(r, _)| r).unwrap_or_else(|| resolve_lenient(d, resolve));
        for t in [d.clone(), real] {
            let line = format!("(deny network-outbound (remote unix-socket (subpath \"{}\")))\n", sbpl_str(&t));
            if !p.contains(&line) {
                p.push_str(&line);
            }
        }
    }
    p.push_str("(deny network-outbound (remote unix-socket (path-regex #\"/(docker|podman)\\.sock$\")))\n");
    // Launch Services starts apps (and so scripts) as you, outside the sandbox.
    p.push_str("(deny lsopen)\n");
    p
}

/// SBPL rules to append to a [`macos_sandbox_profile`] for write protection:
///
/// - Keylo's data folder ([`WriteGuard::data_dir`]) denies every write but to
///   [`WriteGuard::data_writable`];
/// - each pinned folder gets a `literal` deny, so it can't be renamed or removed (files inside it stay
///   writable);
/// - each protected path becomes `(deny file-write* …)`: an existing directory by `subpath`, a file by
///   `literal`, a **missing** path by `subpath` (so it can be created neither as a file nor as a
///   folder). A path is denied as given and at its resolved location (a missing path under a symlinked
///   folder resolves through the nearest existing ancestor: the kernel matches real paths).
///
/// Data-folder allows come first and the protected-path denies after, so a protected path inside the
/// data folder (the sandbox locks) stays denied.
pub fn macos_write_protection(guard: &WriteGuard, resolve: &dyn Fn(&str) -> Option<(String, bool)>) -> String {
    let mut p = String::new();
    let add = |p: &mut String, line: String| {
        if !p.contains(&line) {
            p.push_str(&line);
        }
    };
    if let Some(d) = &guard.data_dir {
        let d = d.trim_end_matches('/');
        let real = resolve(d).map(|(r, _)| r).unwrap_or_else(|| resolve_lenient(d, resolve));
        for t in [d.to_string(), real] {
            add(&mut p, format!("(deny file-write* (subpath \"{}\"))\n", sbpl_str(&t)));
        }
        for w in &guard.data_writable {
            let (real, is_dir) = match resolve(w) {
                Some((r, is_dir)) => (r, is_dir),
                None => (resolve_lenient(w, resolve), false),
            };
            let filter = if is_dir { "subpath" } else { "literal" };
            for t in [w.clone(), real] {
                add(&mut p, format!("(allow file-write* ({filter} \"{}\"))\n", sbpl_str(&t)));
            }
        }
    }
    for pin in &guard.pins {
        let real = resolve(pin).map(|(r, _)| r).unwrap_or_else(|| pin.clone());
        for t in [pin.clone(), real] {
            add(&mut p, format!("(deny file-write* (literal \"{}\"))\n", sbpl_str(&t)));
        }
    }
    for path in &guard.protect {
        let (real, filter) = match resolve(path) {
            Some((real, true)) => (real, "subpath"),
            Some((real, false)) => (real, "literal"),
            None => (resolve_lenient(path, resolve), "subpath"),
        };
        // The path as given: a symlink is denied at the link (so it can't be replaced) and its target.
        let link_filter = if filter == "subpath" && real != *path { "literal" } else { filter };
        add(&mut p, format!("(deny file-write* ({link_filter} \"{}\"))\n", sbpl_str(path)));
        if real != *path {
            add(&mut p, format!("(deny file-write* ({filter} \"{}\"))\n", sbpl_str(&real)));
        }
    }
    p
}

/// SBPL pattern rules that protect **every** repository and project on the Mac, not just the ones the
/// sandbox knows about: git hooks and config (also in submodules and worktrees), and project-level
/// agent and editor settings (as in [`PROJECT_AGENT_CONFIG`]). Writes inside `exempt` folders (the
/// working folder, which gets explicit rules instead, and the temp folders where agents clone) are
/// left to those rules, so an agent can still `git clone` or `git init` there.
pub fn macos_pattern_rules(exempt: &[String]) -> String {
    const PATTERNS: &[&str] = &[
        r#"/\.git/((modules|worktrees)/.+/)?(hooks(/|$)|config$|config\.worktree$)"#,
        r#"/\.claude/(settings(\.local)?\.json|hooks|commands|agents|skills)(/|$)"#,
        r#"/\.mcp\.json$"#,
        r#"/\.cursor/(mcp\.json|hooks\.json|environment\.json|commands(/|$))"#,
        r#"/\.gemini/(settings\.json|commands(/|$))"#,
        r#"/\.codex/config\.toml$"#,
        r#"/\.vscode/(settings|tasks|launch|mcp)\.json$"#,
    ];
    let nots: String = exempt.iter().map(|e| format!(" (require-not (subpath \"{}\"))", sbpl_str(e.trim_end_matches('/')))).collect();
    PATTERNS.iter().map(|re| format!("(deny file-write* (require-all (regex #\"{re}\"){nots}))\n")).collect()
}

/// [`macos_sandbox_profile`] for filesystem isolation alone (`--isolate-fs` without kernel-net).
pub fn macos_credential_profile(home: &str, shares: &[String]) -> String {
    macos_sandbox_profile(home, shares, true, None, &probe_path)
}

/// The argv that runs `inner` under macOS `sandbox-exec` with `profile` applied inline (`-p`). Pure;
/// the caller runs it only on macOS with the profile from [`macos_credential_profile`].
pub fn sandbox_exec_command(profile: &str, inner: &[String]) -> Vec<String> {
    let mut a = vec!["sandbox-exec".to_string(), "-p".to_string(), profile.to_string()];
    a.extend(inner.iter().cloned());
    a
}

#[cfg(test)]
mod macos_tests {
    use super::*;

    #[test]
    fn profile_denies_secret_dirs_but_allows_default_and_shares() {
        let prof = macos_credential_profile("/Users/me/", &[".aws".into()]);
        assert!(prof.contains("(allow default)"));
        assert!(prof.contains("(deny file-read* (subpath \"/Users/me/.ssh\"))"));
        assert!(!prof.contains("/Users/me/.aws")); // shared → not denied
    }

    fn no_links(_: &str) -> Option<(String, bool)> {
        None
    }

    #[test]
    fn profile_also_denies_a_symlinked_dirs_real_location() {
        let resolve = |p: &str| match p {
            "/Users/me/.ssh" => Some(("/Users/me/dotfiles/ssh".to_string(), true)),
            _ => None,
        };
        let prof = macos_sandbox_profile("/Users/me", &[], true, None, &resolve);
        assert!(prof.contains("(deny file-read* (subpath \"/Users/me/.ssh\"))"));
        assert!(prof.contains("(deny file-read* (subpath \"/Users/me/dotfiles/ssh\"))"));
    }

    #[test]
    fn credential_profile_leaves_the_network_alone() {
        let prof = macos_credential_profile("/Users/me", &[]);
        // No blanket network deny and no proxy route: only the sockets that lead out of the sandbox.
        assert!(!prof.contains("(deny network-outbound)\n"));
        assert!(!prof.contains("remote ip"));
        assert!(prof.lines().filter(|l| l.contains("network-outbound")).all(|l| l.contains("remote unix-socket")));
    }

    #[test]
    fn net_profile_denies_outbound_but_the_proxy_port() {
        let prof = macos_sandbox_profile("/Users/me", &[], false, Some(51234), &no_links);
        assert!(!prof.contains("file-read*")); // net-only: credential dirs not hidden
        let deny = prof.find("(deny network-outbound)\n").expect("blanket deny");
        let allow = prof.find("(allow network-outbound (remote ip \"localhost:51234\"))").expect("proxy allow");
        assert!(allow > deny, "SBPL is last-match-wins: the proxy allow must follow the deny");
        // UNIX sockets are allowed, but the DNS resolver is denied after that allow.
        let unix = prof.find("(allow network-outbound (remote unix-socket))").unwrap();
        let dns = prof.find(MACOS_DNS_SOCKET).unwrap();
        assert!(unix > deny && dns > unix);
        // No other host or port is opened.
        assert_eq!(prof.matches("remote ip").count(), 1);
    }

    #[test]
    fn fs_and_net_compose_in_one_profile() {
        let prof = macos_sandbox_profile("/Users/me", &[], true, Some(3128), &no_links);
        assert!(prof.contains("(deny file-read* (subpath \"/Users/me/.ssh\"))"));
        assert!(prof.contains("localhost:3128"));
    }

    #[test]
    fn sandbox_exec_wraps_inner_after_the_profile() {
        let argv = sandbox_exec_command("(version 1)", &["claude".into(), "-p".into()]);
        assert_eq!(&argv[..3], &["sandbox-exec", "-p", "(version 1)"]);
        assert_eq!(&argv[3..], &["claude".to_string(), "-p".to_string()]);
    }
}

#[cfg(test)]
mod shield_tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn credential_store_points_into_the_sandbox_dir() {
        let env = credential_store_env(Path::new("/box"));
        let aws = env.iter().find(|(k, _)| k == "AWS_SHARED_CREDENTIALS_FILE").unwrap();
        assert!(aws.1.replace('\\', "/").starts_with("/box/aws"));
        assert!(env.iter().any(|(k, _)| k == "KUBECONFIG"));
    }

    /// A fake filesystem: every credential path is a directory.
    fn all_dirs(p: &str) -> Option<(String, bool)> {
        Some((p.to_string(), true))
    }

    #[test]
    fn bwrap_hides_secret_dirs_but_keeps_home_and_can_share() {
        let argv = bwrap_command(
            "/usr/bin/bwrap",
            "/home/me",
            &["claude".into(), "-p".into()],
            &[".aws".into()],
            true,  // hide_secrets
            false, // unshare_net
            None,
            &all_dirs,
            None,
            &[],
        );
        assert_eq!(argv[0], "/usr/bin/bwrap");
        assert!(argv.windows(2).any(|w| w[0] == "--bind" && w[1] == "/home/me")); // HOME stays
        assert!(argv.windows(2).any(|w| w[0] == "--tmpfs" && w[1] == "/home/me/.ssh")); // .ssh hidden
        assert!(!argv.windows(2).any(|w| w[0] == "--tmpfs" && w[1] == "/home/me/.aws")); // .aws shared
        assert!(!argv.iter().any(|s| s == "--unshare-net")); // no netns
        assert_eq!(&argv[argv.len() - 2..], &["claude".to_string(), "-p".to_string()]); // command last
    }

    #[test]
    fn bwrap_netns_binds_the_socket_and_can_skip_secret_hiding() {
        let argv = bwrap_command(
            "/usr/bin/bwrap",
            "/home/me",
            &["sh".into()],
            &[],
            false, // hide_secrets off → net-only isolation
            true,  // unshare_net
            Some("/tmp/keylo/p.sock"),
            &all_dirs,
            None,
            &[],
        );
        assert!(argv.iter().any(|s| s == "--unshare-net")); // fresh netns, loopback only
        assert!(!argv.windows(2).any(|w| w[0] == "--tmpfs" && w[1] == "/home/me/.ssh")); // not hidden
        // The proxy socket is bound in, after the /tmp tmpfs so it isn't masked.
        let tmpfs_tmp = argv.windows(2).position(|w| w[0] == "--tmpfs" && w[1] == "/tmp").unwrap();
        let bind_sock = argv.windows(2).position(|w| w[0] == "--bind" && w[1] == "/tmp/keylo/p.sock").unwrap();
        assert!(bind_sock > tmpfs_tmp, "socket bind must come after the /tmp tmpfs");
    }

    #[test]
    fn bwrap_masks_files_with_dev_null_and_skips_missing_paths() {
        // ~/.ssh is a dir, ~/.netrc a file; nothing else exists.
        let probe = |p: &str| match p {
            "/home/me/.ssh" => Some((p.to_string(), true)),
            "/home/me/.netrc" => Some((p.to_string(), false)),
            _ => None,
        };
        let argv = bwrap_command("/usr/bin/bwrap", "/home/me", &["sh".into()], &[], true, false, None, &probe, None, &[]);
        assert!(argv.windows(2).any(|w| w[0] == "--tmpfs" && w[1] == "/home/me/.ssh"));
        assert!(argv.windows(3).any(|w| w[0] == "--ro-bind" && w[1] == "/dev/null" && w[2] == "/home/me/.netrc"));
        // A missing path is never a mount target (bwrap would fail to mount over it).
        assert!(!argv.iter().any(|s| s == "/home/me/.azure"));
        assert!(!argv.iter().any(|s| s == "/home/me/.npmrc"));
    }

    #[test]
    fn bwrap_hides_a_symlinks_target_and_skips_one_pointing_outside_the_sandbox() {
        // ~/.ssh -> ~/dotfiles/ssh (inside $HOME), ~/.azure -> /mnt/c/... (not mounted in the sandbox).
        let probe = |p: &str| match p {
            "/home/me/.ssh" => Some(("/home/me/dotfiles/ssh".to_string(), true)),
            "/home/me/.azure" => Some(("/mnt/c/Users/me/.azure".to_string(), true)),
            _ => None,
        };
        let argv = bwrap_command("/usr/bin/bwrap", "/home/me", &["sh".into()], &[], true, false, None, &probe, None, &[]);
        assert!(argv.windows(2).any(|w| w[0] == "--tmpfs" && w[1] == "/home/me/dotfiles/ssh")); // the real dir
        assert!(!argv.iter().any(|s| s.starts_with("/mnt/c"))); // invisible inside → no mount
        assert!(!argv.iter().any(|s| s == "/home/me/.azure"));
    }

    #[test]
    fn masked_files_become_dev_null_after_the_read_only_binds() {
        let probe = |p: &str| Some((p.to_string(), !p.ends_with(".probe")));
        let lock_dir = "/home/me/.local/share/Keylo/sandbox-locks".to_string();
        let mask = "/home/me/.local/share/Keylo/sandbox-locks/abc.probe".to_string();
        let guard = WriteGuard { protect: vec![lock_dir.clone()], ..WriteGuard::default() };
        let argv = bwrap_command_guarded("/usr/bin/bwrap", "/home/me", &["sh".into()], &[], false, false, &[], &probe, &guard, std::slice::from_ref(&mask));
        let ro = argv.windows(3).position(|w| w[0] == "--ro-bind" && w[2] == lock_dir).expect("lock dir read-only");
        let masked = argv.windows(3).position(|w| w[0] == "--ro-bind" && w[1] == "/dev/null" && w[2] == mask).expect("probe masked");
        assert!(ro < masked, "the mask must come after the folder's read-only bind");
    }

    /// A fake filesystem for the planner: `dirs` and `files` exist as themselves, `links` resolve.
    struct FakeFs {
        dirs: Vec<&'static str>,
        files: Vec<&'static str>,
        links: Vec<(&'static str, &'static str)>,
        texts: Vec<(&'static str, &'static str)>,
    }

    impl FakeFs {
        fn probe(&self, p: &str) -> Option<(String, bool)> {
            let p = p.trim_end_matches('/');
            if let Some((_, t)) = self.links.iter().find(|(l, _)| *l == p) {
                return self.probe(t).or(Some((t.to_string(), false)));
            }
            if self.dirs.contains(&p) {
                Some((p.to_string(), true))
            } else if self.files.contains(&p) {
                Some((p.to_string(), false))
            } else {
                None
            }
        }
        fn read(&self, p: &str) -> Option<String> {
            self.texts.iter().find(|(f, _)| *f == p).map(|(_, t)| t.to_string())
        }
        fn list(&self, d: &str) -> Vec<(String, bool, bool)> {
            let child = |p: &str| p.strip_prefix(&format!("{d}/")).filter(|r| !r.contains('/')).map(str::to_string);
            let mut out: Vec<(String, bool, bool)> = Vec::new();
            for p in &self.dirs {
                if let Some(n) = child(p) {
                    out.push((n, true, false));
                }
            }
            for p in &self.files {
                if let Some(n) = child(p) {
                    out.push((n, false, false));
                }
            }
            for (l, _) in &self.links {
                if let Some(n) = child(l) {
                    out.push((n, false, true));
                }
            }
            out
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn plan(fs: &FakeFs, cwd: &str, program: &str, shares: &[String], path_dirs: &[String], binaries: &[String], repos: &[String], macos: bool) -> Vec<String> {
        let probe = |p: &str| fs.probe(p);
        let read = |p: &str| fs.read(p);
        let list = |p: &str| fs.list(p);
        let view = FsView { probe: &probe, read: &read, list: &list };
        let home = if macos { "/Users/me" } else { "/home/me" };
        protected_paths(&ProtectInputs { home, cwd, shares, path_dirs, binaries, program, repos, macos }, &view)
    }

    fn has(p: &[String], x: &str) -> bool {
        p.iter().any(|s| s == x)
    }

    #[test]
    fn protected_paths_cover_persistence_agents_editors_and_the_repos_git() {
        let fs = FakeFs { dirs: vec!["/home/me", "/home/me/src/app", "/home/me/src/app/.git", "/home/me/src/app/sub"], files: vec![], links: vec![], texts: vec![] };
        let shares = vec![".gitconfig".to_string()];
        let p = plan(&fs, "/home/me/src/app/sub", "codex", &shares, &[], &[], &[], false);
        assert!(has(&p, "/home/me/.bashrc"));
        assert!(has(&p, "/home/me/.config/systemd"));
        assert!(has(&p, "/home/me/.local/share/direnv/allow"));
        assert!(!has(&p, "/home/me/.gitconfig")); // shared → stays writable
        // The repository's hooks and its config (core.hooksPath / fsmonitor would bypass the hooks).
        assert!(has(&p, "/home/me/src/app/.git/hooks"));
        assert!(has(&p, "/home/me/src/app/.git/config"));
        // Agent settings at home and in the project (repo root and the working folder).
        assert!(has(&p, "/home/me/.claude/settings.json"));
        assert!(has(&p, "/home/me/.claude/hooks"));
        assert!(has(&p, "/home/me/.codex/config.toml"));
        assert!(has(&p, "/home/me/.cursor/mcp.json"));
        assert!(has(&p, "/home/me/.config/Code/User/tasks.json"));
        assert!(has(&p, "/home/me/src/app/.mcp.json"));
        assert!(has(&p, "/home/me/src/app/.vscode/tasks.json"));
        assert!(has(&p, "/home/me/src/app/sub/.claude/settings.local.json"));
        // Not Claude Code: its state file is protected too.
        assert!(has(&p, "/home/me/.claude.json"));
        // Agent state is never listed.
        assert!(!p.iter().any(|x| x.contains("/.claude/projects") || x.ends_with("/.codex/sessions") || x.ends_with("auth.json")));
        // Nothing is relative or un-normalized.
        assert!(p.iter().all(|x| x.starts_with('/') && !x.contains("/../") && !x.contains("/./")));
    }

    #[test]
    fn claude_code_keeps_its_state_file_writable() {
        let fs = FakeFs { dirs: vec!["/home/me", "/home/me/src"], files: vec![], links: vec![], texts: vec![] };
        let p = plan(&fs, "/home/me/src", "/home/me/.local/bin/claude", &[], &[], &[], &[], false);
        assert!(!has(&p, "/home/me/.claude.json"));
        assert!(has(&p, "/home/me/.claude/settings.json")); // its settings still aren't
        assert!(is_claude("claude") && is_claude("C:\\x\\claude.exe") && !is_claude("claudette"));
    }

    #[test]
    fn a_share_unprotects_a_path_and_everything_below_it() {
        let fs = FakeFs { dirs: vec!["/home/me", "/home/me/src", "/home/me/.claude"], files: vec![], links: vec![], texts: vec![] };
        let shares = vec!["~/.claude".to_string(), "/home/me/src/.vscode/tasks.json".to_string()];
        let p = plan(&fs, "/home/me/src", "sh", &shares, &[], &[], &[], false);
        assert!(!p.iter().any(|x| x.starts_with("/home/me/.claude/")));
        assert!(!has(&p, "/home/me/src/.vscode/tasks.json"));
        assert!(has(&p, "/home/me/src/.vscode/settings.json"));
        assert_eq!(share_path("/home/me", "x/../.bashrc"), "/home/me/.bashrc");
    }

    #[test]
    fn a_linked_worktree_protects_the_shared_hooks_and_config() {
        // /home/me/wt/feature is a worktree of /home/me/src/app.
        let fs = FakeFs {
            dirs: vec!["/home/me", "/home/me/wt/feature", "/home/me/src/app/.git", "/home/me/src/app/.git/worktrees/feature", "/home/me/src/app/.git/modules/lib"],
            files: vec!["/home/me/wt/feature/.git", "/home/me/src/app/.git/worktrees/feature/commondir"],
            links: vec![],
            texts: vec![("/home/me/wt/feature/.git", "gitdir: /home/me/src/app/.git/worktrees/feature\n"), ("/home/me/src/app/.git/worktrees/feature/commondir", "../..\n")],
        };
        let p = plan(&fs, "/home/me/wt/feature", "sh", &[], &[], &[], &[], false);
        assert!(has(&p, "/home/me/src/app/.git/hooks"));
        assert!(has(&p, "/home/me/src/app/.git/config"));
        assert!(has(&p, "/home/me/src/app/.git/worktrees/feature/config.worktree"));
        assert!(has(&p, "/home/me/src/app/.git/modules/lib/hooks"));
        assert!(has(&p, "/home/me/wt/feature/.claude/settings.json"));
    }

    #[test]
    fn path_folders_and_their_link_targets_are_protected_but_not_the_workspace() {
        let fs = FakeFs {
            dirs: vec!["/home/me", "/home/me/.local/bin", "/home/me/.cargo/bin", "/home/me/proj", "/home/me/proj/node_modules/.bin", "/home/me/.local/share/claude/versions"],
            files: vec!["/home/me/.local/share/claude/versions/2.1"],
            links: vec![("/home/me/.local/bin/claude", "/home/me/.local/share/claude/versions/2.1")],
            texts: vec![],
        };
        let path_dirs: Vec<String> =
            ["/home/me/.local/bin", "/home/me/.cargo/bin", "/home/me/proj/node_modules/.bin", "bin", "/home/me", "/usr/bin", "/home/me/bin"].map(String::from).to_vec();
        let p = plan(&fs, "/home/me/proj", "sh", &[], &path_dirs, &[], &[], false);
        assert!(has(&p, "/home/me/.local/bin"));
        assert!(has(&p, "/home/me/.cargo/bin"));
        assert!(has(&p, "/home/me/bin")); // missing: the backend stops it being created (or undoes it)
        assert!(has(&p, "/home/me/.local/share/claude/versions/2.1")); // what a PATH link runs
        assert!(has(&p, "/usr/bin"));
        assert!(!has(&p, "/home/me/proj/node_modules/.bin")); // inside the working folder
        assert!(!has(&p, "/home/me")); // would freeze the home folder
        assert!(!p.iter().any(|x| x.ends_with("/bin") && !x.starts_with('/')));
    }

    #[test]
    fn keylos_binaries_the_helper_and_a_macos_bundle_are_protected() {
        let fs = FakeFs {
            dirs: vec!["/Users/me", "/Users/me/src", "/Applications/Keylo.app/Contents/MacOS"],
            files: vec!["/Applications/Keylo.app/Contents/MacOS/keylo"],
            links: vec![("/usr/local/bin/keylo", "/Applications/Keylo.app/Contents/MacOS/keylo")],
            texts: vec![],
        };
        let bins = vec!["/usr/local/bin/keylo".to_string(), "/Users/me/bin/bwrap".to_string()];
        let path_dirs = vec!["/opt/homebrew/bin".to_string()];
        let p = plan(&fs, "/Users/me/src", "sh", &[], &path_dirs, &bins, &[], true);
        assert!(has(&p, "/usr/local/bin/keylo"));
        assert!(has(&p, "/Applications/Keylo.app/Contents/MacOS/keylo"));
        assert!(has(&p, "/Applications/Keylo.app"));
        assert!(has(&p, "/Users/me/bin/bwrap"));
        assert!(has(&p, "/opt/homebrew")); // Homebrew's links point into its prefix
        assert!(has(&p, "/Users/me/Library/Application Support/Code/User/settings.json"));
    }

    #[test]
    fn find_repos_walks_a_bounded_tree_and_skips_hidden_and_dependency_folders() {
        let fs = FakeFs {
            dirs: vec![
                "/home/me",
                "/home/me/src",
                "/home/me/src/a",
                "/home/me/src/a/.git",
                "/home/me/src/a/inner",
                "/home/me/src/a/inner/.git",
                "/home/me/src/b",
                "/home/me/src/b/.git",
                "/home/me/.cache",
                "/home/me/.cache/x",
                "/home/me/.cache/x/.git",
                "/home/me/node_modules",
                "/home/me/node_modules/y",
                "/home/me/node_modules/y/.git",
                "/home/me/d1",
                "/home/me/d1/d2",
                "/home/me/d1/d2/d3",
                "/home/me/d1/d2/d3/d4",
                "/home/me/d1/d2/d3/d4/.git",
            ],
            files: vec![],
            links: vec![],
            texts: vec![],
        };
        let list = |p: &str| fs.list(p);
        let repos = find_repos("/home/me", &list, 3, 100);
        assert_eq!(repos, vec!["/home/me/src/a".to_string(), "/home/me/src/b".to_string()]);
        assert_eq!(find_repos("/home/me", &list, 4, 100).len(), 3); // d1/d2/d3/d4 at depth 4
        assert_eq!(find_repos("/home/me", &list, 4, 1).len(), 1);
        // Found repositories are protected like the working folder's.
        let repos = vec!["/home/me/src/b".to_string()];
        let p = plan(&fs, "/home/me/src/a", "sh", &[], &[], &[], &repos, false);
        assert!(has(&p, "/home/me/src/b/.git/hooks") && has(&p, "/home/me/src/b/.git/config") && has(&p, "/home/me/src/b/.mcp.json"));
        assert!(has(&p, "/home/me/src/a/.git/hooks"));
    }

    #[test]
    fn pins_are_the_folders_between_home_and_each_path() {
        let fs = FakeFs {
            dirs: vec!["/home/me", "/home/me/.config", "/home/me/.config/autostart", "/home/me/src", "/home/me/src/app", "/home/me/src/app/.git", "/home/me/src/app/.git/hooks"],
            files: vec![],
            links: vec![],
            texts: vec![],
        };
        let probe = |p: &str| fs.probe(p);
        let paths: Vec<String> = ["/home/me/.config/autostart", "/home/me/src/app/.git/hooks", "/home/me/.bashrc", "/home/me/.config/fish/x", "/usr/bin"].map(String::from).to_vec();
        let pins = ancestor_pins("/home/me", &paths, &probe);
        assert_eq!(pins, ["/home/me/.config", "/home/me/src", "/home/me/src/app", "/home/me/src/app/.git"].map(String::from).to_vec());
    }

    #[test]
    fn lenient_resolution_goes_through_the_nearest_existing_folder() {
        let probe = |p: &str| match p {
            "/tmp" => Some(("/private/tmp".to_string(), true)),
            "/" => Some(("/".to_string(), true)),
            _ => None,
        };
        assert_eq!(resolve_lenient("/tmp/x/.zprofile", &probe), "/private/tmp/x/.zprofile");
        assert_eq!(resolve_lenient("/nope/a", &|p: &str| (p == "/").then(|| ("/".to_string(), true))), "/nope/a");
        assert_eq!(normalize("/a/./b/../c/"), "/a/c");
        assert!(covers("/a", "/a/b") && covers("/a", "/a") && !covers("/a", "/ab") && covers("/", "/x"));
        assert_eq!(enclosing_repo("/home/me/src/app/sub", &|p: &str| (p == "/home/me/src/app/.git").then(|| (p.to_string(), true))), Some("/home/me/src/app".to_string()));
    }

    #[test]
    fn bwrap_pins_then_makes_the_data_folder_and_protected_paths_read_only() {
        let probe = |p: &str| match p {
            "/home/me" | "/home/me/.local" | "/home/me/.local/share" | "/home/me/.local/share/Keylo" | "/home/me/.local/share/Keylo/logs" => Some((p.to_string(), true)),
            "/home/me/.local/share/Keylo/audit.log" | "/home/me/.bashrc" | "/usr/bin/git" => Some((p.to_string(), false)),
            "/home/me/.zshrc" => Some(("/home/me/dotfiles/zshrc".to_string(), false)), // stow-managed
            _ => None,
        };
        let guard = WriteGuard {
            protect: ["/home/me/.bashrc", "/home/me/.zshrc", "/home/me/.profile", "/usr/bin/git"].map(String::from).to_vec(),
            pins: ["/home/me/.local", "/home/me/.local/share"].map(String::from).to_vec(),
            data_dir: Some("/home/me/.local/share/Keylo".to_string()),
            data_writable: ["/home/me/.local/share/Keylo/audit.log", "/home/me/.local/share/Keylo/logs", "/home/me/.local/share/Keylo/keylo.db-wal"].map(String::from).to_vec(),
        };
        let argv = bwrap_command_guarded("/usr/bin/bwrap", "/home/me", &["sh".into()], &[], true, false, &[], &probe, &guard, &[]);
        let has3 = |a: &str, b: &str, c: &str| argv.windows(3).any(|w| w[0] == a && w[1] == b && w[2] == c);
        let pos = |a: &str, b: &str| argv.windows(2).position(|w| w[0] == a && w[1] == b).unwrap();
        // Pins: bound onto themselves (mount points can't be renamed), after $HOME, before the rest.
        assert!(has3("--bind", "/home/me/.local", "/home/me/.local"));
        assert!(pos("--bind", "/home/me") < pos("--bind", "/home/me/.local"));
        assert!(pos("--bind", "/home/me/.local") < pos("--bind", "/home/me/.local/share"));
        // The data folder is read-only, with the files keylo writes bound back (existing ones only).
        assert!(has3("--ro-bind", "/home/me/.local/share/Keylo", "/home/me/.local/share/Keylo"));
        assert!(pos("--bind", "/home/me/.local/share") < pos("--ro-bind", "/home/me/.local/share/Keylo"));
        assert!(pos("--ro-bind", "/home/me/.local/share/Keylo") < pos("--bind", "/home/me/.local/share/Keylo/audit.log"));
        assert!(has3("--bind", "/home/me/.local/share/Keylo/logs", "/home/me/.local/share/Keylo/logs"));
        assert!(!argv.iter().any(|s| s.ends_with("keylo.db-wal")));
        // Protected paths: read-only at their real location; a missing one isn't mounted (the sweep
        // covers it), and a system path is already read-only.
        assert!(has3("--ro-bind", "/home/me/.bashrc", "/home/me/.bashrc"));
        assert!(has3("--ro-bind", "/home/me/dotfiles/zshrc", "/home/me/dotfiles/zshrc"));
        assert!(!argv.iter().any(|s| s == "/home/me/.profile" || s == "/usr/bin/git"));
        // Its own PID namespace: no seeing, signalling or tracing your other processes.
        assert!(argv.iter().any(|s| s == "--unshare-pid"));
    }

    #[test]
    fn macos_write_protection_denies_writes_pins_and_scopes_the_data_folder() {
        let resolve = |p: &str| match p {
            "/Users/me/.config/git" | "/Users/me/Library/Application Support/Keylo/logs" | "/" | "/Users/me" | "/Users/me/src" => Some((p.to_string(), true)),
            "/Users/me/.bashrc" | "/Users/me/Library/Application Support/Keylo/audit.log" => Some((p.to_string(), false)),
            "/Users/me/.zshrc" => Some(("/Users/me/dotfiles/zshrc".to_string(), false)),
            "/tmp" => Some(("/private/tmp".to_string(), true)),
            _ => None,
        };
        let guard = WriteGuard {
            protect: ["/Users/me/.config/git", "/Users/me/.bashrc", "/Users/me/.zshrc", "/Users/me/.zprofile", "/tmp/x/.mcp.json"].map(String::from).to_vec(),
            pins: vec!["/Users/me/src".to_string()],
            data_dir: Some("/Users/me/Library/Application Support/Keylo/".to_string()),
            data_writable: ["/Users/me/Library/Application Support/Keylo/audit.log", "/Users/me/Library/Application Support/Keylo/logs"].map(String::from).to_vec(),
        };
        let frag = macos_write_protection(&guard, &resolve);
        let at = |s: &str| frag.find(s).unwrap_or_else(|| panic!("missing {s} in\n{frag}"));
        // The data folder: no writes but the files keylo writes, allowed after the deny.
        let deny_data = at("(deny file-write* (subpath \"/Users/me/Library/Application Support/Keylo\"))");
        assert!(at("(allow file-write* (literal \"/Users/me/Library/Application Support/Keylo/audit.log\"))") > deny_data);
        assert!(at("(allow file-write* (subpath \"/Users/me/Library/Application Support/Keylo/logs\"))") > deny_data);
        // A pinned folder can't be renamed (files inside stay writable).
        at("(deny file-write* (literal \"/Users/me/src\"))");
        at("(deny file-write* (subpath \"/Users/me/.config/git\"))");
        at("(deny file-write* (literal \"/Users/me/.bashrc\"))");
        // A symlink: the link and its target.
        at("(deny file-write* (literal \"/Users/me/.zshrc\"))");
        at("(deny file-write* (literal \"/Users/me/dotfiles/zshrc\"))");
        // A missing path is denied as a subtree, so it can be created neither as a file nor a folder...
        at("(deny file-write* (subpath \"/Users/me/.zprofile\"))");
        // ...and through a symlinked folder at its real location (the kernel matches real paths).
        at("(deny file-write* (subpath \"/private/tmp/x/.mcp.json\"))");
    }

    #[test]
    fn macos_profile_blocks_launch_services_and_escape_sockets() {
        let prof = macos_sandbox_profile("/Users/me", &[], true, None, &no_links_2);
        assert!(prof.contains("(deny lsopen)"));
        assert!(prof.contains("(deny network-outbound (remote unix-socket (subpath \"/Users/me/.colima\")))"));
        assert!(prof.contains("(deny network-outbound (remote unix-socket (subpath \"/Users/me/.gnupg\")))"));
        assert!(prof.contains("docker|podman"));
        // Shared credential folders' sockets stay reachable.
        let prof = macos_sandbox_profile("/Users/me", &[".gnupg".into()], true, None, &no_links_2);
        assert!(!prof.contains("/Users/me/.gnupg"));
        // With the network limit, the socket denies come after the blanket unix-socket allow.
        let prof = macos_sandbox_profile("/Users/me", &[], false, Some(4000), &no_links_2);
        assert!(prof.find("(allow network-outbound (remote unix-socket))").unwrap() < prof.find("/Users/me/.orbstack").unwrap());
    }

    fn no_links_2(_: &str) -> Option<(String, bool)> {
        None
    }

    #[test]
    fn macos_pattern_rules_cover_every_repo_but_the_exempt_folders() {
        let r = macos_pattern_rules(&["/Users/me/src/app/".to_string(), "/private/tmp".to_string()]);
        assert!(r.contains(r#"(regex #"/\.git/((modules|worktrees)/.+/)?(hooks(/|$)|config$|config\.worktree$)")"#));
        assert!(r.contains(r#"/\.mcp\.json$"#));
        assert!(r.contains("(require-not (subpath \"/Users/me/src/app\"))"));
        assert!(r.contains("(require-not (subpath \"/private/tmp\"))"));
        assert!(r.lines().all(|l| l.starts_with("(deny file-write* (require-all ")));
    }

    #[test]
    fn editor_settings_follow_the_platform_layout() {
        assert!(editor_settings("/home/me", false).contains(&"/home/me/.config/Cursor/User/mcp.json".to_string()));
        assert!(editor_settings("/Users/me", true).contains(&"/Users/me/Library/Application Support/Code/User/tasks.json".to_string()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_credential_names_and_suffixes() {
        for n in ["AWS_SECRET_ACCESS_KEY", "GITHUB_TOKEN", "MY_SERVICE_API_KEY", "DB_PASSWORD", "FOO_SECRET", "DATABASE_URL", "stripe_secret_key", "PULUMI_CONFIG_PASSPHRASE", "SMTP_PASS", "CLAUDE_CODE_MESSAGING_TOKEN"] {
            assert!(is_credential_env(n), "should scrub {n}");
        }
    }

    #[test]
    fn never_scrubs_keylo_agent_or_ordinary_vars() {
        for n in ["KEYLO_ACCESS_KEY", "KEYLO_NO_AMBIENT", "ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "CLAUDE_CODE_OAUTH_TOKEN", "CLAUDE_CODE_FOO", "PATH", "HOME", "USERPROFILE", "LANG", "TERM", "OLDPWD", "PWD", "SSH_ASKPASS"] {
            assert!(!is_credential_env(n), "should keep {n}");
        }
    }

    #[test]
    fn scrub_list_honors_keep() {
        let env = ["PATH", "AWS_SECRET_ACCESS_KEY", "GITHUB_TOKEN", "KEYLO_ACCESS_KEY"];
        let out = scrub_list(env.iter().copied(), &["github_token".into()]);
        assert_eq!(out, vec!["AWS_SECRET_ACCESS_KEY".to_string()]); // GITHUB_TOKEN kept, KEYLO_/PATH never listed
    }
}
