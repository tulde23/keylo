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
/// `CLAUDE*`) — stripping those would stop the agent from running or authenticating.
pub fn is_credential_env(name: &str) -> bool {
    let n = name.to_ascii_uppercase();
    if n.starts_with("KEYLO_") || n.starts_with("ANTHROPIC_") || n.starts_with("CLAUDE") {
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

/// Builds the argv that runs `inner` under **bubblewrap** (`bwrap`) on Linux: `$HOME` and the working
/// directory stay read-write and the system is read-only. When `hide_secrets` is set (that's
/// `--isolate-fs`), each well-known credential directory is hidden behind an empty tmpfs so the agent
/// can't read `~/.ssh`, `~/.aws`, etc.; `shares` are paths to leave visible. When `unshare_net` is set
/// (that's the Linux kernel-enforced `--isolate-net`), the child gets a fresh network namespace —
/// *no* network but loopback, which bwrap configures — and `bind_socket` (the egress proxy's UNIX
/// socket) is bind-mounted in so the in-netns forwarder can still reach the proxy. Pure and
/// unit-testable; the caller runs it only on Linux with `bwrap` present.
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
) -> Vec<String> {
    const SYSTEM_DIRS: [&str; 8] = ["/usr", "/bin", "/sbin", "/lib", "/lib64", "/etc", "/opt", "/var"];
    let home_t = home.trim_end_matches('/');
    let under = |p: &str, root: &str| p == root || p.starts_with(&format!("{root}/"));
    let visible = |p: &str| under(p, home_t) || SYSTEM_DIRS.iter().any(|d| under(p, d));
    let mut a: Vec<String> = vec![bwrap.to_string()];
    let mut push = |args: &[&str]| a.extend(args.iter().map(|s| s.to_string()));
    // Read-only system, a private /proc, /dev and /tmp, then $HOME and the CWD read-write.
    for d in SYSTEM_DIRS {
        push(&["--ro-bind-try", d, d]);
    }
    push(&["--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp"]);
    push(&["--bind", home, home]);
    push(&["--chdir", "."]);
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
    push(&["--die-with-parent", "--unshare-ipc", "--unshare-uts"]);
    if unshare_net {
        push(&["--unshare-net"]);
    }
    // Bind the proxy socket in AFTER the /tmp tmpfs so it isn't masked (bwrap creates parent dirs).
    if let Some(sock) = bind_socket {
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

// ---------------------------------------------------------------------------- macOS sandbox-exec (opt-in)

/// The macOS DNS resolver's UNIX socket. The kernel-net profile denies it, so the agent can't resolve
/// (or tunnel data through) DNS itself — the egress proxy resolves allowed hosts on its behalf, the
/// same as Linux's network-less namespace.
pub const MACOS_DNS_SOCKET: &str = "/private/var/run/mDNSResponder";

/// A macOS `sandbox-exec` profile (SBPL). It allows everything by default, then:
///
/// - when `hide_secrets` is set (`--isolate-fs`), **denies reading** each well-known credential
///   directory under `home`: the macOS analogue of [`bwrap_command`]'s tmpfs overlay. `shares`
///   (absolute paths or `SECRET_HOME_DIRS`-relative names) stay readable.
/// - when `proxy_port` is set (`--isolate-net`), **denies all outbound network** except a TCP connection
///   to the egress proxy on `localhost:<port>` and local UNIX sockets (minus the DNS resolver), the
///   macOS analogue of Linux's `--unshare-net`. A raw socket off the allowlist is refused by the kernel.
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
    // Escape a path for an SBPL string literal (backslash and quote).
    let deny = |p: &mut String, path: &str| {
        let esc = path.replace('\\', "\\\\").replace('"', "\\\"");
        p.push_str(&format!("(deny file-read* (subpath \"{esc}\"))\n"));
    };
    if hide_secrets {
        for rel in SECRET_HOME_DIRS {
            let path = format!("{home}/{rel}");
            if shares.iter().any(|s| s == &path || s == rel) {
                continue;
            }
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
    p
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
        assert!(!prof.contains("network-outbound"));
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
        let argv = bwrap_command("/usr/bin/bwrap", "/home/me", &["sh".into()], &[], true, false, None, &probe);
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
        let argv = bwrap_command("/usr/bin/bwrap", "/home/me", &["sh".into()], &[], true, false, None, &probe);
        assert!(argv.windows(2).any(|w| w[0] == "--tmpfs" && w[1] == "/home/me/dotfiles/ssh")); // the real dir
        assert!(!argv.iter().any(|s| s.starts_with("/mnt/c"))); // invisible inside → no mount
        assert!(!argv.iter().any(|s| s == "/home/me/.azure"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_credential_names_and_suffixes() {
        for n in ["AWS_SECRET_ACCESS_KEY", "GITHUB_TOKEN", "MY_SERVICE_API_KEY", "DB_PASSWORD", "FOO_SECRET", "DATABASE_URL", "stripe_secret_key"] {
            assert!(is_credential_env(n), "should scrub {n}");
        }
    }

    #[test]
    fn never_scrubs_keylo_agent_or_ordinary_vars() {
        for n in ["KEYLO_ACCESS_KEY", "KEYLO_NO_AMBIENT", "ANTHROPIC_API_KEY", "CLAUDE_CODE_FOO", "PATH", "HOME", "USERPROFILE", "LANG", "TERM"] {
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
