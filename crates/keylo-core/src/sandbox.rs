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
