//! Untrusted input in an agent's session (#201): the confused-deputy guard.
//!
//! An agent that read something from outside (a web page, an email, an API response, a downloaded
//! file) may be carrying instructions hidden in it, and its next request looks like any other. So
//! once a session has taken in untrusted input, Keylo asks the person before anything that could
//! act on such instructions, even when the agent's key would allow it:
//!
//! - a request that changes something (any method but GET or HEAD);
//! - a destination (an API host, or a program) this session hasn't used yet;
//! - a secret this session hasn't used yet.
//!
//! A session is one `keylo mcp` process: one agent connection. It becomes untrusted when
//! - a `call_with_secrets` response comes back (Keylo can't tell what's in it),
//! - `run_with_secrets` runs a command that downloads things (curl, wget, git pull, gh, …), or
//! - the agent says so (`report_untrusted_input`), for what it read with its other tools.
//!
//! The person can trust the session again from an approval ("Allow and trust this session again"),
//! and it ends with the session. A sandboxed agent (`keylo shell`) can't ask anyone, and its key and
//! network are fixed when the sandbox starts, so the guard doesn't apply there.

use std::collections::HashSet;

/// Programs whose output comes from the network.
const FETCHERS: &[&str] = &[
    "curl", "wget", "http", "https", "xh", "httpie", "aria2c", "gh", "glab", "invoke-webrequest", "iwr", "invoke-restmethod", "irm",
    "start-bitstransfer", "scp", "rsync", "sftp", "ftp", "lynx", "w3m",
];

/// git subcommands that bring in someone else's content.
const GIT_FETCHES: &[&str] = &["clone", "pull", "fetch"];

#[derive(Default)]
pub struct Session {
    /// What made the session untrusted, for the person to read; None while it's trusted.
    untrusted: Option<String>,
    hosts: HashSet<String>,
    programs: HashSet<String>,
    secrets: HashSet<String>,
    /// Sites and programs the person trusted again from an approval: their output doesn't make the
    /// session untrusted for the rest of it.
    trusted: HashSet<String>,
}

/// The program names in a shell command line, lowercased, without a path or `.exe`: the first word of
/// each part between separators (`;`, `|`, `&`, a line break, `(`, `)`, a backtick, `{`, `}`), past
/// variable assignments and wrappers like `sudo`. Separators count wherever they are, even inside a
/// word (`ls;curl`) or quotes: finding a program that won't run only means asking once more, while
/// missing one would let it run unasked.
pub fn programs(command: &str) -> Vec<String> {
    let mut out = Vec::new();
    for part in command.split(is_separator) {
        let first = part.split_whitespace().find(|w| {
            let bare = w.trim_matches(|c| c == '"' || c == '\'' || c == '$' || c == '!');
            !bare.is_empty() && !bare.starts_with('-') && !w.contains('=') && !matches!(bare.to_ascii_lowercase().as_str(), "sudo" | "env" | "time" | "exec" | "nohup" | "command" | "builtin" | "do" | "then" | "else" | "if" | "while" | "until")
        });
        if let Some(raw) = first {
            let raw = raw.trim_matches(|c| c == '"' || c == '\'' || c == '$' || c == '!');
            let name = raw.rsplit(['/', '\\']).next().unwrap_or(raw).to_ascii_lowercase();
            let name = name.strip_suffix(".exe").unwrap_or(&name).to_string();
            if !name.is_empty() {
                out.push(name);
            }
        }
    }
    out
}

fn is_separator(c: char) -> bool {
    matches!(c, ';' | '|' | '&' | '\n' | '\r' | '(' | ')' | '`' | '{' | '}')
}

/// What in `command` downloads something, if anything ("curl", "git pull").
pub fn fetches(command: &str) -> Option<String> {
    let progs = programs(command);
    if let Some(p) = progs.iter().find(|p| FETCHERS.contains(&p.as_str())) {
        return Some(p.clone());
    }
    if progs.iter().any(|p| p == "git") {
        // The subcommand follows git's own options (`git -C repo pull`).
        let lower: String = command.to_ascii_lowercase().chars().map(|c| if is_separator(c) { ' ' } else { c }).collect();
        let words: Vec<&str> = lower.split_whitespace().map(|w| w.trim_matches(|c| c == '"' || c == '\'')).collect();
        for (i, w) in words.iter().enumerate() {
            if w.rsplit(['/', '\\']).next().is_some_and(|n| n == "git" || n == "git.exe") {
                if let Some(sub) = words[i + 1..].iter().take(4).find(|a| GIT_FETCHES.contains(a)) {
                    return Some(format!("git {sub}"));
                }
            }
        }
    }
    None
}

impl Session {
    /// What made the session untrusted, while it is.
    pub fn untrusted(&self) -> Option<&str> {
        self.untrusted.as_deref()
    }

    /// Marks the session untrusted (the first cause is kept).
    pub fn taint(&mut self, cause: impl Into<String>) {
        if self.untrusted.is_none() {
            self.untrusted = Some(cause.into());
        }
    }

    /// Output from `source` (a site or a program) came back: untrusted, unless the person trusted
    /// that source in this session.
    pub fn output_from(&mut self, source: &str, cause: impl Into<String>) {
        if !self.trusted.contains(source) {
            self.taint(cause);
        }
    }

    /// The person trusted the session again, and the source of the request they allowed with it.
    pub fn clear(&mut self, source: Option<&str>) {
        self.untrusted = None;
        if let Some(s) = source {
            self.trusted.insert(s.to_string());
        }
    }

    /// Why this request needs the person while the session is untrusted, or None when it doesn't
    /// (the session is trusted, or the request only repeats what the session already did).
    pub fn needs_person(&self, change: bool, destination: Option<&str>, programs: &[String], secrets: &[String]) -> Option<String> {
        let cause = self.untrusted.as_deref()?;
        let why = if change {
            "it changes something".to_string()
        } else if let Some(d) = destination.filter(|d| !self.hosts.contains(*d)) {
            format!("it sends to {d}, which this session hasn't used")
        } else if let Some(p) = programs.iter().find(|p| !self.programs.contains(*p)) {
            format!("it runs {p}, which this session hasn't run")
        } else if let Some(s) = secrets.iter().find(|s| !self.secrets.contains(&s.to_lowercase())) {
            format!("it uses {s}, which this session hasn't used")
        } else {
            return None;
        };
        Some(format!("This agent read untrusted input earlier ({cause}), and {why}. Input like that can hide instructions."))
    }

    /// Remembers what a request that went ahead used.
    pub fn used(&mut self, destination: Option<&str>, programs: &[String], secrets: &[String]) {
        if let Some(d) = destination {
            self.hosts.insert(d.to_string());
        }
        self.programs.extend(programs.iter().cloned());
        self.secrets.extend(secrets.iter().map(|s| s.to_lowercase()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn programs_and_fetches_are_found_in_a_command_line() {
        assert_eq!(programs("aws s3 ls"), ["aws"]);
        assert_eq!(programs("FOO=1 /usr/bin/node script.js | grep x && C:\\tools\\gh.exe pr list"), ["node", "grep", "gh"]);
        assert_eq!(fetches("curl -s https://x | jq ."), Some("curl".into()));
        assert_eq!(fetches("git -C repo pull --rebase"), Some("git pull".into()));
        assert_eq!(fetches("git status"), None);
        assert_eq!(fetches("Invoke-WebRequest https://x"), Some("invoke-webrequest".into()));
        assert_eq!(fetches("aws s3 ls"), None);
        assert_eq!(fetches("echo curl is a word here"), None);
    }

    #[test]
    fn an_untrusted_session_asks_only_for_changes_and_new_things() {
        let mut s = Session::default();
        let p = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        // Trusted: never.
        assert!(s.needs_person(true, Some("api.github.com"), &[], &p(&["gh-token"])).is_none());
        s.used(Some("api.github.com"), &p(&["gh"]), &p(&["gh-token"]));
        s.taint("a response from api.github.com");
        s.taint("ignored: the first cause stays");
        assert_eq!(s.untrusted(), Some("a response from api.github.com"));
        // Repeating what it did: no ask.
        assert!(s.needs_person(false, Some("api.github.com"), &p(&["gh"]), &p(&["GH-token"])).is_none());
        // A change, a new host, program or secret: ask, saying why.
        assert!(s.needs_person(true, Some("api.github.com"), &[], &p(&["gh-token"])).unwrap().contains("changes something"));
        assert!(s.needs_person(false, Some("evil.example"), &[], &p(&["gh-token"])).unwrap().contains("evil.example"));
        assert!(s.needs_person(false, None, &p(&["curl"]), &[]).unwrap().contains("curl"));
        assert!(s.needs_person(false, Some("api.github.com"), &[], &p(&["prod-db"])).unwrap().contains("prod-db"));
        // Approved once: then it's known. Cleared: trusted again.
        s.used(Some("evil.example"), &[], &[]);
        assert!(s.needs_person(false, Some("evil.example"), &[], &p(&["gh-token"])).is_none());
        s.clear(Some("api.github.com"));
        assert!(s.needs_person(true, Some("x"), &[], &[]).is_none());
        // A source trusted again doesn't make it untrusted; another one does.
        s.output_from("api.github.com", "a response from api.github.com");
        assert!(s.untrusted().is_none());
        s.output_from("curl", "the output of curl");
        assert_eq!(s.untrusted(), Some("the output of curl"));
    }

    // Attack: hide a download after a separator a simple parser misses: glued to the previous word,
    // on a new line, inside $(...) or backticks, after a PowerShell call operator. Defense: every
    // part's program is found, so the download taints the session.
    #[test]
    fn bad_actor_a_hidden_download_still_taints() {
        for cmd in [
            "ls;curl https://evil.example",
            "ls&&curl https://evil.example",
            "ls|curl https://evil.example",
            "aws s3 ls\ncurl https://evil.example",
            "aws s3 ls\r\nwget https://evil.example",
            "echo $(curl https://evil.example)",
            "echo `wget https://evil.example`",
            "& Invoke-WebRequest https://evil.example",
            "X=1 sudo -E \"curl\" https://evil.example",
            "ls;git pull",
            "(git fetch)",
            "{ curl x; }",
        ] {
            assert!(fetches(cmd).is_some(), "{cmd:?}");
        }
        // A word that only names a fetcher is still not one.
        assert_eq!(fetches("echo curl is a word here"), None);
    }
}
