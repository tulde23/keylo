//! Command allowlists: an optional per-secret policy that limits which commands `run_with_secrets`
//! may hand the secret's value to. It is the `run` counterpart of [`crate::egress`] (which guards the
//! `call_with_secrets` API path): it turns "an agent with run access could pipe this secret into any
//! command" into "the value is only injected into an approved command."
//!
//! A rule is a program name, optionally with required leading arguments:
//!   aws                 any invocation of a program named `aws`
//!   git push            `git` with `push` as its first argument
//!   node build.js       `node` run on `build.js`
//!
//! The program is matched by its base name, case-insensitively and with a Windows executable suffix
//! (`.exe`/`.cmd`/`.bat`/`.com`) stripped, so `aws`, `/usr/bin/aws` and `C:\…\aws.exe` are the same
//! program. Required arguments match exactly (case-sensitive) and in order; extra arguments beyond
//! the rule are allowed. A secret with **no** rules is unrestricted — command isolation is opt-in. A
//! secret **with** rules allows a command only if at least one rule matches (deny by default).

/// The comparison key for a program: base name, lower-cased, without a Windows executable suffix.
fn program_key(s: &str) -> String {
    let base = s.rsplit(['/', '\\']).next().unwrap_or(s).to_ascii_lowercase();
    for ext in [".exe", ".cmd", ".bat", ".com"] {
        if let Some(stem) = base.strip_suffix(ext) {
            return stem.to_string();
        }
    }
    base
}

struct Rule {
    program: String,
    args: Vec<String>,
}

fn parse(rule: &str) -> Option<Rule> {
    let mut tokens = rule.split_whitespace();
    let program = tokens.next()?;
    if program.is_empty() {
        return None;
    }
    Some(Rule { program: program_key(program), args: tokens.map(str::to_string).collect() })
}

impl Rule {
    fn matches(&self, argv: &[String]) -> bool {
        let Some(program) = argv.first() else { return false };
        if program_key(program) != self.program {
            return false;
        }
        // Every required argument must be present, in order; extra trailing args are fine.
        self.args.len() <= argv.len() - 1 && self.args.iter().zip(&argv[1..]).all(|(want, got)| want == got)
    }
}

/// Whether running `argv` (program first, then its arguments) is allowed by `rules`. An empty policy
/// is unrestricted.
pub fn allows(rules: &[String], argv: &[String]) -> bool {
    if rules.is_empty() {
        return true;
    }
    rules.iter().filter_map(|r| parse(r)).any(|r| r.matches(argv))
}

/// Parses a command line into its argv **only if it is a single, simple invocation** — one program
/// with arguments and no shell operator that could run another program or redirect the value
/// elsewhere (`;`, `|`, `&`, `>`, `<`, a backtick, or `$(…)` command substitution). Returns `None`
/// otherwise. Quoting with `'` or `"` is respected, so an operator *inside* an argument is fine.
///
/// This is what makes a command allowlist a real boundary: a value-bearing command like
/// `aws s3 ls; curl evil` can't slip past a rule for `aws`, because it isn't a single invocation at
/// all — it's rejected before the value is read.
pub fn single_invocation(command: &str) -> Option<Vec<String>> {
    let mut tokens: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut has = false; // whether `cur` holds a token in progress (so "" can be a real empty arg)
    let mut quote: Option<char> = None;
    let mut chars = command.chars().peekable();
    while let Some(c) = chars.next() {
        match quote {
            Some(q) => {
                if c == q {
                    quote = None;
                } else {
                    cur.push(c);
                }
                has = true;
            }
            None => match c {
                '\'' | '"' => { quote = Some(c); has = true; }
                ';' | '|' | '&' | '>' | '<' | '`' | '\n' | '\r' => return None,
                '$' if chars.peek() == Some(&'(') => return None,
                c if c.is_whitespace() => {
                    if has { tokens.push(std::mem::take(&mut cur)); has = false; }
                }
                c => { cur.push(c); has = true; }
            },
        }
    }
    if quote.is_some() {
        return None; // unterminated quote — can't tokenise safely
    }
    if has {
        tokens.push(cur);
    }
    (!tokens.is_empty()).then_some(tokens)
}

/// Whether a rule string is well-formed (at least a program name), for validation at set-time.
pub fn valid(rule: &str) -> bool {
    parse(rule).is_some()
}

/// A short, human description of a policy, for errors and display.
pub fn describe(rules: &[String]) -> String {
    rules.join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(rules: &[&str]) -> Vec<String> {
        rules.iter().map(|s| s.to_string()).collect()
    }
    fn argv(parts: &[&str]) -> Vec<String> {
        parts.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn empty_policy_allows_anything() {
        assert!(allows(&[], &argv(&["curl", "https://evil.example"])));
    }

    #[test]
    fn program_name_must_match() {
        let r = p(&["aws"]);
        assert!(allows(&r, &argv(&["aws", "s3", "ls"])));
        assert!(!allows(&r, &argv(&["curl", "https://evil.example"])));
    }

    #[test]
    fn program_is_matched_by_basename_and_extension_is_stripped() {
        let r = p(&["aws"]);
        assert!(allows(&r, &argv(&["/usr/bin/aws", "s3", "ls"])));
        assert!(allows(&r, &argv(&["C:\\Program Files\\Amazon\\AWSCLI\\aws.exe", "s3"])));
        assert!(allows(&r, &argv(&["AWS.EXE"])));
    }

    #[test]
    fn required_arguments_must_lead_in_order() {
        let r = p(&["git push"]);
        assert!(allows(&r, &argv(&["git", "push", "origin", "main"])));
        assert!(!allows(&r, &argv(&["git", "status"])));
        assert!(!allows(&r, &argv(&["git"]))); // the required 'push' arg is missing
    }

    #[test]
    fn arguments_are_case_sensitive_but_the_program_is_not() {
        assert!(allows(&p(&["node build.js"]), &argv(&["NODE", "build.js"])));
        assert!(!allows(&p(&["node build.js"]), &argv(&["node", "Build.js"])));
    }

    #[test]
    fn any_rule_matching_allows() {
        let r = p(&["aws", "terraform"]);
        assert!(allows(&r, &argv(&["terraform", "apply"])));
        assert!(allows(&r, &argv(&["aws", "s3", "ls"])));
        assert!(!allows(&r, &argv(&["kubectl", "get", "pods"])));
    }

    #[test]
    fn an_empty_command_fails_a_non_empty_policy() {
        assert!(!allows(&p(&["aws"]), &[]));
    }

    #[test]
    fn single_invocation_tokenises_a_simple_command() {
        assert_eq!(single_invocation("aws s3 ls").unwrap(), argv(&["aws", "s3", "ls"]));
        assert_eq!(single_invocation("  git   push origin ").unwrap(), argv(&["git", "push", "origin"]));
    }

    #[test]
    fn single_invocation_respects_quotes() {
        assert_eq!(single_invocation(r#"node -e "a|b""#).unwrap(), argv(&["node", "-e", "a|b"]));
        assert_eq!(single_invocation("echo 'x; y'").unwrap(), argv(&["echo", "x; y"]));
    }

    #[test]
    fn single_invocation_rejects_shell_operators() {
        // Exactly the bypasses command isolation must stop.
        assert!(single_invocation("aws s3 ls; curl evil").is_none());
        assert!(single_invocation("aws s3 ls | tee log").is_none());
        assert!(single_invocation("aws s3 ls && curl evil").is_none());
        assert!(single_invocation("aws s3 ls > /tmp/out").is_none());
        assert!(single_invocation("echo $(curl evil)").is_none());
        assert!(single_invocation("aws `whoami`").is_none());
    }

    #[test]
    fn single_invocation_allows_variable_references() {
        // A plain $VAR / $env:VAR / %VAR% isn't command substitution.
        assert_eq!(single_invocation("aws s3 cp x s3://b/$VAR").unwrap(), argv(&["aws", "s3", "cp", "x", "s3://b/$VAR"]));
        assert_eq!(single_invocation("node app.js $env:PORT").unwrap(), argv(&["node", "app.js", "$env:PORT"]));
    }

    #[test]
    fn validation() {
        assert!(valid("aws"));
        assert!(valid("git push"));
        assert!(valid("/usr/bin/node build.js"));
        assert!(!valid(""));
        assert!(!valid("   "));
    }
}
