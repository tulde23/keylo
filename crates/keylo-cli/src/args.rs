//! Minimal argument reader: positionals, "--name value" options, repeatable options, boolean flags,
//! and "--" ending option parsing (everything after it is `rest`). Unknown options are errors.

use std::cell::RefCell;
use std::collections::{BTreeMap, HashSet};

pub type CliResult<T> = Result<T, CliError>;

/// A usage mistake (exit code 2) or a Keylo error (exit code 1).
#[derive(Debug)]
pub enum CliError {
    Usage(String),
    Keylo(keylo_core::Error),
}

impl From<keylo_core::Error> for CliError {
    fn from(e: keylo_core::Error) -> Self {
        CliError::Keylo(e)
    }
}

impl From<std::io::Error> for CliError {
    fn from(e: std::io::Error) -> Self {
        CliError::Keylo(e.into())
    }
}

#[macro_export]
macro_rules! usage {
    ($($arg:tt)*) => { return Err($crate::args::CliError::Usage(format!($($arg)*))) };
}

#[macro_export]
macro_rules! fail {
    ($($arg:tt)*) => { return Err($crate::args::CliError::Keylo(keylo_core::Error::Keylo(format!($($arg)*)))) };
}

pub struct Args {
    positionals: Vec<String>,
    options: BTreeMap<String, Vec<String>>,
    flags: HashSet<String>,
    consumed: RefCell<HashSet<String>>,
    /// Options given with no value (nothing after them, or another option): read as switches. A
    /// command that wants a value from one fails in [`Args::throw_on_unknown`].
    bare: HashSet<String>,
    missing_value: RefCell<Option<String>>,
    pub rest: Vec<String>,
}

impl Args {
    pub fn parse(args: &[String], flag_names: &[&str]) -> CliResult<Args> {
        let mut a = Args {
            positionals: vec![],
            options: BTreeMap::new(),
            flags: HashSet::new(),
            consumed: RefCell::new(HashSet::new()),
            bare: HashSet::new(),
            missing_value: RefCell::new(None),
            rest: vec![],
        };
        let mut i = 0;
        while i < args.len() {
            let arg = &args[i];
            if arg == "--" {
                a.rest = args[i + 1..].to_vec();
                break;
            }
            if let Some(name) = arg.strip_prefix("--").filter(|n| !n.is_empty()) {
                let (name, inline) = match name.find('=') {
                    Some(eq) if eq > 0 => (&name[..eq], Some(name[eq + 1..].to_string())),
                    _ => (name, None),
                };
                let lower = name.to_lowercase();
                if flag_names.contains(&lower.as_str()) {
                    a.flags.insert(lower);
                    i += 1;
                    continue;
                }
                let value = match inline {
                    Some(v) => v,
                    None => match args.get(i + 1) {
                        // Nothing after it, or another option: it's a switch (`audit --log --limit 5`).
                        None => {
                            a.bare.insert(lower.clone());
                            a.flags.insert(lower);
                            i += 1;
                            continue;
                        }
                        Some(v) if v.starts_with("--") && v.len() > 2 => {
                            a.bare.insert(lower.clone());
                            a.flags.insert(lower);
                            i += 1;
                            continue;
                        }
                        Some(v) => {
                            i += 1;
                            v.clone()
                        }
                    },
                };
                a.options.entry(lower).or_default().push(value);
                i += 1;
                continue;
            }
            a.positionals.push(arg.clone());
            i += 1;
        }
        Ok(a)
    }

    pub fn positional_count(&self) -> usize {
        self.positionals.len()
    }

    pub fn positional(&self, index: usize, what: &str) -> CliResult<String> {
        match self.positionals.get(index) {
            Some(p) => Ok(p.clone()),
            None => usage!("Missing {what}."),
        }
    }

    pub fn optional_positional(&self, index: usize) -> Option<String> {
        self.positionals.get(index).cloned()
    }

    pub fn positionals_from(&self, index: usize) -> Vec<String> {
        self.positionals.iter().skip(index).cloned().collect()
    }

    pub fn flag(&self, name: &str) -> bool {
        self.consumed.borrow_mut().insert(name.into());
        self.flags.contains(name)
    }

    fn wants_value(&self, name: &str) {
        if self.bare.contains(name) {
            self.missing_value.borrow_mut().get_or_insert_with(|| name.to_string());
        }
    }

    pub fn option(&self, name: &str) -> Option<String> {
        self.wants_value(name);
        self.consumed.borrow_mut().insert(name.into());
        self.options.get(name).and_then(|v| v.last().cloned())
    }

    pub fn options(&self, name: &str) -> Vec<String> {
        self.wants_value(name);
        self.consumed.borrow_mut().insert(name.into());
        self.options.get(name).cloned().unwrap_or_default()
    }

    /// Rejects options the command didn't read and, with `max_positionals`, extra positionals.
    pub fn throw_on_unknown(&self, max_positionals: Option<usize>) -> CliResult<()> {
        if let Some(name) = self.missing_value.borrow().as_ref() {
            usage!("--{name} needs a value.");
        }
        let consumed = self.consumed.borrow();
        if let Some(k) = self.options.keys().chain(self.flags.iter()).find(|k| !consumed.contains(*k)) {
            usage!("Unknown option --{k}.");
        }
        if let Some(max) = max_positionals {
            if self.positionals.len() > max {
                usage!("Unexpected argument '{}'.", self.positionals[max]);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(a: &[&str]) -> Args {
        Args::parse(&a.iter().map(|s| s.to_string()).collect::<Vec<_>>(), &["json"]).unwrap()
    }

    #[test]
    fn an_option_with_no_value_is_a_switch_unless_a_value_is_wanted() {
        let a = parse(&["--log", "--limit", "5"]);
        assert!(a.flag("log"));
        assert_eq!(a.option("limit").as_deref(), Some("5"));
        assert!(a.throw_on_unknown(Some(0)).is_ok());

        let a = parse(&["--changes"]);
        assert!(a.flag("changes"));
        assert!(a.throw_on_unknown(Some(0)).is_ok());

        // A command that wants a value still says so.
        let a = parse(&["--category", "--json"]);
        assert_eq!(a.option("category"), None);
        assert!(a.flag("json"));
        assert!(a.throw_on_unknown(Some(0)).is_err());

        let a = parse(&["--changes", "ask"]);
        assert_eq!(a.option("changes").as_deref(), Some("ask"));
    }
}
