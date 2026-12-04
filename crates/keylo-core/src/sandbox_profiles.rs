//! Saved **sandbox profiles** (`sandboxes.json`): the settings for a `keylo shell` you start often —
//! its secrets, file and network protection, extra hosts, working folder and command — so it starts with
//! `keylo shell --profile NAME`, a plain `keylo shell` in the profile's folder, or one click in the app.
//!
//! Profiles carry policy (what a sandbox may use), so `sandboxes.json` is one of the
//! [`PROTECTED_DATA_FILES`](crate::sandbox::PROTECTED_DATA_FILES): a sandboxed agent can't widen the
//! next sandbox it's started in. Starting a profile still asks for your presence, like any sandbox.

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::{eq_ic, paths, Result};

pub const FILE_NAME: &str = "sandboxes.json";

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct SandboxProfile {
    pub name: String,
    /// Secrets (full paths) the sandbox may use.
    #[serde(default)]
    pub secrets: Vec<String>,
    /// Folders whose secrets it may use.
    #[serde(default)]
    pub categories: Vec<String>,
    /// Every secret (rarely wise; the app doesn't offer it).
    #[serde(default)]
    pub all: bool,
    /// Isolation is the default: a profile saved without these fields is protected. `false` is a
    /// deliberate, saved opt-out (`keylo shell` reports it in red and audits it).
    #[serde(default = "on")]
    pub isolate_fs: bool,
    #[serde(default = "on")]
    pub isolate_net: bool,
    /// Hosts allowed beyond the secrets' own egress rules (the agent's API is added automatically).
    #[serde(default)]
    pub allow_hosts: Vec<String>,
    /// Paths `--isolate-fs` should leave visible / writable.
    #[serde(default)]
    pub shares: Vec<String>,
    /// The working folder; a plain `keylo shell` here (or below it) starts this profile.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder: Option<String>,
    /// What to run (default: `claude`).
    #[serde(default)]
    pub command: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_days: Option<i64>,
}

impl SandboxProfile {
    /// The command to run: the saved one, or Claude Code.
    pub fn command_or_default(&self) -> Vec<String> {
        if self.command.is_empty() {
            vec!["claude".to_string()]
        } else {
            self.command.clone()
        }
    }
}

#[derive(Serialize, Deserialize, Default)]
struct ProfilesFile {
    #[serde(default)]
    profiles: Vec<SandboxProfile>,
}

pub fn path_in(dir: &Path) -> PathBuf {
    dir.join(FILE_NAME)
}

/// The saved profiles (none if the file is missing or damaged — a damaged file never blocks a shell).
pub fn load() -> Vec<SandboxProfile> {
    load_from(&paths::data_dir())
}

pub fn load_from(dir: &Path) -> Vec<SandboxProfile> {
    // Verified: a profile changed outside Keylo (say, its protection turned off) gives way to the
    // last good copy; with none, there are no profiles, so every sandbox gets the full defaults.
    crate::policy::read(&path_in(dir))
        .ok()
        .and_then(|(b, _)| b)
        .and_then(|b| serde_json::from_str::<ProfilesFile>(String::from_utf8_lossy(&b).trim_start_matches('\u{feff}')).ok())
        .map(|f| f.profiles)
        .unwrap_or_default()
}

pub fn save_to(dir: &Path, profiles: &[SandboxProfile]) -> Result<()> {
    fs::create_dir_all(dir)?;
    let before = load_from(dir);
    let file = ProfilesFile { profiles: profiles.to_vec() };
    crate::policy::write(&path_in(dir), serde_json::to_string_pretty(&file).unwrap().as_bytes())?;
    // Audit which profiles were added, changed or removed (by name).
    let json = |p: &SandboxProfile| serde_json::to_value(p).ok();
    let mut changed: Vec<String> = Vec::new();
    for p in profiles {
        if before.iter().find(|b| eq_ic(&b.name, &p.name)).map(json) != Some(json(p)) {
            changed.push(p.name.clone());
        }
    }
    for b in before.iter().filter(|b| !profiles.iter().any(|p| eq_ic(&p.name, &b.name))) {
        changed.push(format!("{} (removed)", b.name));
    }
    if !changed.is_empty() {
        let mut c = crate::changes::Change::new("policy-sandbox");
        c.targets = changed;
        crate::changes::record(dir, c);
    }
    Ok(())
}

/// Adds or replaces (by name, case-insensitively) a profile, keeping the list sorted by name.
pub fn upsert(profiles: &mut Vec<SandboxProfile>, profile: SandboxProfile) {
    profiles.retain(|p| !eq_ic(&p.name, &profile.name));
    profiles.push(profile);
    profiles.sort_by_key(|p| p.name.to_lowercase());
}

pub fn find<'a>(profiles: &'a [SandboxProfile], name: &str) -> Option<&'a SandboxProfile> {
    profiles.iter().find(|p| eq_ic(&p.name, name))
}

/// The profile whose folder is `cwd` or its nearest ancestor (the deepest match wins).
pub fn for_folder<'a>(profiles: &'a [SandboxProfile], cwd: &Path) -> Option<&'a SandboxProfile> {
    let norm = |p: &Path| -> String {
        let s = p.to_string_lossy().replace('\\', "/");
        let s = s.trim_end_matches('/').to_string();
        if cfg!(any(windows, target_os = "macos")) { s.to_lowercase() } else { s }
    };
    let here = norm(cwd);
    profiles
        .iter()
        .filter_map(|p| {
            let f = norm(Path::new(p.folder.as_deref()?));
            (!f.is_empty() && (here == f || here.starts_with(&format!("{f}/")))).then_some((f.len(), p))
        })
        .max_by_key(|(len, _)| *len)
        .map(|(_, p)| p)
}

fn on() -> bool {
    true
}

/// The hosts a known coding agent needs to reach its own model API, added to a network-limited
/// sandbox automatically so `--allow-host` isn't needed for them. Keyed by the program's file stem.
pub fn agent_hosts(program: &str) -> &'static [&'static str] {
    let file = program.rsplit(['/', '\\']).next().unwrap_or(program).to_ascii_lowercase();
    let stem = file.strip_suffix(".exe").or_else(|| file.strip_suffix(".cmd")).unwrap_or(&file);
    match stem {
        "claude" => &["api.anthropic.com"],
        "codex" => &["api.openai.com", "chatgpt.com"],
        "gemini" => &["generativelanguage.googleapis.com", "cloudcode-pa.googleapis.com", "oauth2.googleapis.com"],
        _ => &[],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(name: &str, folder: Option<&str>) -> SandboxProfile {
        SandboxProfile { name: name.into(), folder: folder.map(Into::into), ..Default::default() }
    }

    #[test]
    fn a_profile_without_isolation_fields_is_protected() {
        let p: SandboxProfile = serde_json::from_str(r#"{"name":"old"}"#).unwrap();
        assert!(p.isolate_fs && p.isolate_net);
        let off: SandboxProfile = serde_json::from_str(r#"{"name":"open","isolateFs":false}"#).unwrap();
        assert!(!off.isolate_fs && off.isolate_net);
    }

    #[test]
    fn round_trips_and_upserts_case_insensitively() {
        let dir = crate::testing::setup();
        let mut list = vec![p("site", None)];
        upsert(&mut list, SandboxProfile { name: "Site".into(), secrets: vec!["github-token".into()], ..Default::default() });
        upsert(&mut list, p("api", None));
        save_to(&dir, &list).unwrap();
        let back = load_from(&dir);
        assert_eq!(back.iter().map(|p| p.name.as_str()).collect::<Vec<_>>(), ["api", "Site"]);
        assert_eq!(find(&back, "SITE").unwrap().secrets, ["github-token"]);
    }

    #[test]
    fn damaged_file_is_empty_not_an_error() {
        let dir = crate::testing::setup();
        std::fs::write(path_in(&dir), "{not json").unwrap();
        assert!(load_from(&dir).is_empty());
    }

    #[test]
    fn folder_match_prefers_the_deepest_and_respects_boundaries() {
        let list = vec![p("outer", Some("/home/me/dev")), p("inner", Some("/home/me/dev/site/")), p("none", None)];
        assert_eq!(for_folder(&list, Path::new("/home/me/dev/site/src")).unwrap().name, "inner");
        assert_eq!(for_folder(&list, Path::new("/home/me/dev/api")).unwrap().name, "outer");
        assert!(for_folder(&list, Path::new("/home/me/development")).is_none());
        assert!(for_folder(&list, Path::new("/home/me")).is_none());
    }

    #[test]
    fn known_agents_bring_their_api_host() {
        assert_eq!(agent_hosts("claude"), ["api.anthropic.com"]);
        assert_eq!(agent_hosts("/usr/local/bin/claude"), ["api.anthropic.com"]);
        assert_eq!(agent_hosts("C:\\tools\\Claude.exe"), ["api.anthropic.com"]);
        assert!(agent_hosts("bash").is_empty());
    }

    #[test]
    fn default_command_is_claude() {
        assert_eq!(p("x", None).command_or_default(), ["claude"]);
    }
}
