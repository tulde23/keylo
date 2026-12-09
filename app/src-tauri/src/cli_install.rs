//! Settings → Command line (macOS): put `keylo` on your PATH, like VS Code's "Install 'code' command
//! in PATH".
//!
//! The Windows installer adds `keylo` to PATH and the Linux packages install /usr/bin/keylo. On macOS
//! you drag Keylo.app into Applications, so the app offers to link /usr/local/bin/keylo to its own
//! Keylo.app/Contents/MacOS/keylo. /usr/local/bin belongs to root (and may not exist yet), so the link
//! is made through macOS's administrator prompt (osascript's `with administrator privileges`).
//!
//! Keylo only ever replaces or removes a link that points into a Keylo.app; a file or a link to
//! anything else is left alone, with an error that says so. Homebrew's keylo (`brew install --cask`)
//! is reported as Homebrew's, and Keylo doesn't touch it.
#![cfg_attr(not(target_os = "macos"), allow(dead_code))]

use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::commands::Res;

/// The link Keylo makes.
const LINK: &str = "/usr/local/bin/keylo";

#[derive(Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct CliStatus {
    /// Whether this applies here (macOS only; elsewhere the installer puts keylo on PATH).
    supported: bool,
    /// "this" (`keylo` on your PATH is this app's), "other" (a different keylo) or "none".
    state: String,
    /// The `keylo` found on your PATH, and the program it leads to.
    found: Option<String>,
    target: Option<String>,
    /// The keylo found was installed by Homebrew (which keeps it current).
    homebrew: bool,
    /// This app's own keylo (Keylo.app/Contents/MacOS/keylo), when it runs from an .app bundle.
    bundled: Option<String>,
    /// Install can run: Keylo runs from an .app bundle and /usr/local/bin/keylo is free or Keylo's.
    can_install: bool,
    /// /usr/local/bin/keylo is a link into a Keylo.app, so Remove can delete it.
    removable: bool,
    /// Why Install can't run, or a warning about it.
    note: Option<String>,
}

/// `s` as one sh word: in single quotes, each `'` written as `'\''`.
fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

/// `s` as an AppleScript string literal: in double quotes, with `\` and `"` escaped.
fn applescript_string(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', r"\\").replace('"', "\\\""))
}

/// The AppleScript that runs the sh `command` as root, once macOS has asked for an administrator.
fn admin_script(command: &str, prompt: &str) -> String {
    format!(
        "do shell script {} with prompt {} with administrator privileges",
        applescript_string(command),
        applescript_string(prompt)
    )
}

/// Links /usr/local/bin/keylo to `target`, unless something other than a link is there.
fn install_command(target: &str) -> String {
    let link = sh_quote(LINK);
    format!("mkdir -p /usr/local/bin && {{ [ ! -e {link} ] || [ -L {link} ]; }} && ln -sfn {} {link}", sh_quote(target))
}

/// Removes /usr/local/bin/keylo if it's (still) a link.
fn remove_command() -> String {
    let link = sh_quote(LINK);
    format!("[ -L {link} ] && rm -f {link}")
}

/// The .app bundle a program runs from: `X.app/Contents/MacOS/program` gives `X.app`.
fn bundle_of(exe: &Path) -> Option<PathBuf> {
    let macos = exe.parent()?;
    let contents = macos.parent()?;
    let app = contents.parent()?;
    let is_app = app.extension().is_some_and(|e| e.eq_ignore_ascii_case("app"));
    (macos.file_name()? == "MacOS" && contents.file_name()? == "Contents" && is_app).then(|| app.to_path_buf())
}

/// Whether `target` is the keylo inside some Keylo.app (`…/X.app/Contents/MacOS/keylo`).
fn in_keylo_app(target: &str) -> bool {
    let parts: Vec<&str> = target.split('/').collect();
    let n = parts.len();
    n >= 4
        && parts[n - 1] == "keylo"
        && parts[n - 2] == "MacOS"
        && parts[n - 3] == "Contents"
        && parts[n - 4].len() > 4
        && parts[n - 4].to_ascii_lowercase().ends_with(".app")
}

/// Whether the keylo at `found` (leading to `target`) is Homebrew's: it's in Homebrew's folder and
/// leads into a Keylo.app (the cask's `binary`), or it leads into Homebrew's Caskroom.
fn is_homebrew(found: &str, target: &str) -> bool {
    let brew_dir = ["/opt/homebrew/", "/home/linuxbrew/.linuxbrew/"].iter().any(|p| found.starts_with(p));
    target.contains("/Caskroom/") || (brew_dir && in_keylo_app(target))
}

#[cfg(target_os = "macos")]
mod mac {
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};

    use super::{admin_script, bundle_of, in_keylo_app, install_command, is_homebrew, remove_command, CliStatus, LINK};

    /// This app's bundle and the keylo inside it.
    fn bundle() -> Option<(PathBuf, PathBuf)> {
        let exe = std::env::current_exe().ok()?;
        let exe = std::fs::canonicalize(&exe).unwrap_or(exe);
        let app = bundle_of(&exe)?;
        let keylo = exe.parent()?.join("keylo");
        keylo.is_file().then_some((app, keylo))
    }

    /// The first `keylo` on your login shell's PATH (an app started from the Dock doesn't get it),
    /// then Homebrew's and /usr/local/bin's in case the shell didn't answer.
    fn on_path() -> Option<PathBuf> {
        let path = crate::sandboxes::login_path().or_else(|| std::env::var("PATH").ok()).unwrap_or_default();
        let found = path
            .split(':')
            .filter(|d| !d.is_empty())
            .chain(["/opt/homebrew/bin", "/usr/local/bin"])
            .map(|d| Path::new(d).join("keylo"))
            .find(|p| p.is_file());
        found
    }

    /// What /usr/local/bin/keylo is.
    enum Link {
        None,
        /// A link into a Keylo.app (where it leads).
        Keylo(String),
        /// Anything else (what it is, as a sentence's start).
        Other(String),
    }

    fn link() -> Link {
        let p = Path::new(LINK);
        match std::fs::symlink_metadata(p) {
            Err(_) => Link::None,
            Ok(m) if m.file_type().is_symlink() => {
                let to = std::fs::read_link(p)
                    .map(|t| if t.is_absolute() { t } else { Path::new("/usr/local/bin").join(t) })
                    .map(|t| t.to_string_lossy().into_owned())
                    .unwrap_or_default();
                if in_keylo_app(&to) {
                    Link::Keylo(to)
                } else {
                    Link::Other(format!("{LINK} is a link to {to}"))
                }
            }
            Ok(_) => Link::Other(format!("{LINK} is a file, not a link Keylo made")),
        }
    }

    fn in_applications(app: &Path) -> bool {
        let home = std::env::var("HOME").map(|h| Path::new(&h).join("Applications")).ok();
        app.starts_with("/Applications") || home.is_some_and(|h| app.starts_with(h))
    }

    pub fn status() -> CliStatus {
        let bundle = bundle();
        let found = on_path();
        let target = found.as_ref().map(|f| std::fs::canonicalize(f).unwrap_or_else(|_| f.clone()));
        let mine = bundle.as_ref().and_then(|(_, k)| std::fs::canonicalize(k).ok());
        let state = match (&target, &mine) {
            (None, _) => "none",
            (Some(t), Some(m)) if t == m => "this",
            _ => "other",
        };
        let found = found.map(|f| f.to_string_lossy().into_owned());
        let target = target.map(|t| t.to_string_lossy().into_owned());
        let homebrew = match (&found, &target) {
            (Some(f), Some(t)) => is_homebrew(f, t),
            _ => false,
        };
        let link = link();
        let note = match (&bundle, &link) {
            (None, _) => Some("Keylo isn't running from Keylo.app, so it can't install the command.".to_string()),
            (_, Link::Other(what)) => Some(format!("{what}. Keylo won't replace it.")),
            (Some((app, _)), _) if !in_applications(app) => Some(format!(
                "Keylo is running from {}. Move Keylo.app to Applications first: the command stops working if the app moves.",
                app.display()
            )),
            _ => None,
        };
        CliStatus {
            supported: true,
            state: state.into(),
            found,
            target,
            homebrew,
            can_install: bundle.is_some() && !matches!(link, Link::Other(_)),
            bundled: bundle.map(|(_, k)| k.to_string_lossy().into_owned()),
            removable: matches!(link, Link::Keylo(_)),
            note,
        }
    }

    pub fn install() -> Result<CliStatus, String> {
        let (_, keylo) = bundle().ok_or("Keylo isn't running from Keylo.app, so it can't install the keylo command.")?;
        let target = keylo.to_string_lossy().into_owned();
        if target.chars().any(char::is_control) {
            return Err("Keylo.app's folder name has a control character in it. Move Keylo.app to Applications and try again.".into());
        }
        match link() {
            Link::Other(what) => return Err(format!("{what}. Keylo won't replace it: remove it yourself, then try again.")),
            Link::Keylo(to) if to == target => return Ok(status()),
            _ => {}
        }
        as_admin(&install_command(&target), "Keylo wants to add the keylo command to /usr/local/bin.")?;
        Ok(status())
    }

    pub fn remove() -> Result<CliStatus, String> {
        match link() {
            Link::None => Ok(status()),
            Link::Other(what) => Err(format!("{what}. Keylo didn't make it, so it won't remove it.")),
            Link::Keylo(_) => {
                as_admin(&remove_command(), "Keylo wants to remove the keylo command from /usr/local/bin.")?;
                Ok(status())
            }
        }
    }

    /// Runs `command` as root through macOS's administrator prompt.
    fn as_admin(command: &str, prompt: &str) -> Result<(), String> {
        let out = Command::new("/usr/bin/osascript")
            .arg("-e")
            .arg(admin_script(command, prompt))
            .stdin(Stdio::null())
            .output()
            .map_err(|e| format!("Couldn't ask for an administrator: {e}"))?;
        if out.status.success() {
            return Ok(());
        }
        let text = String::from_utf8_lossy(&out.stderr).trim().to_string();
        if text.contains("-128") {
            return Err("Cancelled: nothing was changed.".into());
        }
        Err(if text.is_empty() { format!("{LINK} couldn't be changed.") } else { text })
    }
}

#[cfg(not(target_os = "macos"))]
mod mac {
    use super::CliStatus;

    const ONLY_MAC: &str = "Only on macOS: elsewhere Keylo's installer puts keylo on your PATH.";

    pub fn status() -> CliStatus {
        CliStatus { state: "none".into(), ..Default::default() }
    }

    pub fn install() -> Result<CliStatus, String> {
        Err(ONLY_MAC.into())
    }

    pub fn remove() -> Result<CliStatus, String> {
        Err(ONLY_MAC.into())
    }
}

/// Whether `keylo` on your PATH is this app's, another one, or missing (macOS).
#[tauri::command]
pub async fn cli_status() -> Res<CliStatus> {
    tauri::async_runtime::spawn_blocking(mac::status).await.map_err(|e| e.to_string())
}

/// Links /usr/local/bin/keylo to this app's keylo (macOS asks for an administrator).
#[tauri::command]
pub async fn cli_install() -> Res<CliStatus> {
    tauri::async_runtime::spawn_blocking(mac::install).await.map_err(|e| e.to_string())?
}

/// Removes /usr/local/bin/keylo, if it's a link into a Keylo.app (macOS asks for an administrator).
#[tauri::command]
pub async fn cli_remove() -> Res<CliStatus> {
    tauri::async_runtime::spawn_blocking(mac::remove).await.map_err(|e| e.to_string())?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sh_quote_keeps_one_word() {
        assert_eq!(sh_quote("/Applications/Keylo.app"), "'/Applications/Keylo.app'");
        assert_eq!(sh_quote("/Users/a b/Keylo.app"), "'/Users/a b/Keylo.app'");
        assert_eq!(sh_quote("it's"), r"'it'\''s'");
        assert_eq!(sh_quote(r#"a"b\c$d`e"#), r#"'a"b\c$d`e'"#);
    }

    #[test]
    fn applescript_string_escapes_quotes_and_backslashes() {
        assert_eq!(applescript_string("plain"), "\"plain\"");
        assert_eq!(applescript_string(r#"say "hi""#), r#""say \"hi\"""#);
        assert_eq!(applescript_string(r"a\b"), r#""a\\b""#);
        assert_eq!(applescript_string("it's"), "\"it's\"");
    }

    #[test]
    fn admin_script_quotes_both_layers() {
        let target = r#"/Users/Jo "J" O'Neil/Apps\x/Keylo.app/Contents/MacOS/keylo"#;
        let script = admin_script(&install_command(target), "Keylo wants to add the keylo command.");
        // sh word: '…O'\''Neil…' ; then AppleScript escapes \ and " in the whole command.
        assert_eq!(
            script,
            concat!(
                r#"do shell script "mkdir -p /usr/local/bin && { [ ! -e '/usr/local/bin/keylo' ] || [ -L '/usr/local/bin/keylo' ]; } && "#,
                r#"ln -sfn '/Users/Jo \"J\" O'\\''Neil/Apps\\x/Keylo.app/Contents/MacOS/keylo' '/usr/local/bin/keylo'" "#,
                r#"with prompt "Keylo wants to add the keylo command." with administrator privileges"#
            )
        );
    }

    #[test]
    fn remove_only_removes_a_link() {
        assert_eq!(remove_command(), "[ -L '/usr/local/bin/keylo' ] && rm -f '/usr/local/bin/keylo'");
    }

    #[test]
    fn finds_the_bundle() {
        assert_eq!(
            bundle_of(Path::new("/Applications/Keylo.app/Contents/MacOS/keylow")),
            Some(PathBuf::from("/Applications/Keylo.app"))
        );
        assert_eq!(
            bundle_of(Path::new("/Users/me/Down loads/Keylo 2.app/Contents/MacOS/keylow")),
            Some(PathBuf::from("/Users/me/Down loads/Keylo 2.app"))
        );
        assert_eq!(bundle_of(Path::new("/Users/me/keylo/target/release/keylow")), None);
        assert_eq!(bundle_of(Path::new("/x/Keylo/Contents/MacOS/keylow")), None);
    }

    #[test]
    fn recognises_keylo_app_targets() {
        assert!(in_keylo_app("/Applications/Keylo.app/Contents/MacOS/keylo"));
        assert!(in_keylo_app("../../../Applications/Keylo 2.app/Contents/MacOS/keylo"));
        assert!(!in_keylo_app("/Applications/Keylo.app/Contents/MacOS/keylow"));
        assert!(!in_keylo_app("/usr/local/Cellar/keylo/1.0/bin/keylo"));
        assert!(!in_keylo_app("/Contents/MacOS/keylo"));
        assert!(!in_keylo_app("/.app/Contents/MacOS/keylo"));
    }

    #[test]
    fn recognises_homebrew() {
        assert!(is_homebrew("/opt/homebrew/bin/keylo", "/Applications/Keylo.app/Contents/MacOS/keylo"));
        assert!(is_homebrew("/usr/local/bin/keylo", "/opt/homebrew/Caskroom/keylo/2.5.107/Keylo.app/Contents/MacOS/keylo"));
        assert!(!is_homebrew("/usr/local/bin/keylo", "/Applications/Keylo.app/Contents/MacOS/keylo"));
        assert!(!is_homebrew("/opt/homebrew/bin/keylo", "/Users/me/src/keylo/target/release/keylo"));
    }
}
