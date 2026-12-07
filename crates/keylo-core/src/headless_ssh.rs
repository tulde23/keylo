//! Publishing the headless vault to another machine over SSH (see [`crate::headless`]).
//!
//! Keylo runs the system's own `ssh` (OpenSSH: built into Windows 10+, macOS and Linux), so your
//! keys, agent, `~/.ssh/config` aliases and known hosts all apply. It never asks for an SSH password
//! and never accepts an unknown host key: `BatchMode` makes either a clear error, so you connect once
//! in a terminal first. The remote side needs a POSIX shell (Linux, macOS, WSL, most containers).
//!
//! The file is built locally in a staging folder (`headless-ssh/<target>/` in Keylo's data folder),
//! then sent in one `ssh` call that writes it to a temporary name and renames it into place, so the
//! other machine never reads half a file. Before a full publish the remote copy is fetched first, so
//! its passphrase is checked and anything changed there isn't silently replaced by a stale copy.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::{bail, Error, Result};

/// Where Keylo looks for its files on Linux (and WSL) when `KEYLO_HOME` isn't set.
pub const DEFAULT_DIR: &str = "~/.local/share/Keylo";

use crate::headless::{HEADLESS_VAULT_FILE as FILE, LEGACY_HEADLESS_VAULT_FILE as LEGACY};

/// A machine to publish to over SSH.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SshTarget {
    /// `host`, `user@host`, or an alias from `~/.ssh/config`.
    pub host: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// The folder on that machine; `~/` is its home.
    pub dir: String,
}

impl SshTarget {
    /// A checked target. An empty `dir` means [`DEFAULT_DIR`].
    pub fn new(host: &str, port: Option<u16>, dir: &str) -> Result<Self> {
        let host = host.trim();
        if host.is_empty() {
            bail!("Enter the server to publish to, like you@server or an alias from your SSH config.");
        }
        // Never an option to ssh, and one word.
        if host.starts_with('-') || host.chars().any(|c| c.is_whitespace() || c.is_control() || c == '\'' || c == '"') {
            bail!("'{host}' isn't a server name. Use host, user@host, or an alias from your SSH config.");
        }
        if port == Some(0) {
            bail!("The SSH port must be between 1 and 65535.");
        }
        let dir = dir.trim().trim_end_matches('/');
        let dir = if dir.is_empty() { DEFAULT_DIR.to_string() } else { dir.to_string() };
        if dir.chars().any(|c| c.is_control()) {
            bail!("The folder on the server has a character Keylo can't send.");
        }
        if dir.to_ascii_lowercase().ends_with(".json") {
            bail!("Enter a folder on the server, not a file: Keylo writes {FILE} inside it.");
        }
        Ok(SshTarget { host: host.to_string(), port, dir })
    }

    /// `user@host:folder` (or `user@host:2222:folder`), for messages and the audit log.
    pub fn display(&self) -> String {
        match self.port {
            Some(p) => format!("{}:{p}:{}", self.host, self.dir),
            None => format!("{}:{}", self.host, self.dir),
        }
    }

    /// The staging folder for this target under Keylo's data folder `data_dir`.
    pub fn staging_dir(&self, data_dir: &Path) -> PathBuf {
        let safe: String = self.display().chars().map(|c| if c.is_ascii_alphanumeric() || c == '.' || c == '-' { c } else { '_' }).collect();
        data_dir.join("headless-ssh").join(safe)
    }

    /// Checks that Keylo can sign in without a prompt and write to the folder.
    pub fn test(&self) -> Result<()> {
        let d = quote_dir(&self.dir);
        self.run(&format!("mkdir -p {d} && test -w {d}"), None).map(|_| ())
    }

    /// Fetches the server's headless vault into `staging`, replacing any staged copy (removing it
    /// when the server has none). An earlier version's `headless-vault.json` comes down as it is, and
    /// is moved into the SQLite file when the publish unlocks it. Returns whether the server had one.
    pub fn fetch(&self, staging: &Path) -> Result<bool> {
        for name in [FILE, LEGACY] {
            let _ = std::fs::remove_file(staging.join(name));
        }
        for name in [FILE, LEGACY] {
            let f = format!("{}/{name}", quote_dir(&self.dir));
            match self.run(&format!("if [ -f {f} ]; then cat {f}; else exit 3; fi"), None) {
                Ok(bytes) => {
                    std::fs::create_dir_all(staging)?;
                    std::fs::write(staging.join(name), bytes)?;
                    return Ok(true);
                }
                Err(e) if e.to_string() == MISSING => continue,
                Err(e) => return Err(e),
            }
        }
        Ok(false)
    }

    /// Sends `staging`'s headless vault to the server, replacing its copy in one step, and removes an
    /// earlier version's JSON file there (its secrets are in the new file).
    pub fn upload(&self, staging: &Path) -> Result<()> {
        let bytes = std::fs::read(staging.join(FILE)).map_err(|e| Error::msg(format!("There's no headless vault to send: {e}")))?;
        let d = quote_dir(&self.dir);
        let script = format!("umask 077 && mkdir -p {d} && cat > {d}/.{FILE}.tmp && mv -f {d}/.{FILE}.tmp {d}/{FILE} && rm -f {d}/{LEGACY}");
        self.run(&script, Some(&bytes)).map(|_| ())
    }

    /// Runs `script` on the server, feeding it `stdin`; returns its output.
    fn run(&self, script: &str, stdin: Option<&[u8]>) -> Result<Vec<u8>> {
        let mut command = Command::new("ssh");
        command.args(["-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "ServerAliveInterval=10", "-o", "ServerAliveCountMax=2"]);
        if let Some(p) = self.port {
            command.args(["-p", &p.to_string()]);
        }
        command.arg("--").arg(&self.host).arg(script);
        command.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            command.creation_flags(0x0800_0000); // no console window
        }
        let mut child = match command.spawn() {
            Ok(c) => c,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                bail!("Keylo needs the ssh command to publish to a server, and it isn't installed here. Install OpenSSH, then try again.")
            }
            Err(e) => bail!("Couldn't start ssh: {e}"),
        };
        let mut input = child.stdin.take().unwrap();
        let data = stdin.map(<[u8]>::to_vec);
        let writer = std::thread::spawn(move || {
            if let Some(d) = data {
                let _ = input.write_all(&d);
            }
        });
        let mut out = child.stdout.take().unwrap();
        let mut err = child.stderr.take().unwrap();
        let reader = std::thread::spawn(move || {
            let mut b = Vec::new();
            let _ = out.read_to_end(&mut b);
            b
        });
        let err_reader = std::thread::spawn(move || {
            let mut b = Vec::new();
            let _ = err.read_to_end(&mut b);
            b
        });
        let status = wait(&mut child, Duration::from_secs(60))?;
        let _ = writer.join();
        let stdout = reader.join().unwrap_or_default();
        let stderr = String::from_utf8_lossy(&err_reader.join().unwrap_or_default()).trim().to_string();
        match status.code() {
            Some(0) => Ok(stdout),
            Some(3) => Err(Error::msg(MISSING)),
            Some(255) => Err(Error::msg(explain(&self.host, &stderr))),
            _ => Err(Error::msg(if stderr.is_empty() {
                format!("Couldn't write to {} on {}.", self.dir, self.host)
            } else {
                format!("Couldn't write to {} on {}: {}", self.dir, self.host, last_line(&stderr))
            })),
        }
    }
}

const MISSING: &str = "no headless vault on the server yet";

fn wait(child: &mut std::process::Child, limit: Duration) -> Result<std::process::ExitStatus> {
    let start = std::time::Instant::now();
    loop {
        if let Some(s) = child.try_wait()? {
            return Ok(s);
        }
        if start.elapsed() > limit {
            let _ = child.kill();
            let _ = child.wait();
            bail!("The server took too long to answer.");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// ssh's own error, as something to do about it.
fn explain(host: &str, stderr: &str) -> String {
    let s = stderr.to_ascii_lowercase();
    if s.contains("host key verification failed") || s.contains("no matching host key") {
        format!("{host} isn't a known host yet. Connect once in a terminal (ssh {host}) to check and accept its key, then try again.")
    } else if s.contains("remote host identification has changed") {
        format!("{host}'s host key has changed. Check why before you connect: someone may be in the middle. Then update ~/.ssh/known_hosts.")
    } else if s.contains("permission denied") {
        format!("{host} didn't accept a key. Keylo signs in with your SSH keys only, never a password: add your public key to the server (ssh-copy-id {host}), or load it in your SSH agent.")
    } else if s.contains("could not resolve hostname") {
        format!("Couldn't find {host}. Check the name, or use its address.")
    } else if s.contains("connection refused") {
        format!("{host} refused the connection. Check that SSH is running there and the port is right.")
    } else if s.contains("timed out") {
        format!("{host} didn't answer. Check that it's on and reachable from here.")
    } else if stderr.is_empty() {
        format!("Couldn't connect to {host}.")
    } else {
        format!("Couldn't connect to {host}: {}", last_line(stderr))
    }
}

fn last_line(s: &str) -> &str {
    s.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or(s).trim()
}

/// A folder for a POSIX shell: `~` and `~/…` start from `$HOME`, everything else is quoted.
fn quote_dir(dir: &str) -> String {
    let q = |s: &str| format!("'{}'", s.replace('\'', r"'\''"));
    if dir == "~" {
        "\"$HOME\"".into()
    } else if let Some(rest) = dir.strip_prefix("~/") {
        format!("\"$HOME\"/{}", q(rest))
    } else {
        q(dir)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn targets_are_checked() {
        let t = SshTarget::new(" you@box ", None, "").unwrap();
        assert_eq!((t.host.as_str(), t.dir.as_str()), ("you@box", DEFAULT_DIR));
        assert_eq!(t.display(), "you@box:~/.local/share/Keylo");
        assert_eq!(SshTarget::new("box", Some(2222), "/srv/keylo/").unwrap().display(), "box:2222:/srv/keylo");
        assert!(SshTarget::new("-oProxyCommand=x", None, "").is_err());
        assert!(SshTarget::new("a b", None, "").is_err());
        assert!(SshTarget::new("", None, "").is_err());
        assert!(SshTarget::new("box", Some(0), "").is_err());
        assert!(SshTarget::new("box", None, "~/x/headless-vault.json").is_err());
    }

    #[test]
    fn folders_are_quoted_for_the_shell() {
        assert_eq!(quote_dir("~"), "\"$HOME\"");
        assert_eq!(quote_dir("~/.local/share/Keylo"), "\"$HOME\"/'.local/share/Keylo'");
        assert_eq!(quote_dir("/srv/it's here"), r"'/srv/it'\''s here'");
        assert_eq!(quote_dir("/x; rm -rf /"), "'/x; rm -rf /'");
    }

    #[test]
    fn staging_folders_are_safe_names() {
        let t = SshTarget::new("you@box", Some(22), "~/k").unwrap();
        let d = t.staging_dir(Path::new("data"));
        assert_eq!(d, Path::new("data").join("headless-ssh").join("you_box_22___k"));
    }

    #[test]
    fn ssh_errors_say_what_to_do() {
        assert!(explain("box", "Host key verification failed.").contains("Connect once in a terminal"));
        assert!(explain("box", "you@box: Permission denied (publickey).").contains("ssh-copy-id box"));
        assert!(explain("box", "ssh: Could not resolve hostname box: Name or service not known").contains("Couldn't find box"));
    }
}
