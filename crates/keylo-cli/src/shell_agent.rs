//! `keylo shell`'s own SSH agent: the sandbox can't read `~/.ssh` or reach the agent in the Keylo
//! app, so this process (outside the sandbox) serves one of its own while the command runs, at an
//! address only the sandbox gets (`SSH_AUTH_SOCK`):
//! - it lists only the SSH keys the sandbox's access key covers (and that aren't app-only);
//! - it signs with them under that key's rules: no prompt (a sandbox is sealed), each key's allowed
//!   hosts checked as Keylo's own agent does, nothing for a forwarded agent;
//! - each signature, and each refusal, goes to the audit log under the sandbox's key, with the
//!   program and the server.
//!
//! Windows: a pipe of its own, open to you and the sandbox's AppContainer. Elsewhere: a socket in a
//! folder of its own, which the sandbox can reach (bubblewrap binds it in).

use std::path::PathBuf;

use keylo_core::access::{self, AccessKey};
use keylo_core::secrets::SecretInfo;
use keylo_core::ssh_agent::{self as agent, hosts, Backend, Identity, Offer, Purpose, Session, SignRequest};
use keylo_core::store::SecretStore;
use keylo_platform::ssh_agent::{Handler, Listener};

/// A running agent for one sandbox. Dropping it stops it and removes its socket folder.
pub struct ShellAgent {
    _listener: Listener,
    /// What `SSH_AUTH_SOCK` gets: the pipe's name or the socket's path.
    pub address: String,
    dir: Option<PathBuf>,
}

impl Drop for ShellAgent {
    fn drop(&mut self) {
        self._listener.stop();
        if let Some(d) = &self.dir {
            let _ = std::fs::remove_dir_all(d);
        }
    }
}

/// Where the agent listens.
pub enum Place {
    /// Windows: a new pipe; `container` is the sandbox's AppContainer SID when it runs in one.
    #[cfg_attr(not(windows), allow(dead_code))]
    Pipe { container: Option<String> },
    /// A socket in this folder, which this agent owns and removes.
    #[cfg_attr(windows, allow(dead_code))]
    Socket(PathBuf),
}

/// The SSH keys the sandbox's key covers, with their allowed hosts.
fn covered(key: &AccessKey, reachable: &dyn Fn(Vec<SecretInfo>) -> Vec<SecretInfo>) -> Vec<Identity> {
    let folders = keylo_core::categories::CategoryCatalog::default();
    let secrets: Vec<SecretInfo> = SecretStore::default()
        .list()
        .unwrap_or_default()
        .into_iter()
        .filter(|s| s.type_id.as_deref() == Some(agent::TYPE_ID) && key.covers(s))
        .collect();
    let mut config = agent::SshAgentConfig::default();
    for s in &secrets {
        // Covered by the sandbox's key is what offers a key here, whatever Settings says.
        config.offer.insert(s.name.clone(), Offer::Always);
    }
    agent::offered(&config, &reachable(secrets), &|cat| folders.effective_egress(cat))
}

/// The SSH keys a sandbox can use: for the shell's own message ("it can sign with …").
pub fn keys_for(key: &AccessKey, reachable: &dyn Fn(Vec<SecretInfo>) -> Vec<SecretInfo>) -> Vec<String> {
    covered(key, reachable).into_iter().map(|i| i.name).collect()
}

struct ShellBackend {
    key: AccessKey,
    ids: Vec<Identity>,
    /// "claude (git)": who asked, for the audit log.
    label: String,
}

impl Backend for ShellBackend {
    fn identities(&self, session: &Session) -> Vec<Identity> {
        agent::listed(self.ids.clone(), session, &hosts::load_known_hosts(&[]), &hosts::resolve)
    }

    fn sign(&self, r: &SignRequest) -> Result<Vec<u8>, String> {
        let Some(id) = self.ids.iter().find(|i| i.blob == r.key) else {
            return Err("That key isn't one this sandbox can use.".into());
        };
        let checked = hosts::check(&id.hosts, &r.purpose, &r.destination, &hosts::load_known_hosts(&[]), &hosts::resolve);
        let target = match (&r.purpose, &checked) {
            (Purpose::Sshsig { namespace }, _) => format!(", signing for {namespace}"),
            (_, Ok(Some(host))) => format!(", sign in to {host}"),
            _ => String::new(),
        };
        let via = format!("sandbox (ssh: {}{target})", self.label);
        let names = std::slice::from_ref(&id.name);
        let result = checked.and_then(|_| {
            let secret = SecretStore::default().get(&id.name).map_err(|e| e.to_string())?;
            agent::sign_with(&secret, r.key, r.data, r.flags)
        });
        match &result {
            Ok(_) => {
                let _ = access::audit("ssh", names, Some(&self.key), &via);
            }
            Err(e) => {
                let _ = access::audit("refused ssh", names, Some(&self.key), &format!("{via}: {e}"));
            }
        }
        result
    }
}

/// Starts the agent for a sandbox whose key is `key`. None when the key covers no SSH keys: the
/// sandbox gets no agent at all.
pub fn start(key: &AccessKey, reachable: &dyn Fn(Vec<SecretInfo>) -> Vec<SecretInfo>, place: Place) -> Result<Option<ShellAgent>, String> {
    let ids = covered(key, reachable);
    if ids.is_empty() {
        return Ok(None);
    }
    let key_id = key.id.clone();
    let key = key.clone();
    let handler: Handler = std::sync::Arc::new(move |stream, pid| {
        let chain = access::requester_processes(pid);
        let backend = ShellBackend { key: key.clone(), ids: ids.clone(), label: agent::program_label(&chain) };
        let _ = agent::serve(stream, &backend);
    });
    match place {
        #[cfg(windows)]
        Place::Pipe { container } => {
            // First instance only and owner-only: a known name gives nobody else the pipe.
            let name = format!(r"\\.\pipe\keylo-shell-agent-{}-{}", std::process::id(), key_id);
            let listener = match &container {
                Some(sid) => keylo_platform::ssh_agent::listen_pipe_for(&name, sid, handler),
                None => keylo_platform::ssh_agent::listen_pipe(&name, handler),
            }
            .map_err(|e| format!("Keylo couldn't start the sandbox's SSH agent ({e})."))?;
            Ok(Some(ShellAgent { _listener: listener, address: name, dir: None }))
        }
        #[cfg(unix)]
        Place::Socket(dir) => {
            let path = dir.join("ssh-agent.sock");
            let listener = keylo_platform::ssh_agent::listen_socket(&path, handler).map_err(|e| format!("Keylo couldn't start the sandbox's SSH agent ({e})."))?;
            Ok(Some(ShellAgent { _listener: listener, address: path.display().to_string(), dir: Some(dir) }))
        }
        #[allow(unreachable_patterns)]
        _ => Err("This kind of address isn't available here.".into()),
    }
}
