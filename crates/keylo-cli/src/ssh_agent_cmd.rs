//! keylo ssh-agent: Keylo's SSH agent runs in the Keylo app (Settings → SSH agent). This command
//! has what the command line needs around it:
//! - `keylo ssh-agent relay` passes one connection to the agent and back over stdin and stdout.
//!   WSL uses it: `socat` listens on a socket in Linux and runs `keylo.exe ssh-agent relay` for each
//!   connection, which reaches the agent's pipe on Windows. It reads no secrets and needs no unlock;
//!   the agent asks you as it does for any program. `--known-hosts PATH` names the distribution's
//!   known_hosts (as Windows reaches it, `\\wsl.localhost\…`), so the agent can check which server
//!   WSL's ssh signs in to.
//! - `keylo ssh-agent status` says where the agent listens and whether it's answering.

use std::io::{Read, Write};

use keylo_core::ssh_agent::{self, Address};

use crate::args::{Args, CliResult};
use crate::terminal::info;
use crate::{fail, usage};

pub fn ssh_agent_cmd(args: &Args) -> CliResult<i32> {
    let action = args.optional_positional(0).map(|a| a.to_lowercase()).unwrap_or_else(|| "status".into());
    let known_hosts = args.option("known-hosts");
    args.throw_on_unknown(None)?;
    match action.as_str() {
        "relay" => relay(known_hosts.as_deref()),
        "status" => status(),
        other => usage!("Unknown 'keylo ssh-agent' action '{other}'. Try: status, or relay."),
    }
}

/// Opens the agent: the pipe on Windows, the socket elsewhere.
fn connect() -> std::io::Result<Box<dyn Conn>> {
    match ssh_agent::address() {
        Address::Pipe(name) => Ok(Box::new(std::fs::OpenOptions::new().read(true).write(true).open(name)?)),
        #[cfg(unix)]
        Address::Socket(path) => Ok(Box::new(std::os::unix::net::UnixStream::connect(path)?)),
        #[cfg(not(unix))]
        Address::Socket(_) => Err(std::io::Error::new(std::io::ErrorKind::Unsupported, "no Unix sockets here")),
    }
}

trait Conn: Read + Write {}
impl<T: Read + Write> Conn for T {}

/// Reads one agent message (a 4-byte length, then that many bytes). None at a clean end.
fn read_message(from: &mut dyn Read) -> std::io::Result<Option<Vec<u8>>> {
    let mut len = [0u8; 4];
    match from.read_exact(&mut len) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let n = u32::from_be_bytes(len) as usize;
    if n > ssh_agent::MAX_MESSAGE {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "message too long"));
    }
    let mut message = len.to_vec();
    message.resize(4 + n, 0);
    from.read_exact(&mut message[4..])?;
    Ok(Some(message))
}

/// Passes requests from stdin to the agent and its answers to stdout, one at a time (the protocol
/// is a request, then its answer), until stdin closes.
fn relay(known_hosts: Option<&str>) -> CliResult<i32> {
    let mut agent = match connect() {
        Ok(a) => a,
        Err(e) => fail!("Keylo's SSH agent isn't answering ({e}). Open Keylo, and turn the agent on in Settings → SSH agent."),
    };
    if let Some(path) = known_hosts {
        // The agent's answer (taken or not) isn't ssh's business: read it here.
        agent.write_all(&known_hosts_message(path))?;
        agent.flush()?;
        let _ = read_message(&mut *agent)?;
    }
    let mut input = std::io::stdin().lock();
    let mut output = std::io::stdout().lock();
    pump(&mut input, &mut *agent, &mut output)?;
    Ok(0)
}

/// The extension message naming WSL's known_hosts (framed).
fn known_hosts_message(path: &str) -> Vec<u8> {
    let mut body = vec![27u8]; // SSH_AGENTC_EXTENSION
    for part in [b"known-hosts@keylo.dev" as &[u8], path.as_bytes()] {
        body.extend((part.len() as u32).to_be_bytes());
        body.extend(part);
    }
    let mut out = (body.len() as u32).to_be_bytes().to_vec();
    out.extend(body);
    out
}

fn pump(input: &mut dyn Read, agent: &mut dyn Conn, output: &mut dyn Write) -> std::io::Result<()> {
    while let Some(request) = read_message(input)? {
        agent.write_all(&request)?;
        agent.flush()?;
        let Some(answer) = read_message(agent)? else { break };
        output.write_all(&answer)?;
        output.flush()?;
    }
    Ok(())
}

fn status() -> CliResult<i32> {
    let address = ssh_agent::address();
    match connect() {
        Ok(_) => {
            info(&format!("Keylo's SSH agent is answering at {}.", address.display()));
            Ok(0)
        }
        Err(_) => {
            info(&format!("Nothing is answering at {}. Turn the agent on in Keylo: Settings → SSH agent.", address.display()));
            Ok(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An agent that answers each request with SSH_AGENT_FAILURE.
    struct Failing {
        got: Vec<u8>,
        out: std::io::Cursor<Vec<u8>>,
    }
    impl Read for Failing {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.out.read(buf)
        }
    }
    impl Write for Failing {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.got.extend_from_slice(buf);
            let pos = self.out.position();
            self.out.get_mut().extend_from_slice(&[0, 0, 0, 1, 5]);
            self.out.set_position(pos);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn the_relay_passes_each_request_and_its_answer() {
        let requests = [[0u8, 0, 0, 1, 11], [0u8, 0, 0, 1, 11]].concat();
        let mut agent = Failing { got: vec![], out: std::io::Cursor::new(vec![]) };
        let mut out = vec![];
        pump(&mut &requests[..], &mut agent, &mut out).unwrap();
        assert_eq!(agent.got, requests);
        assert_eq!(out, [[0u8, 0, 0, 1, 5], [0u8, 0, 0, 1, 5]].concat());
    }

    #[test]
    fn an_oversized_request_is_refused() {
        let huge = (u32::MAX).to_be_bytes();
        assert!(read_message(&mut &huge[..]).is_err());
    }
}
