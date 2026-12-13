//! UNIX-domain sockets on Windows (AF_UNIX, Windows 10 1803 and later), which the standard library
//! has only on Unix. `keylo shell`'s AppContainer sandbox has no network at all, but a process inside
//! can connect to a UNIX socket in a folder it was granted: that's how it reaches Keylo's egress proxy,
//! as it does under bubblewrap on Linux.
//!
//! Just what the proxy needs: a listener, a blocking stream with `Read`/`Write`, a clone for the
//! other direction, and a half-close.

use std::io::{Error, ErrorKind, Read, Result, Write};
use std::path::Path;
use std::sync::Arc;

use windows::Win32::Networking::WinSock::{
    accept, bind, closesocket, connect, listen, recv, send, shutdown, socket, WSAGetLastError, WSAStartup, ADDRESS_FAMILY, AF_UNIX, INVALID_SOCKET, SD_SEND, SEND_RECV_FLAGS,
    SOCKADDR, SOCKADDR_UN, SOCKET, SOCK_STREAM, WSADATA,
};

fn startup() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| unsafe {
        let mut data = WSADATA::default();
        let _ = WSAStartup(0x0202, &mut data);
    });
}

fn last_error() -> Error {
    Error::from_raw_os_error(unsafe { WSAGetLastError() }.0)
}

fn address(path: &Path) -> Result<SOCKADDR_UN> {
    let bytes = path.to_string_lossy().into_owned().into_bytes();
    let mut addr = SOCKADDR_UN { sun_family: ADDRESS_FAMILY(AF_UNIX), sun_path: [0; 108] };
    if bytes.len() >= addr.sun_path.len() {
        return Err(Error::new(ErrorKind::InvalidInput, format!("the socket path is too long: {}", path.display())));
    }
    for (d, b) in addr.sun_path.iter_mut().zip(bytes) {
        *d = b as i8;
    }
    Ok(addr)
}

struct Socket(SOCKET);

impl Drop for Socket {
    fn drop(&mut self) {
        unsafe {
            closesocket(self.0);
        }
    }
}

fn new_socket() -> Result<Socket> {
    startup();
    match unsafe { socket(AF_UNIX as i32, SOCK_STREAM, 0) } {
        Ok(s) if s != INVALID_SOCKET => Ok(Socket(s)),
        _ => Err(last_error()),
    }
}

/// A connected UNIX socket. Clones share the socket (one reads while another writes).
#[derive(Clone)]
pub struct UnixStream(Arc<Socket>);

impl UnixStream {
    pub fn connect(path: &Path) -> Result<UnixStream> {
        let s = new_socket()?;
        let addr = address(path)?;
        if unsafe { connect(s.0, &addr as *const _ as *const SOCKADDR, std::mem::size_of::<SOCKADDR_UN>() as i32) } != 0 {
            return Err(last_error());
        }
        Ok(UnixStream(Arc::new(s)))
    }

    /// Stops sending: the peer reads end-of-file once it has everything sent so far.
    pub fn shutdown_write(&self) {
        unsafe {
            shutdown(self.0 .0, SD_SEND);
        }
    }
}

impl Read for UnixStream {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        let len = buf.len().min(i32::MAX as usize);
        let n = unsafe { recv(self.0 .0, &mut buf[..len], SEND_RECV_FLAGS(0)) };
        if n < 0 {
            Err(last_error())
        } else {
            Ok(n as usize)
        }
    }
}

impl Write for UnixStream {
    fn write(&mut self, buf: &[u8]) -> Result<usize> {
        let len = buf.len().min(i32::MAX as usize);
        let n = unsafe { send(self.0 .0, &buf[..len], SEND_RECV_FLAGS(0)) };
        if n < 0 {
            Err(last_error())
        } else {
            Ok(n as usize)
        }
    }

    fn flush(&mut self) -> Result<()> {
        Ok(())
    }
}

/// A listening UNIX socket, bound to a file at its path (removed when dropped).
pub struct UnixListener {
    socket: Socket,
    path: std::path::PathBuf,
}

impl UnixListener {
    /// Binds `path` (replacing a stale socket file there) and listens.
    pub fn bind(path: &Path) -> Result<UnixListener> {
        let _ = std::fs::remove_file(path);
        let s = new_socket()?;
        let addr = address(path)?;
        if unsafe { bind(s.0, &addr as *const _ as *const SOCKADDR, std::mem::size_of::<SOCKADDR_UN>() as i32) } != 0 {
            return Err(last_error());
        }
        if unsafe { listen(s.0, 64) } != 0 {
            return Err(last_error());
        }
        Ok(UnixListener { socket: s, path: path.to_path_buf() })
    }

    /// Waits for the next connection. Fails once the listener is closed ([`UnixListener::close`]).
    pub fn accept(&self) -> Result<UnixStream> {
        match unsafe { accept(self.socket.0, None, None) } {
            Ok(s) if s != INVALID_SOCKET => Ok(UnixStream(Arc::new(Socket(s)))),
            _ => Err(last_error()),
        }
    }

    /// A handle that wakes this listener's blocked [`accept`] from another thread (for a loop that
    /// then sees it should stop).
    pub fn closer(&self) -> ListenerCloser {
        ListenerCloser(self.path.clone())
    }
}

impl Drop for UnixListener {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Wakes a [`UnixListener`]'s blocked `accept` by connecting to it once. (Windows doesn't end a
/// blocked `accept` when the socket is shut down, and closing it under the listener isn't safe.)
#[derive(Clone)]
pub struct ListenerCloser(std::path::PathBuf);

impl ListenerCloser {
    pub fn close(&self) {
        let _ = UnixStream::connect(&self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_unix_socket_carries_bytes_both_ways_and_half_closes() {
        let dir = std::env::temp_dir().join(format!("keylo-afunix-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("t.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let p2 = path.clone();
        let client = std::thread::spawn(move || {
            let mut c = UnixStream::connect(&p2).unwrap();
            c.write_all(b"ping").unwrap();
            c.shutdown_write();
            let mut back = String::new();
            c.read_to_string(&mut back).unwrap();
            back
        });
        let mut server = listener.accept().unwrap();
        let mut got = String::new();
        server.read_to_string(&mut got).unwrap();
        assert_eq!(got, "ping");
        server.write_all(b"pong").unwrap();
        drop(server);
        assert_eq!(client.join().unwrap(), "pong");
        drop(listener);
        assert!(!path.exists(), "the socket file goes with the listener");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
