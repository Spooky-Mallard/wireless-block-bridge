//! macOS UDP socket wrapper with `kern.ipc.maxsockbuf`-aware `SO_RCVBUF`/`SO_SNDBUF`
//! tuning, non-blocking burst drain, and `poll(2)` sub-millisecond wakeup.

#[cfg(target_os = "macos")]
use std::ffi::CStr;
use std::io;
use std::mem::size_of;
use std::net::{SocketAddr, UdpSocket};
use std::os::unix::io::AsRawFd;
use std::time::Duration;

#[derive(Debug, Clone, Copy)]
pub struct SocketBufReport {
    pub rcvbuf_bytes: usize,
    pub sndbuf_bytes: usize,
    pub maxsockbuf_bytes: usize,
}

pub struct WblkUdpSocket {
    socket: UdpSocket,
    peer: SocketAddr,
    buf_report: SocketBufReport,
}

impl WblkUdpSocket {
    pub fn connect(peer: SocketAddr) -> io::Result<Self> {
        let bind_addr: SocketAddr = if peer.is_ipv4() {
            "0.0.0.0:0".parse().unwrap()
        } else {
            "[::]:0".parse().unwrap()
        };
        let socket = UdpSocket::bind(bind_addr)?;
        socket.connect(peer)?;
        socket.set_nonblocking(true)?;

        let fd = socket.as_raw_fd();
        let maxsockbuf_bytes = query_maxsockbuf().unwrap_or(8 * 1024 * 1024);

        tune_sock_buf(fd, libc::SO_RCVBUF, maxsockbuf_bytes);
        tune_sock_buf(fd, libc::SO_SNDBUF, maxsockbuf_bytes);

        let rcvbuf_bytes = get_sock_buf(fd, libc::SO_RCVBUF).unwrap_or(0);
        let sndbuf_bytes = get_sock_buf(fd, libc::SO_SNDBUF).unwrap_or(0);

        Ok(Self {
            socket,
            peer,
            buf_report: SocketBufReport {
                rcvbuf_bytes,
                sndbuf_bytes,
                maxsockbuf_bytes,
            },
        })
    }

    pub fn peer(&self) -> SocketAddr {
        self.peer
    }

    pub fn buf_report(&self) -> SocketBufReport {
        self.buf_report
    }

    #[inline]
    pub fn send(&self, data: &[u8]) -> io::Result<usize> {
        self.socket.send(data)
    }

    #[inline]
    pub fn try_recv(&self, buf: &mut [u8]) -> io::Result<Option<usize>> {
        match self.socket.recv(buf) {
            Ok(n) => Ok(Some(n)),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(None),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Waits up to `timeout` for the socket to become readable.
    /// Returns `Ok(true)` if readable, `Ok(false)` on timeout or `EINTR`.
    #[inline]
    pub fn wait_readable(&self, timeout: Duration) -> io::Result<bool> {
        let timeout_ms = timeout.as_millis().min(i32::MAX as u128) as libc::c_int;
        let mut pfd = libc::pollfd {
            fd: self.socket.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let rc = unsafe { libc::poll(&mut pfd as *mut libc::pollfd, 1, timeout_ms) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                return Ok(false);
            }
            return Err(err);
        }
        Ok(rc > 0 && (pfd.revents & (libc::POLLIN | libc::POLLERR | libc::POLLHUP)) != 0)
    }
}

/// Queries `kern.ipc.maxsockbuf` on macOS (or returns `None` if unavailable).
pub fn query_maxsockbuf() -> Option<usize> {
    #[cfg(target_os = "macos")]
    {
        let name = CStr::from_bytes_with_nul(b"kern.ipc.maxsockbuf\0").ok()?;
        let mut raw = [0u8; 8];
        let mut len: libc::size_t = raw.len();
        let rc = unsafe {
            libc::sysctlbyname(
                name.as_ptr(),
                raw.as_mut_ptr() as *mut libc::c_void,
                &mut len as *mut libc::size_t,
                std::ptr::null_mut(),
                0,
            )
        };
        if rc != 0 {
            return None;
        }
        if len == 4 {
            let v = u32::from_ne_bytes(raw[0..4].try_into().ok()?);
            Some(v as usize)
        } else if len == 8 {
            let v = u64::from_ne_bytes(raw);
            Some(v as usize)
        } else {
            None
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        None
    }
}

/// macOS XNU rejects `SO_RCVBUF`/`SO_SNDBUF` with `ENOBUFS` when exceeding `sb_max_adj`
/// (`~8/9 * kern.ipc.maxsockbuf`), so step down from `maxsockbuf` until `setsockopt` succeeds.
fn tune_sock_buf(fd: libc::c_int, opt: libc::c_int, maxsockbuf: usize) {
    let candidates = [
        maxsockbuf,
        maxsockbuf * 7 / 8,
        maxsockbuf * 3 / 4,
        maxsockbuf / 2,
        4 * 1024 * 1024,
        2 * 1024 * 1024,
        1024 * 1024,
    ];
    for size in candidates {
        if size == 0 || size > i32::MAX as usize {
            continue;
        }
        let val = size as libc::c_int;
        let rc = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                opt,
                &val as *const libc::c_int as *const libc::c_void,
                size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if rc == 0 {
            return;
        }
    }
}

fn get_sock_buf(fd: libc::c_int, opt: libc::c_int) -> io::Result<usize> {
    let mut val: libc::c_int = 0;
    let mut len: libc::socklen_t = size_of::<libc::c_int>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            opt,
            &mut val as *mut libc::c_int as *mut libc::c_void,
            &mut len,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(val.max(0) as usize)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn socket_tuner_sets_large_buffers_on_macos() {
        let sock = WblkUdpSocket::connect("127.0.0.1:9876".parse().unwrap()).unwrap();
        let rep = sock.buf_report();
        assert!(rep.rcvbuf_bytes >= 1024 * 1024, "rcvbuf={}", rep.rcvbuf_bytes);
        assert!(rep.sndbuf_bytes >= 1024 * 1024, "sndbuf={}", rep.sndbuf_bytes);
    }
}
