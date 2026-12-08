//! High-throughput UDP socket batching using `libc::recvmmsg` and `libc::sendmmsg`
//! with 16 MB kernel socket buffer configuration and zero per-packet heap allocations.

use std::io;
use std::mem::{size_of, zeroed};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, UdpSocket};
use std::os::unix::io::AsRawFd;

use crate::pacer::TokenBucketPacer;

pub const TARGET_SOCK_BUF_BYTES: usize = 16 * 1024 * 1024;
pub const RECV_BATCH_SIZE: usize = 64;
pub const SEND_BATCH_SIZE: usize = 64;
pub const PKT_BUF_CAP: usize = 1500;

pub struct SocketBufReport {
    pub rcvbuf_bytes: usize,
    pub sndbuf_bytes: usize,
}

pub struct UdpBatchSocket {
    socket: UdpSocket,
    local_addr: SocketAddr,
    buf_report: SocketBufReport,
}

impl UdpBatchSocket {
    pub fn bind(addr: SocketAddr) -> io::Result<Self> {
        let socket = UdpSocket::bind(addr)?;
        let local_addr = socket.local_addr()?;
        let fd = socket.as_raw_fd();

        // Request 16 MB send/receive socket buffers.
        set_sock_buf(fd, libc::SO_RCVBUF, TARGET_SOCK_BUF_BYTES);
        set_sock_buf(fd, libc::SO_SNDBUF, TARGET_SOCK_BUF_BYTES);
        let rcvbuf_bytes = get_sock_buf(fd, libc::SO_RCVBUF).unwrap_or(0);
        let sndbuf_bytes = get_sock_buf(fd, libc::SO_SNDBUF).unwrap_or(0);

        // 100 ms receive timeout so server loop wakes periodically for metrics & shutdown.
        let tv = libc::timeval {
            tv_sec: 0,
            tv_usec: 100_000,
        };
        unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                &tv as *const libc::timeval as *const libc::c_void,
                size_of::<libc::timeval>() as libc::socklen_t,
            );
        }

        Ok(Self {
            socket,
            local_addr,
            buf_report: SocketBufReport {
                rcvbuf_bytes,
                sndbuf_bytes,
            },
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn buf_report(&self) -> &SocketBufReport {
        &self.buf_report
    }

    pub fn raw_fd(&self) -> libc::c_int {
        self.socket.as_raw_fd()
    }
}

fn set_sock_buf(fd: libc::c_int, opt: libc::c_int, bytes: usize) {
    let val = bytes as libc::c_int;
    unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            opt,
            &val as *const libc::c_int as *const libc::c_void,
            size_of::<libc::c_int>() as libc::socklen_t,
        );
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

/// Pre-allocated batch receive buffer for `recvmmsg`.
pub struct RecvBatch {
    bufs: Box<[[u8; PKT_BUF_CAP]; RECV_BATCH_SIZE]>,
    addrs: Box<[libc::sockaddr_storage; RECV_BATCH_SIZE]>,
    iovs: Box<[libc::iovec; RECV_BATCH_SIZE]>,
    hdrs: Box<[libc::mmsghdr; RECV_BATCH_SIZE]>,
}

impl Default for RecvBatch {
    fn default() -> Self {
        Self::new()
    }
}

impl RecvBatch {
    pub fn new() -> Self {
        let bufs: Box<[[u8; PKT_BUF_CAP]; RECV_BATCH_SIZE]> = vec![[0u8; PKT_BUF_CAP]; RECV_BATCH_SIZE]
            .into_boxed_slice()
            .try_into()
            .unwrap();
        let addrs: Box<[libc::sockaddr_storage; RECV_BATCH_SIZE]> =
            vec![unsafe { zeroed() }; RECV_BATCH_SIZE]
                .into_boxed_slice()
                .try_into()
                .unwrap();
        let iovs: Box<[libc::iovec; RECV_BATCH_SIZE]> =
            vec![unsafe { zeroed() }; RECV_BATCH_SIZE]
                .into_boxed_slice()
                .try_into()
                .unwrap();
        let hdrs: Box<[libc::mmsghdr; RECV_BATCH_SIZE]> =
            vec![unsafe { zeroed() }; RECV_BATCH_SIZE]
                .into_boxed_slice()
                .try_into()
                .unwrap();
        Self {
            bufs,
            addrs,
            iovs,
            hdrs,
        }
    }

    /// Receives up to `RECV_BATCH_SIZE` datagrams in a single `recvmmsg` syscall.
    pub fn recv(&mut self, sock: &UdpBatchSocket) -> io::Result<usize> {
        for i in 0..RECV_BATCH_SIZE {
            self.iovs[i].iov_base = self.bufs[i].as_mut_ptr() as *mut libc::c_void;
            self.iovs[i].iov_len = PKT_BUF_CAP;

            self.hdrs[i].msg_hdr.msg_name =
                (&mut self.addrs[i] as *mut libc::sockaddr_storage) as *mut libc::c_void;
            self.hdrs[i].msg_hdr.msg_namelen =
                size_of::<libc::sockaddr_storage>() as libc::socklen_t;
            self.hdrs[i].msg_hdr.msg_iov = &mut self.iovs[i] as *mut libc::iovec;
            self.hdrs[i].msg_hdr.msg_iovlen = 1;
            self.hdrs[i].msg_hdr.msg_control = std::ptr::null_mut();
            self.hdrs[i].msg_hdr.msg_controllen = 0;
            self.hdrs[i].msg_hdr.msg_flags = 0;
            self.hdrs[i].msg_len = 0;
        }

        let rc = unsafe {
            libc::recvmmsg(
                sock.raw_fd(),
                self.hdrs.as_mut_ptr(),
                RECV_BATCH_SIZE as libc::c_uint,
                libc::MSG_WAITFORONE,
                std::ptr::null_mut(),
            )
        };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::WouldBlock
                || err.kind() == io::ErrorKind::TimedOut
                || err.kind() == io::ErrorKind::Interrupted
            {
                return Ok(0);
            }
            return Err(err);
        }
        Ok(rc as usize)
    }

    pub fn packet_mut(&mut self, idx: usize) -> Option<(SocketAddr, &mut [u8])> {
        let len = (self.hdrs[idx].msg_len as usize).min(PKT_BUF_CAP);
        let addr = sockaddr_to_std(&self.addrs[idx], self.hdrs[idx].msg_hdr.msg_namelen)?;
        Some((addr, &mut self.bufs[idx][..len]))
    }
}

/// Pre-allocated batch send queue for `sendmmsg`.
pub struct SendBatch {
    bufs: Box<[[u8; PKT_BUF_CAP]; SEND_BATCH_SIZE]>,
    lens: [usize; SEND_BATCH_SIZE],
    addrs: Box<[libc::sockaddr_storage; SEND_BATCH_SIZE]>,
    addr_lens: [libc::socklen_t; SEND_BATCH_SIZE],
    iovs: Box<[libc::iovec; SEND_BATCH_SIZE]>,
    hdrs: Box<[libc::mmsghdr; SEND_BATCH_SIZE]>,
    count: usize,
    queued_bytes: usize,
}

impl Default for SendBatch {
    fn default() -> Self {
        Self::new()
    }
}

impl SendBatch {
    pub fn new() -> Self {
        let bufs: Box<[[u8; PKT_BUF_CAP]; SEND_BATCH_SIZE]> =
            vec![[0u8; PKT_BUF_CAP]; SEND_BATCH_SIZE]
                .into_boxed_slice()
                .try_into()
                .unwrap();
        let addrs: Box<[libc::sockaddr_storage; SEND_BATCH_SIZE]> =
            vec![unsafe { zeroed() }; SEND_BATCH_SIZE]
                .into_boxed_slice()
                .try_into()
                .unwrap();
        let iovs: Box<[libc::iovec; SEND_BATCH_SIZE]> =
            vec![unsafe { zeroed() }; SEND_BATCH_SIZE]
                .into_boxed_slice()
                .try_into()
                .unwrap();
        let hdrs: Box<[libc::mmsghdr; SEND_BATCH_SIZE]> =
            vec![unsafe { zeroed() }; SEND_BATCH_SIZE]
                .into_boxed_slice()
                .try_into()
                .unwrap();
        Self {
            bufs,
            lens: [0; SEND_BATCH_SIZE],
            addrs,
            addr_lens: [0; SEND_BATCH_SIZE],
            iovs,
            hdrs,
            count: 0,
            queued_bytes: 0,
        }
    }

    /// Reserves a mutable packet buffer slot in the batch, flushing automatically if full.
    pub fn alloc_slot(
        &mut self,
        sock: &UdpBatchSocket,
        dest: SocketAddr,
        pacer: &mut TokenBucketPacer,
    ) -> io::Result<(&mut [u8], usize)> {
        if self.count == SEND_BATCH_SIZE {
            self.flush(sock, pacer)?;
        }
        let idx = self.count;
        let (storage, alen) = std_to_sockaddr(dest);
        self.addrs[idx] = storage;
        self.addr_lens[idx] = alen;
        self.lens[idx] = 0;
        self.count += 1;
        Ok((&mut self.bufs[idx], idx))
    }

    pub fn commit_slot(&mut self, idx: usize, len: usize) {
        debug_assert!(len <= PKT_BUF_CAP);
        self.lens[idx] = len;
        self.queued_bytes = self.queued_bytes.saturating_add(len);
    }

    pub fn enqueue_copy(
        &mut self,
        sock: &UdpBatchSocket,
        dest: SocketAddr,
        data: &[u8],
        pacer: &mut TokenBucketPacer,
    ) -> io::Result<()> {
        if data.len() > PKT_BUF_CAP {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "datagram exceeds PKT_BUF_CAP",
            ));
        }
        let (buf, idx) = self.alloc_slot(sock, dest, pacer)?;
        buf[..data.len()].copy_from_slice(data);
        self.commit_slot(idx, data.len());
        Ok(())
    }

    /// Sends all queued datagrams using batched `sendmmsg` syscalls, paced via token bucket.
    pub fn flush(&mut self, sock: &UdpBatchSocket, pacer: &mut TokenBucketPacer) -> io::Result<()> {
        if self.count == 0 {
            return Ok(());
        }
        let wire_bytes = self.queued_bytes;
        self.queued_bytes = 0;
        pacer.consume_and_wait(wire_bytes);
        for i in 0..self.count {
            self.iovs[i].iov_base = self.bufs[i].as_mut_ptr() as *mut libc::c_void;
            self.iovs[i].iov_len = self.lens[i];

            self.hdrs[i].msg_hdr.msg_name =
                (&mut self.addrs[i] as *mut libc::sockaddr_storage) as *mut libc::c_void;
            self.hdrs[i].msg_hdr.msg_namelen = self.addr_lens[i];
            self.hdrs[i].msg_hdr.msg_iov = &mut self.iovs[i] as *mut libc::iovec;
            self.hdrs[i].msg_hdr.msg_iovlen = 1;
            self.hdrs[i].msg_hdr.msg_control = std::ptr::null_mut();
            self.hdrs[i].msg_hdr.msg_controllen = 0;
            self.hdrs[i].msg_hdr.msg_flags = 0;
            self.hdrs[i].msg_len = 0;
        }

        let mut sent = 0usize;
        while sent < self.count {
            let rc = unsafe {
                libc::sendmmsg(
                    sock.raw_fd(),
                    self.hdrs[sent..].as_mut_ptr(),
                    (self.count - sent) as libc::c_uint,
                    0,
                )
            };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                self.count = 0;
                return Err(err);
            }
            if rc == 0 {
                break;
            }
            sent += rc as usize;
        }
        self.count = 0;
        Ok(())
    }
}

fn std_to_sockaddr(addr: SocketAddr) -> (libc::sockaddr_storage, libc::socklen_t) {
    let mut storage: libc::sockaddr_storage = unsafe { zeroed() };
    match addr {
        SocketAddr::V4(v4) => {
            let sin = libc::sockaddr_in {
                sin_family: libc::AF_INET as libc::sa_family_t,
                sin_port: v4.port().to_be(),
                sin_addr: libc::in_addr {
                    s_addr: u32::from_ne_bytes(v4.ip().octets()),
                },
                sin_zero: [0; 8],
            };
            unsafe {
                std::ptr::write(&mut storage as *mut _ as *mut libc::sockaddr_in, sin);
            }
            (storage, size_of::<libc::sockaddr_in>() as libc::socklen_t)
        }
        SocketAddr::V6(v6) => {
            let sin6 = libc::sockaddr_in6 {
                sin6_family: libc::AF_INET6 as libc::sa_family_t,
                sin6_port: v6.port().to_be(),
                sin6_flowinfo: v6.flowinfo(),
                sin6_addr: libc::in6_addr {
                    s6_addr: v6.ip().octets(),
                },
                sin6_scope_id: v6.scope_id(),
            };
            unsafe {
                std::ptr::write(&mut storage as *mut _ as *mut libc::sockaddr_in6, sin6);
            }
            (storage, size_of::<libc::sockaddr_in6>() as libc::socklen_t)
        }
    }
}

fn sockaddr_to_std(
    storage: &libc::sockaddr_storage,
    len: libc::socklen_t,
) -> Option<SocketAddr> {
    let family = storage.ss_family as libc::c_int;
    if family == libc::AF_INET && (len as usize) >= size_of::<libc::sockaddr_in>() {
        let sin = unsafe { &*(storage as *const _ as *const libc::sockaddr_in) };
        let ip = Ipv4Addr::from(sin.sin_addr.s_addr.to_ne_bytes());
        let port = u16::from_be(sin.sin_port);
        Some(SocketAddr::V4(SocketAddrV4::new(ip, port)))
    } else if family == libc::AF_INET6 && (len as usize) >= size_of::<libc::sockaddr_in6>() {
        let sin6 = unsafe { &*(storage as *const _ as *const libc::sockaddr_in6) };
        let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
        let port = u16::from_be(sin6.sin6_port);
        Some(SocketAddr::V6(SocketAddrV6::new(
            ip,
            port,
            sin6.sin6_flowinfo,
            sin6.sin6_scope_id,
        )))
    } else {
        None
    }
}
