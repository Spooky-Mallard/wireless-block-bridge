//! Pure-Rust RFC 1813 NFSv3 + MOUNTv3 TCP loopback server for zero-kext macOS mounting.
//!
//! Exposes the remote WBLK block device as a regular raw file `<label>.img` (plus `INFO.txt`)
//! mounted natively via `/sbin/mount_nfs` without kernel extensions or Recovery Mode.

use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::protocol::BLOCK_SIZE;
use crate::storage::{read_bytes, write_bytes, BlockStore, ClientError};

const RPC_VERSION: u32 = 2;
const RPC_CALL: u32 = 0;
const RPC_REPLY: u32 = 1;
const MSG_ACCEPTED: u32 = 0;
const SUCCESS: u32 = 0;
const PROG_UNAVAIL: u32 = 1;
const PROG_MISMATCH: u32 = 2;
const PROC_UNAVAIL: u32 = 3;
const GARBAGE_ARGS: u32 = 4;

const PROG_NFS: u32 = 100_003;
const VERS_NFS3: u32 = 3;
const PROG_MOUNT: u32 = 100_005;
const VERS_MOUNT3: u32 = 3;

const NFSPROC3_NULL: u32 = 0;
const NFSPROC3_GETATTR: u32 = 1;
const NFSPROC3_SETATTR: u32 = 2;
const NFSPROC3_LOOKUP: u32 = 3;
const NFSPROC3_ACCESS: u32 = 4;
const NFSPROC3_READ: u32 = 6;
const NFSPROC3_WRITE: u32 = 7;
const NFSPROC3_READDIR: u32 = 16;
const NFSPROC3_READDIRPLUS: u32 = 17;
const NFSPROC3_FSSTAT: u32 = 18;
const NFSPROC3_FSINFO: u32 = 19;
const NFSPROC3_PATHCONF: u32 = 20;
const NFSPROC3_COMMIT: u32 = 21;

const MOUNTPROC3_NULL: u32 = 0;
const MOUNTPROC3_MNT: u32 = 1;
const MOUNTPROC3_UMNT: u32 = 3;
const MOUNTPROC3_EXPORT: u32 = 5;

const NFS3_OK: u32 = 0;
const NFS3ERR_NOENT: u32 = 2;
const NFS3ERR_IO: u32 = 5;
const NFS3ERR_ACCES: u32 = 13;
const NFS3ERR_NOTDIR: u32 = 20;
const NFS3ERR_ISDIR: u32 = 21;
const NFS3ERR_INVAL: u32 = 22;
const NFS3ERR_ROFS: u32 = 30;
const NFS3ERR_STALE: u32 = 70;

const NF3REG: u32 = 1;
const NF3DIR: u32 = 2;

const ACCESS3_READ: u32 = 0x0001;
const ACCESS3_LOOKUP: u32 = 0x0002;
const ACCESS3_MODIFY: u32 = 0x0004;
const ACCESS3_EXTEND: u32 = 0x0008;
const ACCESS3_DELETE: u32 = 0x0010;
const ACCESS3_EXECUTE: u32 = 0x0020;

const FILE_SYNC: u32 = 2;
const FSF3_HOMOGENEOUS: u32 = 0x0008;
const FSF3_CANSETTIME: u32 = 0x0010;

const FH_ROOT: [u8; 8] = *b"WBLKROOT";
const FH_DISK: [u8; 8] = *b"WBLKDISK";
const FH_INFO: [u8; 8] = *b"WBLKINFO";

const FILEID_ROOT: u64 = 1;
const FILEID_DISK: u64 = 2;
const FILEID_INFO: u64 = 3;

const WRITE_VERF: [u8; 8] = *b"WBLKV1NF";
const MAX_RPC_RECORD: usize = 2 * 1024 * 1024;

#[derive(Clone, Copy)]
enum HandleKind {
    Root,
    Disk,
    Info,
}

impl HandleKind {
    fn from_fh(fh: &[u8]) -> Option<Self> {
        if fh == FH_ROOT {
            Some(Self::Root)
        } else if fh == FH_DISK {
            Some(Self::Disk)
        } else if fh == FH_INFO {
            Some(Self::Info)
        } else {
            None
        }
    }
}

struct NfsContext {
    store: Arc<dyn BlockStore>,
    img_name: String,
    info_bytes: Vec<u8>,
    uid: u32,
    gid: u32,
    boot_secs: u32,
}

impl NfsContext {
    fn new(store: Arc<dyn BlockStore>) -> Self {
        let info = store.info();
        let img_name = info.original_img_name();
        let info_text = format_info_txt(&info, &img_name);
        let uid = unsafe { libc::getuid() as u32 };
        let gid = unsafe { libc::getgid() as u32 };
        let boot_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as u32)
            .unwrap_or(1_700_000_000);
        Self {
            store,
            img_name,
            info_bytes: info_text.into_bytes(),
            uid,
            gid,
            boot_secs,
        }
    }

    fn write_fattr3(&self, enc: &mut XdrEnc, kind: HandleKind) {
        let info = self.store.info();
        let (ftype, mode, nlink, size, fileid) = match kind {
            HandleKind::Root => {
                let mode = if info.read_only { 0o555 } else { 0o755 };
                (NF3DIR, mode, 2, 4096u64, FILEID_ROOT)
            }
            HandleKind::Disk => {
                let mode = if info.read_only { 0o444 } else { 0o666 };
                (NF3REG, mode, 1, info.total_bytes(), FILEID_DISK)
            }
            HandleKind::Info => (NF3REG, 0o444, 1, self.info_bytes.len() as u64, FILEID_INFO),
        };
        enc.u32(ftype);
        enc.u32(mode);
        enc.u32(nlink);
        enc.u32(self.uid);
        enc.u32(self.gid);
        enc.u64(size);
        enc.u64(size);
        enc.u32(0); // specdata1
        enc.u32(0); // specdata2
        enc.u64(1); // fsid
        enc.u64(fileid);
        enc.u32(self.boot_secs);
        enc.u32(0);
        enc.u32(self.boot_secs);
        enc.u32(0);
        enc.u32(self.boot_secs);
        enc.u32(0);
    }

    fn write_post_op_attr(&self, enc: &mut XdrEnc, kind: Option<HandleKind>) {
        match kind {
            Some(k) => {
                enc.bool(true);
                self.write_fattr3(enc, k);
            }
            None => enc.bool(false),
        }
    }

    fn write_wcc_data(&self, enc: &mut XdrEnc, kind: Option<HandleKind>) {
        enc.bool(false); // pre_op_attr
        self.write_post_op_attr(enc, kind);
    }
}

pub struct NfsLoopbackServer {
    port: u16,
    img_name: String,
    shutdown: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl NfsLoopbackServer {
    pub fn start(store: Arc<dyn BlockStore>, bind_port: u16) -> io::Result<Self> {
        let listener = TcpListener::bind(("127.0.0.1", bind_port))?;
        listener.set_nonblocking(true)?;
        let port = listener.local_addr()?.port();
        let ctx = Arc::new(NfsContext::new(store));
        let img_name = ctx.img_name.clone();
        let shutdown = Arc::new(AtomicBool::new(false));
        let w_shutdown = Arc::clone(&shutdown);

        let handle = thread::Builder::new()
            .name("wblk-nfs-accept".to_string())
            .spawn(move || {
                while !w_shutdown.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((stream, _peer)) => {
                            let c_ctx = Arc::clone(&ctx);
                            let c_stop = Arc::clone(&w_shutdown);
                            let _ = thread::Builder::new()
                                .name("wblk-nfs-conn".to_string())
                                .spawn(move || handle_tcp_conn(stream, c_ctx, c_stop));
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(15));
                        }
                        Err(_) => {
                            if w_shutdown.load(Ordering::Relaxed) {
                                break;
                            }
                            thread::sleep(Duration::from_millis(15));
                        }
                    }
                }
            })?;

        Ok(Self {
            port,
            img_name,
            shutdown,
            handle: Some(handle),
        })
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn img_name(&self) -> &str {
        &self.img_name
    }

    pub fn stop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        // Nudge non-blocking accept loop cleanly.
        let _ = TcpStream::connect(("127.0.0.1", self.port));
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for NfsLoopbackServer {
    fn drop(&mut self) {
        self.stop();
    }
}

pub fn mount_macos_nfs(port: u16, mountpoint: &Path, read_only: bool) -> io::Result<()> {
    std::fs::create_dir_all(mountpoint)?;
    let mut opts = format!(
        "nolocks,vers=3,tcp,port={port},mountport={port},rsize=262144,wsize=131072,soft,timeo=300,retrans=5"
    );
    if read_only {
        opts.push_str(",rdonly");
    }
    let status = Command::new("/sbin/mount_nfs")
        .arg("-o")
        .arg(opts)
        .arg("127.0.0.1:/")
        .arg(mountpoint)
        .status()?;
    if !status.success() {
        return Err(io::Error::new(
            io::ErrorKind::Other,
            format!("/sbin/mount_nfs exited with status {status}"),
        ));
    }
    Ok(())
}

pub fn unmount_macos_nfs(mountpoint: &Path) -> io::Result<()> {
    let status = Command::new("/sbin/umount").arg(mountpoint).status()?;
    if status.success() {
        return Ok(());
    }
    let diskutil_status = Command::new("/usr/sbin/diskutil")
        .args(["unmount", "force"])
        .arg(mountpoint)
        .status()?;
    if diskutil_status.success() {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::Other,
            format!("failed to unmount {}", mountpoint.display()),
        ))
    }
}

fn handle_tcp_conn(mut stream: TcpStream, ctx: Arc<NfsContext>, shutdown: Arc<AtomicBool>) {
    let _ = stream.set_nodelay(true);
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));

    while !shutdown.load(Ordering::Relaxed) {
        let record = match read_rpc_record(&mut stream) {
            Ok(Some(rec)) => rec,
            Ok(None) => break,
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut =>
            {
                continue;
            }
            Err(_) => break,
        };

        let reply = dispatch_rpc(&ctx, &record);
        if write_rpc_record(&mut stream, &reply).is_err() {
            break;
        }
    }
}

fn read_rpc_record(stream: &mut TcpStream) -> io::Result<Option<Vec<u8>>> {
    let mut full = Vec::new();
    loop {
        let mut hdr = [0u8; 4];
        match stream.read_exact(&mut hdr) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof && full.is_empty() => {
                return Ok(None);
            }
            Err(e) => return Err(e),
        }
        let mark = u32::from_be_bytes(hdr);
        let is_last = (mark & 0x8000_0000) != 0;
        let len = (mark & 0x7FFF_FFFF) as usize;
        if len > MAX_RPC_RECORD || full.len() + len > MAX_RPC_RECORD {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "RPC record exceeds max size",
            ));
        }
        let start = full.len();
        full.resize(start + len, 0);
        stream.read_exact(&mut full[start..])?;
        if is_last {
            return Ok(Some(full));
        }
    }
}

fn write_rpc_record(stream: &mut TcpStream, payload: &[u8]) -> io::Result<()> {
    let mark = 0x8000_0000u32 | (payload.len() as u32 & 0x7FFF_FFFF);
    stream.write_all(&mark.to_be_bytes())?;
    stream.write_all(payload)?;
    stream.flush()
}

fn dispatch_rpc(ctx: &NfsContext, msg: &[u8]) -> Vec<u8> {
    let mut dec = XdrDec::new(msg);
    let Some(xid) = dec.u32() else {
        return Vec::new();
    };
    let Some(msg_type) = dec.u32() else {
        return build_accepted_reply(xid, GARBAGE_ARGS, &[]);
    };
    if msg_type != RPC_CALL {
        return build_accepted_reply(xid, GARBAGE_ARGS, &[]);
    }
    let Some(rpcvers) = dec.u32() else {
        return build_accepted_reply(xid, GARBAGE_ARGS, &[]);
    };
    if rpcvers != RPC_VERSION {
        return build_accepted_reply(xid, PROG_MISMATCH, &[]);
    }
    let (Some(prog), Some(vers), Some(proc_num)) = (dec.u32(), dec.u32(), dec.u32()) else {
        return build_accepted_reply(xid, GARBAGE_ARGS, &[]);
    };
    // Skip cred + verf opaque auth blobs
    if dec.skip_auth().is_none() || dec.skip_auth().is_none() {
        return build_accepted_reply(xid, GARBAGE_ARGS, &[]);
    }

    let mut body = XdrEnc::new();
    let status = match (prog, vers) {
        (PROG_MOUNT, VERS_MOUNT3) => handle_mount3(ctx, proc_num, &mut dec, &mut body),
        (PROG_NFS, VERS_NFS3) => handle_nfs3(ctx, proc_num, &mut dec, &mut body),
        (PROG_MOUNT, _) | (PROG_NFS, _) => PROG_MISMATCH,
        _ => PROG_UNAVAIL,
    };

    build_accepted_reply(xid, status, &body.buf)
}

fn build_accepted_reply(xid: u32, accept_stat: u32, body: &[u8]) -> Vec<u8> {
    let mut enc = XdrEnc::with_capacity(24 + body.len());
    enc.u32(xid);
    enc.u32(RPC_REPLY);
    enc.u32(MSG_ACCEPTED);
    enc.u32(0); // AUTH_NONE verf flavor
    enc.u32(0); // verf len
    enc.u32(accept_stat);
    if accept_stat == PROG_MISMATCH {
        enc.u32(3);
        enc.u32(3);
    } else if accept_stat == SUCCESS {
        enc.raw(body);
    }
    enc.buf
}

fn handle_mount3(
    ctx: &NfsContext,
    proc_num: u32,
    dec: &mut XdrDec,
    out: &mut XdrEnc,
) -> u32 {
    match proc_num {
        MOUNTPROC3_NULL => SUCCESS,
        MOUNTPROC3_MNT => {
            if dec.string().is_none() {
                return GARBAGE_ARGS;
            }
            let _ = ctx;
            out.u32(0); // MNT3_OK
            out.opaque(&FH_ROOT);
            out.u32(2); // auth_flavors count
            out.u32(0); // AUTH_NONE
            out.u32(1); // AUTH_SYS
            SUCCESS
        }
        MOUNTPROC3_UMNT => {
            let _ = dec.string();
            SUCCESS
        }
        MOUNTPROC3_EXPORT => {
            out.bool(true);
            out.string("/");
            out.bool(false); // groups = empty
            out.bool(false); // next export = none
            SUCCESS
        }
        _ => PROC_UNAVAIL,
    }
}

fn handle_nfs3(ctx: &NfsContext, proc_num: u32, dec: &mut XdrDec, out: &mut XdrEnc) -> u32 {
    match proc_num {
        NFSPROC3_NULL => SUCCESS,
        NFSPROC3_GETATTR => {
            let Some(fh) = dec.opaque() else {
                return GARBAGE_ARGS;
            };
            match HandleKind::from_fh(fh) {
                Some(kind) => {
                    out.u32(NFS3_OK);
                    ctx.write_fattr3(out, kind);
                }
                None => out.u32(NFS3ERR_STALE),
            }
            SUCCESS
        }
        NFSPROC3_SETATTR => {
            let Some(fh) = dec.opaque() else {
                return GARBAGE_ARGS;
            };
            let Some(kind) = HandleKind::from_fh(fh) else {
                out.u32(NFS3ERR_STALE);
                ctx.write_wcc_data(out, None);
                return SUCCESS;
            };
            let info = ctx.store.info();
            if info.read_only || matches!(kind, HandleKind::Info) {
                out.u32(NFS3ERR_ROFS);
                ctx.write_wcc_data(out, Some(kind));
                return SUCCESS;
            }
            // Parse set_mode/uid/gid/size/atime/mtime to reject illegal resize on fixed block file.
            let _ = dec.skip_opt_u32(); // mode
            let _ = dec.skip_opt_u32(); // uid
            let _ = dec.skip_opt_u32(); // gid
            if let Some(Some(req_size)) = dec.opt_u64() {
                if matches!(kind, HandleKind::Disk) && req_size != info.total_bytes() {
                    out.u32(NFS3ERR_INVAL);
                    ctx.write_wcc_data(out, Some(kind));
                    return SUCCESS;
                }
            }
            out.u32(NFS3_OK);
            ctx.write_wcc_data(out, Some(kind));
            SUCCESS
        }
        NFSPROC3_LOOKUP => {
            let (Some(dir_fh), Some(name)) = (dec.opaque(), dec.string()) else {
                return GARBAGE_ARGS;
            };
            if !matches!(HandleKind::from_fh(dir_fh), Some(HandleKind::Root)) {
                out.u32(NFS3ERR_NOTDIR);
                ctx.write_post_op_attr(out, None);
                return SUCCESS;
            }
            let target = match name {
                "." | ".." => Some((&FH_ROOT[..], HandleKind::Root)),
                n if n == ctx.img_name => Some((&FH_DISK[..], HandleKind::Disk)),
                "INFO.txt" => Some((&FH_INFO[..], HandleKind::Info)),
                _ => None,
            };
            match target {
                Some((fh, kind)) => {
                    out.u32(NFS3_OK);
                    out.opaque(fh);
                    ctx.write_post_op_attr(out, Some(kind));
                    ctx.write_post_op_attr(out, Some(HandleKind::Root));
                }
                None => {
                    out.u32(NFS3ERR_NOENT);
                    ctx.write_post_op_attr(out, Some(HandleKind::Root));
                }
            }
            SUCCESS
        }
        NFSPROC3_ACCESS => {
            let (Some(fh), Some(requested)) = (dec.opaque(), dec.u32()) else {
                return GARBAGE_ARGS;
            };
            let Some(kind) = HandleKind::from_fh(fh) else {
                out.u32(NFS3ERR_STALE);
                ctx.write_post_op_attr(out, None);
                return SUCCESS;
            };
            let ro = ctx.store.info().read_only;
            let allowed = match kind {
                HandleKind::Root => {
                    if ro {
                        ACCESS3_READ | ACCESS3_LOOKUP | ACCESS3_EXECUTE
                    } else {
                        ACCESS3_READ
                            | ACCESS3_LOOKUP
                            | ACCESS3_EXECUTE
                            | ACCESS3_MODIFY
                            | ACCESS3_EXTEND
                            | ACCESS3_DELETE
                    }
                }
                HandleKind::Disk => {
                    if ro {
                        ACCESS3_READ
                    } else {
                        ACCESS3_READ | ACCESS3_MODIFY | ACCESS3_EXTEND
                    }
                }
                HandleKind::Info => ACCESS3_READ,
            };
            out.u32(NFS3_OK);
            ctx.write_post_op_attr(out, Some(kind));
            out.u32(requested & allowed);
            SUCCESS
        }
        NFSPROC3_READ => {
            let (Some(fh), Some(offset), Some(count)) = (dec.opaque(), dec.u64(), dec.u32()) else {
                return GARBAGE_ARGS;
            };
            let Some(kind) = HandleKind::from_fh(fh) else {
                out.u32(NFS3ERR_STALE);
                ctx.write_post_op_attr(out, None);
                return SUCCESS;
            };
            match kind {
                HandleKind::Root => {
                    out.u32(NFS3ERR_ISDIR);
                    ctx.write_post_op_attr(out, Some(kind));
                }
                HandleKind::Info => {
                    let total = ctx.info_bytes.len() as u64;
                    let slice = if offset >= total {
                        &[][..]
                    } else {
                        let end = (offset + count as u64).min(total) as usize;
                        &ctx.info_bytes[offset as usize..end]
                    };
                    let eof = offset + (slice.len() as u64) >= total;
                    out.u32(NFS3_OK);
                    ctx.write_post_op_attr(out, Some(kind));
                    out.u32(slice.len() as u32);
                    out.bool(eof);
                    out.opaque(slice);
                }
                HandleKind::Disk => {
                    let info = ctx.store.info();
                    let total = info.total_bytes();
                    let capped = (count as usize).min(512 * 1024);
                    let to_read = if offset >= total {
                        0
                    } else {
                        (capped as u64).min(total - offset) as usize
                    };
                    let mut buf = vec![0u8; to_read];
                    if to_read > 0 {
                        if let Err(err) = read_bytes(&*ctx.store, offset, &mut buf) {
                            out.u32(map_client_err_to_nfs(&err));
                            ctx.write_post_op_attr(out, Some(kind));
                            return SUCCESS;
                        }
                    }
                    let eof = offset + (to_read as u64) >= total;
                    out.u32(NFS3_OK);
                    ctx.write_post_op_attr(out, Some(kind));
                    out.u32(to_read as u32);
                    out.bool(eof);
                    out.opaque(&buf);
                }
            }
            SUCCESS
        }
        NFSPROC3_WRITE => {
            let (Some(fh), Some(offset), Some(count), Some(stable), Some(data)) = (
                dec.opaque(),
                dec.u64(),
                dec.u32(),
                dec.u32(),
                dec.opaque(),
            ) else {
                return GARBAGE_ARGS;
            };
            let Some(kind) = HandleKind::from_fh(fh) else {
                out.u32(NFS3ERR_STALE);
                ctx.write_wcc_data(out, None);
                return SUCCESS;
            };
            let info = ctx.store.info();
            match kind {
                HandleKind::Root => {
                    out.u32(NFS3ERR_ISDIR);
                    ctx.write_wcc_data(out, Some(kind));
                }
                HandleKind::Info => {
                    out.u32(NFS3ERR_ROFS);
                    ctx.write_wcc_data(out, Some(kind));
                }
                HandleKind::Disk => {
                    if info.read_only {
                        out.u32(NFS3ERR_ROFS);
                        ctx.write_wcc_data(out, Some(kind));
                        return SUCCESS;
                    }
                    let write_len = (count as usize).min(data.len());
                    match write_bytes(&*ctx.store, offset, &data[..write_len], stable != 0) {
                        Ok(written) => {
                            out.u32(NFS3_OK);
                            ctx.write_wcc_data(out, Some(kind));
                            out.u32(written as u32);
                            out.u32(FILE_SYNC);
                            out.raw(&WRITE_VERF);
                        }
                        Err(err) => {
                            out.u32(map_client_err_to_nfs(&err));
                            ctx.write_wcc_data(out, Some(kind));
                        }
                    }
                }
            }
            SUCCESS
        }
        NFSPROC3_READDIR => {
            let (Some(dir_fh), Some(cookie), Some(verf), Some(_count)) =
                (dec.opaque(), dec.u64(), dec.fixed::<8>(), dec.u32())
            else {
                return GARBAGE_ARGS;
            };
            if !matches!(HandleKind::from_fh(dir_fh), Some(HandleKind::Root)) {
                out.u32(NFS3ERR_NOTDIR);
                ctx.write_post_op_attr(out, None);
                return SUCCESS;
            }
            out.u32(NFS3_OK);
            ctx.write_post_op_attr(out, Some(HandleKind::Root));
            out.raw(&verf);
            let entries: [(u64, &str, u64); 4] = [
                (FILEID_ROOT, ".", 1),
                (FILEID_ROOT, "..", 2),
                (FILEID_DISK, &ctx.img_name, 3),
                (FILEID_INFO, "INFO.txt", 4),
            ];
            for (fid, name, next_cookie) in entries {
                if next_cookie > cookie {
                    out.bool(true);
                    out.u64(fid);
                    out.string(name);
                    out.u64(next_cookie);
                }
            }
            out.bool(false);
            out.bool(true); // eof
            SUCCESS
        }
        NFSPROC3_READDIRPLUS => {
            let (Some(dir_fh), Some(cookie), Some(verf), Some(_dircount), Some(_maxcount)) = (
                dec.opaque(),
                dec.u64(),
                dec.fixed::<8>(),
                dec.u32(),
                dec.u32(),
            ) else {
                return GARBAGE_ARGS;
            };
            if !matches!(HandleKind::from_fh(dir_fh), Some(HandleKind::Root)) {
                out.u32(NFS3ERR_NOTDIR);
                ctx.write_post_op_attr(out, None);
                return SUCCESS;
            }
            out.u32(NFS3_OK);
            ctx.write_post_op_attr(out, Some(HandleKind::Root));
            out.raw(&verf);
            let entries: [(u64, &str, u64, HandleKind, &[u8]); 4] = [
                (FILEID_ROOT, ".", 1, HandleKind::Root, &FH_ROOT),
                (FILEID_ROOT, "..", 2, HandleKind::Root, &FH_ROOT),
                (FILEID_DISK, &ctx.img_name, 3, HandleKind::Disk, &FH_DISK),
                (FILEID_INFO, "INFO.txt", 4, HandleKind::Info, &FH_INFO),
            ];
            for (fid, name, next_cookie, kind, fh) in entries {
                if next_cookie > cookie {
                    out.bool(true);
                    out.u64(fid);
                    out.string(name);
                    out.u64(next_cookie);
                    ctx.write_post_op_attr(out, Some(kind));
                    out.bool(true);
                    out.opaque(fh);
                }
            }
            out.bool(false);
            out.bool(true); // eof
            SUCCESS
        }
        NFSPROC3_FSSTAT => {
            let Some(fh) = dec.opaque() else {
                return GARBAGE_ARGS;
            };
            let Some(kind) = HandleKind::from_fh(fh) else {
                out.u32(NFS3ERR_STALE);
                ctx.write_post_op_attr(out, None);
                return SUCCESS;
            };
            let total = ctx.store.info().total_bytes();
            out.u32(NFS3_OK);
            ctx.write_post_op_attr(out, Some(kind));
            out.u64(total);
            out.u64(total);
            out.u64(total);
            out.u64(2);
            out.u64(0);
            out.u64(0);
            out.u32(0);
            SUCCESS
        }
        NFSPROC3_FSINFO => {
            let Some(fh) = dec.opaque() else {
                return GARBAGE_ARGS;
            };
            let Some(kind) = HandleKind::from_fh(fh) else {
                out.u32(NFS3ERR_STALE);
                ctx.write_post_op_attr(out, None);
                return SUCCESS;
            };
            out.u32(NFS3_OK);
            ctx.write_post_op_attr(out, Some(kind));
            out.u32(512 * 1024); // rtmax (128 blocks)
            out.u32(256 * 1024); // rtpref (64 blocks)
            out.u32(BLOCK_SIZE as u32);
            out.u32(512 * 1024); // wtmax
            out.u32(128 * 1024); // wtpref
            out.u32(BLOCK_SIZE as u32);
            out.u32(8192); // dtpref
            out.u64(u64::MAX);
            out.u32(1); // time_delta.seconds
            out.u32(0); // time_delta.nseconds
            out.u32(FSF3_HOMOGENEOUS | FSF3_CANSETTIME);
            SUCCESS
        }
        NFSPROC3_PATHCONF => {
            let Some(fh) = dec.opaque() else {
                return GARBAGE_ARGS;
            };
            let Some(kind) = HandleKind::from_fh(fh) else {
                out.u32(NFS3ERR_STALE);
                ctx.write_post_op_attr(out, None);
                return SUCCESS;
            };
            out.u32(NFS3_OK);
            ctx.write_post_op_attr(out, Some(kind));
            out.u32(1); // linkmax
            out.u32(255); // name_max
            out.bool(true); // no_trunc
            out.bool(true); // chown_restricted
            out.bool(false); // case_insensitive
            out.bool(true); // case_preserving
            SUCCESS
        }
        NFSPROC3_COMMIT => {
            let (Some(fh), Some(_offset), Some(_count)) = (dec.opaque(), dec.u64(), dec.u32())
            else {
                return GARBAGE_ARGS;
            };
            let Some(kind) = HandleKind::from_fh(fh) else {
                out.u32(NFS3ERR_STALE);
                ctx.write_wcc_data(out, None);
                return SUCCESS;
            };
            match ctx.store.flush() {
                Ok(()) => {
                    out.u32(NFS3_OK);
                    ctx.write_wcc_data(out, Some(kind));
                    out.raw(&WRITE_VERF);
                }
                Err(err) => {
                    out.u32(map_client_err_to_nfs(&err));
                    ctx.write_wcc_data(out, Some(kind));
                }
            }
            SUCCESS
        }
        _ => PROC_UNAVAIL,
    }
}

fn map_client_err_to_nfs(err: &ClientError) -> u32 {
    match err {
        ClientError::ReadOnly => NFS3ERR_ROFS,
        ClientError::OutOfRange { .. } => NFS3ERR_INVAL,
        ClientError::Pin(_) | ClientError::Crypto(_) => NFS3ERR_ACCES,
        _ => NFS3ERR_IO,
    }
}

fn format_info_txt(info: &crate::storage::DriveInfo, img_name: &str) -> String {
    let mut s = String::new();
    s.push_str("Wireless Block Bridge (WBLK v1) — macOS Loopback Volume\n");
    s.push_str(&format!("Active Drive ID : {}\n", info.drive_id));
    s.push_str(&format!("Drive Label     : {}\n", info.label));
    s.push_str(&format!("Exposed Image   : {img_name}\n"));
    s.push_str(&format!(
        "Size            : {:.2} GiB ({} blocks x {} B)\n",
        (info.total_bytes() as f64) / (1024.0 * 1024.0 * 1024.0),
        info.total_blocks,
        info.block_size
    ));
    s.push_str(&format!(
        "Mode            : {}\n",
        if info.read_only { "READ-ONLY" } else { "READ-WRITE" }
    ));
    s.push_str(&format!("Server PubKey   : {}\n", info.server_pubkey_base64));
    s.push_str(&format!("Session FP      : {}\n", info.session_fingerprint));
    s.push_str("\nExported Drive Catalog:\n");
    for d in &info.catalog {
        let gib = (d.total_blocks as f64 * d.block_size as f64) / (1024.0 * 1024.0 * 1024.0);
        s.push_str(&format!(
            "  drive_id={} | {} | {:.2} GiB ({} blocks)\n",
            d.drive_id, d.label, gib, d.total_blocks
        ));
    }
    s
}

/// Minimal XDR big-endian encoder (all strings/opaques padded to 4-byte boundary).
pub struct XdrEnc {
    pub buf: Vec<u8>,
}

impl Default for XdrEnc {
    fn default() -> Self {
        Self::new()
    }
}

impl XdrEnc {
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }

    pub fn with_capacity(cap: usize) -> Self {
        Self {
            buf: Vec::with_capacity(cap),
        }
    }

    pub fn u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    pub fn u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    pub fn bool(&mut self, v: bool) {
        self.u32(if v { 1 } else { 0 });
    }

    pub fn raw(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    pub fn opaque(&mut self, bytes: &[u8]) {
        self.u32(bytes.len() as u32);
        self.buf.extend_from_slice(bytes);
        let pad = (4 - (bytes.len() % 4)) % 4;
        for _ in 0..pad {
            self.buf.push(0);
        }
    }

    pub fn string(&mut self, s: &str) {
        self.opaque(s.as_bytes());
    }
}

struct XdrDec<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> XdrDec<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn u32(&mut self) -> Option<u32> {
        if self.pos + 4 > self.buf.len() {
            return None;
        }
        let v = u32::from_be_bytes(self.buf[self.pos..self.pos + 4].try_into().ok()?);
        self.pos += 4;
        Some(v)
    }

    fn u64(&mut self) -> Option<u64> {
        if self.pos + 8 > self.buf.len() {
            return None;
        }
        let v = u64::from_be_bytes(self.buf[self.pos..self.pos + 8].try_into().ok()?);
        self.pos += 8;
        Some(v)
    }

    fn fixed<const N: usize>(&mut self) -> Option<[u8; N]> {
        if self.pos + N > self.buf.len() {
            return None;
        }
        let arr: [u8; N] = self.buf[self.pos..self.pos + N].try_into().ok()?;
        self.pos += N;
        Some(arr)
    }

    fn opaque(&mut self) -> Option<&'a [u8]> {
        let len = self.u32()? as usize;
        let pad = (4 - (len % 4)) % 4;
        let padded = len.checked_add(pad)?;
        if self.pos.checked_add(padded)? > self.buf.len() {
            return None;
        }
        let slice = &self.buf[self.pos..self.pos + len];
        self.pos += padded;
        Some(slice)
    }

    fn string(&mut self) -> Option<&'a str> {
        let bytes = self.opaque()?;
        std::str::from_utf8(bytes).ok()
    }

    fn skip_auth(&mut self) -> Option<()> {
        let _flavor = self.u32()?;
        let _body = self.opaque()?;
        Some(())
    }

    fn skip_opt_u32(&mut self) -> Option<Option<u32>> {
        let set = self.u32()?;
        if set == 0 {
            Some(None)
        } else {
            Some(Some(self.u32()?))
        }
    }

    fn opt_u64(&mut self) -> Option<Option<u64>> {
        let set = self.u32()?;
        if set == 0 {
            Some(None)
        } else {
            Some(Some(self.u64()?))
        }
    }
}
