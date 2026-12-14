//! Pure-Rust RFC 1813 NFSv3 + MOUNTv3 TCP loopback server for zero-kext macOS mounting.
//!
//! Supports two mounting modes:
//! - **Direct Userspace NTFS (`NfsMountMode::Ntfs`)**: Parses the remote NTFS MFT and cluster runs
//!   directly in userspace over WBLK (read-only), completely bypassing macOS `diskimagesiod` and
//!   Tuxera NTFS.
//! - **Hardened Raw Image (`NfsMountMode::Raw`)**: Exposes `<label>.img` + `INFO.txt` with
//!   `readahead=4,soft,intr,dumbtimer,timeo=150,retrans=3,deadtimeout=0,rsize=1048576,wsize=1048576` mount options for `hdiutil` RW/RO.

use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::client::WblkClient;
use crate::ntfs_fs::{FsEntry, MountedDriveFs};
use crate::protocol::{FileStatus, BLOCK_SIZE};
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
const NFSPROC3_CREATE: u32 = 8;
const NFSPROC3_MKDIR: u32 = 9;
const NFSPROC3_REMOVE: u32 = 12;
const NFSPROC3_RMDIR: u32 = 13;
const NFSPROC3_RENAME: u32 = 14;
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
const NFS3ERR_EXIST: u32 = 17;
const NFS3ERR_NOTDIR: u32 = 20;
const NFS3ERR_ISDIR: u32 = 21;
const NFS3ERR_INVAL: u32 = 22;
const NFS3ERR_NOSPC: u32 = 28;
const NFS3ERR_ROFS: u32 = 30;
const NFS3ERR_NOTEMPTY: u32 = 66;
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
const FH_NTFS_MAGIC: [u8; 8] = *b"WBLKNTFS";

const FILEID_ROOT: u64 = 1;
const FILEID_DISK: u64 = 2;
const FILEID_INFO: u64 = 3;

const WRITE_VERF: [u8; 8] = *b"WBLKV1NF";
const MAX_RPC_RECORD: usize = 4 * 1024 * 1024;
const MAX_NFS_IO_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NfsMountMode {
    Auto,
    Ntfs,
    Raw,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActiveNfsMode {
    Raw,
    Ntfs,
    FileShare,
}

#[derive(Clone, Copy)]
enum RawHandleKind {
    Root,
    Disk,
    Info,
}

impl RawHandleKind {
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

fn ntfs_fh(rec_num: u64) -> [u8; 16] {
    let mut fh = [0u8; 16];
    fh[0..8].copy_from_slice(&FH_NTFS_MAGIC);
    fh[8..16].copy_from_slice(&rec_num.to_le_bytes());
    fh
}

fn parse_ntfs_fh(fh: &[u8]) -> Option<u64> {
    if fh.len() == 16 && fh[0..8] == FH_NTFS_MAGIC {
        Some(u64::from_le_bytes(fh[8..16].try_into().ok()?))
    } else {
        None
    }
}

enum NfsModeCtx {
    Raw {
        img_name: String,
        info_bytes: Vec<u8>,
    },
    Ntfs {
        fs: Arc<MountedDriveFs>,
    },
    FileShare {
        fs: Arc<MountedDriveFs>,
    },
}

struct NfsContext {
    store: Arc<dyn BlockStore>,
    mode: NfsModeCtx,
    uid: u32,
    gid: u32,
    boot_secs: u32,
}

impl NfsContext {
    fn new_raw(store: Arc<dyn BlockStore>) -> Self {
        let info = store.info();
        let img_name = info.original_img_name();
        let info_text = format_info_txt(&info, &img_name);
        let (uid, gid, boot_secs) = default_ids_and_time();
        Self {
            store,
            mode: NfsModeCtx::Raw {
                img_name,
                info_bytes: info_text.into_bytes(),
            },
            uid,
            gid,
            boot_secs,
        }
    }

    fn new_ntfs(store: Arc<dyn BlockStore>, fs: Arc<MountedDriveFs>) -> Self {
        let (uid, gid, boot_secs) = default_ids_and_time();
        Self {
            store,
            mode: NfsModeCtx::Ntfs { fs },
            uid,
            gid,
            boot_secs,
        }
    }

    fn write_fattr3_raw(&self, enc: &mut XdrEnc, kind: RawHandleKind) {
        let info = self.store.info();
        let (ftype, mode, nlink, size, fileid) = match kind {
            RawHandleKind::Root => {
                let mode = if info.read_only { 0o555 } else { 0o755 };
                (NF3DIR, mode, 2, 4096u64, FILEID_ROOT)
            }
            RawHandleKind::Disk => {
                let mode = if info.read_only { 0o444 } else { 0o666 };
                (NF3REG, mode, 1, info.total_bytes(), FILEID_DISK)
            }
            RawHandleKind::Info => {
                let len = match &self.mode {
                    NfsModeCtx::Raw { info_bytes, .. } => info_bytes.len() as u64,
                    _ => 0,
                };
                (NF3REG, 0o444, 1, len, FILEID_INFO)
            }
        };
        self.write_fattr3_fields(
            enc,
            ftype,
            mode,
            nlink,
            size,
            fileid,
            self.boot_secs,
            self.boot_secs,
        );
    }

    fn write_fattr3_ntfs(&self, enc: &mut XdrEnc, entry: &FsEntry) {
        let is_share = matches!(self.mode, NfsModeCtx::FileShare { .. });
        let (ftype, mode, nlink, size) = if entry.is_dir {
            (NF3DIR, if entry.writable { 0o755 } else { 0o555 }, 2, 4096u64)
        } else {
            let fmode = if is_share {
                if entry.writable { 0o755 } else { 0o555 }
            } else {
                0o444
            };
            (NF3REG, fmode, 1, entry.size)
        };
        let mtime = if entry.modified_secs > 0 {
            entry.modified_secs
        } else {
            self.boot_secs
        };
        let ctime = if entry.created_secs > 0 {
            entry.created_secs
        } else {
            mtime
        };
        self.write_fattr3_fields(enc, ftype, mode, nlink, size, entry.rec_num, mtime, ctime);
    }

    #[allow(clippy::too_many_arguments)]
    fn write_fattr3_fields(
        &self,
        enc: &mut XdrEnc,
        ftype: u32,
        mode: u32,
        nlink: u32,
        size: u64,
        fileid: u64,
        mtime: u32,
        ctime: u32,
    ) {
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
        enc.u32(mtime);
        enc.u32(0);
        enc.u32(mtime);
        enc.u32(0);
        enc.u32(ctime);
        enc.u32(0);
    }

    fn write_post_op_attr_raw(&self, enc: &mut XdrEnc, kind: Option<RawHandleKind>) {
        match kind {
            Some(k) => {
                enc.bool(true);
                self.write_fattr3_raw(enc, k);
            }
            None => enc.bool(false),
        }
    }

    fn write_post_op_attr_ntfs(&self, enc: &mut XdrEnc, entry: Option<&FsEntry>) {
        match entry {
            Some(e) => {
                enc.bool(true);
                self.write_fattr3_ntfs(enc, e);
            }
            None => enc.bool(false),
        }
    }

    fn write_wcc_data_raw(&self, enc: &mut XdrEnc, kind: Option<RawHandleKind>) {
        enc.bool(false);
        self.write_post_op_attr_raw(enc, kind);
    }

    fn write_wcc_data_ntfs(&self, enc: &mut XdrEnc, entry: Option<&FsEntry>) {
        enc.bool(false);
        self.write_post_op_attr_ntfs(enc, entry);
    }
}

fn default_ids_and_time() -> (u32, u32, u32) {
    let uid = unsafe { libc::getuid() as u32 };
    let gid = unsafe { libc::getgid() as u32 };
    let boot_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(1_700_000_000);
    (uid, gid, boot_secs)
}

pub struct NfsLoopbackServer {
    port: u16,
    img_name: String,
    active_mode: ActiveNfsMode,
    read_only: bool,
    shutdown: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl NfsLoopbackServer {
    /// Starts the raw-image NFSv3 loopback server (backwards-compatible default).
    pub fn start(store: Arc<dyn BlockStore>, bind_port: u16) -> io::Result<Self> {
        Self::start_with_mode(store, bind_port, NfsMountMode::Raw)
    }

    /// Starts the NFSv3 loopback server in `Auto`, direct `Ntfs`, or `Raw` mode.
    pub fn start_with_mode(
        store: Arc<dyn BlockStore>,
        bind_port: u16,
        mode: NfsMountMode,
    ) -> io::Result<Self> {
        let info = store.info();
        let img_name = info.original_img_name();

        let (ctx, active_mode, read_only) = match mode {
            NfsMountMode::Raw => (NfsContext::new_raw(store), ActiveNfsMode::Raw, info.read_only),
            NfsMountMode::Ntfs => {
                let fs = Arc::new(MountedDriveFs::open(Arc::clone(&store)));
                if !fs.is_ntfs() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "drive {} ({}) does not contain a readable NTFS partition",
                            info.drive_id, info.label
                        ),
                    ));
                }
                (NfsContext::new_ntfs(store, fs), ActiveNfsMode::Ntfs, true)
            }
            NfsMountMode::Auto => {
                if info.read_only {
                    let fs = Arc::new(MountedDriveFs::open(Arc::clone(&store)));
                    if fs.is_ntfs() {
                        (NfsContext::new_ntfs(store, fs), ActiveNfsMode::Ntfs, true)
                    } else {
                        (NfsContext::new_raw(store), ActiveNfsMode::Raw, info.read_only)
                    }
                } else {
                    (NfsContext::new_raw(store), ActiveNfsMode::Raw, info.read_only)
                }
            }
        };

        Self::spawn_with_context(Arc::new(ctx), bind_port, img_name, active_mode, read_only)
    }

    /// Starts the NFSv3 server backed by an explicit `MountedDriveFs` instance.
    pub fn start_with_ntfs_fs(
        store: Arc<dyn BlockStore>,
        fs: Arc<MountedDriveFs>,
        bind_port: u16,
    ) -> io::Result<Self> {
        let img_name = fs.info.original_img_name();
        if !fs.is_ntfs() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "MountedDriveFs is not backed by NTFS",
            ));
        }
        let ctx = NfsContext::new_ntfs(store, fs);
        Self::spawn_with_context(Arc::new(ctx), bind_port, img_name, ActiveNfsMode::Ntfs, true)
    }

    /// Starts the NFSv3 server backed by a server-side RW/RO FileShare session.
    pub fn start_file_share(client: Arc<WblkClient>, bind_port: u16) -> io::Result<Self> {
        let info = client.info();
        if !info.file_mode {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "server drive is not exported in FILE-SHARE mode",
            ));
        }
        let img_name = info.original_img_name();
        let read_only = info.read_only;
        let store: Arc<dyn BlockStore> = Arc::clone(&client) as Arc<dyn BlockStore>;
        let fs = Arc::new(MountedDriveFs::open_remote_share(client));
        let (uid, gid, boot_secs) = default_ids_and_time();
        let ctx = NfsContext {
            store,
            mode: NfsModeCtx::FileShare { fs },
            uid,
            gid,
            boot_secs,
        };
        Self::spawn_with_context(
            Arc::new(ctx),
            bind_port,
            img_name,
            ActiveNfsMode::FileShare,
            read_only,
        )
    }

    fn spawn_with_context(
        ctx: Arc<NfsContext>,
        bind_port: u16,
        img_name: String,
        active_mode: ActiveNfsMode,
        read_only: bool,
    ) -> io::Result<Self> {
        let listener = TcpListener::bind(("127.0.0.1", bind_port))?;
        listener.set_nonblocking(true)?;
        let port = listener.local_addr()?.port();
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
            active_mode,
            read_only,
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

    pub fn active_mode(&self) -> ActiveNfsMode {
        self.active_mode
    }

    pub fn is_read_only(&self) -> bool {
        self.read_only
    }

    pub fn stop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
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
        "nolocks,vers=3,tcp,port={port},mountport={port},rsize=1048576,wsize=1048576,readahead=4,soft,intr,dumbtimer,timeo=150,retrans=3,deadtimeout=0"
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
        let record = match read_rpc_record(&mut stream, &shutdown) {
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

fn read_exact_continuing(
    stream: &mut TcpStream,
    buf: &mut [u8],
    allow_initial_timeout: bool,
    shutdown: &AtomicBool,
) -> io::Result<bool> {
    let mut filled = 0usize;
    while filled < buf.len() {
        match stream.read(&mut buf[filled..]) {
            Ok(0) => {
                if allow_initial_timeout && filled == 0 {
                    return Ok(false);
                }
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "unexpected EOF mid-RPC record",
                ));
            }
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut => {
                if allow_initial_timeout && filled == 0 {
                    return Err(e);
                }
                if shutdown.load(Ordering::Relaxed) {
                    return Err(e);
                }
            }
            Err(e) => return Err(e),
        }
    }
    Ok(true)
}

fn read_rpc_record(stream: &mut TcpStream, shutdown: &AtomicBool) -> io::Result<Option<Vec<u8>>> {
    let mut full = Vec::new();
    loop {
        let mut hdr = [0u8; 4];
        if !read_exact_continuing(stream, &mut hdr, full.is_empty(), shutdown)? {
            return Ok(None);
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
        if !read_exact_continuing(stream, &mut full[start..], false, shutdown)? {
            return Ok(None);
        }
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
    if dec.skip_auth().is_none() || dec.skip_auth().is_none() {
        return build_accepted_reply(xid, GARBAGE_ARGS, &[]);
    }

    let mut body = XdrEnc::new();
    let status = match (prog, vers) {
        (PROG_MOUNT, VERS_MOUNT3) => handle_mount3(ctx, proc_num, &mut dec, &mut body),
        (PROG_NFS, VERS_NFS3) => match &ctx.mode {
            NfsModeCtx::Raw {
                img_name,
                info_bytes,
            } => handle_nfs3_raw(ctx, img_name, info_bytes, proc_num, &mut dec, &mut body),
            NfsModeCtx::Ntfs { fs } => handle_nfs3_ntfs(ctx, fs, proc_num, &mut dec, &mut body),
            NfsModeCtx::FileShare { fs } => handle_nfs3_share(ctx, fs, proc_num, &mut dec, &mut body),
        },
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
            out.u32(0); // MNT3_OK
            match &ctx.mode {
                NfsModeCtx::Raw { .. } => out.opaque(&FH_ROOT),
                NfsModeCtx::Ntfs { fs } | NfsModeCtx::FileShare { fs } => {
                    out.opaque(&ntfs_fh(fs.root_rec()))
                }
            }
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
            out.bool(false);
            out.bool(false);
            SUCCESS
        }
        _ => PROC_UNAVAIL,
    }
}

fn handle_nfs3_raw(
    ctx: &NfsContext,
    img_name: &str,
    info_bytes: &[u8],
    proc_num: u32,
    dec: &mut XdrDec,
    out: &mut XdrEnc,
) -> u32 {
    match proc_num {
        NFSPROC3_NULL => SUCCESS,
        NFSPROC3_GETATTR => {
            let Some(fh) = dec.opaque() else {
                return GARBAGE_ARGS;
            };
            match RawHandleKind::from_fh(fh) {
                Some(kind) => {
                    out.u32(NFS3_OK);
                    ctx.write_fattr3_raw(out, kind);
                }
                None => out.u32(NFS3ERR_STALE),
            }
            SUCCESS
        }
        NFSPROC3_SETATTR => {
            let Some(fh) = dec.opaque() else {
                return GARBAGE_ARGS;
            };
            let Some(kind) = RawHandleKind::from_fh(fh) else {
                out.u32(NFS3ERR_STALE);
                ctx.write_wcc_data_raw(out, None);
                return SUCCESS;
            };
            let info = ctx.store.info();
            if info.read_only || matches!(kind, RawHandleKind::Info) {
                out.u32(NFS3ERR_ROFS);
                ctx.write_wcc_data_raw(out, Some(kind));
                return SUCCESS;
            }
            let _ = dec.skip_opt_u32();
            let _ = dec.skip_opt_u32();
            let _ = dec.skip_opt_u32();
            if let Some(Some(req_size)) = dec.opt_u64() {
                if matches!(kind, RawHandleKind::Disk) && req_size != info.total_bytes() {
                    out.u32(NFS3ERR_INVAL);
                    ctx.write_wcc_data_raw(out, Some(kind));
                    return SUCCESS;
                }
            }
            out.u32(NFS3_OK);
            ctx.write_wcc_data_raw(out, Some(kind));
            SUCCESS
        }
        NFSPROC3_LOOKUP => {
            let (Some(dir_fh), Some(name)) = (dec.opaque(), dec.string()) else {
                return GARBAGE_ARGS;
            };
            if !matches!(RawHandleKind::from_fh(dir_fh), Some(RawHandleKind::Root)) {
                out.u32(NFS3ERR_NOTDIR);
                ctx.write_post_op_attr_raw(out, None);
                return SUCCESS;
            }
            let target = match name {
                "." | ".." => Some((&FH_ROOT[..], RawHandleKind::Root)),
                n if n == img_name => Some((&FH_DISK[..], RawHandleKind::Disk)),
                "INFO.txt" => Some((&FH_INFO[..], RawHandleKind::Info)),
                _ => None,
            };
            match target {
                Some((fh, kind)) => {
                    out.u32(NFS3_OK);
                    out.opaque(fh);
                    ctx.write_post_op_attr_raw(out, Some(kind));
                    ctx.write_post_op_attr_raw(out, Some(RawHandleKind::Root));
                }
                None => {
                    out.u32(NFS3ERR_NOENT);
                    ctx.write_post_op_attr_raw(out, Some(RawHandleKind::Root));
                }
            }
            SUCCESS
        }
        NFSPROC3_ACCESS => {
            let (Some(fh), Some(requested)) = (dec.opaque(), dec.u32()) else {
                return GARBAGE_ARGS;
            };
            let Some(kind) = RawHandleKind::from_fh(fh) else {
                out.u32(NFS3ERR_STALE);
                ctx.write_post_op_attr_raw(out, None);
                return SUCCESS;
            };
            let ro = ctx.store.info().read_only;
            let allowed = match kind {
                RawHandleKind::Root => {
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
                RawHandleKind::Disk => {
                    if ro {
                        ACCESS3_READ
                    } else {
                        ACCESS3_READ | ACCESS3_MODIFY | ACCESS3_EXTEND
                    }
                }
                RawHandleKind::Info => ACCESS3_READ,
            };
            out.u32(NFS3_OK);
            ctx.write_post_op_attr_raw(out, Some(kind));
            out.u32(requested & allowed);
            SUCCESS
        }
        NFSPROC3_READ => {
            let (Some(fh), Some(offset), Some(count)) = (dec.opaque(), dec.u64(), dec.u32()) else {
                return GARBAGE_ARGS;
            };
            let Some(kind) = RawHandleKind::from_fh(fh) else {
                out.u32(NFS3ERR_STALE);
                ctx.write_post_op_attr_raw(out, None);
                return SUCCESS;
            };
            match kind {
                RawHandleKind::Root => {
                    out.u32(NFS3ERR_ISDIR);
                    ctx.write_post_op_attr_raw(out, Some(kind));
                }
                RawHandleKind::Info => {
                    let total = info_bytes.len() as u64;
                    let slice = if offset >= total {
                        &[][..]
                    } else {
                        let end = (offset + count as u64).min(total) as usize;
                        &info_bytes[offset as usize..end]
                    };
                    let eof = offset + (slice.len() as u64) >= total;
                    out.u32(NFS3_OK);
                    ctx.write_post_op_attr_raw(out, Some(kind));
                    out.u32(slice.len() as u32);
                    out.bool(eof);
                    out.opaque(slice);
                }
                RawHandleKind::Disk => {
                    let info = ctx.store.info();
                    let total = info.total_bytes();
                    let capped = (count as usize).min(MAX_NFS_IO_BYTES);
                    let to_read = if offset >= total {
                        0
                    } else {
                        (capped as u64).min(total - offset) as usize
                    };
                    let mut buf = vec![0u8; to_read];
                    if to_read > 0 {
                        if let Err(err) = read_bytes(&*ctx.store, offset, &mut buf) {
                            out.u32(map_client_err_to_nfs(&err));
                            ctx.write_post_op_attr_raw(out, Some(kind));
                            return SUCCESS;
                        }
                    }
                    let eof = offset + (to_read as u64) >= total;
                    out.u32(NFS3_OK);
                    ctx.write_post_op_attr_raw(out, Some(kind));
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
            let Some(kind) = RawHandleKind::from_fh(fh) else {
                out.u32(NFS3ERR_STALE);
                ctx.write_wcc_data_raw(out, None);
                return SUCCESS;
            };
            let info = ctx.store.info();
            match kind {
                RawHandleKind::Root => {
                    out.u32(NFS3ERR_ISDIR);
                    ctx.write_wcc_data_raw(out, Some(kind));
                }
                RawHandleKind::Info => {
                    out.u32(NFS3ERR_ROFS);
                    ctx.write_wcc_data_raw(out, Some(kind));
                }
                RawHandleKind::Disk => {
                    if info.read_only {
                        out.u32(NFS3ERR_ROFS);
                        ctx.write_wcc_data_raw(out, Some(kind));
                        return SUCCESS;
                    }
                    let write_len = (count as usize).min(data.len());
                    match write_bytes(&*ctx.store, offset, &data[..write_len], stable != 0) {
                        Ok(written) => {
                            out.u32(NFS3_OK);
                            ctx.write_wcc_data_raw(out, Some(kind));
                            out.u32(written as u32);
                            out.u32(FILE_SYNC);
                            out.raw(&WRITE_VERF);
                        }
                        Err(err) => {
                            out.u32(map_client_err_to_nfs(&err));
                            ctx.write_wcc_data_raw(out, Some(kind));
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
            if !matches!(RawHandleKind::from_fh(dir_fh), Some(RawHandleKind::Root)) {
                out.u32(NFS3ERR_NOTDIR);
                ctx.write_post_op_attr_raw(out, None);
                return SUCCESS;
            }
            out.u32(NFS3_OK);
            ctx.write_post_op_attr_raw(out, Some(RawHandleKind::Root));
            out.raw(&verf);
            let entries: [(u64, &str, u64); 4] = [
                (FILEID_ROOT, ".", 1),
                (FILEID_ROOT, "..", 2),
                (FILEID_DISK, img_name, 3),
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
            out.bool(true);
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
            if !matches!(RawHandleKind::from_fh(dir_fh), Some(RawHandleKind::Root)) {
                out.u32(NFS3ERR_NOTDIR);
                ctx.write_post_op_attr_raw(out, None);
                return SUCCESS;
            }
            out.u32(NFS3_OK);
            ctx.write_post_op_attr_raw(out, Some(RawHandleKind::Root));
            out.raw(&verf);
            let entries: [(u64, &str, u64, RawHandleKind, &[u8]); 4] = [
                (FILEID_ROOT, ".", 1, RawHandleKind::Root, &FH_ROOT),
                (FILEID_ROOT, "..", 2, RawHandleKind::Root, &FH_ROOT),
                (FILEID_DISK, img_name, 3, RawHandleKind::Disk, &FH_DISK),
                (FILEID_INFO, "INFO.txt", 4, RawHandleKind::Info, &FH_INFO),
            ];
            for (fid, name, next_cookie, kind, fh) in entries {
                if next_cookie > cookie {
                    out.bool(true);
                    out.u64(fid);
                    out.string(name);
                    out.u64(next_cookie);
                    ctx.write_post_op_attr_raw(out, Some(kind));
                    out.bool(true);
                    out.opaque(fh);
                }
            }
            out.bool(false);
            out.bool(true);
            SUCCESS
        }
        NFSPROC3_FSSTAT => {
            let Some(fh) = dec.opaque() else {
                return GARBAGE_ARGS;
            };
            let Some(kind) = RawHandleKind::from_fh(fh) else {
                out.u32(NFS3ERR_STALE);
                ctx.write_post_op_attr_raw(out, None);
                return SUCCESS;
            };
            let total = ctx.store.info().total_bytes();
            write_fsstat_ok(out, total, 2, 0, |o| ctx.write_post_op_attr_raw(o, Some(kind)));
            SUCCESS
        }
        NFSPROC3_FSINFO => {
            let Some(fh) = dec.opaque() else {
                return GARBAGE_ARGS;
            };
            let Some(kind) = RawHandleKind::from_fh(fh) else {
                out.u32(NFS3ERR_STALE);
                ctx.write_post_op_attr_raw(out, None);
                return SUCCESS;
            };
            write_fsinfo_ok(out, |o| ctx.write_post_op_attr_raw(o, Some(kind)));
            SUCCESS
        }
        NFSPROC3_PATHCONF => {
            let Some(fh) = dec.opaque() else {
                return GARBAGE_ARGS;
            };
            let Some(kind) = RawHandleKind::from_fh(fh) else {
                out.u32(NFS3ERR_STALE);
                ctx.write_post_op_attr_raw(out, None);
                return SUCCESS;
            };
            write_pathconf_ok(out, |o| ctx.write_post_op_attr_raw(o, Some(kind)));
            SUCCESS
        }
        NFSPROC3_COMMIT => {
            let (Some(fh), Some(_offset), Some(_count)) = (dec.opaque(), dec.u64(), dec.u32())
            else {
                return GARBAGE_ARGS;
            };
            let Some(kind) = RawHandleKind::from_fh(fh) else {
                out.u32(NFS3ERR_STALE);
                ctx.write_wcc_data_raw(out, None);
                return SUCCESS;
            };
            match ctx.store.flush() {
                Ok(()) => {
                    out.u32(NFS3_OK);
                    ctx.write_wcc_data_raw(out, Some(kind));
                    out.raw(&WRITE_VERF);
                }
                Err(err) => {
                    out.u32(map_client_err_to_nfs(&err));
                    ctx.write_wcc_data_raw(out, Some(kind));
                }
            }
            SUCCESS
        }
        _ => PROC_UNAVAIL,
    }
}

fn handle_nfs3_ntfs(
    ctx: &NfsContext,
    fs: &MountedDriveFs,
    proc_num: u32,
    dec: &mut XdrDec,
    out: &mut XdrEnc,
) -> u32 {
    match proc_num {
        NFSPROC3_NULL => SUCCESS,
        NFSPROC3_GETATTR => {
            let Some(fh) = dec.opaque() else {
                return GARBAGE_ARGS;
            };
            let Some(rec) = parse_ntfs_fh(fh) else {
                out.u32(NFS3ERR_STALE);
                return SUCCESS;
            };
            match fs.stat_rec(rec) {
                Ok(entry) => {
                    out.u32(NFS3_OK);
                    ctx.write_fattr3_ntfs(out, &entry);
                }
                Err(_) => out.u32(NFS3ERR_STALE),
            }
            SUCCESS
        }
        NFSPROC3_SETATTR | NFSPROC3_WRITE | NFSPROC3_COMMIT => {
            let Some(fh) = dec.opaque() else {
                return GARBAGE_ARGS;
            };
            let entry = parse_ntfs_fh(fh).and_then(|rec| fs.stat_rec(rec).ok());
            out.u32(if entry.is_some() {
                NFS3ERR_ROFS
            } else {
                NFS3ERR_STALE
            });
            ctx.write_wcc_data_ntfs(out, entry.as_ref());
            SUCCESS
        }
        NFSPROC3_LOOKUP => {
            let (Some(dir_fh), Some(name)) = (dec.opaque(), dec.string()) else {
                return GARBAGE_ARGS;
            };
            let Some(dir_rec) = parse_ntfs_fh(dir_fh) else {
                out.u32(NFS3ERR_STALE);
                ctx.write_post_op_attr_ntfs(out, None);
                return SUCCESS;
            };
            let dir_entry = fs.stat_rec(dir_rec).ok();
            let Some(ref d_ent) = dir_entry else {
                out.u32(NFS3ERR_STALE);
                ctx.write_post_op_attr_ntfs(out, None);
                return SUCCESS;
            };
            if !d_ent.is_dir {
                out.u32(NFS3ERR_NOTDIR);
                ctx.write_post_op_attr_ntfs(out, Some(d_ent));
                return SUCCESS;
            }
            match fs.lookup_child_rec(dir_rec, name) {
                Ok(Some(child)) => {
                    let child_fh = ntfs_fh(child.rec_num);
                    out.u32(NFS3_OK);
                    out.opaque(&child_fh);
                    ctx.write_post_op_attr_ntfs(out, Some(&child));
                    ctx.write_post_op_attr_ntfs(out, Some(d_ent));
                }
                Ok(None) => {
                    out.u32(NFS3ERR_NOENT);
                    ctx.write_post_op_attr_ntfs(out, Some(d_ent));
                }
                Err(_) => {
                    out.u32(NFS3ERR_IO);
                    ctx.write_post_op_attr_ntfs(out, Some(d_ent));
                }
            }
            SUCCESS
        }
        NFSPROC3_ACCESS => {
            let (Some(fh), Some(requested)) = (dec.opaque(), dec.u32()) else {
                return GARBAGE_ARGS;
            };
            let Some(rec) = parse_ntfs_fh(fh) else {
                out.u32(NFS3ERR_STALE);
                ctx.write_post_op_attr_ntfs(out, None);
                return SUCCESS;
            };
            let Ok(entry) = fs.stat_rec(rec) else {
                out.u32(NFS3ERR_STALE);
                ctx.write_post_op_attr_ntfs(out, None);
                return SUCCESS;
            };
            let allowed = if entry.is_dir {
                ACCESS3_READ | ACCESS3_LOOKUP | ACCESS3_EXECUTE
            } else {
                ACCESS3_READ
            };
            out.u32(NFS3_OK);
            ctx.write_post_op_attr_ntfs(out, Some(&entry));
            out.u32(requested & allowed);
            SUCCESS
        }
        NFSPROC3_READ => {
            let (Some(fh), Some(offset), Some(count)) = (dec.opaque(), dec.u64(), dec.u32()) else {
                return GARBAGE_ARGS;
            };
            let Some(rec) = parse_ntfs_fh(fh) else {
                out.u32(NFS3ERR_STALE);
                ctx.write_post_op_attr_ntfs(out, None);
                return SUCCESS;
            };
            let Ok(entry) = fs.stat_rec(rec) else {
                out.u32(NFS3ERR_STALE);
                ctx.write_post_op_attr_ntfs(out, None);
                return SUCCESS;
            };
            if entry.is_dir {
                out.u32(NFS3ERR_ISDIR);
                ctx.write_post_op_attr_ntfs(out, Some(&entry));
                return SUCCESS;
            }

            let capped = (count as usize).min(MAX_NFS_IO_BYTES);
            let to_read = if offset >= entry.size {
                0
            } else {
                (capped as u64).min(entry.size - offset) as usize
            };
            let mut buf = vec![0u8; to_read];
            let got = if to_read > 0 {
                match fs.read_file_rec(rec, offset, &mut buf) {
                    Ok(n) => {
                        buf.truncate(n);
                        n
                    }
                    Err(_) => {
                        out.u32(NFS3ERR_IO);
                        ctx.write_post_op_attr_ntfs(out, Some(&entry));
                        return SUCCESS;
                    }
                }
            } else {
                0
            };
            let eof = offset.saturating_add(got as u64) >= entry.size;
            out.u32(NFS3_OK);
            ctx.write_post_op_attr_ntfs(out, Some(&entry));
            out.u32(got as u32);
            out.bool(eof);
            out.opaque(&buf);
            SUCCESS
        }
        NFSPROC3_READDIR => {
            let (Some(dir_fh), Some(cookie), Some(verf), Some(max_count)) =
                (dec.opaque(), dec.u64(), dec.fixed::<8>(), dec.u32())
            else {
                return GARBAGE_ARGS;
            };
            handle_ntfs_readdir_common(ctx, fs, dir_fh, cookie, verf, max_count, false, out)
        }
        NFSPROC3_READDIRPLUS => {
            let (Some(dir_fh), Some(cookie), Some(verf), Some(_dircount), Some(max_count)) = (
                dec.opaque(),
                dec.u64(),
                dec.fixed::<8>(),
                dec.u32(),
                dec.u32(),
            ) else {
                return GARBAGE_ARGS;
            };
            handle_ntfs_readdir_common(ctx, fs, dir_fh, cookie, verf, max_count, true, out)
        }
        NFSPROC3_FSSTAT => {
            let Some(fh) = dec.opaque() else {
                return GARBAGE_ARGS;
            };
            let entry = parse_ntfs_fh(fh).and_then(|rec| fs.stat_rec(rec).ok());
            if entry.is_none() {
                out.u32(NFS3ERR_STALE);
                ctx.write_post_op_attr_ntfs(out, None);
                return SUCCESS;
            }
            let total = fs.volume_bytes();
            write_fsstat_ok(out, total, 1_000_000, 0, |o| {
                ctx.write_post_op_attr_ntfs(o, entry.as_ref())
            });
            SUCCESS
        }
        NFSPROC3_FSINFO => {
            let Some(fh) = dec.opaque() else {
                return GARBAGE_ARGS;
            };
            let entry = parse_ntfs_fh(fh).and_then(|rec| fs.stat_rec(rec).ok());
            if entry.is_none() {
                out.u32(NFS3ERR_STALE);
                ctx.write_post_op_attr_ntfs(out, None);
                return SUCCESS;
            }
            write_fsinfo_ok(out, |o| ctx.write_post_op_attr_ntfs(o, entry.as_ref()));
            SUCCESS
        }
        NFSPROC3_PATHCONF => {
            let Some(fh) = dec.opaque() else {
                return GARBAGE_ARGS;
            };
            let entry = parse_ntfs_fh(fh).and_then(|rec| fs.stat_rec(rec).ok());
            if entry.is_none() {
                out.u32(NFS3ERR_STALE);
                ctx.write_post_op_attr_ntfs(out, None);
                return SUCCESS;
            }
            write_pathconf_ok(out, |o| ctx.write_post_op_attr_ntfs(o, entry.as_ref()));
            SUCCESS
        }
        _ => PROC_UNAVAIL,
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_ntfs_readdir_common(
    ctx: &NfsContext,
    fs: &MountedDriveFs,
    dir_fh: &[u8],
    cookie: u64,
    verf: [u8; 8],
    max_count: u32,
    plus: bool,
    out: &mut XdrEnc,
) -> u32 {
    let Some(dir_rec) = parse_ntfs_fh(dir_fh) else {
        out.u32(NFS3ERR_STALE);
        ctx.write_post_op_attr_ntfs(out, None);
        return SUCCESS;
    };
    let Ok(dir_entry) = fs.stat_rec(dir_rec) else {
        out.u32(NFS3ERR_STALE);
        ctx.write_post_op_attr_ntfs(out, None);
        return SUCCESS;
    };
    if !dir_entry.is_dir {
        out.u32(NFS3ERR_NOTDIR);
        ctx.write_post_op_attr_ntfs(out, Some(&dir_entry));
        return SUCCESS;
    }
    let Ok(children) = fs.list_dir_rec(dir_rec) else {
        out.u32(NFS3ERR_IO);
        ctx.write_post_op_attr_ntfs(out, Some(&dir_entry));
        return SUCCESS;
    };
    let parent_rec = fs.parent_rec(dir_rec).unwrap_or_else(|| fs.root_rec());
    let parent_entry = fs.stat_rec(parent_rec).unwrap_or_else(|_| dir_entry.clone());

    let reply_budget = (max_count as usize).clamp(512, 1024 * 1024);

    out.u32(NFS3_OK);
    ctx.write_post_op_attr_ntfs(out, Some(&dir_entry));
    out.raw(&verf);

    let mut reached_end = true;
    let total_items = 2 + children.len();

    for idx in 0..total_items {
        let next_cookie = (idx as u64) + 1;
        if next_cookie <= cookie {
            continue;
        }
        let (fid, name, entry_ref): (u64, &str, &FsEntry) = match idx {
            0 => (dir_entry.rec_num, ".", &dir_entry),
            1 => (parent_entry.rec_num, "..", &parent_entry),
            _ => {
                let child = &children[idx - 2];
                (child.rec_num, &child.name, child)
            }
        };

        let mut tmp = XdrEnc::with_capacity(256);
        tmp.bool(true);
        tmp.u64(fid);
        tmp.string(name);
        tmp.u64(next_cookie);
        if plus {
            ctx.write_post_op_attr_ntfs(&mut tmp, Some(entry_ref));
            let fh = ntfs_fh(entry_ref.rec_num);
            tmp.bool(true);
            tmp.opaque(&fh);
        }

        // Reserve 24 bytes RPC header + 8 bytes trailing (value_follows=false + eof).
        if 24 + out.buf.len() + tmp.buf.len() + 8 > reply_budget && out.buf.len() > 110 {
            reached_end = false;
            break;
        }
        out.raw(&tmp.buf);
    }

    out.bool(false);
    out.bool(reached_end);
    SUCCESS
}

fn write_fsstat_ok<F: FnOnce(&mut XdrEnc)>(
    out: &mut XdrEnc,
    total_bytes: u64,
    invarsec_files: u64,
    avail_bytes: u64,
    write_attr: F,
) {
    out.u32(NFS3_OK);
    write_attr(out);
    out.u64(total_bytes);
    out.u64(avail_bytes);
    out.u64(avail_bytes);
    out.u64(invarsec_files);
    out.u64(0);
    out.u64(0);
    out.u32(0);
}

fn write_fsinfo_ok<F: FnOnce(&mut XdrEnc)>(out: &mut XdrEnc, write_attr: F) {
    out.u32(NFS3_OK);
    write_attr(out);
    out.u32(MAX_NFS_IO_BYTES as u32); // rtmax (1 MiB)
    out.u32(MAX_NFS_IO_BYTES as u32); // rtpref (1 MiB)
    out.u32(BLOCK_SIZE as u32);
    out.u32(MAX_NFS_IO_BYTES as u32); // wtmax (1 MiB)
    out.u32(MAX_NFS_IO_BYTES as u32); // wtpref (1 MiB)
    out.u32(BLOCK_SIZE as u32);
    out.u32(32768); // dtpref
    out.u64(u64::MAX);
    out.u32(1); // time_delta.seconds
    out.u32(0); // time_delta.nseconds
    out.u32(FSF3_HOMOGENEOUS | FSF3_CANSETTIME);
}

fn write_pathconf_ok<F: FnOnce(&mut XdrEnc)>(out: &mut XdrEnc, write_attr: F) {
    out.u32(NFS3_OK);
    write_attr(out);
    out.u32(1); // linkmax
    out.u32(255); // name_max
    out.bool(true); // no_trunc
    out.bool(true); // chown_restricted
    out.bool(true); // case_insensitive (NTFS default)
    out.bool(true); // case_preserving
}

fn map_client_err_to_nfs(err: &ClientError) -> u32 {
    match err {
        ClientError::ReadOnly => NFS3ERR_ROFS,
        ClientError::OutOfRange { .. } => NFS3ERR_INVAL,
        ClientError::Pin(_) | ClientError::Crypto(_) => NFS3ERR_ACCES,
        ClientError::RemoteFile(st) => match st {
            FileStatus::NotFound => NFS3ERR_NOENT,
            FileStatus::InvalidHandle => NFS3ERR_STALE,
            FileStatus::AlreadyExists => NFS3ERR_EXIST,
            FileStatus::PermissionDenied => NFS3ERR_ACCES,
            FileStatus::ReadOnly => NFS3ERR_ROFS,
            FileStatus::NotDir => NFS3ERR_NOTDIR,
            FileStatus::IsDir => NFS3ERR_ISDIR,
            FileStatus::NotEmpty => NFS3ERR_NOTEMPTY,
            FileStatus::InvalidPath => NFS3ERR_INVAL,
            FileStatus::NoSpace => NFS3ERR_NOSPC,
            FileStatus::Ok | FileStatus::IoError => NFS3ERR_IO,
        },
        _ => NFS3ERR_IO,
    }
}

fn skip_sattr3_and_size(dec: &mut XdrDec) -> Option<Option<u64>> {
    let _ = dec.skip_opt_u32()?; // mode
    let _ = dec.skip_opt_u32()?; // uid
    let _ = dec.skip_opt_u32()?; // gid
    let size = dec.opt_u64()?; // size
    // atime: time_how (0=DONT_CHANGE, 1=SERVER, 2=CLIENT)
    if dec.u32()? == 2 {
        let _ = dec.u32()?;
        let _ = dec.u32()?;
    }
    // mtime
    if dec.u32()? == 2 {
        let _ = dec.u32()?;
        let _ = dec.u32()?;
    }
    Some(size)
}

fn handle_nfs3_share(
    ctx: &NfsContext,
    fs: &MountedDriveFs,
    proc_num: u32,
    dec: &mut XdrDec,
    out: &mut XdrEnc,
) -> u32 {
    match proc_num {
        NFSPROC3_NULL | NFSPROC3_GETATTR | NFSPROC3_LOOKUP | NFSPROC3_READ | NFSPROC3_READDIR
        | NFSPROC3_READDIRPLUS | NFSPROC3_FSINFO | NFSPROC3_PATHCONF => {
            handle_nfs3_ntfs(ctx, fs, proc_num, dec, out)
        }
        NFSPROC3_ACCESS => {
            let (Some(fh), Some(requested)) = (dec.opaque(), dec.u32()) else {
                return GARBAGE_ARGS;
            };
            let Some(rec) = parse_ntfs_fh(fh) else {
                out.u32(NFS3ERR_STALE);
                ctx.write_post_op_attr_ntfs(out, None);
                return SUCCESS;
            };
            let Ok(entry) = fs.stat_rec(rec) else {
                out.u32(NFS3ERR_STALE);
                ctx.write_post_op_attr_ntfs(out, None);
                return SUCCESS;
            };
            let allowed = if fs.is_writable() {
                if entry.is_dir {
                    ACCESS3_READ
                        | ACCESS3_LOOKUP
                        | ACCESS3_MODIFY
                        | ACCESS3_EXTEND
                        | ACCESS3_DELETE
                        | ACCESS3_EXECUTE
                } else {
                    ACCESS3_READ | ACCESS3_MODIFY | ACCESS3_EXTEND | ACCESS3_DELETE | ACCESS3_EXECUTE
                }
            } else if entry.is_dir {
                ACCESS3_READ | ACCESS3_LOOKUP | ACCESS3_EXECUTE
            } else {
                ACCESS3_READ | ACCESS3_EXECUTE
            };
            out.u32(NFS3_OK);
            ctx.write_post_op_attr_ntfs(out, Some(&entry));
            out.u32(requested & allowed);
            SUCCESS
        }
        NFSPROC3_FSSTAT => {
            let Some(fh) = dec.opaque() else {
                return GARBAGE_ARGS;
            };
            let entry = parse_ntfs_fh(fh).and_then(|rec| fs.stat_rec(rec).ok());
            if entry.is_none() {
                out.u32(NFS3ERR_STALE);
                ctx.write_post_op_attr_ntfs(out, None);
                return SUCCESS;
            }
            let (total, free, avail) = fs
                .statfs()
                .unwrap_or_else(|_| (fs.volume_bytes(), 1_000_000, 1_000_000));
            write_fsstat_ok(out, total, free, avail, |o| {
                ctx.write_post_op_attr_ntfs(o, entry.as_ref())
            });
            SUCCESS
        }
        NFSPROC3_SETATTR => {
            let Some(fh) = dec.opaque() else {
                return GARBAGE_ARGS;
            };
            let Some(new_size_opt) = skip_sattr3_and_size(dec) else {
                return GARBAGE_ARGS;
            };
            let Some(guard) = dec.u32() else {
                return GARBAGE_ARGS;
            };
            if guard != 0 {
                if dec.u32().is_none() || dec.u32().is_none() {
                    return GARBAGE_ARGS;
                }
            }
            let Some(rec) = parse_ntfs_fh(fh) else {
                out.u32(NFS3ERR_STALE);
                ctx.write_wcc_data_ntfs(out, None);
                return SUCCESS;
            };
            if !fs.is_writable() {
                let entry = fs.stat_rec(rec).ok();
                out.u32(NFS3ERR_ROFS);
                ctx.write_wcc_data_ntfs(out, entry.as_ref());
                return SUCCESS;
            }
            let res = if let Some(sz) = new_size_opt {
                fs.truncate_rec(rec, sz)
            } else {
                fs.stat_rec_client(rec)
            };
            match res {
                Ok(entry) => {
                    out.u32(NFS3_OK);
                    ctx.write_wcc_data_ntfs(out, Some(&entry));
                }
                Err(e) => {
                    out.u32(map_client_err_to_nfs(&e));
                    let entry = fs.stat_rec(rec).ok();
                    ctx.write_wcc_data_ntfs(out, entry.as_ref());
                }
            }
            SUCCESS
        }
        NFSPROC3_WRITE => {
            let (Some(fh), Some(offset), Some(count), Some(_stable), Some(data)) = (
                dec.opaque(),
                dec.u64(),
                dec.u32(),
                dec.u32(),
                dec.opaque(),
            ) else {
                return GARBAGE_ARGS;
            };
            let Some(rec) = parse_ntfs_fh(fh) else {
                out.u32(NFS3ERR_STALE);
                ctx.write_wcc_data_ntfs(out, None);
                return SUCCESS;
            };
            let take = (count as usize).min(data.len()).min(MAX_NFS_IO_BYTES);
            match fs.write_file_rec(rec, offset, &data[..take]) {
                Ok(entry) => {
                    out.u32(NFS3_OK);
                    ctx.write_wcc_data_ntfs(out, Some(&entry));
                    out.u32(take as u32);
                    out.u32(FILE_SYNC);
                    out.raw(&WRITE_VERF);
                }
                Err(e) => {
                    out.u32(map_client_err_to_nfs(&e));
                    let entry = fs.stat_rec(rec).ok();
                    ctx.write_wcc_data_ntfs(out, entry.as_ref());
                }
            }
            SUCCESS
        }
        NFSPROC3_CREATE => {
            let (Some(dir_fh), Some(name), Some(how)) = (dec.opaque(), dec.string(), dec.u32())
            else {
                return GARBAGE_ARGS;
            };
            let exclusive = match how {
                0 => {
                    if skip_sattr3_and_size(dec).is_none() {
                        return GARBAGE_ARGS;
                    }
                    false
                }
                1 => {
                    if skip_sattr3_and_size(dec).is_none() {
                        return GARBAGE_ARGS;
                    }
                    true
                }
                2 => {
                    if dec.fixed::<8>().is_none() {
                        return GARBAGE_ARGS;
                    }
                    false
                }
                _ => return GARBAGE_ARGS,
            };
            let Some(dir_rec) = parse_ntfs_fh(dir_fh) else {
                out.u32(NFS3ERR_STALE);
                ctx.write_wcc_data_ntfs(out, None);
                return SUCCESS;
            };
            match fs.create_in_dir_rec(dir_rec, name, exclusive) {
                Ok(child) => {
                    let dir_entry = fs.stat_rec(dir_rec).ok();
                    let child_fh = ntfs_fh(child.rec_num);
                    out.u32(NFS3_OK);
                    out.bool(true);
                    out.opaque(&child_fh);
                    ctx.write_post_op_attr_ntfs(out, Some(&child));
                    ctx.write_wcc_data_ntfs(out, dir_entry.as_ref());
                }
                Err(e) => {
                    let dir_entry = fs.stat_rec(dir_rec).ok();
                    out.u32(map_client_err_to_nfs(&e));
                    ctx.write_wcc_data_ntfs(out, dir_entry.as_ref());
                }
            }
            SUCCESS
        }
        NFSPROC3_MKDIR => {
            let (Some(dir_fh), Some(name)) = (dec.opaque(), dec.string()) else {
                return GARBAGE_ARGS;
            };
            if skip_sattr3_and_size(dec).is_none() {
                return GARBAGE_ARGS;
            }
            let Some(dir_rec) = parse_ntfs_fh(dir_fh) else {
                out.u32(NFS3ERR_STALE);
                ctx.write_wcc_data_ntfs(out, None);
                return SUCCESS;
            };
            match fs.mkdir_in_dir_rec(dir_rec, name) {
                Ok(child) => {
                    let dir_entry = fs.stat_rec(dir_rec).ok();
                    let child_fh = ntfs_fh(child.rec_num);
                    out.u32(NFS3_OK);
                    out.bool(true);
                    out.opaque(&child_fh);
                    ctx.write_post_op_attr_ntfs(out, Some(&child));
                    ctx.write_wcc_data_ntfs(out, dir_entry.as_ref());
                }
                Err(e) => {
                    let dir_entry = fs.stat_rec(dir_rec).ok();
                    out.u32(map_client_err_to_nfs(&e));
                    ctx.write_wcc_data_ntfs(out, dir_entry.as_ref());
                }
            }
            SUCCESS
        }
        NFSPROC3_REMOVE | NFSPROC3_RMDIR => {
            let (Some(dir_fh), Some(name)) = (dec.opaque(), dec.string()) else {
                return GARBAGE_ARGS;
            };
            let Some(dir_rec) = parse_ntfs_fh(dir_fh) else {
                out.u32(NFS3ERR_STALE);
                ctx.write_wcc_data_ntfs(out, None);
                return SUCCESS;
            };
            let is_dir = proc_num == NFSPROC3_RMDIR;
            match fs.remove_in_dir_rec(dir_rec, name, is_dir) {
                Ok(()) => {
                    let dir_entry = fs.stat_rec(dir_rec).ok();
                    out.u32(NFS3_OK);
                    ctx.write_wcc_data_ntfs(out, dir_entry.as_ref());
                }
                Err(e) => {
                    let dir_entry = fs.stat_rec(dir_rec).ok();
                    out.u32(map_client_err_to_nfs(&e));
                    ctx.write_wcc_data_ntfs(out, dir_entry.as_ref());
                }
            }
            SUCCESS
        }
        NFSPROC3_RENAME => {
            let (Some(from_fh), Some(from_name), Some(to_fh), Some(to_name)) =
                (dec.opaque(), dec.string(), dec.opaque(), dec.string())
            else {
                return GARBAGE_ARGS;
            };
            let (Some(from_rec), Some(to_rec)) = (parse_ntfs_fh(from_fh), parse_ntfs_fh(to_fh))
            else {
                out.u32(NFS3ERR_STALE);
                ctx.write_wcc_data_ntfs(out, None);
                ctx.write_wcc_data_ntfs(out, None);
                return SUCCESS;
            };
            match fs.rename_in_dir_rec(from_rec, from_name, to_rec, to_name) {
                Ok(()) => {
                    let from_e = fs.stat_rec(from_rec).ok();
                    let to_e = fs.stat_rec(to_rec).ok();
                    out.u32(NFS3_OK);
                    ctx.write_wcc_data_ntfs(out, from_e.as_ref());
                    ctx.write_wcc_data_ntfs(out, to_e.as_ref());
                }
                Err(e) => {
                    let from_e = fs.stat_rec(from_rec).ok();
                    let to_e = fs.stat_rec(to_rec).ok();
                    out.u32(map_client_err_to_nfs(&e));
                    ctx.write_wcc_data_ntfs(out, from_e.as_ref());
                    ctx.write_wcc_data_ntfs(out, to_e.as_ref());
                }
            }
            SUCCESS
        }
        NFSPROC3_COMMIT => {
            let (Some(fh), Some(_offset), Some(_count)) = (dec.opaque(), dec.u64(), dec.u32())
            else {
                return GARBAGE_ARGS;
            };
            let Some(rec) = parse_ntfs_fh(fh) else {
                out.u32(NFS3ERR_STALE);
                ctx.write_wcc_data_ntfs(out, None);
                return SUCCESS;
            };
            match fs.commit_rec(rec) {
                Ok(entry) => {
                    out.u32(NFS3_OK);
                    ctx.write_wcc_data_ntfs(out, Some(&entry));
                    out.raw(&WRITE_VERF);
                }
                Err(e) => {
                    out.u32(map_client_err_to_nfs(&e));
                    let entry = fs.stat_rec(rec).ok();
                    ctx.write_wcc_data_ntfs(out, entry.as_ref());
                }
            }
            SUCCESS
        }
        _ => PROC_UNAVAIL,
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
