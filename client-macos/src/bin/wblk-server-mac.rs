//! `wblk-server-mac`: macOS Apple Silicon encrypted UDP block storage host server (WBLK v1).
//!
//! Exposes a sparse raw image or external unmounted block device over UDP with
//! 1-RTT X25519 + Ed25519 identity pinning, AES-256-GCM AEAD, F_NOCACHE 4KB I/O,
//! 256-block TX ring NACK retransmission, and live metrics.

use std::collections::{HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io;
use std::mem::size_of;
use std::net::{SocketAddr, UdpSocket};
use std::os::unix::fs::{FileTypeExt, OpenOptionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::{self, Command};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use clap::Parser;

use wblk_client::crypto::{OpenError, PersistentIdentityKey, SessionCrypto};
use wblk_client::net::query_maxsockbuf;
use wblk_client::protocol::{
    chunk_range, decode_read_req, encode_write_ack, AlignedBlock, DriveCatalogEntry,
    HandshakeBody, Header, MsgType, NackBitmap, WriteAckStatus, BLOCK_SIZE,
    CAP_MULTI_DRIVE_CATALOG, CAP_O_DIRECT_ACTIVE, CAP_READ_ONLY, CHUNKS_PER_BLOCK, CHUNK0_SIZE,
    DEFAULT_MAX_MBPS, DEFAULT_PORT, DRIVE_FLAG_O_DIRECT, DRIVE_FLAG_READ_ONLY, FLAG_END_OF_BLOCK,
    FLAG_SYNC_FLUSH, HANDSHAKE_INIT_SIZE, MAX_DRIVES, MAX_UDP_PAYLOAD, MAX_WINDOW_BLOCKS,
    PROTOCOL_VERSION, SERVER_RING_BLOCKS,
};

const MAX_SESSIONS: usize = 16;
/// macOS `DKIOCGETBLOCKSIZE` (`_IOR('d', 24, uint32_t)`) and `DKIOCGETBLOCKCOUNT` (`_IOR('d', 25, uint64_t)`).
const DKIOCGETBLOCKSIZE: libc::c_ulong = 0x4004_6418;
const DKIOCGETBLOCKCOUNT: libc::c_ulong = 0x4008_6419;

static GLOBAL_SHUTDOWN: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_signal(_sig: libc::c_int) {
    GLOBAL_SHUTDOWN.store(true, Ordering::SeqCst);
}

#[derive(Parser, Debug)]
#[command(
    name = "wblk-server-mac",
    about = "macOS Apple Silicon encrypted UDP block storage server (WBLK v1)"
)]
struct Cli {
    /// External unmounted block device path (repeatable, e.g. --device /dev/rdisk4)
    #[arg(long = "device", value_name = "PATH")]
    devices: Vec<PathBuf>,

    /// Create/open a sparse raw image file for safe sharing without root
    #[arg(long = "test-image", value_name = "PATH")]
    test_image: Option<PathBuf>,

    /// Size in MiB when creating a new --test-image
    #[arg(long = "test-image-size-mb", default_value_t = 1024)]
    test_image_size_mb: u64,

    /// Print the server's Base64 Ed25519 public key and exit
    #[arg(long = "print-pubkey")]
    print_pubkey: bool,

    /// List external macOS physical disks and mount safety status, then exit
    #[arg(long = "list-local-drives")]
    list_local_drives: bool,

    /// UDP bind address and port
    #[arg(long = "bind", default_value_t = format!("0.0.0.0:{DEFAULT_PORT}"))]
    bind: String,

    /// Path to persistent 32-byte Ed25519 identity seed
    #[arg(long = "identity-key", value_name = "PATH")]
    identity_key: Option<PathBuf>,

    /// Expose all target drives read-only
    #[arg(long = "read-only")]
    read_only: bool,

    /// Override mounted/internal-disk safety guard (DANGEROUS)
    #[arg(long = "allow-mounted")]
    allow_mounted: bool,

    /// Throughput metrics print interval in milliseconds (0 disables)
    #[arg(long = "metrics-interval-ms", default_value_t = 2000)]
    metrics_interval_ms: u64,

    /// Server TX rate limit in Mbps via token bucket (0 = uncapped)
    #[arg(long = "max-mbps", default_value_t = DEFAULT_MAX_MBPS)]
    max_mbps: u32,
}

struct TokenBucketPacer {
    max_mbps: u32,
    bytes_per_sec: f64,
    burst_bytes: f64,
    tokens: f64,
    last_refill: Instant,
}

impl TokenBucketPacer {
    fn new(max_mbps: u32) -> Self {
        if max_mbps == 0 {
            return Self {
                max_mbps: 0,
                bytes_per_sec: 0.0,
                burst_bytes: 0.0,
                tokens: 0.0,
                last_refill: Instant::now(),
            };
        }
        let bytes_per_sec = (max_mbps as f64) * 1_000_000.0 / 8.0;
        let burst_bytes = (bytes_per_sec * 0.005).max(131_072.0);
        Self {
            max_mbps,
            bytes_per_sec,
            burst_bytes,
            tokens: burst_bytes,
            last_refill: Instant::now(),
        }
    }

    fn consume_and_wait(&mut self, wire_bytes: usize) {
        if self.max_mbps == 0 || wire_bytes == 0 {
            return;
        }
        let now = Instant::now();
        let elapsed = now.duration_since(self.last_refill).as_secs_f64();
        if elapsed > 0.0 {
            self.tokens = (self.tokens + elapsed * self.bytes_per_sec).min(self.burst_bytes);
            self.last_refill = now;
        }
        self.tokens -= wire_bytes as f64;
        if self.tokens < 0.0 {
            let wait_secs = (-self.tokens) / self.bytes_per_sec;
            if wait_secs > 0.000_05 {
                let sleep_start = Instant::now();
                std::thread::sleep(Duration::from_secs_f64(wait_secs));
                let actual = sleep_start.elapsed().as_secs_f64();
                self.tokens =
                    (self.tokens + actual * self.bytes_per_sec).min(self.burst_bytes);
                self.last_refill = Instant::now();
            }
        }
    }
}

#[derive(Clone, Copy, Default)]
struct TxSlot {
    block: AlignedBlock,
    seq_id: u32,
    lba: u32,
    valid: bool,
}

struct TxRingBuffer {
    slots: Box<[TxSlot; SERVER_RING_BLOCKS]>,
}

impl TxRingBuffer {
    fn new() -> Self {
        let vec = vec![TxSlot::default(); SERVER_RING_BLOCKS];
        let slots: Box<[TxSlot; SERVER_RING_BLOCKS]> = vec
            .into_boxed_slice()
            .try_into()
            .unwrap_or_else(|_| unreachable!());
        Self { slots }
    }

    #[inline]
    fn idx(seq_id: u32) -> usize {
        (seq_id as usize) & (SERVER_RING_BLOCKS - 1)
    }

    fn prepare_slot(&mut self, seq_id: u32, lba: u32) -> &mut AlignedBlock {
        let slot = &mut self.slots[Self::idx(seq_id)];
        slot.valid = false;
        slot.seq_id = seq_id;
        slot.lba = lba;
        &mut slot.block
    }

    fn commit(&mut self, seq_id: u32, lba: u32) {
        let slot = &mut self.slots[Self::idx(seq_id)];
        if slot.seq_id == seq_id && slot.lba == lba {
            slot.valid = true;
        }
    }

    fn get(&self, seq_id: u32) -> Option<&TxSlot> {
        let slot = &self.slots[Self::idx(seq_id)];
        if slot.valid && slot.seq_id == seq_id {
            Some(slot)
        } else {
            None
        }
    }
}

#[derive(Clone, Copy, Default)]
struct WriteSlot {
    block: AlignedBlock,
    seq_id: u32,
    lba: u32,
    chunk_mask: u8,
    sync_flush: bool,
    active: bool,
}

enum WriteChunkOutcome {
    Pending,
    MissingChunks(NackBitmap),
    Complete { lba: u32, sync_flush: bool },
    InvalidChunkLen,
}

struct WriteReassembler {
    slots: Box<[WriteSlot; SERVER_RING_BLOCKS]>,
}

impl WriteReassembler {
    fn new() -> Self {
        let vec = vec![WriteSlot::default(); SERVER_RING_BLOCKS];
        let slots: Box<[WriteSlot; SERVER_RING_BLOCKS]> = vec
            .into_boxed_slice()
            .try_into()
            .unwrap_or_else(|_| unreachable!());
        Self { slots }
    }

    #[inline]
    fn idx(seq_id: u32) -> usize {
        (seq_id as usize) & (SERVER_RING_BLOCKS - 1)
    }

    fn insert_chunk(
        &mut self,
        seq_id: u32,
        lba: u32,
        chunk_idx: u16,
        flags: u8,
        payload: &[u8],
    ) -> WriteChunkOutcome {
        let Ok((off, expected_len)) = chunk_range(chunk_idx) else {
            return WriteChunkOutcome::InvalidChunkLen;
        };
        if payload.len() != expected_len {
            return WriteChunkOutcome::InvalidChunkLen;
        }

        let slot = &mut self.slots[Self::idx(seq_id)];
        if !slot.active || slot.seq_id != seq_id || slot.lba != lba {
            slot.seq_id = seq_id;
            slot.lba = lba;
            slot.chunk_mask = 0;
            slot.sync_flush = false;
            slot.active = true;
        }

        slot.block.data[off..off + expected_len].copy_from_slice(payload);
        slot.chunk_mask |= 1u8 << chunk_idx;
        if (flags & FLAG_SYNC_FLUSH) != 0 {
            slot.sync_flush = true;
        }

        if slot.chunk_mask == 0b111 {
            return WriteChunkOutcome::Complete {
                lba: slot.lba,
                sync_flush: slot.sync_flush,
            };
        }

        if chunk_idx == (CHUNKS_PER_BLOCK as u16 - 1) {
            let mut bm = NackBitmap::new(1).expect("block_count=1 is valid");
            for c in 0..(CHUNKS_PER_BLOCK as u16) {
                if (slot.chunk_mask & (1u8 << c)) == 0 {
                    bm.set_missing(0, c);
                }
            }
            return WriteChunkOutcome::MissingChunks(bm);
        }

        WriteChunkOutcome::Pending
    }

    fn block_for_commit(&self, seq_id: u32) -> Option<&AlignedBlock> {
        let slot = &self.slots[Self::idx(seq_id)];
        if slot.active && slot.seq_id == seq_id && slot.chunk_mask == 0b111 {
            Some(&slot.block)
        } else {
            None
        }
    }

    fn clear_slot(&mut self, seq_id: u32) {
        let slot = &mut self.slots[Self::idx(seq_id)];
        if slot.seq_id == seq_id {
            slot.active = false;
            slot.chunk_mask = 0;
        }
    }
}

struct BackingTarget {
    drive_id: u16,
    label: String,
    path: PathBuf,
    file: File,
    total_blocks: u64,
    read_only: bool,
    nocache_active: bool,
}

impl BackingTarget {
    fn open_test_image(
        drive_id: u16,
        path: &Path,
        size_mb: u64,
        read_only: bool,
    ) -> Result<Self, String> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() && !parent.exists() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
            }
        }
        let target_bytes = size_mb.max(1) * 1024 * 1024;
        let file = OpenOptions::new()
            .read(true)
            .write(!read_only)
            .create(!read_only)
            .mode(0o600)
            .open(path)
            .map_err(|e| format!("failed to open {}: {e}", path.display()))?;

        let meta = file
            .metadata()
            .map_err(|e| format!("metadata error on {}: {e}", path.display()))?;
        let actual_bytes = if meta.len() < BLOCK_SIZE as u64 && !read_only {
            file.set_len(target_bytes)
                .map_err(|e| format!("failed to size sparse image {}: {e}", path.display()))?;
            target_bytes
        } else {
            meta.len()
        };

        let total_blocks = actual_bytes / BLOCK_SIZE as u64;
        if total_blocks == 0 {
            return Err(format!("image {} is smaller than 4096 bytes", path.display()));
        }

        let nocache_active = enable_nocache(file.as_raw_fd());
        let label = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("mac-image")
            .to_string();

        Ok(Self {
            drive_id,
            label,
            path: path.to_path_buf(),
            file,
            total_blocks,
            read_only,
            nocache_active,
        })
    }

    fn open_device(
        drive_id: u16,
        path: &Path,
        read_only: bool,
        allow_mounted: bool,
    ) -> Result<Self, String> {
        if !allow_mounted {
            check_device_safety(path)?;
        }
        let file = OpenOptions::new()
            .read(true)
            .write(!read_only)
            .open(path)
            .map_err(|e| format!("failed to open device {}: {e}", path.display()))?;

        let meta = file
            .metadata()
            .map_err(|e| format!("metadata error on {}: {e}", path.display()))?;
        let total_bytes = if meta.file_type().is_block_device() || meta.file_type().is_char_device() {
            query_macos_device_bytes(file.as_raw_fd()).ok_or_else(|| {
                format!(
                    "could not determine block device size for {} (try /dev/rdiskN)",
                    path.display()
                )
            })?
        } else {
            meta.len()
        };

        let total_blocks = total_bytes / BLOCK_SIZE as u64;
        if total_blocks == 0 {
            return Err(format!("device {} has 0 4KB blocks", path.display()));
        }

        let nocache_active = enable_nocache(file.as_raw_fd());
        let label = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("mac-disk")
            .to_string();

        Ok(Self {
            drive_id,
            label,
            path: path.to_path_buf(),
            file,
            total_blocks,
            read_only,
            nocache_active,
        })
    }

    fn read_block(&self, lba: u32, dst: &mut AlignedBlock) -> io::Result<()> {
        let off = (lba as u64) * (BLOCK_SIZE as u64);
        let mut read = 0usize;
        while read < BLOCK_SIZE {
            let rc = unsafe {
                libc::pread(
                    self.file.as_raw_fd(),
                    dst.data[read..].as_mut_ptr() as *mut libc::c_void,
                    BLOCK_SIZE - read,
                    (off + read as u64) as libc::off_t,
                )
            };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            if rc == 0 {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "short pread"));
            }
            read += rc as usize;
        }
        Ok(())
    }

    fn write_block(&self, lba: u32, src: &AlignedBlock) -> io::Result<()> {
        if self.read_only {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "read-only"));
        }
        let off = (lba as u64) * (BLOCK_SIZE as u64);
        let mut written = 0usize;
        while written < BLOCK_SIZE {
            let rc = unsafe {
                libc::pwrite(
                    self.file.as_raw_fd(),
                    src.data[written..].as_ptr() as *const libc::c_void,
                    BLOCK_SIZE - written,
                    (off + written as u64) as libc::off_t,
                )
            };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            written += rc as usize;
        }
        Ok(())
    }

    fn flush(&self) -> io::Result<()> {
        self.file.sync_data()
    }
}

fn enable_nocache(fd: libc::c_int) -> bool {
    unsafe { libc::fcntl(fd, libc::F_NOCACHE, 1) == 0 }
}

fn query_macos_device_bytes(fd: libc::c_int) -> Option<u64> {
    let mut blk_size: u32 = 0;
    let mut blk_count: u64 = 0;
    let rc1 = unsafe { libc::ioctl(fd, DKIOCGETBLOCKSIZE, &mut blk_size as *mut u32) };
    let rc2 = unsafe { libc::ioctl(fd, DKIOCGETBLOCKCOUNT, &mut blk_count as *mut u64) };
    if rc1 == 0 && rc2 == 0 && blk_size > 0 && blk_count > 0 {
        return Some((blk_size as u64).saturating_mul(blk_count));
    }
    None
}

fn check_device_safety(path: &Path) -> Result<(), String> {
    let s = path.to_string_lossy();
    // Protect internal Apple Silicon boot/system disk nodes (disk0..disk3).
    for protected in ["/dev/disk0", "/dev/disk1", "/dev/disk2", "/dev/disk3", "/dev/rdisk0", "/dev/rdisk1", "/dev/rdisk2", "/dev/rdisk3"] {
        if s == protected || s.starts_with(&format!("{protected}s")) {
            return Err(format!(
                "refusing to expose internal system disk {} (pass --allow-mounted to override)",
                path.display()
            ));
        }
    }

    let mounted = mounted_dev_nodes();
    let normalized = s.replacen("/dev/rdisk", "/dev/disk", 1);
    for m in &mounted {
        if m == &normalized || m.starts_with(&format!("{normalized}s")) {
            return Err(format!(
                "refusing to expose {} because {} is currently mounted (unmount first or pass --allow-mounted)",
                path.display(),
                m
            ));
        }
    }
    Ok(())
}

fn mounted_dev_nodes() -> HashSet<String> {
    let mut set = HashSet::new();
    if let Ok(out) = Command::new("/sbin/mount").output() {
        let text = String::from_utf8_lossy(&out.stdout);
        for line in text.lines() {
            if let Some(dev) = line.split_whitespace().next() {
                if dev.starts_with("/dev/") {
                    set.insert(dev.to_string());
                }
            }
        }
    }
    set
}

fn detect_lan_ipv4() -> Option<String> {
    for iface in ["en0", "en1", "en2"] {
        if let Ok(out) = Command::new("/usr/sbin/ipconfig")
            .args(["getifaddr", iface])
            .output()
        {
            if out.status.success() {
                let ip = String::from_utf8_lossy(&out.stdout).trim().to_string();
                if !ip.is_empty() {
                    return Some(ip);
                }
            }
        }
    }
    None
}

fn list_external_mac_drives() {
    println!("=== External macOS Physical Disks ===");
    if let Ok(out) = Command::new("/usr/sbin/diskutil")
        .args(["list", "external"])
        .output()
    {
        let txt = String::from_utf8_lossy(&out.stdout);
        if txt.trim().is_empty() {
            println!("  (no external physical disks attached; use --test-image to share a raw image)");
        } else {
            print!("{txt}");
        }
    }
}

struct ClientSession {
    drive_id: usize,
    crypto: SessionCrypto,
    tx_ring: TxRingBuffer,
    write_reassembler: WriteReassembler,
    last_seen: Instant,
}

#[derive(Default)]
struct ServerMetrics {
    bytes_read: u64,
    bytes_written: u64,
    blocks_read: u64,
    blocks_written: u64,
    nacks_handled: u64,
    auth_failures: u64,
    replays_dropped: u64,
    last_bytes_read: u64,
    last_bytes_written: u64,
}

fn tune_server_socket(sock: &UdpSocket) -> (usize, usize) {
    let fd = sock.as_raw_fd();
    let max_sb = query_maxsockbuf().unwrap_or(8 * 1024 * 1024);
    for opt in [libc::SO_RCVBUF, libc::SO_SNDBUF] {
        for cand in [max_sb, max_sb * 7 / 8, max_sb * 3 / 4, 4 * 1024 * 1024, 2 * 1024 * 1024] {
            let val = cand as libc::c_int;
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
                break;
            }
        }
    }
    let get = |opt: libc::c_int| -> usize {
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
        if rc == 0 { val.max(0) as usize } else { 0 }
    };
    (get(libc::SO_RCVBUF), get(libc::SO_SNDBUF))
}

fn main() {
    let cli = Cli::parse();

    if cli.list_local_drives {
        list_external_mac_drives();
        return;
    }

    let id_path = cli
        .identity_key
        .unwrap_or_else(PersistentIdentityKey::default_path);
    let identity = PersistentIdentityKey::load_or_generate(&id_path).unwrap_or_else(|e| {
        eprintln!("Failed to load identity key {}: {e}", id_path.display());
        process::exit(1);
    });

    if cli.print_pubkey {
        println!("Identity Key : {}", identity.path().display());
        println!("Pin PubKey   : {}", identity.public_key_base64());
        return;
    }

    let mut targets: Vec<BackingTarget> = Vec::new();
    for dev_path in &cli.devices {
        if targets.len() >= MAX_DRIVES {
            eprintln!("Too many targets (max {MAX_DRIVES})");
            process::exit(2);
        }
        match BackingTarget::open_device(targets.len() as u16, dev_path, cli.read_only, cli.allow_mounted) {
            Ok(t) => targets.push(t),
            Err(e) => {
                eprintln!("Error: {e}");
                process::exit(1);
            }
        }
    }

    if let Some(img_path) = &cli.test_image {
        if targets.len() >= MAX_DRIVES {
            eprintln!("Too many targets (max {MAX_DRIVES})");
            process::exit(2);
        }
        match BackingTarget::open_test_image(
            targets.len() as u16,
            img_path,
            cli.test_image_size_mb,
            cli.read_only,
        ) {
            Ok(t) => targets.push(t),
            Err(e) => {
                eprintln!("Error: {e}");
                process::exit(1);
            }
        }
    }

    if targets.is_empty() {
        eprintln!("Specify --test-image <PATH> or --device <PATH> (or --print-pubkey / --list-local-drives).");
        process::exit(2);
    }

    let bind_addr: SocketAddr = cli.bind.parse().unwrap_or_else(|e| {
        eprintln!("Invalid --bind address '{}': {e}", cli.bind);
        process::exit(2);
    });

    let sock = UdpSocket::bind(bind_addr).unwrap_or_else(|e| {
        eprintln!("Failed to bind UDP {bind_addr}: {e}");
        process::exit(1);
    });
    let _ = sock.set_read_timeout(Some(Duration::from_millis(100)));
    let bound_addr = sock.local_addr().unwrap();
    let (rcvbuf, sndbuf) = tune_server_socket(&sock);

    let lan_ip = detect_lan_ipv4().unwrap_or_else(|| "127.0.0.1".to_string());

    let pace_str = if cli.max_mbps == 0 {
        "uncapped".to_string()
    } else {
        format!("{} Mbps ({:.1} MB/s)", cli.max_mbps, cli.max_mbps as f64 / 8.0)
    };
    println!("============================================================");
    println!(" Wireless Block Bridge macOS Server (WBLK v{PROTOCOL_VERSION})");
    println!("============================================================");
    println!(" Listen UDP   : {bound_addr}");
    println!(" TX Pacing    : {pace_str}");
    println!(" LAN IPv4     : {lan_ip}:{}", bound_addr.port());
    println!(" Identity Key : {}", identity.path().display());
    println!(" Pin PubKey   : {}", identity.public_key_base64());
    println!(
        " UDP Buffers  : rx={} KiB, tx={} KiB",
        rcvbuf / 1024,
        sndbuf / 1024
    );
    println!(" Exported Drives:");
    for t in &targets {
        let gib = (t.total_blocks * BLOCK_SIZE as u64) as f64 / (1024.0 * 1024.0 * 1024.0);
        println!(
            "   drive_id={} | {:<18} | {} | {:.2} GiB ({} x 4KB) | {} | F_NOCACHE={}",
            t.drive_id,
            t.label,
            t.path.display(),
            gib,
            t.total_blocks,
            if t.read_only { "RO" } else { "RW" },
            t.nocache_active
        );
    }
    println!("============================================================");

    unsafe {
        libc::signal(
            libc::SIGINT,
            handle_signal as *const () as libc::sighandler_t,
        );
        libc::signal(
            libc::SIGTERM,
            handle_signal as *const () as libc::sighandler_t,
        );
    }

    let catalog: Vec<DriveCatalogEntry> = targets
        .iter()
        .map(|t| {
            let mut flags = 0u16;
            if t.read_only {
                flags |= DRIVE_FLAG_READ_ONLY;
            }
            if t.nocache_active {
                flags |= DRIVE_FLAG_O_DIRECT;
            }
            DriveCatalogEntry {
                drive_id: t.drive_id,
                flags,
                block_size: BLOCK_SIZE as u32,
                total_blocks: t.total_blocks,
                label: t.label.clone(),
            }
        })
        .collect();

    let mut sessions: HashMap<SocketAddr, ClientSession> = HashMap::new();
    let mut rx_buf = [0u8; 2048];
    let mut tx_buf = [0u8; MAX_UDP_PAYLOAD];
    let mut fallback_block = AlignedBlock::zeroed();
    let mut metrics = ServerMetrics::default();
    let mut last_metrics = Instant::now();
    let mut pacer = TokenBucketPacer::new(cli.max_mbps);

    while !GLOBAL_SHUTDOWN.load(Ordering::Relaxed) {
        if cli.metrics_interval_ms > 0
            && last_metrics.elapsed() >= Duration::from_millis(cli.metrics_interval_ms)
        {
            let dt = last_metrics.elapsed().as_secs_f64().max(1e-6);
            let tx_mbs = (metrics.bytes_read - metrics.last_bytes_read) as f64 / (1024.0 * 1024.0) / dt;
            let rx_mbs = (metrics.bytes_written - metrics.last_bytes_written) as f64 / (1024.0 * 1024.0) / dt;
            metrics.last_bytes_read = metrics.bytes_read;
            metrics.last_bytes_written = metrics.bytes_written;
            last_metrics = Instant::now();
            println!(
                "[METRICS] sessions={} tx_mbs={:.2} rx_mbs={:.2} read_blks={} write_blks={} nacks={} auth_fail={} replays={}",
                sessions.len(),
                tx_mbs,
                rx_mbs,
                metrics.blocks_read,
                metrics.blocks_written,
                metrics.nacks_handled,
                metrics.auth_failures,
                metrics.replays_dropped
            );
        }

        let (n, peer) = match sock.recv_from(&mut rx_buf) {
            Ok(v) => v,
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock
                    || e.kind() == io::ErrorKind::TimedOut
                    || e.kind() == io::ErrorKind::Interrupted =>
            {
                continue;
            }
            Err(e) => {
                eprintln!("recv_from error: {e}");
                break;
            }
        };

        let pkt = &mut rx_buf[..n];
        let Ok(hdr) = Header::parse(pkt) else {
            continue;
        };

        if hdr.msg_type == MsgType::HandshakeInit {
            if n != HANDSHAKE_INIT_SIZE {
                continue;
            }
            let active_id = if (hdr.chunk_idx as usize) < targets.len() {
                hdr.chunk_idx as usize
            } else {
                0
            };
            let target = &targets[active_id];
            let mut caps = CAP_MULTI_DRIVE_CATALOG;
            if target.read_only {
                caps |= CAP_READ_ONLY;
            }
            if target.nocache_active {
                caps |= CAP_O_DIRECT_ACTIVE;
            }
            let body = HandshakeBody {
                protocol_version: PROTOCOL_VERSION,
                max_window_blocks: MAX_WINDOW_BLOCKS as u16,
                block_size: BLOCK_SIZE as u32,
                total_blocks: target.total_blocks,
                chunks_per_block: CHUNKS_PER_BLOCK as u16,
                max_chunk_payload: CHUNK0_SIZE as u16,
                capabilities: caps,
                active_drive_id: target.drive_id,
                drives: catalog.clone(),
            };

            match identity.process_handshake(pkt, target.drive_id, &body) {
                Ok((resp, crypto)) => {
                    let fp = crypto.fingerprint_hex();
                    if !sessions.contains_key(&peer) && sessions.len() >= MAX_SESSIONS {
                        if let Some(oldest) = sessions
                            .iter()
                            .min_by_key(|(_, s)| s.last_seen)
                            .map(|(a, _)| *a)
                        {
                            sessions.remove(&oldest);
                        }
                    }
                    sessions.insert(
                        peer,
                        ClientSession {
                            drive_id: active_id,
                            crypto,
                            tx_ring: TxRingBuffer::new(),
                            write_reassembler: WriteReassembler::new(),
                            last_seen: Instant::now(),
                        },
                    );
                    println!(
                        "[WBLK] Session established with {peer} -> drive_id={} ({}) KeyFP={fp}",
                        target.drive_id, target.label
                    );
                    let _ = sock.send_to(&resp, peer);
                }
                Err(_) => {
                    metrics.auth_failures += 1;
                }
            }
            continue;
        }

        let Some(sess) = sessions.get_mut(&peer) else {
            metrics.auth_failures += 1;
            continue;
        };

        let (dec_hdr, pt) = match sess.crypto.open_frame_in_place(pkt) {
            Ok(v) => v,
            Err(OpenError::Replay) => {
                metrics.replays_dropped += 1;
                continue;
            }
            Err(OpenError::AuthFailed) | Err(OpenError::Protocol) => {
                metrics.auth_failures += 1;
                continue;
            }
        };

        sess.last_seen = Instant::now();
        let target = &targets[sess.drive_id];

        match dec_hdr.msg_type {
            MsgType::ReadReq => {
                let Ok(count) = decode_read_req(pt) else {
                    continue;
                };
                for b in 0..count {
                    let Some(lba) = dec_hdr.lba.checked_add(b as u32) else {
                        break;
                    };
                    if (lba as u64) >= target.total_blocks {
                        break;
                    }
                    let seq = dec_hdr.seq_id.wrapping_add(b as u32);
                    {
                        let slot_buf = sess.tx_ring.prepare_slot(seq, lba);
                        if target.read_block(lba, slot_buf).is_err() {
                            break;
                        }
                        sess.tx_ring.commit(seq, lba);
                    }
                    let Some(slot) = sess.tx_ring.get(seq) else {
                        continue;
                    };
                    metrics.bytes_read += BLOCK_SIZE as u64;
                    metrics.blocks_read += 1;

                    for c in 0..(CHUNKS_PER_BLOCK as u16) {
                        let Ok((off, len)) = chunk_range(c) else {
                            continue;
                        };
                        let flags = if c == 2 { FLAG_END_OF_BLOCK } else { 0 };
                        if let Ok(wlen) = sess.crypto.seal_frame_into(
                            MsgType::DataChunk,
                            flags,
                            c,
                            seq,
                            lba,
                            &slot.block.data[off..off + len],
                            &mut tx_buf,
                        ) {
                            pacer.consume_and_wait(wlen);
                            let _ = sock.send_to(&tx_buf[..wlen], peer);
                        }
                    }
                }
            }
            MsgType::NackBitmap => {
                let Ok(bm) = NackBitmap::from_bytes(dec_hdr.chunk_idx, pt) else {
                    continue;
                };
                metrics.nacks_handled += 1;
                let mut cached_fallback: Option<u32> = None;
                bm.for_each_missing(|b_off, c| {
                    let target_seq = dec_hdr.seq_id.wrapping_add(b_off as u32);
                    let Ok((off, len)) = chunk_range(c) else {
                        return;
                    };
                    let flags = if c == 2 { FLAG_END_OF_BLOCK } else { 0 };
                    let (target_lba, slice) = if let Some(slot) = sess.tx_ring.get(target_seq) {
                        (slot.lba, &slot.block.data[off..off + len])
                    } else {
                        let Some(lba) = dec_hdr.lba.checked_add(b_off as u32) else {
                            return;
                        };
                        if (lba as u64) >= target.total_blocks {
                            return;
                        }
                        if cached_fallback != Some(target_seq) {
                            if target.read_block(lba, &mut fallback_block).is_err() {
                                return;
                            }
                            cached_fallback = Some(target_seq);
                        }
                        (lba, &fallback_block.data[off..off + len])
                    };

                    if let Ok(wlen) = sess.crypto.seal_frame_into(
                        MsgType::DataChunk,
                        flags,
                        c,
                        target_seq,
                        target_lba,
                        slice,
                        &mut tx_buf,
                    ) {
                        pacer.consume_and_wait(wlen);
                        let _ = sock.send_to(&tx_buf[..wlen], peer);
                    }
                });
            }
            MsgType::WriteChunk => {
                if target.read_only {
                    send_write_ack(
                        &sock,
                        peer,
                        &mut sess.crypto,
                        dec_hdr.seq_id,
                        dec_hdr.lba,
                        WriteAckStatus::ReadOnly,
                        &mut tx_buf,
                    );
                    continue;
                }
                if (dec_hdr.lba as u64) >= target.total_blocks {
                    send_write_ack(
                        &sock,
                        peer,
                        &mut sess.crypto,
                        dec_hdr.seq_id,
                        dec_hdr.lba,
                        WriteAckStatus::OutOfRange,
                        &mut tx_buf,
                    );
                    continue;
                }

                match sess.write_reassembler.insert_chunk(
                    dec_hdr.seq_id,
                    dec_hdr.lba,
                    dec_hdr.chunk_idx,
                    dec_hdr.flags,
                    pt,
                ) {
                    WriteChunkOutcome::Pending | WriteChunkOutcome::InvalidChunkLen => {}
                    WriteChunkOutcome::MissingChunks(bm) => {
                        if let Ok(wlen) = sess.crypto.seal_frame_into(
                            MsgType::NackBitmap,
                            0,
                            bm.block_count,
                            dec_hdr.seq_id,
                            dec_hdr.lba,
                            bm.as_slice(),
                            &mut tx_buf,
                        ) {
                            let _ = sock.send_to(&tx_buf[..wlen], peer);
                        }
                    }
                    WriteChunkOutcome::Complete { lba, sync_flush } => {
                        let status = if let Some(blk) =
                            sess.write_reassembler.block_for_commit(dec_hdr.seq_id)
                        {
                            match target.write_block(lba, blk) {
                                Ok(()) => {
                                    if sync_flush && target.flush().is_err() {
                                        WriteAckStatus::IoError
                                    } else {
                                        metrics.bytes_written += BLOCK_SIZE as u64;
                                        metrics.blocks_written += 1;
                                        WriteAckStatus::Ok
                                    }
                                }
                                Err(_) => WriteAckStatus::IoError,
                            }
                        } else {
                            WriteAckStatus::IoError
                        };
                        sess.write_reassembler.clear_slot(dec_hdr.seq_id);
                        send_write_ack(
                            &sock,
                            peer,
                            &mut sess.crypto,
                            dec_hdr.seq_id,
                            lba,
                            status,
                            &mut tx_buf,
                        );
                    }
                }
            }
            MsgType::DataChunk
            | MsgType::WriteAck
            | MsgType::FileReq
            | MsgType::FileResp
            | MsgType::HandshakeInit
            | MsgType::HandshakeResp => {}
        }
    }

    println!("[WBLK] macOS server clean shutdown.");
}

fn send_write_ack(
    sock: &UdpSocket,
    peer: SocketAddr,
    crypto: &mut SessionCrypto,
    seq_id: u32,
    lba: u32,
    status: WriteAckStatus,
    tx_buf: &mut [u8],
) {
    let payload = encode_write_ack(status);
    if let Ok(wlen) = crypto.seal_frame_into(
        MsgType::WriteAck,
        0,
        0,
        seq_id,
        lba,
        &payload,
        tx_buf,
    ) {
        let _ = sock.send_to(&tx_buf[..wlen], peer);
    }
}
