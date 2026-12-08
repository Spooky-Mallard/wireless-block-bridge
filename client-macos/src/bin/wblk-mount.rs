//! `wblk-mount`: Userspace loopback mount daemon for Wireless Block Bridge (`WBLK` v1).
//!
//! Defaults to a pure-Rust RFC 1813 NFSv3 + MOUNTv3 loopback server mounted natively via
//! `/sbin/mount_nfs` (zero kernel extensions, zero Recovery Mode reboot).

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use clap::{Parser, ValueEnum};

use wblk_client::client::{ClientConfig, WblkClient};
use wblk_client::crypto::parse_pubkey_base64;
use wblk_client::known_servers::KnownServers;
use wblk_client::nfs::{mount_macos_nfs, unmount_macos_nfs, NfsLoopbackServer};
use wblk_client::prefetch::PrefetchBlockStore;
use wblk_client::protocol::{DEFAULT_PORT, DRIVE_FLAG_O_DIRECT, DRIVE_FLAG_READ_ONLY};
use wblk_client::storage::BlockStore;

static GLOBAL_SHUTDOWN: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_signal(_sig: libc::c_int) {
    GLOBAL_SHUTDOWN.store(true, Ordering::SeqCst);
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum MountBackend {
    Nfs,
    Fuse,
}

#[derive(Parser, Debug)]
#[command(
    name = "wblk-mount",
    about = "Userspace loopback filesystem daemon for Wireless Block Bridge (WBLK v1)"
)]
struct Cli {
    /// Linux WBLK server IPv4/IPv6 address and UDP port
    #[arg(long = "server", default_value_t = format!("192.168.100.118:{DEFAULT_PORT}"))]
    server: String,

    /// Server Ed25519 public key in Base64 (saved to known_servers after verified handshake)
    #[arg(long = "server-pubkey", value_name = "BASE64")]
    server_pubkey: Option<String>,

    /// Trust server key on first use if not yet present in known_servers
    #[arg(long = "tofu")]
    tofu: bool,

    /// Replace existing pinned key in known_servers when --server-pubkey differs
    #[arg(long = "replace-key")]
    replace_key: bool,

    /// Path to pinned known_servers file
    #[arg(long = "known-servers", value_name = "PATH")]
    known_servers: Option<PathBuf>,

    /// Drive ID to attach from the server catalog
    #[arg(long = "drive-id", default_value_t = 0)]
    drive_id: u16,

    /// Connect, print the server's exported drive catalog, and exit
    #[arg(long = "list-drives")]
    list_drives: bool,

    /// Local directory to mount the loopback volume on
    #[arg(long = "mountpoint", default_value = "/tmp/wblk-mnt")]
    mountpoint: PathBuf,

    /// Mount backend (pure-Rust NFSv3 loopback by default; fuse requires --features fuse)
    #[arg(long = "backend", value_enum, default_value_t = MountBackend::Nfs)]
    backend: MountBackend,

    /// Loopback TCP port for NFSv3 server (0 = ephemeral)
    #[arg(long = "port", default_value_t = 0)]
    port: u16,

    /// Start the NFSv3 loopback server without calling /sbin/mount_nfs
    #[arg(long = "no-auto-mount")]
    no_auto_mount: bool,

    /// Force read-only mount even if server allows writes
    #[arg(long = "read-only")]
    read_only: bool,

    /// Disable the 32-block sequential read-ahead prefetcher
    #[arg(long = "no-prefetch")]
    no_prefetch: bool,

    /// Max blocks in flight per window (1..=128)
    #[arg(long = "window", default_value_t = 128)]
    window: usize,
}

fn main() {
    let cli = Cli::parse();

    let server_addr: SocketAddr = cli.server.parse().unwrap_or_else(|e| {
        eprintln!("Invalid --server address '{}': {e}", cli.server);
        process::exit(2);
    });

    let server_pubkey = cli.server_pubkey.as_deref().map(|s| {
        parse_pubkey_base64(s).unwrap_or_else(|e| {
            eprintln!("Invalid --server-pubkey: {e}");
            process::exit(2);
        })
    });

    let mut cfg = ClientConfig::new(server_addr);
    cfg.desired_drive_id = cli.drive_id;
    cfg.server_pubkey = server_pubkey;
    cfg.tofu = cli.tofu;
    cfg.replace_key = cli.replace_key;
    cfg.window_blocks = cli.window.clamp(1, 128);
    cfg.force_read_only = cli.read_only;
    if let Some(ks) = cli.known_servers {
        cfg.known_servers_path = ks;
    }

    let client = match WblkClient::connect(cfg) {
        Ok(c) => Arc::new(c),
        Err(e) => {
            eprintln!("Connection failed: {e}");
            process::exit(1);
        }
    };

    let info = client.info();

    if cli.list_drives {
        println!("=== Remote WBLK Exported Drives ({server_addr}) ===");
        println!("Server PubKey : {}", info.server_pubkey_base64);
        println!("Session FP    : {}", info.session_fingerprint);
        for d in &info.catalog {
            let gib = (d.total_blocks as f64 * d.block_size as f64) / (1024.0 * 1024.0 * 1024.0);
            let mode = if (d.flags & DRIVE_FLAG_READ_ONLY) != 0 {
                "RO"
            } else {
                "RW"
            };
            let odirect = (d.flags & DRIVE_FLAG_O_DIRECT) != 0;
            println!(
                "  drive_id={} | {:<20} | {:>8.2} GiB ({} x {}B) | {} | O_DIRECT={}",
                d.drive_id, d.label, gib, d.total_blocks, d.block_size, mode, odirect
            );
        }
        return;
    }

    let store: Arc<dyn BlockStore> = if cli.no_prefetch {
        client
    } else {
        Arc::new(PrefetchBlockStore::new(client))
    };

    let known_path = KnownServers::default_path();
    println!("============================================================");
    println!(" Wireless Block Bridge Client (wblk-mount)");
    println!("============================================================");
    println!(" Server       : {server_addr}");
    println!(" Pinned Key   : {}", info.server_pubkey_base64);
    println!(" Known Store  : {}", known_path.display());
    println!(" Session FP   : {}", info.session_fingerprint);
    println!(
        " UDP Buffers  : rx={} KiB, tx={} KiB (maxsockbuf={} KiB)",
        info.socket_bufs.rcvbuf_bytes / 1024,
        info.socket_bufs.sndbuf_bytes / 1024,
        info.socket_bufs.maxsockbuf_bytes / 1024
    );
    println!(
        " Active Drive : id={} ({}) | {:.2} GiB | {} | ReadAhead={}",
        info.drive_id,
        info.label,
        (info.total_bytes() as f64) / (1024.0 * 1024.0 * 1024.0),
        if info.read_only { "RO" } else { "RW" },
        !cli.no_prefetch
    );

    match cli.backend {
        MountBackend::Fuse => {
            #[cfg(feature = "fuse")]
            {
                println!(" Backend      : macFUSE ({})", cli.mountpoint.display());
                println!("============================================================");
                if let Err(e) =
                    wblk_client::fuse_backend::mount_fuse(store, &cli.mountpoint, info.read_only)
                {
                    eprintln!("macFUSE mount error: {e}");
                    process::exit(1);
                }
            }
            #[cfg(not(feature = "fuse"))]
            {
                eprintln!(
                    "Error: macFUSE backend was not compiled. Rebuild with `--features fuse` or use `--backend nfs`."
                );
                process::exit(2);
            }
        }
        MountBackend::Nfs => {
            let mut nfs = match NfsLoopbackServer::start(Arc::clone(&store), cli.port) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("Failed to start NFSv3 loopback server: {e}");
                    process::exit(1);
                }
            };
            let port = nfs.port();
            let img_name = nfs.img_name().to_string();
            let img_path = cli.mountpoint.join(&img_name);

            println!(" Backend      : NFSv3 Loopback (127.0.0.1:{port})");
            println!(" Exposed File : {}", img_path.display());
            println!(" Raw Disk Tip : hdiutil attach -imagekey diskimage-class=CRawDiskImage \"{}\"", img_path.display());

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

            let mut mounted = false;
            if cli.no_auto_mount {
                let ro_flag = if info.read_only { ",rdonly" } else { "" };
                println!(
                    " Manual Mount : /sbin/mount_nfs -o nolocks,vers=3,tcp,port={port},mountport={port},rsize=262144,wsize=131072,soft,timeo=50{ro_flag} 127.0.0.1:/ \"{}\"",
                    cli.mountpoint.display()
                );
            } else {
                match mount_macos_nfs(port, &cli.mountpoint, info.read_only) {
                    Ok(()) => {
                        mounted = true;
                        println!(" Mounted At   : {}", cli.mountpoint.display());
                    }
                    Err(e) => {
                        eprintln!("Auto-mount failed: {e}");
                        nfs.stop();
                        process::exit(1);
                    }
                }
            }
            println!("============================================================");
            println!("Press Ctrl+C to unmount and exit cleanly.");

            while !GLOBAL_SHUTDOWN.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_millis(100));
            }

            println!("\n[WBLK] Shutting down...");
            if mounted {
                if let Err(e) = unmount_macos_nfs(&cli.mountpoint) {
                    eprintln!("[WBLK] Unmount warning: {e}");
                } else {
                    println!("[WBLK] Unmounted {}", cli.mountpoint.display());
                }
            }
            nfs.stop();

            let stats = store.stats();
            println!(
                "[WBLK] Stats: read={} MiB, write={} MiB, nacks_sent={}, retransmits={}, rekeys={}, auth_fail={}, replays={}",
                stats.bytes_read / (1024 * 1024),
                stats.bytes_written / (1024 * 1024),
                stats.nacks_sent,
                stats.retransmits_sent,
                stats.rekeys,
                stats.auth_failures,
                stats.replays_dropped
            );
        }
    }
}
