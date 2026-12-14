//! `wblk-mount`: Userspace loopback mount daemon for Wireless Block Bridge (`WBLK` v1).
//!
//! Defaults to a pure-Rust RFC 1813 NFSv3 + MOUNTv3 loopback server mounted natively via
//! `/sbin/mount_nfs` (zero kernel extensions, zero Recovery Mode reboot).
//! Supports mounting a single `--drive-id` or `--all-drives` under their original drive names.

use std::collections::HashSet;
use std::io;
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
use wblk_client::nfs::{mount_macos_nfs, unmount_macos_nfs, ActiveNfsMode, NfsLoopbackServer, NfsMountMode};
use wblk_client::prefetch::PrefetchBlockStore;
use wblk_client::protocol::{
    DEFAULT_PORT, DEFAULT_WINDOW_BLOCKS, DRIVE_FLAG_FILE_MODE, DRIVE_FLAG_O_DIRECT,
    DRIVE_FLAG_READ_ONLY,
};
use wblk_client::storage::{BlockStore, DriveInfo};

static GLOBAL_SHUTDOWN: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_signal(_sig: libc::c_int) {
    GLOBAL_SHUTDOWN.store(true, Ordering::SeqCst);
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum MountBackend {
    Nfs,
    Fuse,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliMountMode {
    Auto,
    Ntfs,
    Raw,
}

impl From<CliMountMode> for NfsMountMode {
    fn from(m: CliMountMode) -> Self {
        match m {
            CliMountMode::Auto => NfsMountMode::Auto,
            CliMountMode::Ntfs => NfsMountMode::Ntfs,
            CliMountMode::Raw => NfsMountMode::Raw,
        }
    }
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

    /// Mount every exported drive in the server catalog under `<mountpoint>/<Original Name>`
    #[arg(long = "all-drives")]
    all_drives: bool,

    /// Connect, print the server's exported drive catalog, and exit
    #[arg(long = "list-drives")]
    list_drives: bool,

    /// Local directory to mount the loopback volume(s) on
    #[arg(long = "mountpoint", default_value = "/tmp/wblk-mnt")]
    mountpoint: PathBuf,

    /// Mount backend (pure-Rust NFSv3 loopback by default; fuse requires --features fuse)
    #[arg(long = "backend", value_enum, default_value_t = MountBackend::Nfs)]
    backend: MountBackend,

    /// Loopback TCP port for single-drive NFSv3 server (0 = ephemeral)
    #[arg(long = "port", default_value_t = 0)]
    port: u16,

    /// Start the NFSv3 loopback server without calling /sbin/mount_nfs
    #[arg(long = "no-auto-mount")]
    no_auto_mount: bool,

    /// Force read-only mount even if server allows writes
    #[arg(long = "read-only")]
    read_only: bool,

    /// Disable the 64-block sequential read-ahead prefetcher
    #[arg(long = "no-prefetch")]
    no_prefetch: bool,

    /// Mount mode: 'auto' uses direct userspace NTFS for RO (bypassing Tuxera/diskimagesiod) & hardened raw for RW
    #[arg(long = "mode", value_enum, default_value_t = CliMountMode::Auto)]
    mode: CliMountMode,

    /// Max blocks in flight per window (1..=128)
    #[arg(long = "window", default_value_t = DEFAULT_WINDOW_BLOCKS)]
    window: usize,
}

struct MountedShare {
    info: DriveInfo,
    store: Arc<dyn BlockStore>,
    nfs: NfsLoopbackServer,
    mountpoint: PathBuf,
    mounted: bool,
}

fn make_client_cfg(cli: &Cli, server_addr: SocketAddr, server_pubkey: Option<[u8; 32]>, drive_id: u16) -> ClientConfig {
    let mut cfg = ClientConfig::new(server_addr);
    cfg.desired_drive_id = drive_id;
    cfg.server_pubkey = server_pubkey;
    cfg.tofu = cli.tofu;
    cfg.replace_key = cli.replace_key;
    cfg.window_blocks = cli.window.clamp(1, 128);
    cfg.force_read_only = cli.read_only;
    if let Some(ref ks) = cli.known_servers {
        cfg.known_servers_path = ks.clone();
    }
    cfg
}

fn wrap_store(client: Arc<WblkClient>, no_prefetch: bool) -> Arc<dyn BlockStore> {
    if no_prefetch {
        client
    } else {
        Arc::new(PrefetchBlockStore::new(client))
    }
}

fn unique_dir_name(base: &str, used: &mut HashSet<String>, drive_id: u16) -> String {
    if used.insert(base.to_string()) {
        return base.to_string();
    }
    let candidate = format!("{base} ({drive_id})");
    used.insert(candidate.clone());
    candidate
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

    let initial_drive = if cli.all_drives { 0 } else { cli.drive_id };
    let first_cfg = make_client_cfg(&cli, server_addr, server_pubkey, initial_drive);
    let first_client = match WblkClient::connect(first_cfg) {
        Ok(c) => Arc::new(c),
        Err(e) => {
            eprintln!("Connection failed: {e}");
            process::exit(1);
        }
    };

    let first_info = first_client.info();

    if cli.list_drives {
        println!("=== Remote WBLK Exported Drives ({server_addr}) ===");
        println!("Server PubKey : {}", first_info.server_pubkey_base64);
        println!("Session FP    : {}", first_info.session_fingerprint);
        for d in &first_info.catalog {
            let gib = (d.total_blocks as f64 * d.block_size as f64) / (1024.0 * 1024.0 * 1024.0);
            let mode = if (d.flags & DRIVE_FLAG_READ_ONLY) != 0 {
                "RO"
            } else {
                "RW"
            };
            let odirect = (d.flags & DRIVE_FLAG_O_DIRECT) != 0;
            let file_mode = (d.flags & DRIVE_FLAG_FILE_MODE) != 0;
            let backend = if file_mode {
                "FILE-SHARE".to_string()
            } else {
                format!("O_DIRECT={odirect}")
            };
            println!(
                "  drive_id={} | {:<20} | {:>8.2} GiB ({} x {}B) | {} | {}",
                d.drive_id, d.label, gib, d.total_blocks, d.block_size, mode, backend
            );
        }
        return;
    }

    if cli.all_drives && !matches!(cli.backend, MountBackend::Nfs) {
        eprintln!("Error: --all-drives currently supports the default `--backend nfs` mode.");
        process::exit(2);
    }

    if matches!(cli.backend, MountBackend::Fuse) {
        #[cfg(feature = "fuse")]
        {
            let store = wrap_store(first_client, cli.no_prefetch);
            println!("============================================================");
            println!(" Wireless Block Bridge Client (wblk-mount / macFUSE)");
            println!("============================================================");
            println!(" Server       : {server_addr}");
            println!(" Active Drive : id={} ({})", first_info.drive_id, first_info.label);
            println!(" Mountpoint   : {}", cli.mountpoint.display());
            println!("============================================================");
            if let Err(e) =
                wblk_client::fuse_backend::mount_fuse(store, &cli.mountpoint, first_info.read_only)
            {
                eprintln!("macFUSE mount error: {e}");
                process::exit(1);
            }
            return;
        }
        #[cfg(not(feature = "fuse"))]
        {
            eprintln!(
                "Error: macFUSE backend was not compiled. Rebuild with `--features fuse` or use `--backend nfs`."
            );
            process::exit(2);
        }
    }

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

    let known_path = cli
        .known_servers
        .clone()
        .unwrap_or_else(KnownServers::default_path);
    println!("============================================================");
    println!(" Wireless Block Bridge Client (wblk-mount)");
    println!("============================================================");
    println!(" Server       : {server_addr}");
    println!(" Pinned Key   : {}", first_info.server_pubkey_base64);
    println!(" Known Store  : {}", known_path.display());
    println!(
        " UDP Buffers  : rx={} KiB, tx={} KiB (maxsockbuf={} KiB)",
        first_info.socket_bufs.rcvbuf_bytes / 1024,
        first_info.socket_bufs.sndbuf_bytes / 1024,
        first_info.socket_bufs.maxsockbuf_bytes / 1024
    );

    let mut shares: Vec<MountedShare> = Vec::new();
    let mut used_names = HashSet::new();

    if cli.all_drives {
        if let Err(e) = std::fs::create_dir_all(&cli.mountpoint) {
            eprintln!("Failed to create base mountpoint {}: {e}", cli.mountpoint.display());
            process::exit(1);
        }

        let catalog = first_info.catalog.clone();
        let mut first_opt = Some(first_client);

        for entry in catalog {
            let client = if entry.drive_id == initial_drive {
                first_opt.take().unwrap()
            } else {
                let mut cfg = make_client_cfg(&cli, server_addr, server_pubkey, entry.drive_id);
                // Key is already verified/pinned from first handshake if --tofu was used.
                cfg.tofu = false;
                match WblkClient::connect(cfg) {
                    Ok(c) => Arc::new(c),
                    Err(e) => {
                        eprintln!("Failed to attach drive_id={} ({}): {e}", entry.drive_id, entry.label);
                        cleanup_shares(&mut shares);
                        process::exit(1);
                    }
                }
            };

            let info = client.info();
            let (store, nfs_res): (Arc<dyn BlockStore>, io::Result<NfsLoopbackServer>) =
                if info.file_mode {
                    let s: Arc<dyn BlockStore> = Arc::clone(&client) as Arc<dyn BlockStore>;
                    let n = NfsLoopbackServer::start_file_share(client, 0);
                    (s, n)
                } else {
                    let s = wrap_store(client, cli.no_prefetch);
                    let n = NfsLoopbackServer::start_with_mode(Arc::clone(&s), 0, cli.mode.into());
                    (s, n)
                };
            let nfs = match nfs_res {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("Failed to start NFSv3 server for drive {}: {e}", info.drive_id);
                    cleanup_shares(&mut shares);
                    process::exit(1);
                }
            };
            let dir_name = unique_dir_name(&info.display_dir_name(), &mut used_names, info.drive_id);
            let mp = cli.mountpoint.join(&dir_name);
            let port = nfs.port();
            let active_mode = nfs.active_mode();
            let eff_ro = nfs.is_read_only();
            let img_path = mp.join(nfs.img_name());

            let mounted = if cli.no_auto_mount {
                false
            } else {
                match mount_macos_nfs(port, &mp, eff_ro) {
                    Ok(()) => true,
                    Err(e) => {
                        eprintln!("Auto-mount failed at {}: {e}", mp.display());
                        let mut failed_nfs = nfs;
                        failed_nfs.stop();
                        cleanup_shares(&mut shares);
                        process::exit(1);
                    }
                }
            };

            println!(
                " Drive {:>2}     : {} | {:.2} GiB | {} | {} | 127.0.0.1:{port} -> {}",
                info.drive_id,
                info.label,
                (info.total_bytes() as f64) / (1024.0 * 1024.0 * 1024.0),
                if eff_ro { "RO" } else { "RW" },
                match active_mode {
                    ActiveNfsMode::FileShare => "File Share",
                    ActiveNfsMode::Ntfs => "Direct NTFS",
                    ActiveNfsMode::Raw => "Raw Image",
                },
                mp.display()
            );
            if active_mode == ActiveNfsMode::Raw {
                println!("   Image      : {}", img_path.display());
            }

            shares.push(MountedShare {
                info,
                store,
                nfs,
                mountpoint: mp,
                mounted,
            });
        }
    } else {
        let (store, nfs_res): (Arc<dyn BlockStore>, io::Result<NfsLoopbackServer>) =
            if first_info.file_mode {
                let s: Arc<dyn BlockStore> = Arc::clone(&first_client) as Arc<dyn BlockStore>;
                let n = NfsLoopbackServer::start_file_share(first_client, cli.port);
                (s, n)
            } else {
                let s = wrap_store(first_client, cli.no_prefetch);
                let n = NfsLoopbackServer::start_with_mode(
                    Arc::clone(&s),
                    cli.port,
                    cli.mode.into(),
                );
                (s, n)
            };
        let nfs = match nfs_res {
            Ok(s) => s,
            Err(e) => {
                eprintln!("Failed to start NFSv3 loopback server: {e}");
                process::exit(1);
            }
        };
        let port = nfs.port();
        let active_mode = nfs.active_mode();
        let eff_ro = nfs.is_read_only();
        let img_path = cli.mountpoint.join(nfs.img_name());

        let mounted = if cli.no_auto_mount {
            let ro_flag = if eff_ro { ",rdonly" } else { "" };
            println!(
                " Manual Mount : /sbin/mount_nfs -o nolocks,vers=3,tcp,port={port},mountport={port},rsize=1048576,wsize=1048576,readahead=4,soft,intr,dumbtimer,timeo=150,retrans=3,deadtimeout=0{ro_flag} 127.0.0.1:/ \"{}\"",
                cli.mountpoint.display()
            );
            false
        } else {
            match mount_macos_nfs(port, &cli.mountpoint, eff_ro) {
                Ok(()) => true,
                Err(e) => {
                    eprintln!("Auto-mount failed: {e}");
                    let mut failed_nfs = nfs;
                    failed_nfs.stop();
                    process::exit(1);
                }
            }
        };

        println!(
            " Active Drive : id={} ({}) | {:.2} GiB | {} | Mode={} | ReadAhead={}",
            first_info.drive_id,
            first_info.label,
            (first_info.total_bytes() as f64) / (1024.0 * 1024.0 * 1024.0),
            if eff_ro { "RO" } else { "RW" },
            match active_mode {
                ActiveNfsMode::FileShare => "Server-Side File Share (Kernel ntfs3 safe RW)",
                ActiveNfsMode::Ntfs => "Direct Userspace NTFS (zero Tuxera/diskimagesiod)",
                ActiveNfsMode::Raw => "Hardened Raw Block Image",
            },
            !cli.no_prefetch
        );
        println!(" Backend      : NFSv3 Loopback (127.0.0.1:{port})");
        if active_mode == ActiveNfsMode::Raw {
            println!(" Exposed File : {}", img_path.display());
            println!(
                " Raw Disk Tip : hdiutil attach -imagekey diskimage-class=CRawDiskImage \"{}\"",
                img_path.display()
            );
        }
        if mounted {
            println!(" Mounted At   : {}", cli.mountpoint.display());
        }

        shares.push(MountedShare {
            info: first_info,
            store,
            nfs,
            mountpoint: cli.mountpoint.clone(),
            mounted,
        });
    }

    println!("============================================================");
    println!("Press Ctrl+C to unmount and exit cleanly.");

    while !GLOBAL_SHUTDOWN.load(Ordering::Relaxed) {
        std::thread::sleep(Duration::from_millis(100));
    }

    println!("\n[WBLK] Shutting down...");
    cleanup_shares(&mut shares);
}

fn cleanup_shares(shares: &mut Vec<MountedShare>) {
    for share in shares.iter_mut() {
        if share.mounted {
            if let Err(e) = unmount_macos_nfs(&share.mountpoint) {
                eprintln!("[WBLK] Unmount warning ({}): {e}", share.mountpoint.display());
            } else {
                println!("[WBLK] Unmounted {}", share.mountpoint.display());
            }
            share.mounted = false;
        }
        share.nfs.stop();
        let stats = share.store.stats();
        println!(
            "[WBLK] Drive {} ({}) stats: read={} MiB, write={} MiB, nacks_sent={}, retx={}, rekeys={}, auth_fail={}, replays={}",
            share.info.drive_id,
            share.info.label,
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
