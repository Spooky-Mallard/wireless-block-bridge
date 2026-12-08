use std::net::SocketAddr;
use std::path::PathBuf;
use std::process;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use clap::Parser;

use wblk_server::crypto::IdentityKey;
use wblk_server::protocol::{DEFAULT_MAX_MBPS, DEFAULT_PORT};
use wblk_server::server::{run_server, ServerConfig, TargetSpec};
use wblk_server::storage::discover_local_drives;

static GLOBAL_SHUTDOWN: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_signal(_sig: libc::c_int) {
    GLOBAL_SHUTDOWN.store(true, Ordering::SeqCst);
}

#[derive(Parser, Debug)]
#[command(
    name = "wblk-server",
    about = "Secure O_DIRECT raw block storage UDP server (WBLK v1)"
)]
struct Cli {
    /// Block device or partition to expose (repeatable, e.g. --device /dev/nvme0n1p3 --device /dev/sda2)
    #[arg(long = "device", value_name = "PATH")]
    devices: Vec<PathBuf>,

    /// Create/open a sparse raw image file for safe testing (default 1024 MiB)
    #[arg(long = "test-image", value_name = "PATH")]
    test_image: Option<PathBuf>,

    /// Mounted directory to expose in safe RW file mode (e.g. Linux kernel ntfs3 mount)
    #[arg(long = "share", value_name = "PATH")]
    shares: Vec<PathBuf>,

    /// Size in MiB when creating a new --test-image
    #[arg(long = "test-image-size-mb", default_value_t = 1024)]
    test_image_size_mb: u64,

    /// List local block devices/partitions and their mount safety guard status, then exit
    #[arg(long = "list-drives")]
    list_drives: bool,

    /// UDP bind address and port
    #[arg(long = "bind", default_value_t = format!("0.0.0.0:{DEFAULT_PORT}"))]
    bind: String,

    /// Path to persistent 32-byte Ed25519 identity seed
    #[arg(long = "identity-key", value_name = "PATH")]
    identity_key: Option<PathBuf>,

    /// Expose all target drives read-only
    #[arg(long = "read-only")]
    read_only: bool,

    /// Override mounted-partition / active-swap safety guard (DANGEROUS)
    #[arg(long = "allow-mounted")]
    allow_mounted: bool,

    /// Allow falling back to buffered I/O if filesystem rejects O_DIRECT
    #[arg(long = "allow-buffered-fallback")]
    allow_buffered_fallback: bool,

    /// Throughput metrics print interval in milliseconds (0 disables)
    #[arg(long = "metrics-interval-ms", default_value_t = 2000)]
    metrics_interval_ms: u64,

    /// Server TX rate limit in Mbps via token bucket (0 = uncapped)
    #[arg(long = "max-mbps", default_value_t = DEFAULT_MAX_MBPS)]
    max_mbps: u32,
}

fn main() {
    let cli = Cli::parse();

    if cli.list_drives {
        println!("=== Local Block Devices & Mount Safety Guard Status ===");
        for d in discover_local_drives() {
            let gib = (d.size_bytes as f64) / (1024.0 * 1024.0 * 1024.0);
            let lbl = d.label.as_deref().unwrap_or("-");
            let status = d
                .protected_reason
                .as_deref()
                .map(|r| format!("PROTECTED ({r})"))
                .unwrap_or_else(|| "SAFE (unmounted)".to_string());
            println!(
                "  {:<15} | {:>8.2} GiB | label={:<18} | {}",
                d.path.display(),
                gib,
                lbl,
                status
            );
        }
        return;
    }

    let mut targets: Vec<TargetSpec> = cli
        .devices
        .into_iter()
        .map(|path| TargetSpec::Device { path, label: None })
        .collect();

    if let Some(img_path) = cli.test_image {
        targets.push(TargetSpec::TestImage {
            path: img_path,
            size_mb: cli.test_image_size_mb,
            label: None,
        });
    }

    for path in cli.shares {
        targets.push(TargetSpec::Share { path, label: None });
    }

    if targets.is_empty() {
        eprintln!(
            "Error: specify at least one --device <PATH>, --share <DIR>, or --test-image <PATH> (or pass --list-drives)."
        );
        process::exit(2);
    }

    let bind_addr: SocketAddr = cli.bind.parse().unwrap_or_else(|e| {
        eprintln!("Invalid --bind address '{}': {e}", cli.bind);
        process::exit(2);
    });

    let identity_key_path = cli.identity_key.unwrap_or_else(IdentityKey::default_path);

    let config = ServerConfig {
        bind_addr,
        targets,
        identity_key_path,
        read_only: cli.read_only,
        allow_mounted: cli.allow_mounted,
        allow_buffered_fallback: cli.allow_buffered_fallback,
        metrics_interval_ms: cli.metrics_interval_ms,
        max_mbps: cli.max_mbps,
        quiet: false,
    };

    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_watcher = Arc::clone(&shutdown);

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

    // Relay GLOBAL_SHUTDOWN into the Arc<AtomicBool> expected by run_server.
    std::thread::spawn(move || {
        while !GLOBAL_SHUTDOWN.load(Ordering::Relaxed) {
            if shutdown_watcher.load(Ordering::Relaxed) {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        shutdown_watcher.store(true, Ordering::SeqCst);
    });

    if let Err(err) = run_server(config, Arc::clone(&shutdown), None, None) {
        eprintln!("wblk-server error: {err}");
        process::exit(1);
    }
    println!("\n[WBLK] Clean shutdown complete.");
}
