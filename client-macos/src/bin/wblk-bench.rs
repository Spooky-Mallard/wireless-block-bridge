//! `wblk-bench`: Direct encrypted UDP benchmark CLI for Wireless Block Bridge (`WBLK` v1).
//!
//! Performs the 1-RTT X25519 + Ed25519 handshake and measures sequential & random
//! 4 KB / 1 MB read and write throughput (MB/s, IOPS), RTT latency percentiles,
//! NACK recovery counts, and packet loss.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process;
use std::sync::Arc;
use std::time::{Duration, Instant};

use clap::Parser;

use wblk_client::client::{ClientConfig, WblkClient};
use wblk_client::crypto::parse_pubkey_base64;
use wblk_client::prefetch::PrefetchBlockStore;
use wblk_client::protocol::{
    AlignedBlock, BLOCK_SIZE, CHUNKS_PER_BLOCK, DEFAULT_PORT, DEFAULT_WINDOW_BLOCKS,
    DRIVE_FLAG_FILE_MODE, DRIVE_FLAG_O_DIRECT, DRIVE_FLAG_READ_ONLY,
};
use wblk_client::storage::{BlockStore, ClientStats};

#[derive(Parser, Debug)]
#[command(
    name = "wblk-bench",
    about = "Direct encrypted UDP benchmark CLI for Wireless Block Bridge (WBLK v1)"
)]
struct Cli {
    /// Linux WBLK server IPv4/IPv6 address and UDP port
    #[arg(long = "server", default_value_t = format!("192.168.100.118:{DEFAULT_PORT}"))]
    server: String,

    /// Server Ed25519 public key in Base64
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

    /// Drive ID to benchmark
    #[arg(long = "drive-id", default_value_t = 0)]
    drive_id: u16,

    /// Connect, print the server's exported drive catalog, and exit
    #[arg(long = "list-drives")]
    list_drives: bool,

    /// Sequential benchmark transfer size in MiB per phase
    #[arg(long = "size-mb", default_value_t = 64)]
    size_mb: usize,

    /// Number of random 4 KB operations per phase
    #[arg(long = "rand-4k-ops", default_value_t = 1000)]
    rand_4k_ops: usize,

    /// Number of random 1 MB operations per phase
    #[arg(long = "rand-1m-ops", default_value_t = 32)]
    rand_1m_ops: usize,

    /// Sliding window size in blocks (1..=128)
    #[arg(long = "window", default_value_t = DEFAULT_WINDOW_BLOCKS)]
    window: usize,

    /// Skip write benchmarks (safe read-only mode)
    #[arg(long = "read-only")]
    read_only: bool,

    /// Enable the 32-block sequential read-ahead prefetcher
    #[arg(long = "prefetch")]
    prefetch: bool,

    /// Verify deterministic payload bytes during write-then-read verification
    #[arg(long = "verify")]
    verify: bool,

    /// Starting LBA offset for benchmarks
    #[arg(long = "start-lba", default_value_t = 0)]
    start_lba: u32,
}

struct PhaseResult {
    name: &'static str,
    bytes: u64,
    ops: usize,
    elapsed: Duration,
    latencies_ms: Vec<f64>,
    nacks_sent: u64,
    retransmits: u64,
    loss_pct: f64,
}

impl PhaseResult {
    fn print_row(&mut self) {
        let secs = self.elapsed.as_secs_f64().max(1e-9);
        let mb_s = (self.bytes as f64) / (1024.0 * 1024.0) / secs;
        let iops = (self.ops as f64) / secs;

        self.latencies_ms
            .sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
        let avg = if self.latencies_ms.is_empty() {
            0.0
        } else {
            self.latencies_ms.iter().sum::<f64>() / self.latencies_ms.len() as f64
        };
        let p50 = percentile(&self.latencies_ms, 0.50);
        let p95 = percentile(&self.latencies_ms, 0.95);
        let p99 = percentile(&self.latencies_ms, 0.99);

        println!(
            "  {:<18} | {:>8.2} MB/s | {:>8.1} ops/s | avg={:>6.2} p50={:>6.2} p95={:>6.2} p99={:>6.2} ms | nacks={:<4} retx={:<4} loss={:>5.2}%",
            self.name, mb_s, iops, avg, p50, p95, p99, self.nacks_sent, self.retransmits, self.loss_pct
        );
    }
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() - 1) as f64 * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

fn fill_pattern(buf: &mut [AlignedBlock], base_lba: u32) {
    for (i, blk) in buf.iter_mut().enumerate() {
        let lba = base_lba + i as u32;
        let tag = lba.to_le_bytes();
        for (j, byte) in blk.data.iter_mut().enumerate() {
            *byte = tag[j % 4] ^ ((j >> 3) as u8);
        }
    }
}

fn verify_pattern(buf: &[AlignedBlock], base_lba: u32) -> Result<(), String> {
    for (i, blk) in buf.iter().enumerate() {
        let lba = base_lba + i as u32;
        let tag = lba.to_le_bytes();
        for (j, &byte) in blk.data.iter().enumerate() {
            let expected = tag[j % 4] ^ ((j >> 3) as u8);
            if byte != expected {
                return Err(format!(
                    "data mismatch at lba={lba} byte={j}: expected 0x{expected:02x}, got 0x{byte:02x}"
                ));
            }
        }
    }
    Ok(())
}

struct Xorshift64(u64);

impl Xorshift64 {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
}

fn run_seq_read(
    store: &dyn BlockStore,
    start_lba: u32,
    total_blocks: usize,
    chunk_blocks: usize,
    name: &'static str,
    verify: bool,
) -> PhaseResult {
    let before = store.stats();
    let mut buf = vec![AlignedBlock::zeroed(); chunk_blocks];
    let mut latencies = Vec::new();
    let mut done = 0usize;
    let t0 = Instant::now();

    while done < total_blocks {
        let n = (total_blocks - done).min(chunk_blocks);
        let lba = start_lba + done as u32;
        let op_start = Instant::now();
        if let Err(e) = store.read_blocks(lba, &mut buf[..n]) {
            eprintln!("Benchmark {name} failed at lba={lba}: {e}");
            process::exit(1);
        }
        latencies.push(op_start.elapsed().as_secs_f64() * 1000.0);
        if verify {
            if let Err(e) = verify_pattern(&buf[..n], lba) {
                eprintln!("Verification failed in {name}: {e}");
                process::exit(1);
            }
        }
        done += n;
    }

    let elapsed = t0.elapsed();
    let after = store.stats();
    build_phase_result(
        name,
        (total_blocks * BLOCK_SIZE) as u64,
        latencies.len(),
        elapsed,
        latencies,
        &before,
        &after,
        true,
    )
}

fn run_seq_write(
    store: &dyn BlockStore,
    start_lba: u32,
    total_blocks: usize,
    chunk_blocks: usize,
    name: &'static str,
) -> PhaseResult {
    let before = store.stats();
    let mut buf = vec![AlignedBlock::zeroed(); chunk_blocks];
    let mut latencies = Vec::new();
    let mut done = 0usize;
    let t0 = Instant::now();

    while done < total_blocks {
        let n = (total_blocks - done).min(chunk_blocks);
        let lba = start_lba + done as u32;
        fill_pattern(&mut buf[..n], lba);
        let op_start = Instant::now();
        if let Err(e) = store.write_blocks(lba, &buf[..n], false) {
            eprintln!("Benchmark {name} failed at lba={lba}: {e}");
            process::exit(1);
        }
        latencies.push(op_start.elapsed().as_secs_f64() * 1000.0);
        done += n;
    }

    let elapsed = t0.elapsed();
    let after = store.stats();
    build_phase_result(
        name,
        (total_blocks * BLOCK_SIZE) as u64,
        latencies.len(),
        elapsed,
        latencies,
        &before,
        &after,
        false,
    )
}

fn run_rand_read(
    store: &dyn BlockStore,
    start_lba: u32,
    span_blocks: usize,
    op_blocks: usize,
    ops: usize,
    name: &'static str,
) -> PhaseResult {
    let before = store.stats();
    let mut buf = vec![AlignedBlock::zeroed(); op_blocks];
    let mut latencies = Vec::with_capacity(ops);
    let mut rng = Xorshift64(0x9E37_79B9_7F4A_7C15);
    let max_off = span_blocks.saturating_sub(op_blocks).max(1);
    let t0 = Instant::now();

    for _ in 0..ops {
        let off = (rng.next() as usize) % max_off;
        let lba = start_lba + off as u32;
        let op_start = Instant::now();
        if let Err(e) = store.read_blocks(lba, &mut buf) {
            eprintln!("Benchmark {name} failed at lba={lba}: {e}");
            process::exit(1);
        }
        latencies.push(op_start.elapsed().as_secs_f64() * 1000.0);
    }

    let elapsed = t0.elapsed();
    let after = store.stats();
    build_phase_result(
        name,
        (ops * op_blocks * BLOCK_SIZE) as u64,
        ops,
        elapsed,
        latencies,
        &before,
        &after,
        true,
    )
}

fn run_rand_write(
    store: &dyn BlockStore,
    start_lba: u32,
    span_blocks: usize,
    op_blocks: usize,
    ops: usize,
    name: &'static str,
) -> PhaseResult {
    let before = store.stats();
    let mut buf = vec![AlignedBlock::zeroed(); op_blocks];
    let mut latencies = Vec::with_capacity(ops);
    let mut rng = Xorshift64(0xD1B5_4A32_D192_ED03);
    let max_off = span_blocks.saturating_sub(op_blocks).max(1);
    let t0 = Instant::now();

    for _ in 0..ops {
        let off = (rng.next() as usize) % max_off;
        let lba = start_lba + off as u32;
        fill_pattern(&mut buf, lba);
        let op_start = Instant::now();
        if let Err(e) = store.write_blocks(lba, &buf, false) {
            eprintln!("Benchmark {name} failed at lba={lba}: {e}");
            process::exit(1);
        }
        latencies.push(op_start.elapsed().as_secs_f64() * 1000.0);
    }

    let elapsed = t0.elapsed();
    let after = store.stats();
    build_phase_result(
        name,
        (ops * op_blocks * BLOCK_SIZE) as u64,
        ops,
        elapsed,
        latencies,
        &before,
        &after,
        false,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_phase_result(
    name: &'static str,
    bytes: u64,
    ops: usize,
    elapsed: Duration,
    latencies_ms: Vec<f64>,
    before: &ClientStats,
    after: &ClientStats,
    is_read: bool,
) -> PhaseResult {
    let nacks_sent = after.nacks_sent.saturating_sub(before.nacks_sent);
    let retransmits = after.retransmits_sent.saturating_sub(before.retransmits_sent);
    let chunks_rx = after.chunks_received.saturating_sub(before.chunks_received);
    let chunks_tx = after.chunks_sent.saturating_sub(before.chunks_sent);
    let expected_chunks = (bytes / BLOCK_SIZE as u64) * CHUNKS_PER_BLOCK as u64;

    let loss_pct = if is_read {
        let total = chunks_rx.max(expected_chunks);
        if total == 0 {
            0.0
        } else {
            let extra = chunks_rx.saturating_sub(expected_chunks);
            let lost_est = extra.max(nacks_sent);
            (lost_est as f64 / total as f64) * 100.0
        }
    } else if chunks_tx == 0 {
        0.0
    } else {
        (retransmits as f64 / chunks_tx as f64) * 100.0
    };

    PhaseResult {
        name,
        bytes,
        ops,
        elapsed,
        latencies_ms,
        nacks_sent,
        retransmits,
        loss_pct,
    }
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

    let hs_start = Instant::now();
    let client = match WblkClient::connect(cfg) {
        Ok(c) => Arc::new(c),
        Err(e) => {
            eprintln!("Connection failed: {e}");
            process::exit(1);
        }
    };
    let hs_ms = hs_start.elapsed().as_secs_f64() * 1000.0;
    let info = client.info();

    if cli.list_drives {
        println!("=== Remote WBLK Exported Drives ({server_addr}) ===");
        println!("Server PubKey : {}", info.server_pubkey_base64);
        println!("Session FP    : {}", info.session_fingerprint);
        println!("Handshake RTT : {hs_ms:.2} ms");
        for d in &info.catalog {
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

    if info.file_mode {
        eprintln!(
            "Drive {} ({}) is exported in FILE-SHARE mode; block-level wblk-bench applies only to raw block drives.",
            info.drive_id, info.label
        );
        process::exit(2);
    }

    let avail_blocks = info.total_blocks.saturating_sub(cli.start_lba as u64) as usize;
    let seq_blocks = ((cli.size_mb * 1024 * 1024) / BLOCK_SIZE).min(avail_blocks);
    if seq_blocks < 256 {
        eprintln!("Drive too small for benchmark from start_lba={}", cli.start_lba);
        process::exit(2);
    }

    let store: Arc<dyn BlockStore> = if cli.prefetch {
        Arc::new(PrefetchBlockStore::new(client))
    } else {
        client
    };

    println!("============================================================================================");
    println!(" Wireless Block Bridge Benchmark (wblk-bench)");
    println!("============================================================================================");
    println!(" Server       : {server_addr} (handshake {hs_ms:.2} ms)");
    println!(" Pinned Key   : {} | Session FP: {}", info.server_pubkey_base64, info.session_fingerprint);
    println!(
        " UDP Buffers  : rx={} KiB, tx={} KiB (maxsockbuf={} KiB)",
        info.socket_bufs.rcvbuf_bytes / 1024,
        info.socket_bufs.sndbuf_bytes / 1024,
        info.socket_bufs.maxsockbuf_bytes / 1024
    );
    println!(
        " Target Drive : id={} ({}) | {:.2} GiB | {} | Window={} blocks | Prefetch={}",
        info.drive_id,
        info.label,
        (info.total_bytes() as f64) / (1024.0 * 1024.0 * 1024.0),
        if info.read_only { "RO" } else { "RW" },
        cli.window.clamp(1, 128),
        cli.prefetch
    );
    println!("--------------------------------------------------------------------------------------------");

    let run_writes = !info.read_only;
    if !run_writes {
        println!(" [Note] Drive is read-only; skipping write phases.");
    }

    if run_writes {
        run_seq_write(&*store, cli.start_lba, seq_blocks, 256, "Seq 1 MB Write").print_row();
        let seq_4k_blocks = seq_blocks.min(2048); // 8 MiB of 4KB ops
        run_seq_write(&*store, cli.start_lba, seq_4k_blocks, 1, "Seq 4 KB Write").print_row();
    }

    run_seq_read(
        &*store,
        cli.start_lba,
        seq_blocks,
        256,
        "Seq 1 MB Read",
        cli.verify && run_writes,
    )
    .print_row();
    let seq_4k_blocks = seq_blocks.min(2048);
    run_seq_read(
        &*store,
        cli.start_lba,
        seq_4k_blocks,
        1,
        "Seq 4 KB Read",
        false,
    )
    .print_row();

    run_rand_read(
        &*store,
        cli.start_lba,
        seq_blocks,
        1,
        cli.rand_4k_ops,
        "Rand 4 KB Read",
    )
    .print_row();
    if seq_blocks >= 256 {
        run_rand_read(
            &*store,
            cli.start_lba,
            seq_blocks,
            256,
            cli.rand_1m_ops,
            "Rand 1 MB Read",
        )
        .print_row();
    }

    if run_writes {
        run_rand_write(
            &*store,
            cli.start_lba,
            seq_blocks,
            1,
            cli.rand_4k_ops,
            "Rand 4 KB Write",
        )
        .print_row();
        if seq_blocks >= 256 {
            run_rand_write(
                &*store,
                cli.start_lba,
                seq_blocks,
                256,
                cli.rand_1m_ops,
                "Rand 1 MB Write",
            )
            .print_row();
        }
    }

    let final_stats = store.stats();
    println!("--------------------------------------------------------------------------------------------");
    println!(
        " Totals: read={} MiB, written={} MiB, nacks_sent={}, nacks_recv={}, retx={}, rekeys={}, auth_fail={}, replays={}, cache_hits={}, prefetch_blks={}",
        final_stats.bytes_read / (1024 * 1024),
        final_stats.bytes_written / (1024 * 1024),
        final_stats.nacks_sent,
        final_stats.nacks_received,
        final_stats.retransmits_sent,
        final_stats.rekeys,
        final_stats.auth_failures,
        final_stats.replays_dropped,
        final_stats.cache_hits,
        final_stats.prefetch_blocks
    );
}
