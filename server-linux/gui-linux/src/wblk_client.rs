//! Pure-Rust WBLK v1 client probe and encrypted UDP benchmark runner.
//! Reuses `wblk_server::crypto` and `wblk_server::protocol` directly.

use std::collections::HashSet;
use std::net::UdpSocket;
use std::time::{Duration, Instant};

use serde::Serialize;
use wblk_server::crypto::{ClientHandshakePending, SessionCrypto};
use wblk_server::protocol::{
    chunk_range, encode_read_req, MsgType, NackBitmap, BLOCK_SIZE, CAP_O_DIRECT_ACTIVE,
    CAP_READ_ONLY, CHUNKS_PER_BLOCK, DRIVE_FLAG_O_DIRECT, DRIVE_FLAG_READ_ONLY, HEADER_SIZE,
    MAX_UDP_PAYLOAD, MAX_WINDOW_BLOCKS,
};

use crate::known_servers::encode_pubkey_base64;

#[derive(Debug, Clone)]
pub enum TrustMode {
    TrustOnFirstUse,
    PinnedKey([u8; 32]),
}

#[derive(Debug, Clone, Serialize)]
pub struct RemoteDriveInfo {
    pub drive_id: u16,
    pub label: String,
    pub block_size: u32,
    pub total_blocks: u64,
    pub total_bytes: u64,
    pub read_only: bool,
    pub o_direct: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct RemoteProbeResult {
    pub endpoint: String,
    pub rtt_ms: f64,
    #[serde(skip_serializing)]
    pub server_pubkey: [u8; 32],
    pub server_pubkey_b64: String,
    pub session_fingerprint: String,
    pub protocol_version: u16,
    pub max_window_blocks: u16,
    pub block_size: u32,
    pub active_drive_id: u16,
    pub o_direct: bool,
    pub read_only: bool,
    pub drives: Vec<RemoteDriveInfo>,
}

#[derive(Debug, Clone, Serialize)]
pub struct BenchmarkPhaseResult {
    pub name: String,
    pub mb_per_sec: f64,
    pub ops_per_sec: f64,
    pub avg_ms: f64,
    pub p50_ms: f64,
    pub p95_ms: f64,
    pub p99_ms: f64,
    pub nacks: u64,
    pub retransmits: u64,
    pub loss_pct: f64,
    pub blocks_completed: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct BenchmarkReport {
    pub endpoint: String,
    pub drive_id: u16,
    pub drive_label: String,
    pub phases: Vec<BenchmarkPhaseResult>,
}

/// Runs a 1-RTT X25519 + Ed25519 handshake against `endpoint` and returns the
/// decrypted drive catalog.
pub fn probe_remote_server(
    endpoint: &str,
    desired_drive_id: u16,
    trust: TrustMode,
) -> Result<RemoteProbeResult, String> {
    let sock = UdpSocket::bind("0.0.0.0:0")
        .map_err(|e| format!("failed to bind client UDP socket: {e}"))?;
    sock.set_read_timeout(Some(Duration::from_millis(1800)))
        .map_err(|e| format!("failed to set socket timeout: {e}"))?;
    sock.connect(endpoint.trim())
        .map_err(|e| format!("cannot connect UDP to '{endpoint}': {e}"))?;

    let (pending, init_pkt) = ClientHandshakePending::start(desired_drive_id)
        .map_err(|e| format!("handshake init failed: {e}"))?;

    let t0 = Instant::now();
    sock.send(&init_pkt)
        .map_err(|e| format!("failed to send HANDSHAKE_INIT: {e}"))?;

    let mut resp_buf = [0u8; 1500];
    let n = sock
        .recv(&mut resp_buf)
        .map_err(|e| format!("timed out or failed waiting for HANDSHAKE_RESP: {e}"))?;
    let rtt_ms = t0.elapsed().as_secs_f64() * 1000.0;

    if n < HEADER_SIZE + 64 {
        return Err(format!("truncated HANDSHAKE_RESP ({n} bytes)"));
    }

    let mut advertised_pk = [0u8; 32];
    advertised_pk.copy_from_slice(&resp_buf[HEADER_SIZE + 32..HEADER_SIZE + 64]);

    let expected_pk = match trust {
        TrustMode::PinnedKey(k) => k,
        TrustMode::TrustOnFirstUse => advertised_pk,
    };

    let (sess, body) = pending
        .finish(&resp_buf[..n], &expected_pk)
        .map_err(|e| format!("handshake verification failed: {e}"))?;

    let cap_o_direct = (body.capabilities & CAP_O_DIRECT_ACTIVE) != 0;
    let drives = body
        .drives
        .iter()
        .map(|d| RemoteDriveInfo {
            drive_id: d.drive_id,
            label: d.label.clone(),
            block_size: d.block_size,
            total_blocks: d.total_blocks,
            total_bytes: d.total_blocks.saturating_mul(d.block_size as u64),
            read_only: (d.flags & DRIVE_FLAG_READ_ONLY) != 0,
            o_direct: (d.flags & DRIVE_FLAG_O_DIRECT) != 0 || cap_o_direct,
        })
        .collect();

    Ok(RemoteProbeResult {
        endpoint: endpoint.trim().to_string(),
        rtt_ms,
        server_pubkey: expected_pk,
        server_pubkey_b64: encode_pubkey_base64(&expected_pk),
        session_fingerprint: sess.fingerprint_hex(),
        protocol_version: body.protocol_version,
        max_window_blocks: body.max_window_blocks,
        block_size: body.block_size,
        active_drive_id: body.active_drive_id,
        o_direct: cap_o_direct,
        read_only: (body.capabilities & CAP_READ_ONLY) != 0,
        drives,
    })
}

/// Runs a safe read-only encrypted UDP throughput & latency benchmark against a remote
/// or local WBLK v1 server.
pub fn run_remote_benchmark<F>(
    endpoint: &str,
    pinned_pk: [u8; 32],
    drive_id: u16,
    window_blocks: u16,
    transfer_mib: u64,
    read_ahead: bool,
    mut on_progress: F,
) -> Result<BenchmarkReport, String>
where
    F: FnMut(&str),
{
    let sock = UdpSocket::bind("0.0.0.0:0")
        .map_err(|e| format!("bind client socket failed: {e}"))?;
    sock.set_read_timeout(Some(Duration::from_secs(2)))
        .map_err(|e| format!("set_read_timeout failed: {e}"))?;
    sock.connect(endpoint.trim())
        .map_err(|e| format!("connect '{endpoint}' failed: {e}"))?;

    let (pending, init_pkt) = ClientHandshakePending::start(drive_id)
        .map_err(|e| format!("handshake init failed: {e}"))?;
    sock.send(&init_pkt)
        .map_err(|e| format!("send handshake failed: {e}"))?;

    let mut resp_buf = [0u8; 1500];
    let n = sock
        .recv(&mut resp_buf)
        .map_err(|e| format!("handshake recv failed: {e}"))?;
    let _ = sock.set_read_timeout(Some(Duration::from_millis(45)));

    let (mut sess, body) = pending
        .finish(&resp_buf[..n], &pinned_pk)
        .map_err(|e| format!("handshake finish failed: {e}"))?;

    let drive_label = body
        .drives
        .iter()
        .find(|d| d.drive_id == body.active_drive_id)
        .map(|d| d.label.clone())
        .unwrap_or_else(|| format!("Drive #{drive_id}"));

    let total_blocks = body.total_blocks.max(1);
    let win = (window_blocks as usize).clamp(1, MAX_WINDOW_BLOCKS);

    on_progress(&format!(
        "Benchmarking '{drive_label}' on {endpoint} (KeyFP={}, window={win})...",
        sess.fingerprint_hex()
    ));

    let seq_target_blocks = ((transfer_mib * 1024 * 1024) / BLOCK_SIZE as u64)
        .min(total_blocks)
        .max(1);
    let seq_win = if read_ahead {
        win.clamp(32, MAX_WINDOW_BLOCKS)
    } else {
        win
    };
    let phase1 = run_seq_read_phase(&sock, &mut sess, seq_target_blocks, seq_win)?;
    on_progress(&format!(
        "Phase 1 ({}) complete: {:.2} MB/s, p95={:.2} ms",
        phase1.name, phase1.mb_per_sec, phase1.p95_ms
    ));

    let rand_ops = ((transfer_mib * 256) / 8).clamp(64, 512);
    let phase2 = run_rand_4k_phase(&sock, &mut sess, total_blocks, rand_ops)?;
    on_progress(&format!(
        "Phase 2 ({}) complete: {:.2} MB/s ({:.0} IOPS), p95={:.2} ms",
        phase2.name, phase2.mb_per_sec, phase2.ops_per_sec, phase2.p95_ms
    ));

    Ok(BenchmarkReport {
        endpoint: endpoint.trim().to_string(),
        drive_id: body.active_drive_id,
        drive_label,
        phases: vec![phase1, phase2],
    })
}

fn run_seq_read_phase(
    sock: &UdpSocket,
    sess: &mut SessionCrypto,
    target_blocks: u64,
    win_blocks: usize,
) -> Result<BenchmarkPhaseResult, String> {
    let mut seq_id = 1u32;
    let mut completed = 0u64;
    let mut latencies_ms: Vec<f64> = Vec::new();
    let mut nacks_sent = 0u64;
    let mut retx_chunks = 0u64;
    let mut wire = [0u8; MAX_UDP_PAYLOAD];
    let mut rx_buf = [0u8; 1500];

    let total_t0 = Instant::now();
    let mut lba = 0u32;

    while completed < target_blocks {
        let batch = ((target_blocks - completed) as usize).min(win_blocks) as u16;
        let base_seq = seq_id;
        let base_lba = lba;
        seq_id = seq_id.wrapping_add(batch as u32);
        lba = lba.wrapping_add(batch as u32);

        let req = encode_read_req(batch).map_err(|e| format!("encode_read_req: {e}"))?;
        let pkt_len = sess
            .seal_frame_into(MsgType::ReadReq, 0, 0, base_seq, base_lba, &req, &mut wire)
            .map_err(|e| format!("seal ReadReq: {e}"))?;

        let op_t0 = Instant::now();
        sock.send(&wire[..pkt_len])
            .map_err(|e| format!("send ReadReq: {e}"))?;

        let mut masks = vec![0u8; batch as usize];
        let mut remaining = (batch as usize) * CHUNKS_PER_BLOCK;
        let mut retries = 0u32;

        while remaining > 0 {
            match sock.recv(&mut rx_buf) {
                Ok(n) => {
                    if let Ok((hdr, pt)) = sess.open_frame_in_place(&mut rx_buf[..n]) {
                        if hdr.msg_type == MsgType::DataChunk && hdr.chunk_idx < 3 {
                            let off = hdr.seq_id.wrapping_sub(base_seq) as usize;
                            if off < batch as usize {
                                if let Ok((_, exp_len)) = chunk_range(hdr.chunk_idx) {
                                    if pt.len() == exp_len {
                                        let bit = 1u8 << hdr.chunk_idx;
                                        if (masks[off] & bit) == 0 {
                                            masks[off] |= bit;
                                            remaining -= 1;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                Err(_) => {
                    retries += 1;
                    if retries > 8 {
                        return Err("benchmark timed out waiting for DATA_CHUNK batch".to_string());
                    }
                    let mut bm = NackBitmap::new(batch).map_err(|e| format!("nack: {e}"))?;
                    let mut missing_cnt = 0u64;
                    for (b, &m) in masks.iter().enumerate() {
                        for c in 0..3u16 {
                            if (m & (1u8 << c)) == 0 {
                                bm.set_missing(b as u16, c);
                                missing_cnt += 1;
                            }
                        }
                    }
                    if missing_cnt > 0 {
                        nacks_sent += 1;
                        retx_chunks += missing_cnt;
                        let len = sess
                            .seal_frame_into(
                                MsgType::NackBitmap,
                                0,
                                bm.block_count,
                                base_seq,
                                base_lba,
                                bm.as_slice(),
                                &mut wire,
                            )
                            .map_err(|e| format!("seal NACK: {e}"))?;
                        sock.send(&wire[..len])
                            .map_err(|e| format!("send NACK: {e}"))?;
                    }
                }
            }
        }

        latencies_ms.push(op_t0.elapsed().as_secs_f64() * 1000.0);
        completed += batch as u64;
    }

    let elapsed_s = total_t0.elapsed().as_secs_f64().max(0.0001);
    let total_chunks = completed * CHUNKS_PER_BLOCK as u64 + retx_chunks;
    Ok(summarize_phase(
        format!("Seq {win_blocks}x Read"),
        completed,
        latencies_ms,
        elapsed_s,
        nacks_sent,
        retx_chunks,
        total_chunks,
    ))
}

fn run_rand_4k_phase(
    sock: &UdpSocket,
    sess: &mut SessionCrypto,
    total_blocks: u64,
    ops: u64,
) -> Result<BenchmarkPhaseResult, String> {
    let mut seq_id = 100_000u32;
    let mut rng_state = 0x9E37_79B9_7F4A_7C15u64;
    let mut latencies_ms = Vec::with_capacity(ops as usize);
    let mut nacks_sent = 0u64;
    let mut retx_chunks = 0u64;
    let mut wire = [0u8; MAX_UDP_PAYLOAD];
    let mut rx_buf = [0u8; 1500];
    let mut seen_lbas = HashSet::with_capacity(ops as usize);

    let total_t0 = Instant::now();
    for _ in 0..ops {
        rng_state ^= rng_state >> 12;
        rng_state ^= rng_state << 25;
        rng_state ^= rng_state >> 27;
        let rand_val = rng_state.wrapping_mul(0x2545_F491_4F6C_DD1D);
        let target_lba = (rand_val % total_blocks.min(u32::MAX as u64)) as u32;
        seen_lbas.insert(target_lba);

        let cur_seq = seq_id;
        seq_id = seq_id.wrapping_add(1);

        let req = encode_read_req(1).map_err(|e| format!("encode_read_req: {e}"))?;
        let pkt_len = sess
            .seal_frame_into(MsgType::ReadReq, 0, 0, cur_seq, target_lba, &req, &mut wire)
            .map_err(|e| format!("seal ReadReq: {e}"))?;

        let op_t0 = Instant::now();
        sock.send(&wire[..pkt_len])
            .map_err(|e| format!("send rand ReadReq: {e}"))?;

        let mut mask = 0u8;
        let mut retries = 0u32;
        while mask != 0b111 {
            match sock.recv(&mut rx_buf) {
                Ok(n) => {
                    if let Ok((hdr, _)) = sess.open_frame_in_place(&mut rx_buf[..n]) {
                        if hdr.msg_type == MsgType::DataChunk
                            && hdr.seq_id == cur_seq
                            && hdr.chunk_idx < 3
                        {
                            mask |= 1u8 << hdr.chunk_idx;
                        }
                    }
                }
                Err(_) => {
                    retries += 1;
                    if retries > 6 {
                        return Err("random 4KB read timed out".to_string());
                    }
                    let mut bm = NackBitmap::new(1).map_err(|e| format!("nack: {e}"))?;
                    for c in 0..3u16 {
                        if (mask & (1u8 << c)) == 0 {
                            bm.set_missing(0, c);
                            retx_chunks += 1;
                        }
                    }
                    nacks_sent += 1;
                    let len = sess
                        .seal_frame_into(
                            MsgType::NackBitmap,
                            0,
                            1,
                            cur_seq,
                            target_lba,
                            bm.as_slice(),
                            &mut wire,
                        )
                        .map_err(|e| format!("seal NACK: {e}"))?;
                    sock.send(&wire[..len])
                        .map_err(|e| format!("send NACK: {e}"))?;
                }
            }
        }
        latencies_ms.push(op_t0.elapsed().as_secs_f64() * 1000.0);
    }
    let elapsed_s = total_t0.elapsed().as_secs_f64().max(0.0001);
    let _ = seen_lbas.len();
    let total_chunks = ops * CHUNKS_PER_BLOCK as u64 + retx_chunks;
    Ok(summarize_phase(
        "Rand 4 KB Read".to_string(),
        ops,
        latencies_ms,
        elapsed_s,
        nacks_sent,
        retx_chunks,
        total_chunks,
    ))
}

fn summarize_phase(
    name: String,
    blocks: u64,
    mut latencies_ms: Vec<f64>,
    elapsed_s: f64,
    nacks: u64,
    retransmits: u64,
    total_chunks: u64,
) -> BenchmarkPhaseResult {
    let bytes = (blocks * BLOCK_SIZE as u64) as f64;
    let mb_per_sec = bytes / (1024.0 * 1024.0) / elapsed_s;
    let ops_per_sec = (latencies_ms.len() as f64) / elapsed_s;

    let avg_ms = if latencies_ms.is_empty() {
        0.0
    } else {
        latencies_ms.iter().sum::<f64>() / (latencies_ms.len() as f64)
    };
    latencies_ms.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let pct = |p: f64| -> f64 {
        if latencies_ms.is_empty() {
            return 0.0;
        }
        let idx = ((latencies_ms.len() - 1) as f64 * p).round() as usize;
        latencies_ms[idx.min(latencies_ms.len() - 1)]
    };
    let loss_pct = if total_chunks > 0 {
        (retransmits as f64) * 100.0 / (total_chunks as f64)
    } else {
        0.0
    };

    BenchmarkPhaseResult {
        name,
        mb_per_sec,
        ops_per_sec,
        avg_ms,
        p50_ms: pct(0.50),
        p95_ms: pct(0.95),
        p99_ms: pct(0.99),
        nacks,
        retransmits,
        loss_pct,
        blocks_completed: blocks,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{mpsc, Arc};
    use std::thread;
    use wblk_server::crypto::IdentityKey;
    use wblk_server::server::{run_server, ServerConfig, TargetSpec};

    #[test]
    fn gui_client_probe_and_benchmark_against_o_direct_server() {
        let dir = PathBuf::from("target/test-images/gui-bench");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let id_path = dir.join("server_ed25519.key");
        let id = IdentityKey::load_or_generate(&id_path).unwrap();
        let expected_pk = id.public_key_bytes();

        let shutdown = Arc::new(AtomicBool::new(false));
        let (addr_tx, addr_rx) = mpsc::channel();
        let cfg = ServerConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            targets: vec![TargetSpec::TestImage {
                path: dir.join("bench.img"),
                size_mb: 4,
                label: Some("gui-bench-disk".to_string()),
            }],
            identity_key_path: id_path,
            read_only: true,
            allow_mounted: false,
            allow_buffered_fallback: false,
            metrics_interval_ms: 0,
            max_mbps: 0,
            quiet: true,
        };

        let sh = Arc::clone(&shutdown);
        let srv_handle = thread::spawn(move || run_server(cfg, sh, None, Some(addr_tx)));
        let addr = addr_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        let endpoint = addr.to_string();

        // 1) TOFU probe
        let probe = probe_remote_server(&endpoint, 0, TrustMode::TrustOnFirstUse).unwrap();
        assert_eq!(probe.server_pubkey, expected_pk);
        assert_eq!(probe.drives.len(), 1);
        assert_eq!(probe.drives[0].label, "gui-bench-disk");

        // 2) Pinned probe
        let probe2 = probe_remote_server(&endpoint, 0, TrustMode::PinnedKey(expected_pk)).unwrap();
        assert_eq!(probe2.drives[0].total_blocks, 1024);

        // 3) Encrypted UDP benchmark (2 MiB on 4 MiB sparse image)
        let mut logs = Vec::new();
        let rep = run_remote_benchmark(&endpoint, expected_pk, 0, 32, 2, true, |msg| {
            logs.push(msg.to_string());
        })
        .unwrap();
        assert_eq!(rep.phases.len(), 2);
        assert!(rep.phases[0].mb_per_sec > 0.0);
        assert!(rep.phases[1].ops_per_sec > 0.0);
        assert!(!logs.is_empty());

        shutdown.store(true, Ordering::SeqCst);
        srv_handle.join().unwrap().unwrap();
        let _ = fs::remove_dir_all(&dir);
    }
}
