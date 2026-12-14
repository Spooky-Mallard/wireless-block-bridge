//! Core WBLK server loop: handles 1-RTT handshakes, batched `recvmmsg`/`sendmmsg`,
//! `O_DIRECT` disk reads/writes, 256-block RAM ring NACK recovery, and live metrics.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::Instant;

use crate::crypto::{server_process_handshake, IdentityKey, OpenError, SessionCrypto};
use crate::file_share::{handle_file_req, FileShare, SessionFileState};
use crate::metrics::{MetricsSnapshot, ServerMetrics};
use crate::net::{RecvBatch, SendBatch, UdpBatchSocket};
use crate::pacer::TokenBucketPacer;
use crate::protocol::{
    chunk_range, decode_read_req, encode_write_ack, DriveCatalogEntry, HandshakeBody, Header,
    MsgType, NackBitmap, WriteAckStatus, BLOCK_SIZE, CAP_FILE_MODE, CAP_MULTI_DRIVE_CATALOG,
    CAP_O_DIRECT_ACTIVE, CAP_READ_ONLY, CHUNKS_PER_BLOCK, CHUNK0_SIZE, DRIVE_FLAG_FILE_MODE,
    DRIVE_FLAG_O_DIRECT, DRIVE_FLAG_READ_ONLY, FLAG_END_OF_BLOCK, HANDSHAKE_INIT_SIZE, MAX_DRIVES,
    MAX_UDP_PAYLOAD, MAX_WINDOW_BLOCKS, PROTOCOL_VERSION,
};
use crate::ring::{TxRingBuffer, WriteChunkOutcome, WriteReassembler};
use crate::storage::{
    load_disk_labels, resolve_drive_label, AlignedBlock, BlockDevice,
};

const MAX_SESSIONS: usize = 16;
const READ_FLUSH_STRIDE_BLOCKS: usize = 8;

#[derive(Debug, Clone)]
pub enum TargetSpec {
    Device {
        path: PathBuf,
        label: Option<String>,
    },
    TestImage {
        path: PathBuf,
        size_mb: u64,
        label: Option<String>,
    },
    Share {
        path: PathBuf,
        label: Option<String>,
    },
}

enum DriveBackend {
    Block(BlockDevice),
    Share(FileShare),
}

struct ServerDrive {
    drive_id: u16,
    label: String,
    backend: DriveBackend,
}

impl ServerDrive {
    fn total_blocks(&self) -> u64 {
        match &self.backend {
            DriveBackend::Block(d) => d.total_blocks(),
            DriveBackend::Share(s) => s.total_blocks(),
        }
    }

    fn total_bytes(&self) -> u64 {
        match &self.backend {
            DriveBackend::Block(d) => d.total_bytes(),
            DriveBackend::Share(s) => s.total_bytes(),
        }
    }

    fn is_read_only(&self) -> bool {
        match &self.backend {
            DriveBackend::Block(d) => d.is_read_only(),
            DriveBackend::Share(s) => s.is_read_only(),
        }
    }

    fn is_o_direct(&self) -> bool {
        match &self.backend {
            DriveBackend::Block(d) => d.is_o_direct(),
            DriveBackend::Share(_) => false,
        }
    }

    fn is_file_mode(&self) -> bool {
        matches!(self.backend, DriveBackend::Share(_))
    }

    fn path(&self) -> &std::path::Path {
        match &self.backend {
            DriveBackend::Block(d) => d.path(),
            DriveBackend::Share(s) => s.path(),
        }
    }

    fn block_dev(&self) -> Option<&BlockDevice> {
        match &self.backend {
            DriveBackend::Block(d) => Some(d),
            DriveBackend::Share(_) => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub bind_addr: SocketAddr,
    pub targets: Vec<TargetSpec>,
    pub identity_key_path: PathBuf,
    pub read_only: bool,
    pub allow_mounted: bool,
    pub allow_buffered_fallback: bool,
    pub metrics_interval_ms: u64,
    pub max_mbps: u32,
    pub quiet: bool,
}

struct ClientSession {
    drive_id: usize,
    crypto: SessionCrypto,
    tx_ring: TxRingBuffer,
    write_reassembler: WriteReassembler,
    file_state: SessionFileState,
    last_seen: Instant,
}

/// Runs the block server until `shutdown` becomes `true`.
pub fn run_server(
    config: ServerConfig,
    shutdown: Arc<AtomicBool>,
    shared_metrics: Option<Arc<Mutex<MetricsSnapshot>>>,
    ready_tx: Option<mpsc::Sender<SocketAddr>>,
) -> Result<(), String> {
    if config.targets.is_empty() {
        return Err("no targets configured (pass --device or --test-image)".to_string());
    }
    if config.targets.len() > MAX_DRIVES {
        return Err(format!(
            "too many targets: {} (max {})",
            config.targets.len(),
            MAX_DRIVES
        ));
    }

    let identity = IdentityKey::load_or_generate(&config.identity_key_path)
        .map_err(|e| format!("failed to load identity key: {e}"))?;

    let labels = load_disk_labels();
    let mut drives: Vec<ServerDrive> = Vec::with_capacity(config.targets.len());
    for (idx, spec) in config.targets.iter().enumerate() {
        let (backend, label) = match spec {
            TargetSpec::Device { path, label } => {
                let dev = BlockDevice::open_device(
                    path,
                    config.read_only,
                    config.allow_mounted,
                    config.allow_buffered_fallback,
                )
                .map_err(|e| format!("failed to open {}: {e}", path.display()))?;
                let resolved = label
                    .clone()
                    .unwrap_or_else(|| resolve_drive_label(path, &labels));
                (DriveBackend::Block(dev), resolved)
            }
            TargetSpec::TestImage {
                path,
                size_mb,
                label,
            } => {
                let dev = BlockDevice::create_or_open_test_image(
                    path,
                    *size_mb,
                    config.read_only,
                    config.allow_buffered_fallback,
                )
                .map_err(|e| format!("failed to open test image {}: {e}", path.display()))?;
                let resolved = label.clone().unwrap_or_else(|| {
                    path.file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("test-image")
                        .to_string()
                });
                (DriveBackend::Block(dev), resolved)
            }
            TargetSpec::Share { path, label } => {
                let share = FileShare::open(path, config.read_only)?;
                let resolved = label.clone().unwrap_or_else(|| {
                    share
                        .path()
                        .file_name()
                        .and_then(|s| s.to_str())
                        .filter(|s| !s.is_empty())
                        .unwrap_or("share")
                        .to_string()
                });
                (DriveBackend::Share(share), resolved)
            }
        };
        drives.push(ServerDrive {
            drive_id: idx as u16,
            label,
            backend,
        });
    }

    let sock = UdpBatchSocket::bind(config.bind_addr)
        .map_err(|e| format!("failed to bind UDP {}: {e}", config.bind_addr))?;
    let bound_addr = sock.local_addr();
    let mut pacer = TokenBucketPacer::new(config.max_mbps);

    if !config.quiet {
        print_startup_banner(&identity, &sock, bound_addr, &drives, config.max_mbps);
    }

    if let Some(tx) = ready_tx {
        let _ = tx.send(bound_addr);
    }

    let catalog: Vec<DriveCatalogEntry> = drives
        .iter()
        .map(|d| {
            let mut flags = 0u16;
            if d.is_read_only() {
                flags |= DRIVE_FLAG_READ_ONLY;
            }
            if d.is_o_direct() {
                flags |= DRIVE_FLAG_O_DIRECT;
            }
            if d.is_file_mode() {
                flags |= DRIVE_FLAG_FILE_MODE;
            }
            DriveCatalogEntry {
                drive_id: d.drive_id,
                flags,
                block_size: BLOCK_SIZE as u32,
                total_blocks: d.total_blocks(),
                label: d.label.clone(),
            }
        })
        .collect();

    let mut sessions: HashMap<SocketAddr, ClientSession> = HashMap::new();
    let mut recv_batch = RecvBatch::new();
    let mut send_batch = SendBatch::new();
    let mut metrics = ServerMetrics::new();
    let mut fallback_block = AlignedBlock::zeroed();
    let mut batch_read_reqs: Vec<(SocketAddr, u32, u32, u16)> = Vec::with_capacity(64);
    let mut batch_dup_write_acks: Vec<(SocketAddr, u32)> = Vec::with_capacity(64);

    while !shutdown.load(Ordering::Relaxed) {
        let count = recv_batch
            .recv(&sock)
            .map_err(|e| format!("recvmmsg error: {e}"))?;

        batch_read_reqs.clear();
        batch_dup_write_acks.clear();

        for i in 0..count {
            let Some((peer, pkt)) = recv_batch.packet_mut(i) else {
                continue;
            };
            if pkt.len() < crate::protocol::HEADER_SIZE {
                continue;
            }
            let Ok(hdr) = Header::parse(pkt) else {
                continue;
            };

            if hdr.msg_type == MsgType::HandshakeInit {
                if pkt.len() != HANDSHAKE_INIT_SIZE {
                    continue;
                }
                let active_id = if (hdr.chunk_idx as usize) < drives.len() {
                    hdr.chunk_idx as usize
                } else {
                    0
                };
                let active_drive = &drives[active_id];
                let mut caps = CAP_MULTI_DRIVE_CATALOG;
                if active_drive.is_read_only() {
                    caps |= CAP_READ_ONLY;
                }
                if active_drive.is_o_direct() {
                    caps |= CAP_O_DIRECT_ACTIVE;
                }
                if active_drive.is_file_mode() {
                    caps |= CAP_FILE_MODE;
                }

                let body = HandshakeBody {
                    protocol_version: PROTOCOL_VERSION,
                    max_window_blocks: MAX_WINDOW_BLOCKS as u16,
                    block_size: BLOCK_SIZE as u32,
                    total_blocks: active_drive.total_blocks(),
                    chunks_per_block: CHUNKS_PER_BLOCK as u16,
                    max_chunk_payload: CHUNK0_SIZE as u16,
                    capabilities: caps,
                    active_drive_id: active_drive.drive_id,
                    drives: catalog.clone(),
                };

                match server_process_handshake(pkt, &identity, active_drive.drive_id, &body) {
                    Ok((resp_bytes, crypto)) => {
                        let fp = crypto.fingerprint_hex();
                        let now = Instant::now();
                        if let Some(existing) = sessions.get_mut(&peer) {
                            let switched_drive = existing.drive_id != active_id;
                            existing.drive_id = active_id;
                            existing.crypto = crypto;
                            existing.last_seen = now;
                            existing.tx_ring.clear();
                            existing.write_reassembler.clear();
                            if switched_drive {
                                existing.file_state.clear();
                            }
                        } else {
                            if sessions.len() >= MAX_SESSIONS {
                                if let Some(oldest_addr) = sessions
                                    .iter()
                                    .min_by_key(|(_, s)| s.last_seen)
                                    .map(|(a, _)| *a)
                                {
                                    sessions.remove(&oldest_addr);
                                }
                            }
                            sessions.insert(
                                peer,
                                ClientSession {
                                    drive_id: active_id,
                                    crypto,
                                    tx_ring: TxRingBuffer::new(),
                                    write_reassembler: WriteReassembler::new(),
                                    file_state: SessionFileState::new(),
                                    last_seen: now,
                                },
                            );
                        }
                        metrics.total.active_sessions = sessions.len();
                        metrics.total.active_fingerprint = fp.clone();
                        if !config.quiet {
                            println!(
                                "[WBLK] Session established with {peer} -> drive_id={} ({}) KeyFP={fp}",
                                active_drive.drive_id, active_drive.label
                            );
                        }
                        if send_batch
                            .enqueue_copy(&sock, peer, &resp_bytes, &mut pacer)
                            .is_err()
                        {
                            metrics.total.auth_failures += 1;
                        } else {
                            let _ = send_batch.flush(&sock, &mut pacer);
                        }
                    }
                    Err(_) => {
                        metrics.total.auth_failures += 1;
                    }
                }
                continue;
            }

            let Some(sess) = sessions.get_mut(&peer) else {
                metrics.total.auth_failures += 1;
                continue;
            };

            let (dec_hdr, plaintext) = match sess.crypto.open_frame_in_place(pkt) {
                Ok(v) => v,
                Err(OpenError::Replay) => {
                    metrics.total.replays_dropped += 1;
                    continue;
                }
                Err(OpenError::AuthFailed) | Err(OpenError::Protocol) => {
                    metrics.total.auth_failures += 1;
                    continue;
                }
            };

            sess.last_seen = Instant::now();
            let drive = &drives[sess.drive_id];

            match dec_hdr.msg_type {
                MsgType::ReadReq => {
                    let Ok(block_count) = decode_read_req(plaintext) else {
                        continue;
                    };
                    let req_key = (peer, dec_hdr.seq_id, dec_hdr.lba, block_count);
                    if batch_read_reqs.contains(&req_key) {
                        continue;
                    }
                    batch_read_reqs.push(req_key);
                    handle_read_req(
                        &sock,
                        &mut send_batch,
                        &mut pacer,
                        peer,
                        sess,
                        drive,
                        dec_hdr.seq_id,
                        dec_hdr.lba,
                        block_count,
                        &mut metrics.total,
                    );
                }
                MsgType::NackBitmap => {
                    let Ok(bm) = NackBitmap::from_bytes(dec_hdr.chunk_idx, plaintext) else {
                        continue;
                    };
                    handle_nack_bitmap(
                        &sock,
                        &mut send_batch,
                        &mut pacer,
                        peer,
                        sess,
                        drive,
                        dec_hdr.seq_id,
                        dec_hdr.lba,
                        &bm,
                        &mut fallback_block,
                        &mut metrics.total,
                    );
                }
                MsgType::WriteChunk => {
                    handle_write_chunk(
                        &sock,
                        &mut send_batch,
                        &mut pacer,
                        peer,
                        sess,
                        drive,
                        &dec_hdr,
                        plaintext,
                        &mut batch_dup_write_acks,
                        &mut metrics.total,
                    );
                }
                MsgType::FileReq => {
                    if let DriveBackend::Share(ref share) = drive.backend {
                        handle_file_req(
                            &sock,
                            &mut send_batch,
                            &mut pacer,
                            peer,
                            &mut sess.crypto,
                            &mut sess.file_state,
                            share,
                            &dec_hdr,
                            plaintext,
                            &mut metrics.total,
                        );
                    }
                }
                MsgType::DataChunk
                | MsgType::WriteAck
                | MsgType::FileResp
                | MsgType::HandshakeInit
                | MsgType::HandshakeResp => {}
            }
        }

        let _ = send_batch.flush(&sock, &mut pacer);

        if let Some(ref shared) = shared_metrics {
            if let Ok(mut guard) = shared.lock() {
                *guard = metrics.total.clone();
            }
        }
        if !config.quiet {
            metrics.maybe_print(config.metrics_interval_ms);
        }
    }

    if let Some(ref shared) = shared_metrics {
        if let Ok(mut guard) = shared.lock() {
            *guard = metrics.total.clone();
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn send_block_chunks(
    sock: &UdpBatchSocket,
    send_batch: &mut SendBatch,
    pacer: &mut TokenBucketPacer,
    peer: SocketAddr,
    crypto: &mut SessionCrypto,
    seq: u32,
    lba: u32,
    block: &AlignedBlock,
    block_ordinal: usize,
    stats: &mut MetricsSnapshot,
) -> bool {
    for c in 0..(CHUNKS_PER_BLOCK as u16) {
        let Ok((off, len)) = chunk_range(c) else {
            continue;
        };
        let flags = if c == (CHUNKS_PER_BLOCK as u16 - 1) {
            FLAG_END_OF_BLOCK
        } else {
            0
        };
        let Ok((out_buf, slot_idx)) = send_batch.alloc_slot(sock, peer, pacer) else {
            return false;
        };
        let Ok(pkt_len) = crypto.seal_frame_into(
            MsgType::DataChunk,
            flags,
            c,
            seq,
            lba,
            &block.data[off..off + len],
            &mut out_buf[..MAX_UDP_PAYLOAD],
        ) else {
            return false;
        };
        send_batch.commit_slot(slot_idx, pkt_len);
        stats.data_chunks_sent += 1;
    }
    if block_ordinal == 0 || (block_ordinal + 1).is_multiple_of(READ_FLUSH_STRIDE_BLOCKS) {
        let _ = send_batch.flush(sock, pacer);
    }
    true
}

#[allow(clippy::too_many_arguments)]
fn handle_read_req(
    sock: &UdpBatchSocket,
    send_batch: &mut SendBatch,
    pacer: &mut TokenBucketPacer,
    peer: SocketAddr,
    sess: &mut ClientSession,
    drive: &ServerDrive,
    base_seq: u32,
    base_lba: u32,
    block_count: u16,
    stats: &mut MetricsSnapshot,
) {
    let Some(dev) = drive.block_dev() else {
        return;
    };
    let total_blocks = dev.total_blocks();
    let req_blocks = block_count as usize;
    let mut b = 0usize;

    while b < req_blocks {
        let Some(lba) = base_lba.checked_add(b as u32) else {
            break;
        };
        if (lba as u64) >= total_blocks {
            break;
        }
        let seq = base_seq.wrapping_add(b as u32);

        if let Some(slot) = sess.tx_ring.get(seq).filter(|s| s.lba == lba) {
            if !send_block_chunks(
                sock,
                send_batch,
                pacer,
                peer,
                &mut sess.crypto,
                seq,
                lba,
                &slot.block,
                b,
                stats,
            ) {
                return;
            }
            b += 1;
            continue;
        }

        let mut run_len = 0usize;
        while b + run_len < req_blocks && run_len < MAX_WINDOW_BLOCKS {
            let Some(run_lba) = base_lba.checked_add((b + run_len) as u32) else {
                break;
            };
            if (run_lba as u64) >= total_blocks {
                break;
            }
            let run_seq = base_seq.wrapping_add((b + run_len) as u32);
            if sess.tx_ring.get(run_seq).is_some_and(|s| s.lba == run_lba) {
                break;
            }
            run_len += 1;
        }
        if run_len == 0 {
            break;
        }

        if sess
            .tx_ring
            .read_contiguous_from(seq, lba, run_len, |bufs| {
                dev.read_blocks_scatter(lba, bufs)
            })
            .is_err()
        {
            break;
        }

        for k in 0..run_len {
            let cur_b = b + k;
            let cur_lba = lba + k as u32;
            let cur_seq = base_seq.wrapping_add(cur_b as u32);
            let Some(slot) = sess.tx_ring.get(cur_seq) else {
                continue;
            };
            stats.bytes_read += BLOCK_SIZE as u64;
            stats.blocks_read += 1;
            if !send_block_chunks(
                sock,
                send_batch,
                pacer,
                peer,
                &mut sess.crypto,
                cur_seq,
                cur_lba,
                &slot.block,
                cur_b,
                stats,
            ) {
                return;
            }
        }

        b += run_len;
    }

    let _ = send_batch.flush(sock, pacer);
}

#[allow(clippy::too_many_arguments)]
fn handle_nack_bitmap(
    sock: &UdpBatchSocket,
    send_batch: &mut SendBatch,
    pacer: &mut TokenBucketPacer,
    peer: SocketAddr,
    sess: &mut ClientSession,
    drive: &ServerDrive,
    base_seq: u32,
    base_lba: u32,
    bm: &NackBitmap,
    fallback_block: &mut AlignedBlock,
    stats: &mut MetricsSnapshot,
) {
    let Some(dev) = drive.block_dev() else {
        return;
    };
    let total_blocks = dev.total_blocks();
    let mut cached_fallback_seq: Option<u32> = None;

    bm.for_each_missing(|b, c| {
        let target_seq = base_seq.wrapping_add(b as u32);
        let Ok((off, len)) = chunk_range(c) else {
            return;
        };
        let flags = if c == (CHUNKS_PER_BLOCK as u16 - 1) {
            FLAG_END_OF_BLOCK
        } else {
            0
        };

        let (target_lba, slice) = if let Some(slot) = sess.tx_ring.get(target_seq) {
            (slot.lba, &slot.block.data[off..off + len])
        } else {
            stats.ring_misses += 1;
            let Some(lba) = base_lba.checked_add(b as u32) else {
                return;
            };
            if (lba as u64) >= total_blocks {
                return;
            }
            if cached_fallback_seq != Some(target_seq) {
                if dev.read_block(lba, fallback_block).is_err() {
                    return;
                }
                cached_fallback_seq = Some(target_seq);
            }
            (lba, &fallback_block.data[off..off + len])
        };

        let Ok((out_buf, slot_idx)) = send_batch.alloc_slot(sock, peer, pacer) else {
            return;
        };
        let Ok(pkt_len) = sess.crypto.seal_frame_into(
            MsgType::DataChunk,
            flags,
            c,
            target_seq,
            target_lba,
            slice,
            &mut out_buf[..MAX_UDP_PAYLOAD],
        ) else {
            return;
        };
        send_batch.commit_slot(slot_idx, pkt_len);
        stats.nack_retransmits += 1;
    });
}

#[allow(clippy::too_many_arguments)]
fn handle_write_chunk(
    sock: &UdpBatchSocket,
    send_batch: &mut SendBatch,
    pacer: &mut TokenBucketPacer,
    peer: SocketAddr,
    sess: &mut ClientSession,
    drive: &ServerDrive,
    hdr: &Header,
    plaintext: &[u8],
    batch_dup_write_acks: &mut Vec<(SocketAddr, u32)>,
    stats: &mut MetricsSnapshot,
) {
    let Some(dev) = drive.block_dev() else {
        send_write_ack(
            sock,
            send_batch,
            pacer,
            peer,
            &mut sess.crypto,
            hdr.seq_id,
            hdr.lba,
            WriteAckStatus::IoError,
        );
        let _ = send_batch.flush(sock, pacer);
        return;
    };
    if dev.is_read_only() {
        send_write_ack(
            sock,
            send_batch,
            pacer,
            peer,
            &mut sess.crypto,
            hdr.seq_id,
            hdr.lba,
            WriteAckStatus::ReadOnly,
        );
        let _ = send_batch.flush(sock, pacer);
        return;
    }

    if (hdr.lba as u64) >= dev.total_blocks() {
        send_write_ack(
            sock,
            send_batch,
            pacer,
            peer,
            &mut sess.crypto,
            hdr.seq_id,
            hdr.lba,
            WriteAckStatus::OutOfRange,
        );
        let _ = send_batch.flush(sock, pacer);
        return;
    }

    match sess
        .write_reassembler
        .insert_chunk(hdr.seq_id, hdr.lba, hdr.chunk_idx, hdr.flags, plaintext)
    {
        WriteChunkOutcome::Pending | WriteChunkOutcome::InvalidChunkLen => {}
        WriteChunkOutcome::AlreadyCommitted { lba, status } => {
            if !batch_dup_write_acks.contains(&(peer, hdr.seq_id)) {
                batch_dup_write_acks.push((peer, hdr.seq_id));
                send_write_ack(
                    sock,
                    send_batch,
                    pacer,
                    peer,
                    &mut sess.crypto,
                    hdr.seq_id,
                    lba,
                    status,
                );
                let _ = send_batch.flush(sock, pacer);
            }
        }
        WriteChunkOutcome::MissingChunks(bm) => {
            if let Ok((out_buf, slot_idx)) = send_batch.alloc_slot(sock, peer, pacer) {
                if let Ok(len) = sess.crypto.seal_frame_into(
                    MsgType::NackBitmap,
                    0,
                    bm.block_count,
                    hdr.seq_id,
                    hdr.lba,
                    bm.as_slice(),
                    &mut out_buf[..MAX_UDP_PAYLOAD],
                ) {
                    send_batch.commit_slot(slot_idx, len);
                }
            }
            let _ = send_batch.flush(sock, pacer);
        }
        WriteChunkOutcome::Complete { lba, sync_flush } => {
            let status = if let Some(blk) = sess.write_reassembler.block_for_commit(hdr.seq_id) {
                match dev.write_block(lba, blk) {
                    Ok(()) => {
                        if sync_flush {
                            if dev.flush().is_err() {
                                WriteAckStatus::IoError
                            } else {
                                stats.bytes_written += BLOCK_SIZE as u64;
                                stats.blocks_written += 1;
                                WriteAckStatus::Ok
                            }
                        } else {
                            stats.bytes_written += BLOCK_SIZE as u64;
                            stats.blocks_written += 1;
                            WriteAckStatus::Ok
                        }
                    }
                    Err(_) => WriteAckStatus::IoError,
                }
            } else {
                WriteAckStatus::IoError
            };
            sess.write_reassembler.mark_committed(hdr.seq_id, lba, status);
            send_write_ack(
                sock,
                send_batch,
                pacer,
                peer,
                &mut sess.crypto,
                hdr.seq_id,
                lba,
                status,
            );
            let _ = send_batch.flush(sock, pacer);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn send_write_ack(
    sock: &UdpBatchSocket,
    send_batch: &mut SendBatch,
    pacer: &mut TokenBucketPacer,
    peer: SocketAddr,
    crypto: &mut SessionCrypto,
    seq_id: u32,
    lba: u32,
    status: WriteAckStatus,
) {
    let payload = encode_write_ack(status);
    if let Ok((out_buf, slot_idx)) = send_batch.alloc_slot(sock, peer, pacer) {
        if let Ok(len) = crypto.seal_frame_into(
            MsgType::WriteAck,
            0,
            0,
            seq_id,
            lba,
            &payload,
            &mut out_buf[..MAX_UDP_PAYLOAD],
        ) {
            send_batch.commit_slot(slot_idx, len);
        }
    }
}

fn print_startup_banner(
    identity: &IdentityKey,
    sock: &UdpBatchSocket,
    bound_addr: SocketAddr,
    drives: &[ServerDrive],
    max_mbps: u32,
) {
    let buf_rep = sock.buf_report();
    let pace_str = if max_mbps == 0 {
        "uncapped".to_string()
    } else {
        format!("{max_mbps} Mbps ({:.1} MB/s)", max_mbps as f64 / 8.0)
    };
    println!("============================================================");
    println!(" Wireless Block Bridge Server (WBLK v{PROTOCOL_VERSION})");
    println!("============================================================");
    println!(" Listen UDP   : {bound_addr}");
    println!(" TX Pacing    : {pace_str}");
    println!(" Identity Key : {}", identity.path().display());
    println!(" Pin PubKey   : {}", identity.public_key_base64());
    println!(
        " UDP Buffers  : rx={} MiB, tx={} MiB (target 16 MiB)",
        buf_rep.rcvbuf_bytes / (1024 * 1024),
        buf_rep.sndbuf_bytes / (1024 * 1024)
    );
    if buf_rep.rcvbuf_bytes < 16 * 1024 * 1024 || buf_rep.sndbuf_bytes < 16 * 1024 * 1024 {
        println!("   [Hint] Kernel clamped UDP socket buffers. Run: sudo ./scripts/setup_net.sh --persist");
    }
    println!(" Exported Drives:");
    for d in drives {
        let gib = (d.total_bytes() as f64) / (1024.0 * 1024.0 * 1024.0);
        let mode_label = if d.is_file_mode() {
            "FILE-SHARE"
        } else if d.is_o_direct() {
            "O_DIRECT=true"
        } else {
            "O_DIRECT=false"
        };
        println!(
            "   drive_id={} | {:<18} | {} | {:.2} GiB ({} x 4KB) | {} | {}",
            d.drive_id,
            d.label,
            d.path().display(),
            gib,
            d.total_blocks(),
            if d.is_read_only() { "RO" } else { "RW" },
            mode_label,
        );
    }
    println!("============================================================");
}
