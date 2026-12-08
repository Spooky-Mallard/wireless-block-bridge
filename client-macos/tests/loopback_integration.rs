//! End-to-end loopback integration tests against a faithful mock WBLK v1 server:
//! - Ed25519 wrong key & tampered signature rejection
//! - AES-256-GCM AAD / ciphertext / tag tamper detection & replay rejection
//! - NACK recovery under simulated 5% packet loss (reads & writes)
//! - Automatic re-keying at packet counter threshold & after simulated server restart
//! - 32-block sequential read-ahead prefetcher speed & write-through coherence
//! - `~/.config/wblk/known_servers` key pinning, TOFU, and mismatch guard
//! - Pure-Rust NFSv3 + MOUNTv3 loopback RPC mount/lookup/read/write roundtrip

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use wblk_client::client::{ClientConfig, WblkClient};
use wblk_client::crypto::{
    encode_pubkey_base64, server_process_handshake, ClientHandshakePending, CryptoError,
    MockServerIdentity, OpenError, PersistentIdentityKey, SessionCrypto,
};
use wblk_client::known_servers::{KnownServers, PinError};
use wblk_client::nfs::{ActiveNfsMode, NfsLoopbackServer, NfsMountMode, XdrEnc};
use wblk_client::prefetch::PrefetchBlockStore;
use wblk_client::protocol::{
    chunk_range, decode_read_req, encode_write_ack, AlignedBlock, DriveCatalogEntry, HandshakeBody,
    Header, MsgType, NackBitmap, WriteAckStatus, BLOCK_SIZE, CAP_MULTI_DRIVE_CATALOG,
    CAP_O_DIRECT_ACTIVE, CHUNKS_PER_BLOCK, CHUNK0_SIZE, DRIVE_FLAG_O_DIRECT, FLAG_END_OF_BLOCK,
    HANDSHAKE_INIT_SIZE, HEADER_SIZE, MAX_UDP_PAYLOAD, MAX_WINDOW_BLOCKS, PROTOCOL_VERSION,
    SERVER_RING_BLOCKS,
};
use wblk_client::storage::{read_bytes, write_bytes, BlockStore, ClientError};

fn deterministic_block(lba: u32) -> AlignedBlock {
    let mut blk = AlignedBlock::zeroed();
    let tag = lba.to_le_bytes();
    for (i, b) in blk.data.iter_mut().enumerate() {
        *b = tag[i % 4] ^ ((i as u8).wrapping_mul(31)) ^ 0x5A;
    }
    blk
}

fn temp_known_path(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!("wblk-int-{tag}-{nanos}"))
}

#[derive(Clone, Copy, Default)]
struct RingSlot {
    block: AlignedBlock,
    seq_id: u32,
    lba: u32,
    valid: bool,
}

#[derive(Clone, Copy)]
struct MockWriteSlot {
    block: AlignedBlock,
    seq_id: u32,
    lba: u32,
    mask: u8,
    active: bool,
}

impl Default for MockWriteSlot {
    fn default() -> Self {
        Self {
            block: AlignedBlock::zeroed(),
            seq_id: 0,
            lba: 0,
            mask: 0,
            active: false,
        }
    }
}

struct MockSession {
    crypto: SessionCrypto,
    tx_ring: Vec<RingSlot>,
    write_slots: Vec<MockWriteSlot>,
}

impl MockSession {
    fn new(crypto: SessionCrypto) -> Self {
        Self {
            crypto,
            tx_ring: vec![RingSlot::default(); SERVER_RING_BLOCKS],
            write_slots: vec![MockWriteSlot::default(); SERVER_RING_BLOCKS],
        }
    }
}

struct MockFaults {
    drop_pct: AtomicU32,
    tamper_sig_once: AtomicBool,
    wipe_sessions: AtomicBool,
    handshakes: AtomicU64,
    data_chunks_dropped: AtomicU64,
    write_chunks_dropped: AtomicU64,
    nacks_handled: AtomicU64,
}

impl MockFaults {
    fn new() -> Self {
        Self {
            drop_pct: AtomicU32::new(0),
            tamper_sig_once: AtomicBool::new(false),
            wipe_sessions: AtomicBool::new(false),
            handshakes: AtomicU64::new(0),
            data_chunks_dropped: AtomicU64::new(0),
            write_chunks_dropped: AtomicU64::new(0),
            nacks_handled: AtomicU64::new(0),
        }
    }
}

struct MockServer {
    addr: SocketAddr,
    identity_pk: [u8; 32],
    disk: Arc<Mutex<Vec<AlignedBlock>>>,
    faults: Arc<MockFaults>,
    shutdown: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl MockServer {
    fn start(total_blocks: usize) -> Self {
        let identity = MockServerIdentity::generate().unwrap();
        let identity_pk = identity.public_key_bytes();

        let disk_data: Vec<AlignedBlock> = (0..total_blocks)
            .map(|i| deterministic_block(i as u32))
            .collect();
        let disk = Arc::new(Mutex::new(disk_data));
        let faults = Arc::new(MockFaults::new());
        let shutdown = Arc::new(AtomicBool::new(false));

        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        sock.set_read_timeout(Some(Duration::from_millis(20)))
            .unwrap();
        let addr = sock.local_addr().unwrap();

        let t_disk = Arc::clone(&disk);
        let t_faults = Arc::clone(&faults);
        let t_shutdown = Arc::clone(&shutdown);

        let handle = thread::spawn(move || {
            let mut sessions: HashMap<SocketAddr, MockSession> = HashMap::new();
            let mut rx_buf = [0u8; 2048];
            let mut tx_buf = [0u8; MAX_UDP_PAYLOAD];
            let mut rng_state: u64 = 0x1234_5678_9ABC_DEF0;

            let mut next_pct = || -> u32 {
                let mut x = rng_state;
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                rng_state = x;
                (x % 100) as u32
            };

            while !t_shutdown.load(Ordering::Relaxed) {
                if t_faults.wipe_sessions.swap(false, Ordering::SeqCst) {
                    sessions.clear();
                }

                let (n, peer) = match sock.recv_from(&mut rx_buf) {
                    Ok(v) => v,
                    Err(e)
                        if e.kind() == std::io::ErrorKind::WouldBlock
                            || e.kind() == std::io::ErrorKind::TimedOut =>
                    {
                        continue;
                    }
                    Err(_) => break,
                };

                let pkt = &mut rx_buf[..n];
                let Ok(hdr) = Header::parse(pkt) else {
                    continue;
                };

                if hdr.msg_type == MsgType::HandshakeInit && n == HANDSHAKE_INIT_SIZE {
                    let disk_len = t_disk.lock().unwrap().len() as u64;
                    let body = HandshakeBody {
                        protocol_version: PROTOCOL_VERSION,
                        max_window_blocks: MAX_WINDOW_BLOCKS as u16,
                        block_size: BLOCK_SIZE as u32,
                        total_blocks: disk_len,
                        chunks_per_block: CHUNKS_PER_BLOCK as u16,
                        max_chunk_payload: CHUNK0_SIZE as u16,
                        capabilities: CAP_O_DIRECT_ACTIVE | CAP_MULTI_DRIVE_CATALOG,
                        active_drive_id: 0,
                        drives: vec![DriveCatalogEntry {
                            drive_id: 0,
                            flags: DRIVE_FLAG_O_DIRECT,
                            block_size: BLOCK_SIZE as u32,
                            total_blocks: disk_len,
                            label: "MockSSD".to_string(),
                        }],
                    };
                    if let Ok((mut resp, sess_crypto)) =
                        server_process_handshake(pkt, &identity, 0, &body)
                    {
                        if t_faults.tamper_sig_once.swap(false, Ordering::SeqCst) {
                            resp[HEADER_SIZE + 64] ^= 0xAA;
                        }
                        t_faults.handshakes.fetch_add(1, Ordering::Relaxed);
                        sessions.insert(peer, MockSession::new(sess_crypto));
                        let _ = sock.send_to(&resp, peer);
                    }
                    continue;
                }

                let Some(sess) = sessions.get_mut(&peer) else {
                    continue;
                };

                let (dec_hdr, pt) = match sess.crypto.open_frame_in_place(pkt) {
                    Ok(v) => v,
                    Err(OpenError::Replay) | Err(OpenError::AuthFailed) | Err(OpenError::Protocol) => {
                        continue;
                    }
                };

                let drop_pct = t_faults.drop_pct.load(Ordering::Relaxed);

                match dec_hdr.msg_type {
                    MsgType::ReadReq => {
                        let Ok(count) = decode_read_req(pt) else {
                            continue;
                        };
                        let disk_guard = t_disk.lock().unwrap();
                        for b in 0..count {
                            let lba = dec_hdr.lba + b as u32;
                            if (lba as usize) >= disk_guard.len() {
                                break;
                            }
                            let seq = dec_hdr.seq_id.wrapping_add(b as u32);
                            let idx = (seq as usize) & (SERVER_RING_BLOCKS - 1);
                            sess.tx_ring[idx] = RingSlot {
                                block: disk_guard[lba as usize],
                                seq_id: seq,
                                lba,
                                valid: true,
                            };
                            for c in 0..(CHUNKS_PER_BLOCK as u16) {
                                if drop_pct > 0 && next_pct() < drop_pct {
                                    t_faults.data_chunks_dropped.fetch_add(1, Ordering::Relaxed);
                                    continue;
                                }
                                let (off, len) = chunk_range(c).unwrap();
                                let flags = if c == 2 { FLAG_END_OF_BLOCK } else { 0 };
                                let wlen = sess
                                    .crypto
                                    .seal_frame_into(
                                        MsgType::DataChunk,
                                        flags,
                                        c,
                                        seq,
                                        lba,
                                        &sess.tx_ring[idx].block.data[off..off + len],
                                        &mut tx_buf,
                                    )
                                    .unwrap();
                                let _ = sock.send_to(&tx_buf[..wlen], peer);
                            }
                        }
                    }
                    MsgType::NackBitmap => {
                        let Ok(bm) = NackBitmap::from_bytes(dec_hdr.chunk_idx, pt) else {
                            continue;
                        };
                        t_faults.nacks_handled.fetch_add(1, Ordering::Relaxed);
                        let disk_guard = t_disk.lock().unwrap();
                        bm.for_each_missing(|b_off, c| {
                            if drop_pct > 0 && next_pct() < drop_pct {
                                t_faults.data_chunks_dropped.fetch_add(1, Ordering::Relaxed);
                                return;
                            }
                            let seq = dec_hdr.seq_id.wrapping_add(b_off as u32);
                            let idx = (seq as usize) & (SERVER_RING_BLOCKS - 1);
                            let (lba, blk) =
                                if sess.tx_ring[idx].valid && sess.tx_ring[idx].seq_id == seq {
                                    (sess.tx_ring[idx].lba, &sess.tx_ring[idx].block)
                                } else {
                                    let fallback_lba = dec_hdr.lba + b_off as u32;
                                    if (fallback_lba as usize) >= disk_guard.len() {
                                        return;
                                    }
                                    (fallback_lba, &disk_guard[fallback_lba as usize])
                                };
                            let (off, len) = chunk_range(c).unwrap();
                            let flags = if c == 2 { FLAG_END_OF_BLOCK } else { 0 };
                            let wlen = sess
                                .crypto
                                .seal_frame_into(
                                    MsgType::DataChunk,
                                    flags,
                                    c,
                                    seq,
                                    lba,
                                    &blk.data[off..off + len],
                                    &mut tx_buf,
                                )
                                .unwrap();
                            let _ = sock.send_to(&tx_buf[..wlen], peer);
                        });
                    }
                    MsgType::WriteChunk => {
                        // Simulate packet loss on incoming client write chunks too
                        if drop_pct > 0 && next_pct() < drop_pct {
                            t_faults.write_chunks_dropped.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                        let Ok((off, exp_len)) = chunk_range(dec_hdr.chunk_idx) else {
                            continue;
                        };
                        if pt.len() != exp_len {
                            continue;
                        }
                        let idx = (dec_hdr.seq_id as usize) & (SERVER_RING_BLOCKS - 1);
                        let slot = &mut sess.write_slots[idx];
                        if !slot.active || slot.seq_id != dec_hdr.seq_id || slot.lba != dec_hdr.lba
                        {
                            slot.seq_id = dec_hdr.seq_id;
                            slot.lba = dec_hdr.lba;
                            slot.mask = 0;
                            slot.active = true;
                        }
                        slot.block.data[off..off + exp_len].copy_from_slice(pt);
                        slot.mask |= 1 << dec_hdr.chunk_idx;

                        if slot.mask == 0b111 {
                            {
                                let mut disk_guard = t_disk.lock().unwrap();
                                if (slot.lba as usize) < disk_guard.len() {
                                    disk_guard[slot.lba as usize] = slot.block;
                                }
                            }
                            slot.active = false;
                            let ack = encode_write_ack(WriteAckStatus::Ok);
                            let wlen = sess
                                .crypto
                                .seal_frame_into(
                                    MsgType::WriteAck,
                                    0,
                                    0,
                                    dec_hdr.seq_id,
                                    dec_hdr.lba,
                                    &ack,
                                    &mut tx_buf,
                                )
                                .unwrap();
                            let _ = sock.send_to(&tx_buf[..wlen], peer);
                        } else if dec_hdr.chunk_idx == 2 {
                            let mut bm = NackBitmap::new(1).unwrap();
                            for c in 0..(CHUNKS_PER_BLOCK as u16) {
                                if (slot.mask & (1 << c)) == 0 {
                                    bm.set_missing(0, c);
                                }
                            }
                            let wlen = sess
                                .crypto
                                .seal_frame_into(
                                    MsgType::NackBitmap,
                                    0,
                                    1,
                                    dec_hdr.seq_id,
                                    dec_hdr.lba,
                                    bm.as_slice(),
                                    &mut tx_buf,
                                )
                                .unwrap();
                            let _ = sock.send_to(&tx_buf[..wlen], peer);
                        }
                    }
                    _ => {}
                }
            }
        });

        Self {
            addr,
            identity_pk,
            disk,
            faults,
            shutdown,
            handle: Some(handle),
        }
    }
}

impl Drop for MockServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

#[test]
fn ed25519_wrong_key_and_tampered_sig_rejected() {
    let srv = MockServer::start(512);
    let ks_path = temp_known_path("wrong-key");

    // 1. Wrong server pubkey must fail with UntrustedIdentityKey
    let mut wrong_pk = srv.identity_pk;
    wrong_pk[0] ^= 0xFF;

    let mut cfg = ClientConfig::new(srv.addr);
    cfg.server_pubkey = Some(wrong_pk);
    cfg.known_servers_path = ks_path.clone();

    let err = match WblkClient::connect(cfg) {
        Ok(_) => panic!("wrong key must be rejected"),
        Err(e) => e,
    };
    assert!(
        matches!(err, ClientError::Crypto(CryptoError::UntrustedIdentityKey { .. })),
        "unexpected error: {err:?}"
    );

    // 2. Tampered Ed25519 signature with correct pinned key must fail with InvalidSignature
    srv.faults.tamper_sig_once.store(true, Ordering::SeqCst);
    let mut cfg2 = ClientConfig::new(srv.addr);
    cfg2.server_pubkey = Some(srv.identity_pk);
    cfg2.known_servers_path = ks_path.clone();

    let err2 = match WblkClient::connect(cfg2) {
        Ok(_) => panic!("tampered signature must be rejected"),
        Err(e) => e,
    };
    assert!(
        matches!(err2, ClientError::Crypto(CryptoError::InvalidSignature)),
        "unexpected error: {err2:?}"
    );

    let _ = std::fs::remove_file(&ks_path);
}

#[test]
fn aead_tamper_aad_ciphertext_tag_and_replay_rejected() {
    let id = MockServerIdentity::generate().unwrap();
    let pk = id.public_key_bytes();
    let body = HandshakeBody {
        protocol_version: PROTOCOL_VERSION,
        max_window_blocks: MAX_WINDOW_BLOCKS as u16,
        block_size: BLOCK_SIZE as u32,
        total_blocks: 1024,
        chunks_per_block: CHUNKS_PER_BLOCK as u16,
        max_chunk_payload: CHUNK0_SIZE as u16,
        capabilities: CAP_O_DIRECT_ACTIVE,
        active_drive_id: 0,
        drives: vec![DriveCatalogEntry {
            drive_id: 0,
            flags: DRIVE_FLAG_O_DIRECT,
            block_size: 4096,
            total_blocks: 1024,
            label: "aead-test".to_string(),
        }],
    };

    let (pending, init_pkt) = ClientHandshakePending::start(0).unwrap();
    let (resp_pkt, mut server_sess) = server_process_handshake(&init_pkt, &id, 0, &body).unwrap();
    let (mut client_sess, _, _) = pending.finish(&resp_pkt, Some(&pk)).unwrap();

    let mut wire = [0u8; MAX_UDP_PAYLOAD];
    let len = server_sess
        .seal_frame_into(MsgType::DataChunk, 0, 0, 1, 9, &[0x42; 1368], &mut wire)
        .unwrap();

    // Flip AAD header byte
    let mut bad_aad = wire;
    bad_aad[8] ^= 0x01;
    assert_eq!(
        client_sess.open_frame_in_place(&mut bad_aad[..len]),
        Err(OpenError::AuthFailed)
    );

    // Flip ciphertext byte
    let mut bad_ct = wire;
    bad_ct[HEADER_SIZE + 50] ^= 0x01;
    assert_eq!(
        client_sess.open_frame_in_place(&mut bad_ct[..len]),
        Err(OpenError::AuthFailed)
    );

    // Flip GCM tag byte
    let mut bad_tag = wire;
    bad_tag[len - 2] ^= 0x01;
    assert_eq!(
        client_sess.open_frame_in_place(&mut bad_tag[..len]),
        Err(OpenError::AuthFailed)
    );

    // Legitimate packet must still succeed
    let mut good = wire;
    let (hdr, pt) = client_sess.open_frame_in_place(&mut good[..len]).unwrap();
    assert_eq!(hdr.lba, 9);
    assert_eq!(pt, &[0x42; 1368]);

    // Replay must fail
    let mut replay = wire;
    assert_eq!(
        client_sess.open_frame_in_place(&mut replay[..len]),
        Err(OpenError::Replay)
    );
}

#[test]
fn nack_recovery_under_five_percent_packet_loss() {
    let srv = MockServer::start(1024);
    srv.faults.drop_pct.store(5, Ordering::SeqCst);

    let ks_path = temp_known_path("loss-5pct");
    let mut cfg = ClientConfig::new(srv.addr);
    cfg.server_pubkey = Some(srv.identity_pk);
    cfg.known_servers_path = ks_path.clone();
    cfg.window_blocks = 64;
    cfg.nack_timer = Duration::from_millis(2);

    let client = WblkClient::connect(cfg).unwrap();

    // 1. Read 256 blocks (768 chunks -> ~38 dropped chunks at 5% loss)
    let mut read_buf = vec![AlignedBlock::zeroed(); 256];
    client.read_blocks(0, &mut read_buf).unwrap();
    for (i, blk) in read_buf.iter().enumerate() {
        assert_eq!(*blk, deterministic_block(i as u32), "read mismatch at lba={i}");
    }

    // 2. Write 128 new blocks under 5% loss and verify read-back
    let mut write_buf = Vec::with_capacity(128);
    for i in 0..128u32 {
        let mut blk = AlignedBlock::zeroed();
        blk.data.fill((i as u8).wrapping_add(0xA0));
        write_buf.push(blk);
    }
    client.write_blocks(300, &write_buf, true).unwrap();

    let mut verify_buf = vec![AlignedBlock::zeroed(); 128];
    client.read_blocks(300, &mut verify_buf).unwrap();
    assert_eq!(verify_buf, write_buf);

    let stats = client.stats();
    let dropped_rx = srv.faults.data_chunks_dropped.load(Ordering::Relaxed);
    let dropped_tx = srv.faults.write_chunks_dropped.load(Ordering::Relaxed);
    println!(
        "[TEST 5% LOSS] dropped_rx={dropped_rx}, dropped_tx={dropped_tx}, nacks_sent={}, nacks_recv={}, retx={}",
        stats.nacks_sent, stats.nacks_received, stats.retransmits_sent
    );
    assert!(dropped_rx > 0, "mock server should have dropped read chunks");
    assert!(stats.nacks_sent > 0, "client should have emitted NACK_BITMAPs");

    let _ = std::fs::remove_file(&ks_path);
}

#[test]
fn auto_rekey_on_counter_threshold_and_server_restart() {
    let srv = MockServer::start(512);
    let ks_path = temp_known_path("rekey");
    let mut cfg = ClientConfig::new(srv.addr);
    cfg.server_pubkey = Some(srv.identity_pk);
    cfg.known_servers_path = ks_path.clone();
    // Force automatic re-keying every ~150 packets
    cfg.rekey_threshold = 150;
    cfg.rekey_after_silence = Duration::from_millis(80);
    cfg.window_blocks = 32;

    let client = WblkClient::connect(cfg).unwrap();

    // Trigger threshold re-keying over multiple reads (> 150 packets)
    let mut buf = vec![AlignedBlock::zeroed(); 32];
    for pass in 0..4u32 {
        let base = pass * 32;
        client.read_blocks(base, &mut buf).unwrap();
        for (i, blk) in buf.iter().enumerate() {
            assert_eq!(*blk, deterministic_block(base + i as u32));
        }
    }
    let stats_after_thresh = client.stats();
    assert!(
        stats_after_thresh.rekeys >= 1,
        "expected >=1 threshold rekey, got {}",
        stats_after_thresh.rekeys
    );

    // Simulate server restart by wiping all server sessions mid-stream
    srv.faults.wipe_sessions.store(true, Ordering::SeqCst);
    client.read_blocks(128, &mut buf).unwrap();
    for (i, blk) in buf.iter().enumerate() {
        assert_eq!(*blk, deterministic_block(128 + i as u32));
    }

    let final_stats = client.stats();
    assert!(
        final_stats.rekeys > stats_after_thresh.rekeys,
        "expected automatic rekey after simulated server restart"
    );

    let _ = std::fs::remove_file(&ks_path);
}

#[test]
fn sequential_read_ahead_speed_and_coherence() {
    let srv = MockServer::start(1024);
    let ks_path = temp_known_path("prefetch");
    let mut cfg = ClientConfig::new(srv.addr);
    cfg.server_pubkey = Some(srv.identity_pk);
    cfg.known_servers_path = ks_path.clone();
    cfg.window_blocks = 128;

    let client = Arc::new(WblkClient::connect(cfg).unwrap());
    let store = PrefetchBlockStore::new(client);

    // Read 256 sequential 4KB blocks one block at a time (1 MiB total)
    let t0 = Instant::now();
    let mut one = [AlignedBlock::zeroed(); 1];
    for lba in 0..256u32 {
        store.read_blocks(lba, &mut one).unwrap();
        assert_eq!(one[0], deterministic_block(lba));
    }
    let elapsed = t0.elapsed();
    let mb_s = (256 * BLOCK_SIZE) as f64 / (1024.0 * 1024.0) / elapsed.as_secs_f64().max(1e-9);
    let stats = store.stats();
    println!(
        "[TEST READ-AHEAD] 256 x 4KB seq reads in {:.2} ms ({mb_s:.2} MB/s): cache_hits={}, misses={}, prefetched={}",
        elapsed.as_secs_f64() * 1000.0,
        stats.cache_hits,
        stats.cache_misses,
        stats.prefetch_blocks
    );
    assert!(stats.cache_hits >= 200, "expected >=200 cache hits, got {}", stats.cache_hits);
    assert!(stats.prefetch_blocks >= 32, "expected >=32 prefetched blocks, got {}", stats.prefetch_blocks);

    // Verify write-through cache coherence on previously cached block
    let mut new_blk = AlignedBlock::zeroed();
    new_blk.data.fill(0xDE);
    store.write_blocks(10, &[new_blk], true).unwrap();
    store.read_blocks(10, &mut one).unwrap();
    assert_eq!(one[0], new_blk);

    let _ = std::fs::remove_file(&ks_path);
}

#[test]
fn known_servers_pinning_tofu_and_mismatch_guard() {
    let srv = MockServer::start(128);
    let ks_path = temp_known_path("tofu");
    let _ = std::fs::remove_file(&ks_path);

    // Without --server-pubkey or --tofu, unknown server must fail closed
    let mut cfg_fail = ClientConfig::new(srv.addr);
    cfg_fail.known_servers_path = ks_path.clone();
    assert!(matches!(
        WblkClient::connect(cfg_fail),
        Err(ClientError::Pin(PinError::UnknownServer { .. }))
    ));

    // With --tofu, first connection succeeds and pins key to known_servers
    let mut cfg_tofu = ClientConfig::new(srv.addr);
    cfg_tofu.known_servers_path = ks_path.clone();
    cfg_tofu.tofu = true;
    let c1 = WblkClient::connect(cfg_tofu).unwrap();
    assert_eq!(c1.info().server_pubkey_base64, encode_pubkey_base64(&srv.identity_pk));

    // Subsequent connection without --tofu or --server-pubkey succeeds via pinned file!
    let mut cfg_pinned = ClientConfig::new(srv.addr);
    cfg_pinned.known_servers_path = ks_path.clone();
    let _c2 = WblkClient::connect(cfg_pinned).unwrap();

    // Passing a mismatched --server-pubkey fails PinError::KeyMismatch
    let mut bad_pk = srv.identity_pk;
    bad_pk[1] ^= 0x55;
    let mut cfg_mismatch = ClientConfig::new(srv.addr);
    cfg_mismatch.known_servers_path = ks_path.clone();
    cfg_mismatch.server_pubkey = Some(bad_pk);
    assert!(matches!(
        WblkClient::connect(cfg_mismatch),
        Err(ClientError::Pin(PinError::KeyMismatch { .. }))
    ));

    // Confirm known_servers file still holds original pinned key
    let loaded = KnownServers::load(&ks_path).unwrap();
    assert_eq!(loaded.lookup(&srv.addr.to_string()), Some(srv.identity_pk));

    let _ = std::fs::remove_file(&ks_path);
}

fn rpc_call(stream: &mut TcpStream, xid: u32, prog: u32, vers: u32, proc_num: u32, args: &[u8]) -> Vec<u8> {
    let mut enc = XdrEnc::new();
    enc.u32(xid);
    enc.u32(0); // CALL
    enc.u32(2); // RPCv2
    enc.u32(prog);
    enc.u32(vers);
    enc.u32(proc_num);
    enc.u32(0); // AUTH_NONE cred
    enc.u32(0);
    enc.u32(0); // AUTH_NONE verf
    enc.u32(0);
    enc.raw(args);

    let mark = 0x8000_0000u32 | (enc.buf.len() as u32);
    stream.write_all(&mark.to_be_bytes()).unwrap();
    stream.write_all(&enc.buf).unwrap();
    stream.flush().unwrap();

    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr).unwrap();
    let rmark = u32::from_be_bytes(hdr);
    assert_ne!(rmark & 0x8000_0000, 0);
    let rlen = (rmark & 0x7FFF_FFFF) as usize;
    let mut resp = vec![0u8; rlen];
    stream.read_exact(&mut resp).unwrap();

    // Verify accepted SUCCESS header (xid, REPLY=1, MSG_ACCEPTED=0, verf(0,0), SUCCESS=0)
    assert_eq!(u32::from_be_bytes(resp[0..4].try_into().unwrap()), xid);
    assert_eq!(u32::from_be_bytes(resp[4..8].try_into().unwrap()), 1);
    assert_eq!(u32::from_be_bytes(resp[8..12].try_into().unwrap()), 0);
    assert_eq!(u32::from_be_bytes(resp[20..24].try_into().unwrap()), 0);
    resp[24..].to_vec()
}

#[test]
fn nfsv3_loopback_rpc_mount_read_write_roundtrip() {
    let srv = MockServer::start(128);
    let ks_path = temp_known_path("nfs");
    let mut cfg = ClientConfig::new(srv.addr);
    cfg.server_pubkey = Some(srv.identity_pk);
    cfg.known_servers_path = ks_path.clone();

    let client = Arc::new(WblkClient::connect(cfg).unwrap());
    let store: Arc<dyn BlockStore> = Arc::new(PrefetchBlockStore::new(client));
    let mut nfs = NfsLoopbackServer::start(Arc::clone(&store), 0).unwrap();
    let port = nfs.port();
    let img_name = nfs.img_name().to_string();

    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();

    // 1. MOUNTv3 MNT "/" -> root filehandle
    let mut mnt_args = XdrEnc::new();
    mnt_args.string("/");
    let mnt_res = rpc_call(&mut stream, 1, 100_005, 3, 1, &mnt_args.buf);
    assert_eq!(u32::from_be_bytes(mnt_res[0..4].try_into().unwrap()), 0); // MNT3_OK
    let root_fh_len = u32::from_be_bytes(mnt_res[4..8].try_into().unwrap()) as usize;
    let root_fh = mnt_res[8..8 + root_fh_len].to_vec();

    // 2. NFSv3 LOOKUP <img_name> -> disk filehandle
    let mut look_args = XdrEnc::new();
    look_args.opaque(&root_fh);
    look_args.string(&img_name);
    let look_res = rpc_call(&mut stream, 2, 100_003, 3, 3, &look_args.buf);
    assert_eq!(u32::from_be_bytes(look_res[0..4].try_into().unwrap()), 0); // NFS3_OK
    let disk_fh_len = u32::from_be_bytes(look_res[4..8].try_into().unwrap()) as usize;
    let disk_fh = look_res[8..8 + disk_fh_len].to_vec();

    // 2b. NFSv3 ACCESS on disk_fh must grant READ | MODIFY | EXTEND (0x000D) for O_RDWR
    let mut acc_args = XdrEnc::new();
    acc_args.opaque(&disk_fh);
    acc_args.u32(0x000D);
    let acc_res = rpc_call(&mut stream, 20, 100_003, 3, 4, &acc_args.buf);
    assert_eq!(u32::from_be_bytes(acc_res[0..4].try_into().unwrap()), 0);
    // status (4) + post_op_attr (4 + 84 = 88) -> access mask at offset 92
    let granted = u32::from_be_bytes(acc_res[92..96].try_into().unwrap());
    assert_eq!(granted, 0x000D);

    // 3. NFSv3 WRITE unaligned 5000 bytes at offset 500 (spans LBA 0 and LBA 1)
    let payload: Vec<u8> = (0..5000u32).map(|i| ((i * 7 + 3) & 0xFF) as u8).collect();
    let mut wr_args = XdrEnc::new();
    wr_args.opaque(&disk_fh);
    wr_args.u64(500);
    wr_args.u32(payload.len() as u32);
    wr_args.u32(2); // FILE_SYNC
    wr_args.opaque(&payload);
    let wr_res = rpc_call(&mut stream, 3, 100_003, 3, 7, &wr_args.buf);
    assert_eq!(u32::from_be_bytes(wr_res[0..4].try_into().unwrap()), 0);

    // 4. Verify read_bytes via NFSv3 READ returns exact unaligned payload
    let mut rd_args = XdrEnc::new();
    rd_args.opaque(&disk_fh);
    rd_args.u64(500);
    rd_args.u32(payload.len() as u32);
    let rd_res = rpc_call(&mut stream, 4, 100_003, 3, 6, &rd_args.buf);
    assert_eq!(u32::from_be_bytes(rd_res[0..4].try_into().unwrap()), 0);
    // post_op_attr (4 + 84 = 88 bytes) follows status (4 bytes)
    let count_off = 4 + 88;
    let count = u32::from_be_bytes(rd_res[count_off..count_off + 4].try_into().unwrap()) as usize;
    assert_eq!(count, payload.len());
    let data_len_off = count_off + 8; // skip count(4) + eof(4)
    let data_len =
        u32::from_be_bytes(rd_res[data_len_off..data_len_off + 4].try_into().unwrap()) as usize;
    assert_eq!(data_len, payload.len());
    assert_eq!(
        &rd_res[data_len_off + 4..data_len_off + 4 + data_len],
        &payload[..]
    );

    // Also verify bytes outside [500..5500) in LBA 0 stayed intact from deterministic_block(0)
    // and that the mock server's backing RAM disk received the exact NFSv3 WRITE bytes
    assert_eq!(
        &srv.disk.lock().unwrap()[0].data[500..550],
        &payload[0..50]
    );
    let mut head = [0u8; 500];
    assert_eq!(read_bytes(&*store, 0, &mut head).unwrap(), 500);
    assert_eq!(&head[..], &deterministic_block(0).data[..500]);

    // Verify write_bytes helper directly as well
    let patch = b"WBLK-DIRECT-PATCH";
    assert_eq!(write_bytes(&*store, 8190, patch, true).unwrap(), patch.len());
    let mut got_patch = vec![0u8; patch.len()];
    assert_eq!(read_bytes(&*store, 8190, &mut got_patch).unwrap(), patch.len());
    assert_eq!(&got_patch[..], patch);

    nfs.stop();
    let _ = std::fs::remove_file(&ks_path);
}

#[test]
fn persistent_identity_key_roundtrip() {
    use std::os::unix::fs::PermissionsExt;
    let dir = temp_known_path("id-dir");
    let key_path = dir.join("server_ed25519.key");
    let _ = std::fs::remove_dir_all(&dir);

    let k1 = PersistentIdentityKey::load_or_generate(&key_path).unwrap();
    let mode = std::fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);

    let k2 = PersistentIdentityKey::load_or_generate(&key_path).unwrap();
    assert_eq!(k1.public_key_bytes(), k2.public_key_bytes());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn nfsv3_mode_selection_auto_and_ntfs_guard() {
    let srv = MockServer::start(128);
    let ks_path = temp_known_path("nfs-mode");

    // 1. Read-write Auto mode -> stays in hardened Raw mode
    let mut cfg_rw = ClientConfig::new(srv.addr);
    cfg_rw.server_pubkey = Some(srv.identity_pk);
    cfg_rw.known_servers_path = ks_path.clone();
    let client_rw = Arc::new(WblkClient::connect(cfg_rw).unwrap());
    let store_rw: Arc<dyn BlockStore> = Arc::new(PrefetchBlockStore::new(client_rw));
    let mut nfs_rw = NfsLoopbackServer::start_with_mode(Arc::clone(&store_rw), 0, NfsMountMode::Auto).unwrap();
    assert_eq!(nfs_rw.active_mode(), ActiveNfsMode::Raw);
    assert!(!nfs_rw.is_read_only());
    nfs_rw.stop();

    // 2. Read-only Auto mode on non-NTFS volume -> gracefully falls back to Raw (RO)
    let mut cfg_ro = ClientConfig::new(srv.addr);
    cfg_ro.server_pubkey = Some(srv.identity_pk);
    cfg_ro.known_servers_path = ks_path.clone();
    cfg_ro.force_read_only = true;
    let client_ro = Arc::new(WblkClient::connect(cfg_ro).unwrap());
    let store_ro: Arc<dyn BlockStore> = Arc::new(PrefetchBlockStore::new(client_ro));
    let mut nfs_auto_ro = NfsLoopbackServer::start_with_mode(Arc::clone(&store_ro), 0, NfsMountMode::Auto).unwrap();
    assert_eq!(nfs_auto_ro.active_mode(), ActiveNfsMode::Raw);
    assert!(nfs_auto_ro.is_read_only());
    nfs_auto_ro.stop();

    // 3. Explicit Ntfs mode on non-NTFS volume -> fails closed with InvalidData error
    assert!(NfsLoopbackServer::start_with_mode(Arc::clone(&store_ro), 0, NfsMountMode::Ntfs).is_err());

    let _ = std::fs::remove_file(&ks_path);
}
