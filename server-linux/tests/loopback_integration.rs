//! End-to-end loopback integration tests over UDP with real `O_DIRECT` sparse images,
//! Ed25519+X25519 handshake verification, AES-256-GCM AEAD, anti-replay, and NACK ARQ.

use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::net::{SocketAddr, UdpSocket};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use wblk_server::crypto::{
    ClientHandshakePending, CryptoError, IdentityKey, SessionCrypto,
};
use wblk_server::metrics::MetricsSnapshot;
use wblk_server::protocol::{
    chunk_range, decode_write_ack, encode_len_prefixed_str, encode_read_req, FileOp, FileStatus,
    HandshakeBody, Header, MsgType, NackBitmap, WriteAckStatus, BLOCK_SIZE, CAP_O_DIRECT_ACTIVE,
    CHUNKS_PER_BLOCK, FILE_FLAG_ACK_REQ, FILE_FLAG_LAST, FILE_OPEN_CREATE, FILE_OPEN_READ,
    FILE_OPEN_WRITE, FLAG_END_OF_BLOCK, FLAG_SYNC_FLUSH, HEADER_SIZE, MAX_UDP_PAYLOAD,
};
use wblk_server::server::{run_server, ServerConfig, TargetSpec};

struct TestServerGuard {
    addr: SocketAddr,
    identity_pk: [u8; 32],
    shutdown: Arc<AtomicBool>,
    metrics: Arc<Mutex<MetricsSnapshot>>,
    handle: Option<thread::JoinHandle<Result<(), String>>>,
    test_dir: PathBuf,
}

impl TestServerGuard {
    fn start(test_name: &str, image_labels: &[&str]) -> Self {
        let test_dir = PathBuf::from("target/test-images").join(test_name);
        let _ = fs::remove_dir_all(&test_dir);
        fs::create_dir_all(&test_dir).unwrap();

        let id_path = test_dir.join("server_ed25519.key");
        let id = IdentityKey::load_or_generate(&id_path).unwrap();
        let identity_pk = id.public_key_bytes();

        let targets: Vec<TargetSpec> = image_labels
            .iter()
            .enumerate()
            .map(|(i, lbl)| TargetSpec::TestImage {
                path: test_dir.join(format!("disk_{i}.img")),
                size_mb: 8,
                label: Some((*lbl).to_string()),
            })
            .collect();

        let shutdown = Arc::new(AtomicBool::new(false));
        let metrics = Arc::new(Mutex::new(MetricsSnapshot::default()));
        let (tx, rx) = mpsc::channel();

        let cfg = ServerConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            targets,
            identity_key_path: id_path,
            read_only: false,
            allow_mounted: false,
            allow_buffered_fallback: false, // enforce real O_DIRECT on ext4!
            metrics_interval_ms: 0,
            max_mbps: 0,
            quiet: true,
        };

        let sh = Arc::clone(&shutdown);
        let mt = Arc::clone(&metrics);
        let handle = thread::spawn(move || run_server(cfg, sh, Some(mt), Some(tx)));

        let addr = rx
            .recv_timeout(Duration::from_secs(5))
            .expect("server failed to report bound port");

        Self {
            addr,
            identity_pk,
            shutdown,
            metrics,
            handle: Some(handle),
            test_dir,
        }
    }

    fn metrics_snapshot(&self) -> MetricsSnapshot {
        // Give the server loop up to one brief cycle to flush counters.
        thread::sleep(Duration::from_millis(20));
        self.metrics.lock().unwrap().clone()
    }
}

impl Drop for TestServerGuard {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let res = h.join().expect("server thread panicked");
            res.expect("server exited with error");
        }
        let _ = fs::remove_dir_all(&self.test_dir);
    }
}

fn client_connect(
    server_addr: SocketAddr,
    pinned_pk: &[u8; 32],
    desired_drive_id: u16,
) -> (UdpSocket, SessionCrypto, HandshakeBody) {
    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    sock.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    sock.connect(server_addr).unwrap();

    let (pending, init_pkt) = ClientHandshakePending::start(desired_drive_id).unwrap();
    sock.send(&init_pkt).unwrap();

    let mut resp_buf = [0u8; 1500];
    let n = sock.recv(&mut resp_buf).unwrap();
    let (sess, body) = pending.finish(&resp_buf[..n], pinned_pk).unwrap();
    (sock, sess, body)
}

fn deterministic_block(lba: u32) -> [u8; BLOCK_SIZE] {
    let mut blk = [0u8; BLOCK_SIZE];
    for (i, byte) in blk.iter_mut().enumerate() {
        *byte = ((lba as usize * 31 + i * 17 + (i >> 8)) & 0xFF) as u8;
    }
    blk
}

fn send_block_write(
    sock: &UdpSocket,
    sess: &mut SessionCrypto,
    seq_id: u32,
    lba: u32,
    data: &[u8; BLOCK_SIZE],
) {
    let mut wire = [0u8; MAX_UDP_PAYLOAD];
    for c in 0..(CHUNKS_PER_BLOCK as u16) {
        let (off, len) = chunk_range(c).unwrap();
        let flags = if c == 2 { FLAG_END_OF_BLOCK } else { 0 };
        let n = sess
            .seal_frame_into(
                MsgType::WriteChunk,
                flags,
                c,
                seq_id,
                lba,
                &data[off..off + len],
                &mut wire,
            )
            .unwrap();
        sock.send(&wire[..n]).unwrap();
    }
}

fn recv_decrypted(sock: &UdpSocket, sess: &mut SessionCrypto) -> (Header, Vec<u8>) {
    let mut buf = [0u8; 1500];
    let n = sock.recv(&mut buf).unwrap();
    let (hdr, pt) = sess.open_frame_in_place(&mut buf[..n]).unwrap();
    (hdr, pt.to_vec())
}

#[test]
fn handshake_ed25519_x25519_and_multi_drive_catalog() {
    let srv = TestServerGuard::start("hs-catalog", &["Sage Cradle 2", "Sage's Cradle"]);

    let (sock, _sess, body) = client_connect(srv.addr, &srv.identity_pk, 1);
    assert_eq!(body.block_size, 4096);
    assert_eq!(body.max_window_blocks, 128);
    assert_ne!(body.capabilities & CAP_O_DIRECT_ACTIVE, 0);
    assert_eq!(body.active_drive_id, 1);
    assert_eq!(body.drives.len(), 2);
    assert_eq!(body.drives[0].label, "Sage Cradle 2");
    assert_eq!(body.drives[1].label, "Sage's Cradle");
    drop(sock);

    // Verify wrong pinned key rejects handshake
    let sock2 = UdpSocket::bind("127.0.0.1:0").unwrap();
    sock2.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    sock2.connect(srv.addr).unwrap();
    let (pending, init_pkt) = ClientHandshakePending::start(0).unwrap();
    sock2.send(&init_pkt).unwrap();
    let mut resp_buf = [0u8; 1500];
    let n = sock2.recv(&mut resp_buf).unwrap();
    let mut bad_pk = srv.identity_pk;
    bad_pk[0] ^= 0xFF;
    assert!(matches!(
        pending.finish(&resp_buf[..n], &bad_pk),
        Err(CryptoError::UntrustedIdentityKey { .. })
    ));
}

#[test]
fn encrypted_multi_block_write_and_read_roundtrip() {
    let srv = TestServerGuard::start("rw-roundtrip", &["local-ssd"]);
    let (sock, mut sess, _body) = client_connect(srv.addr, &srv.identity_pk, 0);

    const COUNT: u32 = 64;
    for i in 0..COUNT {
        let data = deterministic_block(100 + i);
        send_block_write(&sock, &mut sess, i + 1, 100 + i, &data);
        let (hdr, pt) = recv_decrypted(&sock, &mut sess);
        assert_eq!(hdr.msg_type, MsgType::WriteAck);
        assert_eq!(hdr.seq_id, i + 1);
        assert_eq!(hdr.lba, 100 + i);
        assert_eq!(decode_write_ack(&pt).unwrap(), WriteAckStatus::Ok);
    }

    // Batched READ_REQ for all 64 blocks
    let mut wire = [0u8; MAX_UDP_PAYLOAD];
    let req_pt = encode_read_req(COUNT as u16).unwrap();
    let n = sess
        .seal_frame_into(MsgType::ReadReq, 0, 0, 1000, 100, &req_pt, &mut wire)
        .unwrap();
    sock.send(&wire[..n]).unwrap();

    let mut reassembled: HashMap<u32, [u8; BLOCK_SIZE]> = HashMap::new();
    let mut masks: HashMap<u32, u8> = HashMap::new();

    for _ in 0..(COUNT * CHUNKS_PER_BLOCK as u32) {
        let (hdr, pt) = recv_decrypted(&sock, &mut sess);
        assert_eq!(hdr.msg_type, MsgType::DataChunk);
        let (off, len) = chunk_range(hdr.chunk_idx).unwrap();
        assert_eq!(pt.len(), len);
        let blk = reassembled.entry(hdr.lba).or_insert([0u8; BLOCK_SIZE]);
        blk[off..off + len].copy_from_slice(&pt);
        *masks.entry(hdr.lba).or_insert(0) |= 1 << hdr.chunk_idx;
    }

    for i in 0..COUNT {
        let lba = 100 + i;
        assert_eq!(masks.get(&lba), Some(&0b111));
        assert_eq!(reassembled[&lba], deterministic_block(lba));
    }
}

#[test]
fn replay_attack_and_tampering_rejection() {
    let srv = TestServerGuard::start("security-replay", &["local-ssd"]);
    let (sock, mut sess, _body) = client_connect(srv.addr, &srv.identity_pk, 0);

    // 1) Hold back a valid packet at pkt_counter = 1 (we will send it later to test >256 stale!)
    let mut wire1 = [0u8; MAX_UDP_PAYLOAD];
    let req1 = encode_read_req(1).unwrap();
    let len1 = sess
        .seal_frame_into(MsgType::ReadReq, 0, 0, 1, 0, &req1, &mut wire1)
        .unwrap();

    // 2) Build valid WRITE_CHUNK packet at pkt_counter = 2 (chunk 0 of LBA 5)
    let blk5 = deterministic_block(5);
    let (o0, l0) = chunk_range(0).unwrap();
    let mut wire2 = [0u8; MAX_UDP_PAYLOAD];
    let len2 = sess
        .seal_frame_into(
            MsgType::WriteChunk,
            0,
            0,
            50,
            5,
            &blk5[o0..o0 + l0],
            &mut wire2,
        )
        .unwrap();

    // Tampered AAD header (flip LBA byte 12, unseen pkt_counter = 2) -> must fail AEAD auth
    let mut bad_aad = wire2;
    bad_aad[12] ^= 0x01;
    sock.send(&bad_aad[..len2]).unwrap();

    // Tampered ciphertext bit (unseen pkt_counter = 2) -> must fail AEAD auth
    let mut bad_ct = wire2;
    bad_ct[HEADER_SIZE + 5] ^= 0x80;
    sock.send(&bad_ct[..len2]).unwrap();

    // Forged high pkt_counter = 999_999 (unauthenticated) -> must fail AEAD and NOT advance replay window!
    let mut forged_high = wire2;
    forged_high[16..24].copy_from_slice(&999_999u64.to_le_bytes());
    sock.send(&forged_high[..len2]).unwrap();

    // Authentic wire2 (pkt_counter = 2) MUST STILL succeed after those 3 failed auth attempts!
    sock.send(&wire2[..len2]).unwrap();

    // Exact replay of wire2 -> must be dropped as replay
    sock.send(&wire2[..len2]).unwrap();

    // Finish LBA 5 write with legitimate counters 3 and 4 -> proves window did NOT advance to 999_999!
    let mut wire = [0u8; MAX_UDP_PAYLOAD];
    for c in 1..=2u16 {
        let (off, len) = chunk_range(c).unwrap();
        let flags = if c == 2 { FLAG_END_OF_BLOCK } else { 0 };
        let n = sess
            .seal_frame_into(
                MsgType::WriteChunk,
                flags,
                c,
                50,
                5,
                &blk5[off..off + len],
                &mut wire,
            )
            .unwrap();
        sock.send(&wire[..n]).unwrap();
    }
    let (ack_hdr, ack_pt) = recv_decrypted(&sock, &mut sess);
    assert_eq!(ack_hdr.msg_type, MsgType::WriteAck);
    assert_eq!(decode_write_ack(&ack_pt).unwrap(), WriteAckStatus::Ok);

    // 3) Advance counter past 265 using valid 1-block READ_REQs, then send held-back pkt_counter = 1 (>256 behind)
    for k in 0..265u32 {
        let req = encode_read_req(1).unwrap();
        let n = sess
            .seal_frame_into(MsgType::ReadReq, 0, 0, 100 + k, 5, &req, &mut wire)
            .unwrap();
        sock.send(&wire[..n]).unwrap();
        for _ in 0..CHUNKS_PER_BLOCK {
            let _ = recv_decrypted(&sock, &mut sess);
        }
    }

    // Now send held-back pkt_counter = 1 (outside 256-packet sliding window) -> must be silently dropped!
    sock.send(&wire1[..len1]).unwrap();
    sock.set_read_timeout(Some(Duration::from_millis(200))).unwrap();
    let mut unexpected = [0u8; 1500];
    assert!(
        sock.recv(&mut unexpected).is_err(),
        "stale packet outside 256-packet window must be dropped"
    );

    let snap = srv.metrics_snapshot();
    assert!(snap.auth_failures >= 3, "expected >=3 auth failures, got {}", snap.auth_failures);
    assert!(snap.replays_dropped >= 2, "expected >=2 replay drops, got {}", snap.replays_dropped);
}

#[test]
fn encrypted_nack_recovery_from_ram_ring() {
    let srv = TestServerGuard::start("nack-ring", &["local-ssd"]);
    let (sock, mut sess, _body) = client_connect(srv.addr, &srv.identity_pk, 0);

    const COUNT: u32 = 32;
    const BASE_LBA: u32 = 10;
    const BASE_SEQ: u32 = 500;

    // Seed 32 blocks on disk
    for i in 0..COUNT {
        let blk = deterministic_block(BASE_LBA + i);
        send_block_write(&sock, &mut sess, 10 + i, BASE_LBA + i, &blk);
        let (_, pt) = recv_decrypted(&sock, &mut sess);
        assert_eq!(decode_write_ack(&pt).unwrap(), WriteAckStatus::Ok);
    }

    // Request all 32 blocks
    let mut wire = [0u8; MAX_UDP_PAYLOAD];
    let req = encode_read_req(COUNT as u16).unwrap();
    let n = sess
        .seal_frame_into(MsgType::ReadReq, 0, 0, BASE_SEQ, BASE_LBA, &req, &mut wire)
        .unwrap();
    sock.send(&wire[..n]).unwrap();

    // Receive all 96 chunks, intentionally dropping 7 specific chunks
    let drop_targets: BTreeSet<(u16, u16)> =
        [(0, 1), (3, 2), (7, 0), (12, 1), (19, 2), (25, 0), (31, 2)]
            .into_iter()
            .collect();

    let mut blocks: HashMap<u32, [u8; BLOCK_SIZE]> = HashMap::new();
    let mut masks: HashMap<u32, u8> = HashMap::new();
    let mut highest_counter_before_nack = 0u64;

    for _ in 0..(COUNT * CHUNKS_PER_BLOCK as u32) {
        let (hdr, pt) = recv_decrypted(&sock, &mut sess);
        highest_counter_before_nack = highest_counter_before_nack.max(hdr.pkt_counter);
        let b_off = (hdr.seq_id - BASE_SEQ) as u16;
        if drop_targets.contains(&(b_off, hdr.chunk_idx)) {
            continue; // simulate Wi-Fi packet loss
        }
        let (off, len) = chunk_range(hdr.chunk_idx).unwrap();
        let blk = blocks.entry(hdr.lba).or_insert([0u8; BLOCK_SIZE]);
        blk[off..off + len].copy_from_slice(&pt);
        *masks.entry(hdr.lba).or_insert(0) |= 1 << hdr.chunk_idx;
    }

    // Build and send single encrypted NACK_BITMAP covering the 7 missing chunks
    let mut bm = NackBitmap::new(COUNT as u16).unwrap();
    for &(b, c) in &drop_targets {
        bm.set_missing(b, c);
    }
    let n = sess
        .seal_frame_into(
            MsgType::NackBitmap,
            0,
            bm.block_count,
            BASE_SEQ,
            BASE_LBA,
            bm.as_slice(),
            &mut wire,
        )
        .unwrap();
    sock.send(&wire[..n]).unwrap();

    // Receive ONLY the 7 retransmitted chunks and verify fresh pkt_counter!
    for _ in 0..drop_targets.len() {
        let (hdr, pt) = recv_decrypted(&sock, &mut sess);
        assert_eq!(hdr.msg_type, MsgType::DataChunk);
        assert!(
            hdr.pkt_counter > highest_counter_before_nack,
            "NACK retransmit must use fresh monotonic pkt_counter"
        );
        highest_counter_before_nack = hdr.pkt_counter;

        let b_off = (hdr.seq_id - BASE_SEQ) as u16;
        assert!(drop_targets.contains(&(b_off, hdr.chunk_idx)));
        let (off, len) = chunk_range(hdr.chunk_idx).unwrap();
        let blk = blocks.entry(hdr.lba).or_insert([0u8; BLOCK_SIZE]);
        blk[off..off + len].copy_from_slice(&pt);
        *masks.entry(hdr.lba).or_insert(0) |= 1 << hdr.chunk_idx;
    }

    for i in 0..COUNT {
        let lba = BASE_LBA + i;
        assert_eq!(masks.get(&lba), Some(&0b111));
        assert_eq!(blocks[&lba], deterministic_block(lba));
    }

    let snap = srv.metrics_snapshot();
    assert_eq!(snap.nack_retransmits, drop_targets.len() as u64);
    assert_eq!(snap.ring_misses, 0, "all retransmits must hit RAM ring");
}

#[test]
fn write_chunk_loss_nack_recovery() {
    let srv = TestServerGuard::start("write-nack", &["local-ssd"]);
    let (sock, mut sess, _body) = client_connect(srv.addr, &srv.identity_pk, 0);

    let target_lba = 7u32;
    let target_seq = 90u32;
    let expected = deterministic_block(target_lba);
    let mut wire = [0u8; MAX_UDP_PAYLOAD];

    // Send chunk 0 and chunk 2 (END_OF_BLOCK), dropping chunk 1
    for &c in &[0u16, 2u16] {
        let (off, len) = chunk_range(c).unwrap();
        let flags = if c == 2 { FLAG_END_OF_BLOCK } else { 0 };
        let n = sess
            .seal_frame_into(
                MsgType::WriteChunk,
                flags,
                c,
                target_seq,
                target_lba,
                &expected[off..off + len],
                &mut wire,
            )
            .unwrap();
        sock.send(&wire[..n]).unwrap();
    }

    // Server must respond with encrypted NACK_BITMAP asking for chunk 1
    let (nack_hdr, nack_pt) = recv_decrypted(&sock, &mut sess);
    assert_eq!(nack_hdr.msg_type, MsgType::NackBitmap);
    assert_eq!(nack_hdr.seq_id, target_seq);
    assert_eq!(nack_hdr.lba, target_lba);
    let bm = NackBitmap::from_bytes(nack_hdr.chunk_idx, &nack_pt).unwrap();
    let mut missing = Vec::new();
    bm.for_each_missing(|b, c| missing.push((b, c)));
    assert_eq!(missing, vec![(0, 1)]);

    // Retransmit chunk 1 with a fresh pkt_counter
    let (off1, len1) = chunk_range(1).unwrap();
    let n = sess
        .seal_frame_into(
            MsgType::WriteChunk,
            0,
            1,
            target_seq,
            target_lba,
            &expected[off1..off1 + len1],
            &mut wire,
        )
        .unwrap();
    sock.send(&wire[..n]).unwrap();

    // Server sends WRITE_ACK(Ok)
    let (ack_hdr, ack_pt) = recv_decrypted(&sock, &mut sess);
    assert_eq!(ack_hdr.msg_type, MsgType::WriteAck);
    assert_eq!(decode_write_ack(&ack_pt).unwrap(), WriteAckStatus::Ok);

    // Verify block persistence on disk via READ_REQ
    let req = encode_read_req(1).unwrap();
    let n = sess
        .seal_frame_into(MsgType::ReadReq, 0, 0, 91, target_lba, &req, &mut wire)
        .unwrap();
    sock.send(&wire[..n]).unwrap();

    let mut read_back = [0u8; BLOCK_SIZE];
    for _ in 0..CHUNKS_PER_BLOCK {
        let (hdr, pt) = recv_decrypted(&sock, &mut sess);
        let (off, len) = chunk_range(hdr.chunk_idx).unwrap();
        read_back[off..off + len].copy_from_slice(&pt);
    }
    assert_eq!(read_back, expected);

    // Ensure compilation didn't drop Instant usage warning if added later; keep clean.
    let _ = Instant::now();
}

#[test]
fn duplicate_read_req_serves_from_tx_ring_without_reread() {
    let srv = TestServerGuard::start("dup-read-req", &["local-ssd"]);
    let (sock, mut sess, _body) = client_connect(srv.addr, &srv.identity_pk, 0);

    const COUNT: u32 = 8;
    for i in 0..COUNT {
        let data = deterministic_block(i);
        send_block_write(&sock, &mut sess, 100 + i, i, &data);
        let (ack_hdr, ack_pt) = recv_decrypted(&sock, &mut sess);
        assert_eq!(ack_hdr.msg_type, MsgType::WriteAck);
        assert_eq!(decode_write_ack(&ack_pt).unwrap(), WriteAckStatus::Ok);
    }

    let mut wire = [0u8; MAX_UDP_PAYLOAD];
    let req = encode_read_req(COUNT as u16).unwrap();

    // First READ_REQ(seq=1, lba=0, count=8) reads 8 blocks from disk.
    let n = sess
        .seal_frame_into(MsgType::ReadReq, 0, 0, 1, 0, &req, &mut wire)
        .unwrap();
    sock.send(&wire[..n]).unwrap();

    let mut first_blocks: HashMap<u32, [u8; BLOCK_SIZE]> = HashMap::new();
    let mut first_masks: HashMap<u32, u8> = HashMap::new();
    for _ in 0..(COUNT as usize * CHUNKS_PER_BLOCK) {
        let (hdr, pt) = recv_decrypted(&sock, &mut sess);
        assert_eq!(hdr.msg_type, MsgType::DataChunk);
        let (off, len) = chunk_range(hdr.chunk_idx).unwrap();
        let blk = first_blocks.entry(hdr.lba).or_insert([0u8; BLOCK_SIZE]);
        blk[off..off + len].copy_from_slice(&pt);
        *first_masks.entry(hdr.lba).or_insert(0) |= 1 << hdr.chunk_idx;
    }
    for i in 0..COUNT {
        assert_eq!(first_masks.get(&i), Some(&0b111));
        assert_eq!(first_blocks[&i], deterministic_block(i));
    }

    let snap1 = srv.metrics_snapshot();
    assert_eq!(snap1.blocks_read, COUNT as u64);
    assert_eq!(snap1.data_chunks_sent, (COUNT as u64) * 3);

    // Identical duplicate READ_REQ(seq=1, lba=0, count=8) must serve from TX ring.
    let n = sess
        .seal_frame_into(MsgType::ReadReq, 0, 0, 1, 0, &req, &mut wire)
        .unwrap();
    sock.send(&wire[..n]).unwrap();

    let mut second_blocks: HashMap<u32, [u8; BLOCK_SIZE]> = HashMap::new();
    let mut second_masks: HashMap<u32, u8> = HashMap::new();
    for _ in 0..(COUNT as usize * CHUNKS_PER_BLOCK) {
        let (hdr, pt) = recv_decrypted(&sock, &mut sess);
        assert_eq!(hdr.msg_type, MsgType::DataChunk);
        let (off, len) = chunk_range(hdr.chunk_idx).unwrap();
        let blk = second_blocks.entry(hdr.lba).or_insert([0u8; BLOCK_SIZE]);
        blk[off..off + len].copy_from_slice(&pt);
        *second_masks.entry(hdr.lba).or_insert(0) |= 1 << hdr.chunk_idx;
    }
    for i in 0..COUNT {
        assert_eq!(second_masks.get(&i), Some(&0b111));
        assert_eq!(second_blocks[&i], deterministic_block(i));
    }

    let snap2 = srv.metrics_snapshot();
    assert_eq!(
        snap2.blocks_read, COUNT as u64,
        "duplicate READ_REQ must serve from TX ring without re-reading disk"
    );
    assert_eq!(snap2.data_chunks_sent, (COUNT as u64) * 6);
}

#[test]
fn duplicate_write_chunks_are_deduplicated_after_commit() {
    let srv = TestServerGuard::start("dup-write-chunks", &["local-ssd"]);
    let (sock, mut sess, _body) = client_connect(srv.addr, &srv.identity_pk, 0);

    let target_seq = 50u32;
    let target_lba = 12u32;
    let expected = deterministic_block(target_lba);
    let mut wire = [0u8; MAX_UDP_PAYLOAD];

    let send_all_chunks = |sock: &UdpSocket, sess: &mut SessionCrypto, wire: &mut [u8; MAX_UDP_PAYLOAD]| {
        for c in 0..(CHUNKS_PER_BLOCK as u16) {
            let (off, len) = chunk_range(c).unwrap();
            let flags = if c == 2 {
                FLAG_END_OF_BLOCK | FLAG_SYNC_FLUSH
            } else {
                0
            };
            let n = sess
                .seal_frame_into(
                    MsgType::WriteChunk,
                    flags,
                    c,
                    target_seq,
                    target_lba,
                    &expected[off..off + len],
                    wire,
                )
                .unwrap();
            sock.send(&wire[..n]).unwrap();
        }
    };

    send_all_chunks(&sock, &mut sess, &mut wire);
    let (ack_hdr, ack_pt) = recv_decrypted(&sock, &mut sess);
    assert_eq!(ack_hdr.msg_type, MsgType::WriteAck);
    assert_eq!(ack_hdr.seq_id, target_seq);
    assert_eq!(ack_hdr.lba, target_lba);
    assert_eq!(decode_write_ack(&ack_pt).unwrap(), WriteAckStatus::Ok);

    let snap1 = srv.metrics_snapshot();
    assert_eq!(snap1.blocks_written, 1);

    // Resend all 3 WRITE_CHUNKs for the already-committed (seq=50, lba=12).
    send_all_chunks(&sock, &mut sess, &mut wire);
    let (ack_hdr2, ack_pt2) = recv_decrypted(&sock, &mut sess);
    assert_eq!(ack_hdr2.msg_type, MsgType::WriteAck);
    assert_eq!(ack_hdr2.seq_id, target_seq);
    assert_eq!(ack_hdr2.lba, target_lba);
    assert_eq!(decode_write_ack(&ack_pt2).unwrap(), WriteAckStatus::Ok);

    // Drain any extra ACKs in case chunks arrived in separate recv_batch calls.
    sock.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
    let mut buf = [0u8; 1500];
    while let Ok(n) = sock.recv(&mut buf) {
        let (hdr, pt) = sess.open_frame_in_place(&mut buf[..n]).unwrap();
        assert_eq!(hdr.msg_type, MsgType::WriteAck);
        assert_eq!(hdr.seq_id, target_seq);
        assert_eq!(hdr.lba, target_lba);
        assert_eq!(decode_write_ack(pt).unwrap(), WriteAckStatus::Ok);
    }

    let snap2 = srv.metrics_snapshot();
    assert_eq!(
        snap2.blocks_written, 1,
        "duplicate WRITE_CHUNKs after commit must not re-write or re-flush disk"
    );
}

#[test]
fn coalesced_64_block_read_with_tx_pacer() {
    let srv = TestServerGuard::start("coalesced-64", &["local-ssd"]);
    let (sock, mut sess, _body) = client_connect(srv.addr, &srv.identity_pk, 0);

    const COUNT: u32 = 64;
    for i in 0..COUNT {
        let data = deterministic_block(200 + i);
        send_block_write(&sock, &mut sess, i + 1, 200 + i, &data);
        let (hdr, pt) = recv_decrypted(&sock, &mut sess);
        assert_eq!(hdr.msg_type, MsgType::WriteAck);
        assert_eq!(decode_write_ack(&pt).unwrap(), WriteAckStatus::Ok);
    }

    let mut wire = [0u8; MAX_UDP_PAYLOAD];
    let req_pt = encode_read_req(COUNT as u16).unwrap();
    let n = sess
        .seal_frame_into(MsgType::ReadReq, 0, 0, 1, 200, &req_pt, &mut wire)
        .unwrap();
    sock.send(&wire[..n]).unwrap();

    let mut reassembled: HashMap<u32, [u8; BLOCK_SIZE]> = HashMap::new();
    let mut masks: HashMap<u32, u8> = HashMap::new();
    for _ in 0..(COUNT * CHUNKS_PER_BLOCK as u32) {
        let (hdr, pt) = recv_decrypted(&sock, &mut sess);
        assert_eq!(hdr.msg_type, MsgType::DataChunk);
        let (off, len) = chunk_range(hdr.chunk_idx).unwrap();
        let blk = reassembled.entry(hdr.lba).or_insert([0u8; BLOCK_SIZE]);
        blk[off..off + len].copy_from_slice(&pt);
        *masks.entry(hdr.lba).or_insert(0) |= 1 << hdr.chunk_idx;
    }

    for i in 0..COUNT {
        let lba = 200 + i;
        assert_eq!(masks.get(&lba), Some(&0b111));
        assert_eq!(reassembled[&lba], deterministic_block(lba));
    }
}

#[test]
fn file_share_same_drive_rekey_preserves_open_handles() {
    let test_dir = PathBuf::from("target/test-images").join("file-share-rekey");
    let _ = fs::remove_dir_all(&test_dir);
    let share_dir = test_dir.join("share");
    fs::create_dir_all(&share_dir).unwrap();

    let id_path = test_dir.join("server_ed25519.key");
    let id = IdentityKey::load_or_generate(&id_path).unwrap();
    let identity_pk = id.public_key_bytes();

    let shutdown = Arc::new(AtomicBool::new(false));
    let (tx, rx) = mpsc::channel();
    let cfg = ServerConfig {
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        targets: vec![TargetSpec::Share {
            path: share_dir.clone(),
            label: Some("TestShare".to_string()),
        }],
        identity_key_path: id_path,
        read_only: false,
        allow_mounted: false,
        allow_buffered_fallback: true,
        metrics_interval_ms: 0,
        max_mbps: 0,
        quiet: true,
    };
    let sh = Arc::clone(&shutdown);
    let srv_handle = thread::spawn(move || run_server(cfg, sh, None, Some(tx)));
    let addr = rx
        .recv_timeout(Duration::from_secs(5))
        .expect("share server failed to start");

    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    sock.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    sock.connect(addr).unwrap();

    let (pending, init_pkt) = ClientHandshakePending::start(0).unwrap();
    sock.send(&init_pkt).unwrap();
    let mut resp_buf = [0u8; 1500];
    let n = sock.recv(&mut resp_buf).unwrap();
    let (mut sess, _body) = pending.finish(&resp_buf[..n], &identity_pk).unwrap();

    // Open a file for RW create on the share.
    let mut open_pt = Vec::new();
    open_pt.push(FileOp::Open as u8);
    open_pt.extend_from_slice(&(FILE_OPEN_READ | FILE_OPEN_WRITE | FILE_OPEN_CREATE).to_le_bytes());
    assert!(encode_len_prefixed_str(&mut open_pt, "rekey_persist.bin"));
    let mut wire = [0u8; MAX_UDP_PAYLOAD];
    let n = sess
        .seal_frame_into(MsgType::FileReq, 0, 0, 1, 0, &open_pt, &mut wire)
        .unwrap();
    sock.send(&wire[..n]).unwrap();
    let (_hdr, pt) = recv_decrypted(&sock, &mut sess);
    assert_eq!(pt[0], FileOp::Open as u8);
    assert_eq!(pt[1], FileStatus::Ok as u8);
    let handle_id = u32::from_le_bytes(pt[2..6].try_into().unwrap());

    // Rekey on the same drive_id (0) using the same client socket (peer address).
    let (pending2, init2) = ClientHandshakePending::start(0).unwrap();
    sock.send(&init2).unwrap();
    let n = sock.recv(&mut resp_buf).unwrap();
    let (mut sess2, _body2) = pending2.finish(&resp_buf[..n], &identity_pk).unwrap();

    // WriteData using the pre-rekey handle_id must succeed (must NOT return InvalidHandle).
    let payload_data = b"hello across rekey!";
    let mut write_pt = Vec::with_capacity(9 + payload_data.len());
    write_pt.push(FileOp::WriteData as u8);
    write_pt.extend_from_slice(&0u64.to_le_bytes());
    write_pt.extend_from_slice(payload_data);
    let n = sess2
        .seal_frame_into(
            MsgType::FileReq,
            FILE_FLAG_ACK_REQ,
            0,
            2,
            handle_id,
            &write_pt,
            &mut wire,
        )
        .unwrap();
    sock.send(&wire[..n]).unwrap();
    let (_hdr, w_pt) = recv_decrypted(&sock, &mut sess2);
    assert_eq!(w_pt[0], FileOp::WriteData as u8);
    assert_eq!(
        FileStatus::from_u8(w_pt[1]),
        Some(FileStatus::Ok),
        "open handle must remain valid across same-drive rekey"
    );

    // ReadData using the same handle_id must also succeed and return exact bytes.
    let mut read_pt = [0u8; 21];
    read_pt[0] = FileOp::ReadData as u8;
    read_pt[1..9].copy_from_slice(&0u64.to_le_bytes());
    read_pt[9..13].copy_from_slice(&(payload_data.len() as u32).to_le_bytes());
    read_pt[13..21].copy_from_slice(&0u64.to_le_bytes());
    let n = sess2
        .seal_frame_into(MsgType::FileReq, 0, 0, 3, handle_id, &read_pt, &mut wire)
        .unwrap();
    sock.send(&wire[..n]).unwrap();
    let (r_hdr, r_pt) = recv_decrypted(&sock, &mut sess2);
    assert_eq!(r_pt[0], FileOp::ReadData as u8);
    assert_eq!(FileStatus::from_u8(r_pt[1]), Some(FileStatus::Ok));
    assert_ne!(r_hdr.flags & FILE_FLAG_LAST, 0);
    assert_eq!(&r_pt[6..], payload_data);

    shutdown.store(true, Ordering::SeqCst);
    srv_handle.join().unwrap().unwrap();
    let _ = fs::remove_dir_all(&test_dir);
}
