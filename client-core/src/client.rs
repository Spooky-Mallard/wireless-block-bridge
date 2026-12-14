//! Encrypted UDP WBLK v1 client engine: 1-RTT X25519+Ed25519 handshake,
//! TOFU/pinned server verification, 128-block sliding window, gap/2ms NACK ARQ,
//! automatic counter/restart re-keying, and `BlockStore` implementation.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::crypto::{
    encode_pubkey_base64, ClientHandshakePending, OpenError, SessionCrypto, DEFAULT_REKEY_THRESHOLD,
};
use crate::known_servers::{KnownServers, PinDecision};
use crate::net::WblkUdpSocket;
use crate::protocol::{
    chunk_range, decode_write_ack, encode_read_req, AlignedBlock, HandshakeBody, MsgType,
    NackBitmap, WriteAckStatus, BLOCK_SIZE, CAP_FILE_MODE, CAP_O_DIRECT_ACTIVE, CAP_READ_ONLY,
    CHUNKS_PER_BLOCK, DEFAULT_WINDOW_BLOCKS, FLAG_END_OF_BLOCK, FLAG_SYNC_FLUSH, MAX_UDP_PAYLOAD,
    MAX_WINDOW_BLOCKS,
};
use crate::storage::{BlockStore, ClientError, ClientStats, DriveInfo};
use crate::window::{ChunkInsertResult, ReadWindow};

const MAX_WRITE_BATCH_BLOCKS: usize = 64;
const DEFAULT_CLIENT_WINDOW_BLOCKS: usize = DEFAULT_WINDOW_BLOCKS;

#[derive(Debug, Clone)]
pub struct ClientConfig {
    pub server_addr: SocketAddr,
    pub desired_drive_id: u16,
    pub server_pubkey: Option<[u8; 32]>,
    pub tofu: bool,
    pub replace_key: bool,
    pub known_servers_path: PathBuf,
    pub window_blocks: usize,
    pub nack_timer: Duration,
    pub rekey_after_silence: Duration,
    pub io_timeout: Duration,
    pub rekey_threshold: u64,
    pub force_read_only: bool,
}

impl ClientConfig {
    pub fn new(server_addr: SocketAddr) -> Self {
        Self {
            server_addr,
            desired_drive_id: 0,
            server_pubkey: None,
            tofu: false,
            replace_key: false,
            known_servers_path: KnownServers::default_path(),
            window_blocks: DEFAULT_CLIENT_WINDOW_BLOCKS,
            nack_timer: Duration::from_millis(2),
            rekey_after_silence: Duration::from_millis(2500),
            io_timeout: Duration::from_secs(15),
            rekey_threshold: DEFAULT_REKEY_THRESHOLD,
            force_read_only: false,
        }
    }
}

pub(crate) struct ClientInner {
    pub(crate) socket: WblkUdpSocket,
    pub(crate) config: ClientConfig,
    pub(crate) session: SessionCrypto,
    pinned_pubkey: [u8; 32],
    pub(crate) drive_info: DriveInfo,
    pub(crate) next_seq_id: u32,
    read_window: ReadWindow,
    pub(crate) rx_buf: [u8; 2048],
    pub(crate) tx_buf: [u8; MAX_UDP_PAYLOAD],
    pub(crate) srtt: Duration,
    pub(crate) stats: ClientStats,
}

pub struct WblkClient {
    pub(crate) inner: Mutex<ClientInner>,
    info_snapshot: DriveInfo,
}

impl WblkClient {
    pub fn connect(mut config: ClientConfig) -> Result<Self, ClientError> {
        if config.window_blocks == 0 || config.window_blocks > MAX_WINDOW_BLOCKS {
            config.window_blocks = config.window_blocks.clamp(1, MAX_WINDOW_BLOCKS);
        }

        let endpoint_key = config.server_addr.to_string();
        let mut known = KnownServers::load(&config.known_servers_path)?;
        let decision = known.resolve_expected_key(
            &endpoint_key,
            config.server_pubkey.as_ref(),
            config.tofu,
            config.replace_key,
        )?;

        let (expected_pk, persist_on_success) = match decision {
            PinDecision::Pinned {
                key,
                persist_on_success,
            } => (Some(key), persist_on_success),
            PinDecision::TrustOnFirstUse => (None, true),
        };

        let socket = WblkUdpSocket::connect(config.server_addr)?;
        let (session, body, verified_pk, hs_rtt) = perform_handshake(
            &socket,
            config.desired_drive_id,
            expected_pk.as_ref(),
            config.io_timeout,
        )?;

        if persist_on_success {
            known.pin(&endpoint_key, &verified_pk)?;
        }

        let drive_info = build_drive_info(&body, &session, &verified_pk, &socket, &config);
        let read_window = ReadWindow::new(config.nack_timer);
        let info_snapshot = drive_info.clone();
        let srtt = hs_rtt.clamp(Duration::from_millis(1), Duration::from_millis(100));

        Ok(Self {
            inner: Mutex::new(ClientInner {
                socket,
                config,
                session,
                pinned_pubkey: verified_pk,
                drive_info,
                next_seq_id: 1,
                read_window,
                rx_buf: [0u8; 2048],
                tx_buf: [0u8; MAX_UDP_PAYLOAD],
                srtt,
                stats: ClientStats::default(),
            }),
            info_snapshot,
        })
    }

    pub fn rekey(&self) -> Result<(), ClientError> {
        let mut inner = self.inner.lock().unwrap();
        inner.rekey()
    }
}

impl BlockStore for WblkClient {
    fn info(&self) -> DriveInfo {
        self.info_snapshot.clone()
    }

    fn read_blocks(&self, start_lba: u32, out: &mut [AlignedBlock]) -> Result<(), ClientError> {
        if out.is_empty() {
            return Ok(());
        }
        let mut inner = self.inner.lock().unwrap();
        let total = inner.drive_info.total_blocks;
        let end_lba = (start_lba as u64).saturating_add(out.len() as u64);
        if end_lba > total {
            return Err(ClientError::OutOfRange {
                lba: end_lba.saturating_sub(1),
                total_blocks: total,
            });
        }

        let max_win = inner
            .config
            .window_blocks
            .min(MAX_WINDOW_BLOCKS)
            .max(1);
        let mut offset = 0usize;
        while offset < out.len() {
            let chunk_blocks = (out.len() - offset).min(max_win);
            let lba = start_lba + offset as u32;
            inner.read_window_exact(lba, &mut out[offset..offset + chunk_blocks])?;
            offset += chunk_blocks;
        }
        Ok(())
    }

    fn write_blocks(
        &self,
        start_lba: u32,
        data: &[AlignedBlock],
        sync_flush: bool,
    ) -> Result<(), ClientError> {
        if data.is_empty() {
            return Ok(());
        }
        let mut inner = self.inner.lock().unwrap();
        if inner.drive_info.read_only {
            return Err(ClientError::ReadOnly);
        }
        let total = inner.drive_info.total_blocks;
        let end_lba = (start_lba as u64).saturating_add(data.len() as u64);
        if end_lba > total {
            return Err(ClientError::OutOfRange {
                lba: end_lba.saturating_sub(1),
                total_blocks: total,
            });
        }

        let max_win = inner
            .config
            .window_blocks
            .min(MAX_WRITE_BATCH_BLOCKS)
            .max(1);
        let mut offset = 0usize;
        while offset < data.len() {
            let batch_len = (data.len() - offset).min(max_win);
            let lba = start_lba + offset as u32;
            let flush_last = sync_flush && (offset + batch_len == data.len());
            inner.write_batch_exact(lba, &data[offset..offset + batch_len], flush_last)?;
            offset += batch_len;
        }
        Ok(())
    }

    fn flush(&self) -> Result<(), ClientError> {
        Ok(())
    }

    fn stats(&self) -> ClientStats {
        let inner = self.inner.lock().unwrap();
        inner.stats.clone()
    }
}

impl ClientInner {
    pub(crate) fn rekey(&mut self) -> Result<(), ClientError> {
        let (session, body, verified_pk, hs_rtt) = perform_handshake(
            &self.socket,
            self.drive_info.drive_id,
            Some(&self.pinned_pubkey),
            self.config.io_timeout,
        )?;
        self.drive_info = build_drive_info(
            &body,
            &session,
            &verified_pk,
            &self.socket,
            &self.config,
        );
        self.session = session;
        self.srtt = hs_rtt.clamp(Duration::from_millis(1), Duration::from_millis(100));
        self.stats.rekeys += 1;
        Ok(())
    }

    pub(crate) fn maybe_proactive_rekey(&mut self) -> Result<(), ClientError> {
        if self.session.needs_rekey(self.config.rekey_threshold) {
            self.rekey()?;
        }
        Ok(())
    }

    fn send_read_req(&mut self, base_seq: u32, base_lba: u32, count: u16) -> Result<(), ClientError> {
        let payload = encode_read_req(count)?;
        let len = self.session.seal_frame_into(
            MsgType::ReadReq,
            0,
            0,
            base_seq,
            base_lba,
            &payload,
            &mut self.tx_buf,
        )?;
        self.socket.send(&self.tx_buf[..len])?;
        Ok(())
    }

    fn send_nack_bitmap(
        &mut self,
        base_seq: u32,
        base_lba: u32,
        bm: &NackBitmap,
    ) -> Result<(), ClientError> {
        let len = self.session.seal_frame_into(
            MsgType::NackBitmap,
            0,
            bm.block_count,
            base_seq,
            base_lba,
            bm.as_slice(),
            &mut self.tx_buf,
        )?;
        self.socket.send(&self.tx_buf[..len])?;
        self.stats.nacks_sent += 1;
        Ok(())
    }

    fn send_write_chunk(
        &mut self,
        seq_id: u32,
        lba: u32,
        chunk_idx: u16,
        block: &AlignedBlock,
        sync_flush: bool,
    ) -> Result<(), ClientError> {
        let (off, len) = chunk_range(chunk_idx)?;
        let mut flags = if chunk_idx == (CHUNKS_PER_BLOCK as u16 - 1) {
            FLAG_END_OF_BLOCK
        } else {
            0
        };
        if sync_flush && chunk_idx == (CHUNKS_PER_BLOCK as u16 - 1) {
            flags |= FLAG_SYNC_FLUSH;
        }
        let wire_len = self.session.seal_frame_into(
            MsgType::WriteChunk,
            flags,
            chunk_idx,
            seq_id,
            lba,
            &block.data[off..off + len],
            &mut self.tx_buf,
        )?;
        self.socket.send(&self.tx_buf[..wire_len])?;
        self.stats.chunks_sent += 1;
        Ok(())
    }

    fn read_window_exact(
        &mut self,
        base_lba: u32,
        out: &mut [AlignedBlock],
    ) -> Result<(), ClientError> {
        let count = out.len();
        debug_assert!(count > 0 && count <= MAX_WINDOW_BLOCKS);

        self.maybe_proactive_rekey()?;

        let base_seq = self.next_seq_id;
        self.next_seq_id = self.next_seq_id.wrapping_add(count as u32);

        self.read_window.reset(base_seq, base_lba, count);
        self.send_read_req(base_seq, base_lba, count as u16)?;

        let op_start = Instant::now();
        let mut last_valid_rx = op_start;
        let mut last_req_retry = op_start;
        let mut rekeyed_for_silence = false;
        let mut nacks_in_window = 0u32;

        loop {
            let mut gap_seen = false;

            while let Some(n) = self.socket.try_recv(&mut self.rx_buf)? {
                match self.session.open_frame_in_place(&mut self.rx_buf[..n]) {
                    Ok((hdr, pt)) => {
                        let now = Instant::now();
                        last_valid_rx = now;
                        rekeyed_for_silence = false;

                        if hdr.msg_type == MsgType::DataChunk {
                            match self.read_window.insert_chunk(
                                hdr.seq_id,
                                hdr.lba,
                                hdr.chunk_idx,
                                pt,
                                now,
                            ) {
                                ChunkInsertResult::Inserted { gap_detected, .. } => {
                                    self.stats.chunks_received += 1;
                                    if gap_detected {
                                        gap_seen = true;
                                    }
                                }
                                ChunkInsertResult::Duplicate | ChunkInsertResult::Ignored => {}
                            }
                        }
                    }
                    Err(OpenError::AuthFailed) => {
                        self.stats.auth_failures += 1;
                    }
                    Err(OpenError::Replay) => {
                        self.stats.replays_dropped += 1;
                    }
                    Err(OpenError::Protocol) => {}
                }
            }

            if self.read_window.is_complete() {
                if nacks_in_window == 0 {
                    let sample = op_start
                        .elapsed()
                        .clamp(Duration::from_millis(1), Duration::from_millis(100));
                    self.srtt = (self.srtt * 7 + sample) / 8;
                }
                self.read_window.copy_into(out);
                self.stats.blocks_read += count as u64;
                self.stats.bytes_read += (count * BLOCK_SIZE) as u64;
                return Ok(());
            }

            let now = Instant::now();
            if now.duration_since(op_start) >= self.config.io_timeout {
                return Err(ClientError::Timeout(format!(
                    "read timed out at lba={base_lba} count={count} (received {}/{} chunks)",
                    self.read_window.received_chunks(),
                    count * CHUNKS_PER_BLOCK
                )));
            }

            if now.duration_since(last_valid_rx) >= self.config.rekey_after_silence
                && !rekeyed_for_silence
            {
                if self.rekey().is_ok() {
                    last_valid_rx = Instant::now();
                    last_req_retry = last_valid_rx;
                    rekeyed_for_silence = true;
                    self.send_read_req(base_seq, base_lba, count as u16)?;
                    continue;
                }
            }

            let initial_req_rto = (self.srtt * 2)
                .max(self.config.nack_timer * 2)
                .max(Duration::from_millis(6));
            let retransmit_cooldown = (self.srtt * 3 / 2).max(self.config.nack_timer * 2);

            if self.read_window.received_chunks() == 0 {
                if now.duration_since(last_req_retry) >= initial_req_rto {
                    self.maybe_proactive_rekey()?;
                    self.send_read_req(base_seq, base_lba, count as u16)?;
                    last_req_retry = now;
                }
            } else if gap_seen {
                if let Some(bm) =
                    self.read_window
                        .build_nack_bitmap(true, now, retransmit_cooldown)
                {
                    self.maybe_proactive_rekey()?;
                    self.send_nack_bitmap(base_seq, base_lba, &bm)?;
                    nacks_in_window += 1;
                }
            } else if self.read_window.idle_timer_due(now) {
                if let Some(bm) =
                    self.read_window
                        .build_nack_bitmap(false, now, retransmit_cooldown)
                {
                    self.maybe_proactive_rekey()?;
                    self.send_nack_bitmap(base_seq, base_lba, &bm)?;
                    nacks_in_window += 1;
                }
            }

            let wait = self.config.nack_timer.min(Duration::from_millis(2));
            let _ = self.socket.wait_readable(wait)?;
        }
    }

    fn write_batch_exact(
        &mut self,
        base_lba: u32,
        data: &[AlignedBlock],
        sync_flush: bool,
    ) -> Result<(), ClientError> {
        let count = data.len();
        debug_assert!(count > 0 && count <= MAX_WRITE_BATCH_BLOCKS);

        self.maybe_proactive_rekey()?;

        let base_seq = self.next_seq_id;
        self.next_seq_id = self.next_seq_id.wrapping_add(count as u32);

        let mut acked = [false; MAX_WRITE_BATCH_BLOCKS];
        let mut acked_count = 0usize;

        for b in 0..count {
            let seq = base_seq.wrapping_add(b as u32);
            let lba = base_lba + b as u32;
            let flush_this = sync_flush && (b + 1 == count);
            for c in 0..(CHUNKS_PER_BLOCK as u16) {
                self.send_write_chunk(seq, lba, c, &data[b], flush_this)?;
            }
        }

        let op_start = Instant::now();
        let mut last_valid_rx = op_start;
        let mut last_retry = op_start;
        let mut rekeyed_for_silence = false;
        let initial_retry = (self.srtt * 3)
            .max(self.config.nack_timer * 2)
            .max(Duration::from_millis(25));
        let mut retry_interval = initial_retry;

        loop {
            while let Some(n) = self.socket.try_recv(&mut self.rx_buf)? {
                let opened = {
                    match self.session.open_frame_in_place(&mut self.rx_buf[..n]) {
                        Ok((hdr, pt)) => {
                            let copy = pt.to_vec();
                            Ok((hdr, copy))
                        }
                        Err(e) => Err(e),
                    }
                };
                match opened {
                    Ok((hdr, pt)) => {
                        last_valid_rx = Instant::now();
                        rekeyed_for_silence = false;
                        retry_interval = initial_retry;

                        match hdr.msg_type {
                            MsgType::WriteAck => {
                                let status = match decode_write_ack(&pt) {
                                    Ok(s) => s,
                                    Err(_) => continue,
                                };
                                let idx = hdr.seq_id.wrapping_sub(base_seq) as usize;
                                if idx < count && hdr.lba == base_lba + idx as u32 {
                                    match status {
                                        WriteAckStatus::Ok => {
                                            if !acked[idx] {
                                                acked[idx] = true;
                                                acked_count += 1;
                                            }
                                        }
                                        WriteAckStatus::ReadOnly => return Err(ClientError::ReadOnly),
                                        WriteAckStatus::OutOfRange => {
                                            return Err(ClientError::OutOfRange {
                                                lba: hdr.lba as u64,
                                                total_blocks: self.drive_info.total_blocks,
                                            });
                                        }
                                        WriteAckStatus::IoError => {
                                            return Err(ClientError::RemoteIoError);
                                        }
                                    }
                                }
                            }
                            MsgType::NackBitmap => {
                                self.stats.nacks_received += 1;
                                if let Ok(bm) = NackBitmap::from_bytes(hdr.chunk_idx, &pt) {
                                    let mut to_retransmit: Vec<(usize, u16)> = Vec::new();
                                    bm.for_each_missing(|b_off, c_idx| {
                                        let req_seq = hdr.seq_id.wrapping_add(b_off as u32);
                                        let idx = req_seq.wrapping_sub(base_seq) as usize;
                                        if idx < count && !acked[idx] {
                                            to_retransmit.push((idx, c_idx));
                                        }
                                    });
                                    for (idx, c_idx) in to_retransmit {
                                        let seq = base_seq.wrapping_add(idx as u32);
                                        let lba = base_lba + idx as u32;
                                        let flush_this = sync_flush && (idx + 1 == count);
                                        self.maybe_proactive_rekey()?;
                                        self.send_write_chunk(
                                            seq,
                                            lba,
                                            c_idx,
                                            &data[idx],
                                            flush_this,
                                        )?;
                                        self.stats.retransmits_sent += 1;
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                    Err(OpenError::AuthFailed) => {
                        self.stats.auth_failures += 1;
                    }
                    Err(OpenError::Replay) => {
                        self.stats.replays_dropped += 1;
                    }
                    Err(OpenError::Protocol) => {}
                }
            }

            if acked_count == count {
                self.stats.blocks_written += count as u64;
                self.stats.bytes_written += (count * BLOCK_SIZE) as u64;
                return Ok(());
            }

            let now = Instant::now();
            if now.duration_since(op_start) >= self.config.io_timeout {
                return Err(ClientError::Timeout(format!(
                    "write timed out at lba={base_lba} count={count} ({acked_count}/{count} ACKed)"
                )));
            }

            if now.duration_since(last_valid_rx) >= self.config.rekey_after_silence
                && !rekeyed_for_silence
            {
                if self.rekey().is_ok() {
                    last_valid_rx = Instant::now();
                    last_retry = last_valid_rx;
                    rekeyed_for_silence = true;
                    retry_interval = initial_retry;
                    for b in 0..count {
                        if !acked[b] {
                            let seq = base_seq.wrapping_add(b as u32);
                            let lba = base_lba + b as u32;
                            let flush_this = sync_flush && (b + 1 == count);
                            for c in 0..(CHUNKS_PER_BLOCK as u16) {
                                self.send_write_chunk(seq, lba, c, &data[b], flush_this)?;
                                self.stats.retransmits_sent += 1;
                            }
                        }
                    }
                    continue;
                }
            }

            if now.duration_since(last_retry) >= retry_interval {
                self.maybe_proactive_rekey()?;
                for b in 0..count {
                    if !acked[b] {
                        let seq = base_seq.wrapping_add(b as u32);
                        let lba = base_lba + b as u32;
                        let flush_this = sync_flush && (b + 1 == count);
                        for c in 0..(CHUNKS_PER_BLOCK as u16) {
                            self.send_write_chunk(seq, lba, c, &data[b], flush_this)?;
                            self.stats.retransmits_sent += 1;
                        }
                    }
                }
                last_retry = now;
                retry_interval = (retry_interval * 2).min(Duration::from_millis(500));
            }

            let _ = self.socket.wait_readable(Duration::from_millis(2))?;
        }
    }
}

fn perform_handshake(
    socket: &WblkUdpSocket,
    desired_drive_id: u16,
    expected_pk: Option<&[u8; 32]>,
    io_timeout: Duration,
) -> Result<(SessionCrypto, HandshakeBody, [u8; 32], Duration), ClientError> {
    let deadline = Instant::now() + io_timeout;
    let mut rx_buf = [0u8; 2048];
    let retry_step = Duration::from_millis(250);

    loop {
        let attempt_start = Instant::now();
        let (pending, init_pkt) = ClientHandshakePending::start(desired_drive_id)?;
        socket.send(&init_pkt)?;

        let attempt_end = (attempt_start + retry_step).min(deadline);
        loop {
            while let Some(n) = socket.try_recv(&mut rx_buf)? {
                let rtt = attempt_start.elapsed();
                match pending.finish(&rx_buf[..n], expected_pk) {
                    Ok((sess, body, pk)) => return Ok((sess, body, pk, rtt)),
                    Err(e) => {
                        // Fail immediately on cryptographic identity mismatch or invalid signature.
                        match e {
                            crate::crypto::CryptoError::UntrustedIdentityKey { .. }
                            | crate::crypto::CryptoError::InvalidSignature => {
                                return Err(ClientError::Crypto(e));
                            }
                            _ => {
                                // Ignore unrelated stray datagrams and try completing after retry
                                return Err(ClientError::Crypto(e));
                            }
                        }
                    }
                }
            }

            let now = Instant::now();
            if now >= attempt_end {
                break;
            }
            let remaining = attempt_end - now;
            let _ = socket.wait_readable(remaining.min(Duration::from_millis(20)))?;
        }

        if Instant::now() >= deadline {
            return Err(ClientError::Timeout(format!(
                "handshake with {} timed out after {:?}",
                socket.peer(),
                io_timeout
            )));
        }
    }
}

fn build_drive_info(
    body: &HandshakeBody,
    session: &SessionCrypto,
    verified_pk: &[u8; 32],
    socket: &WblkUdpSocket,
    config: &ClientConfig,
) -> DriveInfo {
    let active_entry = body
        .drives
        .iter()
        .find(|d| d.drive_id == body.active_drive_id);
    let label = active_entry
        .map(|d| d.label.clone())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("drive-{}", body.active_drive_id));

    DriveInfo {
        drive_id: body.active_drive_id,
        label,
        block_size: body.block_size,
        total_blocks: body.total_blocks,
        read_only: config.force_read_only || (body.capabilities & CAP_READ_ONLY) != 0,
        o_direct: (body.capabilities & CAP_O_DIRECT_ACTIVE) != 0,
        file_mode: (body.capabilities & CAP_FILE_MODE) != 0,
        capabilities: body.capabilities,
        catalog: body.drives.clone(),
        session_fingerprint: session.fingerprint_hex(),
        server_pubkey_base64: encode_pubkey_base64(verified_pk),
        socket_bufs: socket.buf_report(),
    }
}
