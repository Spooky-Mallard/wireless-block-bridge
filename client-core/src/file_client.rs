//! Encrypted `FILE_REQ`/`FILE_RESP` RPC client implementation on `WblkClient`.
//!
//! Uses windowed 64-chunk batches (84 KiB per burst) with selective bitmask retries for both
//! reads and writes while preserving AES-256-GCM authentication and anti-replay invariants.

use std::time::{Duration, Instant};

use crate::client::{ClientInner, WblkClient};
use crate::crypto::OpenError;
use crate::protocol::{
    decode_len_prefixed_str, encode_len_prefixed_str, FileMeta, FileOp, FileStatus, Header,
    MsgType, FILE_DATA_CHUNK_SIZE, FILE_FLAG_ACK_REQ, FILE_FLAG_LAST, FILE_MAX_BATCH_CHUNKS,
    FILE_META_SIZE, FILE_OPEN_READ, FILE_OPEN_WRITE,
};
use crate::storage::ClientError;

const MAX_READ_BATCH_BYTES: usize = FILE_MAX_BATCH_CHUNKS * FILE_DATA_CHUNK_SIZE;
const MAX_WRITE_BATCH_BYTES: usize = FILE_MAX_BATCH_CHUNKS * FILE_DATA_CHUNK_SIZE;

impl WblkClient {
    pub fn file_stat(&self, rel_path: &str) -> Result<FileMeta, ClientError> {
        let mut payload = Vec::with_capacity(3 + rel_path.len());
        payload.push(FileOp::Stat as u8);
        if !encode_len_prefixed_str(&mut payload, rel_path) {
            return Err(ClientError::RemoteFile(FileStatus::InvalidPath));
        }
        let mut inner = self.inner.lock().unwrap();
        let resp = inner.call_simple_file_op(FileOp::Stat, 0, &payload)?;
        decode_single_meta(FileOp::Stat, &resp)
    }

    pub fn file_list_dir(&self, rel_path: &str) -> Result<Vec<(String, FileMeta)>, ClientError> {
        let mut inner = self.inner.lock().unwrap();
        let mut all = Vec::new();
        let mut cursor = 0u32;

        loop {
            let mut payload = Vec::with_capacity(7 + rel_path.len());
            payload.push(FileOp::ListDir as u8);
            payload.extend_from_slice(&cursor.to_le_bytes());
            if !encode_len_prefixed_str(&mut payload, rel_path) {
                return Err(ClientError::RemoteFile(FileStatus::InvalidPath));
            }
            let resp = inner.call_simple_file_op(FileOp::ListDir, 0, &payload)?;
            if resp.len() < 9 {
                return Err(ClientError::RemoteFile(FileStatus::IoError));
            }
            let eof = resp[2] != 0;
            let next_cursor = u32::from_le_bytes(resp[3..7].try_into().unwrap());
            let count = u16::from_le_bytes([resp[7], resp[8]]) as usize;
            let mut slice = &resp[9..];
            for _ in 0..count {
                let Ok(meta) = FileMeta::decode(slice) else {
                    return Err(ClientError::RemoteFile(FileStatus::IoError));
                };
                slice = &slice[FILE_META_SIZE..];
                let Some((name, rest)) = decode_len_prefixed_str(slice) else {
                    return Err(ClientError::RemoteFile(FileStatus::IoError));
                };
                all.push((name.to_string(), meta));
                slice = rest;
            }
            if eof || next_cursor <= cursor {
                break;
            }
            cursor = next_cursor;
        }

        Ok(all)
    }

    pub fn file_open(&self, rel_path: &str, open_flags: u16) -> Result<(u32, FileMeta), ClientError> {
        let mut payload = Vec::with_capacity(5 + rel_path.len());
        payload.push(FileOp::Open as u8);
        payload.extend_from_slice(&open_flags.to_le_bytes());
        if !encode_len_prefixed_str(&mut payload, rel_path) {
            return Err(ClientError::RemoteFile(FileStatus::InvalidPath));
        }
        let mut inner = self.inner.lock().unwrap();
        let resp = inner.call_simple_file_op(FileOp::Open, 0, &payload)?;
        if resp.len() < 6 + FILE_META_SIZE {
            return Err(ClientError::RemoteFile(FileStatus::IoError));
        }
        let handle_id = u32::from_le_bytes(resp[2..6].try_into().unwrap());
        let meta = FileMeta::decode(&resp[6..6 + FILE_META_SIZE])?;
        Ok((handle_id, meta))
    }

    pub fn file_close(&self, handle_id: u32) -> Result<(), ClientError> {
        let payload = [FileOp::Close as u8];
        let mut inner = self.inner.lock().unwrap();
        let _ = inner.call_simple_file_op(FileOp::Close, handle_id, &payload)?;
        Ok(())
    }

    pub fn file_read_handle(
        &self,
        handle_id: u32,
        offset: u64,
        out: &mut [u8],
    ) -> Result<usize, ClientError> {
        if out.is_empty() {
            return Ok(0);
        }
        let mut inner = self.inner.lock().unwrap();
        let mut done = 0usize;
        while done < out.len() {
            let chunk_cap = (out.len() - done).min(MAX_READ_BATCH_BYTES);
            let got = inner.read_file_batch(handle_id, offset + done as u64, &mut out[done..done + chunk_cap])?;
            done += got;
            if got < chunk_cap {
                break;
            }
        }
        Ok(done)
    }

    pub fn file_write_handle(
        &self,
        handle_id: u32,
        offset: u64,
        data: &[u8],
    ) -> Result<u64, ClientError> {
        if data.is_empty() {
            // Return current size via Fsync/stat? No-op 0-byte write keeps caller contract simple.
            return Ok(offset);
        }
        let mut inner = self.inner.lock().unwrap();
        if inner.drive_info.read_only {
            return Err(ClientError::ReadOnly);
        }
        let mut done = 0usize;
        let mut last_size = offset;
        while done < data.len() {
            let chunk_cap = (data.len() - done).min(MAX_WRITE_BATCH_BYTES);
            last_size = inner.write_file_batch(
                handle_id,
                offset + done as u64,
                &data[done..done + chunk_cap],
            )?;
            done += chunk_cap;
        }
        Ok(last_size)
    }

    pub fn file_fsync(&self, handle_id: u32) -> Result<FileMeta, ClientError> {
        let payload = [FileOp::Fsync as u8];
        let mut inner = self.inner.lock().unwrap();
        let resp = inner.call_simple_file_op(FileOp::Fsync, handle_id, &payload)?;
        decode_single_meta(FileOp::Fsync, &resp)
    }

    pub fn file_truncate_handle(&self, handle_id: u32, new_size: u64) -> Result<FileMeta, ClientError> {
        let mut payload = [0u8; 11];
        payload[0] = FileOp::Truncate as u8;
        payload[1..9].copy_from_slice(&new_size.to_le_bytes());
        // path_len = 0
        let mut inner = self.inner.lock().unwrap();
        if inner.drive_info.read_only {
            return Err(ClientError::ReadOnly);
        }
        let resp = inner.call_simple_file_op(FileOp::Truncate, handle_id, &payload)?;
        decode_single_meta(FileOp::Truncate, &resp)
    }

    pub fn file_truncate_path(&self, rel_path: &str, new_size: u64) -> Result<FileMeta, ClientError> {
        let mut payload = Vec::with_capacity(11 + rel_path.len());
        payload.push(FileOp::Truncate as u8);
        payload.extend_from_slice(&new_size.to_le_bytes());
        if !encode_len_prefixed_str(&mut payload, rel_path) {
            return Err(ClientError::RemoteFile(FileStatus::InvalidPath));
        }
        let mut inner = self.inner.lock().unwrap();
        if inner.drive_info.read_only {
            return Err(ClientError::ReadOnly);
        }
        let resp = inner.call_simple_file_op(FileOp::Truncate, 0, &payload)?;
        decode_single_meta(FileOp::Truncate, &resp)
    }

    pub fn file_mkdir(&self, rel_path: &str) -> Result<FileMeta, ClientError> {
        let mut payload = Vec::with_capacity(3 + rel_path.len());
        payload.push(FileOp::Mkdir as u8);
        if !encode_len_prefixed_str(&mut payload, rel_path) {
            return Err(ClientError::RemoteFile(FileStatus::InvalidPath));
        }
        let mut inner = self.inner.lock().unwrap();
        if inner.drive_info.read_only {
            return Err(ClientError::ReadOnly);
        }
        let resp = inner.call_simple_file_op(FileOp::Mkdir, 0, &payload)?;
        decode_single_meta(FileOp::Mkdir, &resp)
    }

    pub fn file_delete(&self, rel_path: &str, recursive: bool) -> Result<(), ClientError> {
        let mut payload = Vec::with_capacity(4 + rel_path.len());
        payload.push(FileOp::Delete as u8);
        payload.push(u8::from(recursive));
        if !encode_len_prefixed_str(&mut payload, rel_path) {
            return Err(ClientError::RemoteFile(FileStatus::InvalidPath));
        }
        let mut inner = self.inner.lock().unwrap();
        if inner.drive_info.read_only {
            return Err(ClientError::ReadOnly);
        }
        let _ = inner.call_simple_file_op(FileOp::Delete, 0, &payload)?;
        Ok(())
    }

    pub fn file_rename(&self, old_path: &str, new_path: &str) -> Result<FileMeta, ClientError> {
        let mut payload = Vec::with_capacity(5 + old_path.len() + new_path.len());
        payload.push(FileOp::Rename as u8);
        if !encode_len_prefixed_str(&mut payload, old_path)
            || !encode_len_prefixed_str(&mut payload, new_path)
        {
            return Err(ClientError::RemoteFile(FileStatus::InvalidPath));
        }
        let mut inner = self.inner.lock().unwrap();
        if inner.drive_info.read_only {
            return Err(ClientError::ReadOnly);
        }
        let resp = inner.call_simple_file_op(FileOp::Rename, 0, &payload)?;
        decode_single_meta(FileOp::Rename, &resp)
    }

    pub fn file_statfs(&self) -> Result<(u64, u64, u64), ClientError> {
        let payload = [FileOp::StatFs as u8];
        let mut inner = self.inner.lock().unwrap();
        let resp = inner.call_simple_file_op(FileOp::StatFs, 0, &payload)?;
        if resp.len() < 26 {
            return Err(ClientError::RemoteFile(FileStatus::IoError));
        }
        let total = u64::from_le_bytes(resp[2..10].try_into().unwrap());
        let free = u64::from_le_bytes(resp[10..18].try_into().unwrap());
        let avail = u64::from_le_bytes(resp[18..26].try_into().unwrap());
        Ok((total, free, avail))
    }

    /// Convenience helper for NFS stateless writes: open RW, write, close (preserving data).
    /// Automatically re-opens and resumes if the server returns `InvalidHandle` (e.g., restart/eviction).
    pub fn file_write_at_path(
        &self,
        rel_path: &str,
        offset: u64,
        data: &[u8],
    ) -> Result<u64, ClientError> {
        let (mut handle, meta) = self.file_open(rel_path, FILE_OPEN_READ | FILE_OPEN_WRITE)?;
        if data.is_empty() {
            let _ = self.file_close(handle);
            return Ok(meta.size);
        }

        let mut done = 0usize;
        let mut reopen_left = 2usize;

        let res = loop {
            let chunk_cap = (data.len() - done).min(MAX_WRITE_BATCH_BYTES);
            match self.file_write_handle(handle, offset + done as u64, &data[done..done + chunk_cap])
            {
                Ok(new_size) => {
                    done += chunk_cap;
                    if done >= data.len() {
                        break Ok(new_size);
                    }
                }
                Err(ClientError::RemoteFile(FileStatus::InvalidHandle)) if reopen_left > 0 => {
                    reopen_left -= 1;
                    let (new_handle, _) =
                        self.file_open(rel_path, FILE_OPEN_READ | FILE_OPEN_WRITE)?;
                    handle = new_handle;
                }
                Err(e) => break Err(e),
            }
        };

        if !matches!(res, Err(ClientError::RemoteFile(FileStatus::InvalidHandle))) {
            let _ = self.file_close(handle);
        }
        res
    }

    /// Convenience helper for NFS stateless reads: open RO, read, close.
    /// Automatically re-opens and resumes if the server returns `InvalidHandle` (e.g., restart/eviction).
    pub fn file_read_at_path(
        &self,
        rel_path: &str,
        offset: u64,
        out: &mut [u8],
    ) -> Result<usize, ClientError> {
        let (mut handle, _) = self.file_open(rel_path, FILE_OPEN_READ)?;
        if out.is_empty() {
            let _ = self.file_close(handle);
            return Ok(0);
        }

        let mut done = 0usize;
        let mut reopen_left = 2usize;

        let res = loop {
            let chunk_cap = (out.len() - done).min(MAX_READ_BATCH_BYTES);
            match self.file_read_handle(handle, offset + done as u64, &mut out[done..done + chunk_cap])
            {
                Ok(got) => {
                    done += got;
                    if got < chunk_cap || done >= out.len() {
                        break Ok(done);
                    }
                }
                Err(ClientError::RemoteFile(FileStatus::InvalidHandle)) if reopen_left > 0 => {
                    reopen_left -= 1;
                    let (new_handle, _) = self.file_open(rel_path, FILE_OPEN_READ)?;
                    handle = new_handle;
                }
                Err(e) => break Err(e),
            }
        };

        if !matches!(res, Err(ClientError::RemoteFile(FileStatus::InvalidHandle))) {
            let _ = self.file_close(handle);
        }
        res
    }
}

fn decode_single_meta(_op: FileOp, resp: &[u8]) -> Result<FileMeta, ClientError> {
    if resp.len() < 2 + FILE_META_SIZE {
        return Err(ClientError::RemoteFile(FileStatus::IoError));
    }
    Ok(FileMeta::decode(&resp[2..2 + FILE_META_SIZE])?)
}

fn map_file_status_err(status: FileStatus) -> ClientError {
    match status {
        FileStatus::ReadOnly => ClientError::ReadOnly,
        other => ClientError::RemoteFile(other),
    }
}

impl ClientInner {
    fn alloc_file_seq_id(&mut self) -> u32 {
        let id = self.next_seq_id;
        self.next_seq_id = self.next_seq_id.wrapping_add(1).max(1);
        id
    }

    fn send_file_req(
        &mut self,
        flags: u8,
        chunk_idx: u16,
        seq_id: u32,
        handle_id: u32,
        plaintext: &[u8],
    ) -> Result<(), ClientError> {
        let len = self.session.seal_frame_into(
            MsgType::FileReq,
            flags,
            chunk_idx,
            seq_id,
            handle_id,
            plaintext,
            &mut self.tx_buf,
        )?;
        self.socket.send(&self.tx_buf[..len])?;
        Ok(())
    }

    fn try_recv_file_resp(&mut self) -> Result<Option<(Header, Vec<u8>)>, ClientError> {
        while let Some(n) = self.socket.try_recv(&mut self.rx_buf)? {
            match self.session.open_frame_in_place(&mut self.rx_buf[..n]) {
                Ok((hdr, pt)) => {
                    if hdr.msg_type == MsgType::FileResp {
                        return Ok(Some((hdr, pt.to_vec())));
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
        Ok(None)
    }

    fn call_simple_file_op(
        &mut self,
        op: FileOp,
        handle_id: u32,
        payload: &[u8],
    ) -> Result<Vec<u8>, ClientError> {
        self.maybe_proactive_rekey()?;
        let seq_id = self.alloc_file_seq_id();
        self.send_file_req(0, 0, seq_id, handle_id, payload)?;

        let op_start = Instant::now();
        let mut last_valid_rx = op_start;
        let mut last_retry = op_start;
        let mut rekeyed_for_silence = false;
        let initial_retry = (self.srtt * 3).max(Duration::from_millis(60));
        let mut retry_rto = initial_retry;

        loop {
            while let Some((hdr, pt)) = self.try_recv_file_resp()? {
                last_valid_rx = Instant::now();
                rekeyed_for_silence = false;
                retry_rto = initial_retry;

                if hdr.seq_id != seq_id || pt.len() < 2 || pt[0] != op as u8 {
                    continue;
                }
                let status = FileStatus::from_u8(pt[1]).unwrap_or(FileStatus::IoError);
                if status != FileStatus::Ok {
                    return Err(map_file_status_err(status));
                }
                let sample = op_start
                    .elapsed()
                    .clamp(Duration::from_millis(1), Duration::from_millis(100));
                self.srtt = (self.srtt * 7 + sample) / 8;
                return Ok(pt);
            }

            let now = Instant::now();
            if now.duration_since(op_start) >= self.config.io_timeout {
                return Err(ClientError::Timeout(format!(
                    "file op {op:?} timed out after {:?}",
                    self.config.io_timeout
                )));
            }

            if now.duration_since(last_valid_rx) >= self.config.rekey_after_silence
                && !rekeyed_for_silence
            {
                if self.rekey().is_ok() {
                    last_valid_rx = Instant::now();
                    last_retry = last_valid_rx;
                    rekeyed_for_silence = true;
                    retry_rto = initial_retry;
                    self.send_file_req(0, 0, seq_id, handle_id, payload)?;
                    continue;
                }
            }

            if now.duration_since(last_retry) >= retry_rto {
                self.maybe_proactive_rekey()?;
                self.send_file_req(0, 0, seq_id, handle_id, payload)?;
                last_retry = now;
                retry_rto = (retry_rto * 2).min(Duration::from_millis(500));
            }

            let _ = self.socket.wait_readable(Duration::from_millis(5))?;
        }
    }

    fn send_read_data_req(
        &mut self,
        seq_id: u32,
        handle_id: u32,
        offset: u64,
        len: usize,
        chunk_mask: u64,
    ) -> Result<(), ClientError> {
        let mut req = [0u8; 21];
        req[0] = FileOp::ReadData as u8;
        req[1..9].copy_from_slice(&offset.to_le_bytes());
        req[9..13].copy_from_slice(&(len as u32).to_le_bytes());
        req[13..21].copy_from_slice(&chunk_mask.to_le_bytes());
        self.send_file_req(0, 0, seq_id, handle_id, &req)
    }

    fn read_file_batch(
        &mut self,
        handle_id: u32,
        offset: u64,
        out: &mut [u8],
    ) -> Result<usize, ClientError> {
        let req_len = out.len().min(MAX_READ_BATCH_BYTES);
        self.maybe_proactive_rekey()?;
        let seq_id = self.alloc_file_seq_id();
        self.send_read_data_req(seq_id, handle_id, offset, req_len, 0)?;

        let op_start = Instant::now();
        let mut last_valid_rx = op_start;
        let mut last_req_retry = op_start;
        let mut rekeyed_for_silence = false;
        let initial_retry = (self.srtt * 2).max(Duration::from_millis(12));
        let mut retry_interval = initial_retry;
        let mut retries = 0u32;

        let mut total_bytes: Option<usize> = None;
        let mut expected_mask: u64 = 0;
        let mut received_mask: u64 = 0;
        let mut buf: Vec<u8> = Vec::new();
        let mut gap_seen = false;
        let mut next_contiguous: usize = 0;
        let mut last_seen_flag = false;

        loop {
            while let Some((hdr, pt)) = self.try_recv_file_resp()? {
                last_valid_rx = Instant::now();
                rekeyed_for_silence = false;
                retry_interval = initial_retry;

                if hdr.seq_id != seq_id || pt.len() < 2 || pt[0] != FileOp::ReadData as u8 {
                    continue;
                }
                let status = FileStatus::from_u8(pt[1]).unwrap_or(FileStatus::IoError);
                if status != FileStatus::Ok {
                    return Err(map_file_status_err(status));
                }
                if pt.len() < 6 {
                    continue;
                }
                let batch_total = (u32::from_le_bytes(pt[2..6].try_into().unwrap()) as usize).min(req_len);
                let chunk_idx = hdr.chunk_idx as usize;
                let num_chunks = if batch_total == 0 {
                    1
                } else {
                    batch_total.div_ceil(FILE_DATA_CHUNK_SIZE)
                };
                if chunk_idx >= num_chunks || chunk_idx >= FILE_MAX_BATCH_CHUNKS {
                    continue;
                }

                if total_bytes.is_none() {
                    total_bytes = Some(batch_total);
                    buf.resize(batch_total, 0);
                    expected_mask = if num_chunks >= 64 {
                        u64::MAX
                    } else {
                        (1u64 << num_chunks) - 1
                    };
                }

                let start = chunk_idx * FILE_DATA_CHUNK_SIZE;
                let payload_slice = &pt[6..];
                let avail = batch_total.saturating_sub(start).min(payload_slice.len());
                if avail > 0 {
                    buf[start..start + avail].copy_from_slice(&payload_slice[..avail]);
                }
                let bit = 1u64 << chunk_idx;
                if (received_mask & bit) == 0 {
                    received_mask |= bit;
                    self.stats.chunks_received += 1;
                    while next_contiguous < num_chunks && (received_mask & (1u64 << next_contiguous)) != 0 {
                        next_contiguous += 1;
                    }
                    if chunk_idx > next_contiguous {
                        gap_seen = true;
                    }
                }
                if (hdr.flags & FILE_FLAG_LAST) != 0 {
                    last_seen_flag = true;
                }
            }

            if let Some(total) = total_bytes {
                if (received_mask & expected_mask) == expected_mask {
                    if retries == 0 && !gap_seen {
                        let sample = op_start
                            .elapsed()
                            .clamp(Duration::from_millis(1), Duration::from_millis(100));
                        self.srtt = (self.srtt * 7 + sample) / 8;
                    }
                    if total > 0 {
                        out[..total].copy_from_slice(&buf[..total]);
                        self.stats.bytes_read += total as u64;
                    }
                    return Ok(total);
                }
            }

            let now = Instant::now();
            if now.duration_since(op_start) >= self.config.io_timeout {
                return Err(ClientError::Timeout(format!(
                    "file ReadData timed out at handle={handle_id} offset={offset}"
                )));
            }

            if now.duration_since(last_valid_rx) >= self.config.rekey_after_silence
                && !rekeyed_for_silence
            {
                if self.rekey().is_ok() {
                    last_valid_rx = Instant::now();
                    last_req_retry = last_valid_rx;
                    rekeyed_for_silence = true;
                    retry_interval = initial_retry;
                    let missing = if expected_mask != 0 {
                        expected_mask & !received_mask
                    } else {
                        0
                    };
                    self.send_read_data_req(seq_id, handle_id, offset, req_len, missing)?;
                    continue;
                }
            }

            if total_bytes.is_none() {
                if now.duration_since(last_req_retry) >= retry_interval {
                    self.maybe_proactive_rekey()?;
                    self.send_read_data_req(seq_id, handle_id, offset, req_len, 0)?;
                    last_req_retry = now;
                    retries += 1;
                    retry_interval = (retry_interval * 2).min(Duration::from_millis(500));
                }
            } else if (gap_seen && now.duration_since(last_req_retry) >= self.config.nack_timer)
                || (last_seen_flag && now.duration_since(last_valid_rx) >= self.config.nack_timer)
                || now.duration_since(last_req_retry) >= retry_interval
            {
                let missing = expected_mask & !received_mask;
                if missing != 0 {
                    self.maybe_proactive_rekey()?;
                    self.send_read_data_req(seq_id, handle_id, offset, req_len, missing)?;
                    self.stats.nacks_sent += 1;
                    last_req_retry = now;
                    retries += 1;
                    retry_interval = (retry_interval * 2).min(Duration::from_millis(500));
                    gap_seen = false;
                    last_seen_flag = false;
                }
            }

            let _ = self.socket.wait_readable(Duration::from_millis(2))?;
        }
    }

    fn write_file_batch(
        &mut self,
        handle_id: u32,
        offset: u64,
        data: &[u8],
    ) -> Result<u64, ClientError> {
        let total = data.len();
        let num_chunks = total.div_ceil(FILE_DATA_CHUNK_SIZE).clamp(1, FILE_MAX_BATCH_CHUNKS);
        let expected_mask = if num_chunks >= 64 {
            u64::MAX
        } else {
            (1u64 << num_chunks) - 1
        };

        self.maybe_proactive_rekey()?;
        let seq_id = self.alloc_file_seq_id();
        self.send_write_chunks(seq_id, handle_id, offset, data, expected_mask)?;

        let op_start = Instant::now();
        let mut last_valid_rx = op_start;
        let mut last_retry = op_start;
        let mut rekeyed_for_silence = false;
        let initial_retry = (self.srtt * 3).max(Duration::from_millis(35));
        let mut retry_interval = initial_retry;
        let mut retries = 0u32;
        let mut pending_mask = expected_mask;

        loop {
            while let Some((hdr, pt)) = self.try_recv_file_resp()? {
                last_valid_rx = Instant::now();
                rekeyed_for_silence = false;
                retry_interval = initial_retry;

                if hdr.seq_id != seq_id || pt.len() < 2 || pt[0] != FileOp::WriteData as u8 {
                    continue;
                }
                let status = FileStatus::from_u8(pt[1]).unwrap_or(FileStatus::IoError);
                if status != FileStatus::Ok {
                    return Err(map_file_status_err(status));
                }
                if pt.len() < 18 {
                    continue;
                }
                let srv_mask = u64::from_le_bytes(pt[2..10].try_into().unwrap());
                let new_size = u64::from_le_bytes(pt[10..18].try_into().unwrap());
                let missing = expected_mask & !srv_mask;
                if missing == 0 {
                    if retries == 0 {
                        let sample = op_start
                            .elapsed()
                            .clamp(Duration::from_millis(1), Duration::from_millis(100));
                        self.srtt = (self.srtt * 7 + sample) / 8;
                    }
                    self.stats.bytes_written += total as u64;
                    return Ok(new_size);
                }
                pending_mask = missing;
                self.send_write_chunks(seq_id, handle_id, offset, data, pending_mask)?;
                self.stats.retransmits_sent += pending_mask.count_ones() as u64;
                retries += 1;
                last_retry = Instant::now();
            }

            let now = Instant::now();
            if now.duration_since(op_start) >= self.config.io_timeout {
                return Err(ClientError::Timeout(format!(
                    "file WriteData timed out at handle={handle_id} offset={offset}"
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
                    self.send_write_chunks(seq_id, handle_id, offset, data, pending_mask)?;
                    continue;
                }
            }

            if now.duration_since(last_retry) >= retry_interval {
                self.maybe_proactive_rekey()?;
                self.send_write_chunks(seq_id, handle_id, offset, data, pending_mask)?;
                self.stats.retransmits_sent += pending_mask.count_ones() as u64;
                retries += 1;
                last_retry = now;
                retry_interval = (retry_interval * 2).min(Duration::from_millis(500));
            }

            let _ = self.socket.wait_readable(Duration::from_millis(2))?;
        }
    }

    fn send_write_chunks(
        &mut self,
        seq_id: u32,
        handle_id: u32,
        base_offset: u64,
        data: &[u8],
        mask: u64,
    ) -> Result<(), ClientError> {
        let num_chunks = data.len().div_ceil(FILE_DATA_CHUNK_SIZE).clamp(1, FILE_MAX_BATCH_CHUNKS);
        let mut indices: Vec<usize> = Vec::with_capacity(num_chunks);
        for c in 0..num_chunks {
            if (mask & (1u64 << c)) != 0 {
                indices.push(c);
            }
        }
        let mut payload = vec![0u8; 9 + FILE_DATA_CHUNK_SIZE];
        payload[0] = FileOp::WriteData as u8;

        for (pos, &c) in indices.iter().enumerate() {
            let start = c * FILE_DATA_CHUNK_SIZE;
            let end = (start + FILE_DATA_CHUNK_SIZE).min(data.len());
            let slice = if start < data.len() { &data[start..end] } else { &[] };
            let off = base_offset + start as u64;
            payload[1..9].copy_from_slice(&off.to_le_bytes());
            if !slice.is_empty() {
                payload[9..9 + slice.len()].copy_from_slice(slice);
            }
            let flags = if pos + 1 == indices.len() {
                FILE_FLAG_ACK_REQ
            } else {
                0
            };
            self.send_file_req(flags, c as u16, seq_id, handle_id, &payload[..9 + slice.len()])?;
            self.stats.chunks_sent += 1;
            if (pos + 1).is_multiple_of(16) && pos + 1 < indices.len() {
                std::thread::sleep(Duration::from_micros(150));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::ClientConfig;
    use crate::crypto::{server_process_handshake, MockServerIdentity, SessionCrypto};
    use crate::ntfs_fs::MountedDriveFs;
    use crate::storage::BlockStore;
    use crate::protocol::{
        DriveCatalogEntry, HandshakeBody, BLOCK_SIZE, CAP_FILE_MODE, CAP_MULTI_DRIVE_CATALOG,
        CHUNKS_PER_BLOCK, CHUNK0_SIZE, DRIVE_FLAG_FILE_MODE, FILE_META_SIZE, FILE_MODE_BIT_DIR,
        FILE_MODE_BIT_WRITABLE, FILE_OPEN_CREATE, FILE_OPEN_READ, FILE_OPEN_TRUNCATE,
        FILE_OPEN_WRITE, MAX_UDP_PAYLOAD, MAX_WINDOW_BLOCKS, PROTOCOL_VERSION,
    };
    use std::collections::HashMap;
    use std::fs::{self, File, OpenOptions};
    use std::net::UdpSocket;
    use std::os::unix::fs::FileExt;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::thread;

    #[test]
    fn file_meta_wire_roundtrip() {
        let meta = FileMeta {
            file_id: 42,
            size: 1_234_567_890,
            modified_ms: 1_700_000_123_456,
            created_ms: 1_700_000_000_000,
            mode_flags: FILE_MODE_BIT_DIR | FILE_MODE_BIT_WRITABLE,
        };
        let mut buf = [0u8; FILE_META_SIZE];
        meta.encode(&mut buf);
        let decoded = FileMeta::decode(&buf).unwrap();
        assert_eq!(decoded, meta);
        assert!(decoded.is_dir());
        assert!(decoded.is_writable());
    }

    #[test]
    fn encrypted_udp_file_share_roundtrip_rw_and_pagination() {
        let tmp = std::env::temp_dir().join(format!("wblk_fc_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let root = tmp.join("share");
        fs::create_dir_all(&root).unwrap();
        let known_path = tmp.join("known_servers");

        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        sock.set_read_timeout(Some(Duration::from_millis(20))).unwrap();
        let server_addr = sock.local_addr().unwrap();

        let id = MockServerIdentity::generate().unwrap();
        let server_pk_b64 = id.public_key_base64();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_srv = Arc::clone(&stop);
        let root_srv = root.clone();

        let srv_handle = thread::spawn(move || {
            let mut buf = [0u8; 2048];
            let mut out = [0u8; MAX_UDP_PAYLOAD];
            let mut sess: Option<(std::net::SocketAddr, SessionCrypto)> = None;
            let mut handles: HashMap<u32, File> = HashMap::new();
            let mut next_h = 1u32;
            let mut w_mask = 0u64;
            let mut w_seq = 0u32;

            while !stop_srv.load(Ordering::Relaxed) {
                let Ok((n, peer)) = sock.recv_from(&mut buf) else {
                    continue;
                };
                let Ok(hdr) = Header::parse(&buf[..n]) else {
                    continue;
                };
                if hdr.msg_type == MsgType::HandshakeInit {
                    let body = HandshakeBody {
                        protocol_version: PROTOCOL_VERSION,
                        max_window_blocks: MAX_WINDOW_BLOCKS as u16,
                        block_size: BLOCK_SIZE as u32,
                        total_blocks: 1024,
                        chunks_per_block: CHUNKS_PER_BLOCK as u16,
                        max_chunk_payload: CHUNK0_SIZE as u16,
                        capabilities: CAP_FILE_MODE | CAP_MULTI_DRIVE_CATALOG,
                        active_drive_id: 0,
                        drives: vec![DriveCatalogEntry {
                            drive_id: 0,
                            flags: DRIVE_FLAG_FILE_MODE,
                            block_size: 4096,
                            total_blocks: 1024,
                            label: "ShareRW".to_string(),
                        }],
                    };
                    if let Ok((resp, sc)) = server_process_handshake(&buf[..n], &id, 0, &body) {
                        let _ = sock.send_to(&resp, peer);
                        sess = Some((peer, sc));
                    }
                    continue;
                }
                let Some((sp, ref mut sc)) = sess else { continue };
                if sp != peer {
                    continue;
                }
                let Ok((dh, pt)) = sc.open_frame_in_place(&mut buf[..n]) else {
                    continue;
                };
                if dh.msg_type != MsgType::FileReq || pt.is_empty() {
                    continue;
                }
                let op = pt[0];
                let args = &pt[1..];
                let send_pkt = |sc: &mut SessionCrypto,
                                out: &mut [u8; MAX_UDP_PAYLOAD],
                                flags: u8,
                                chunk_idx: u16,
                                lba: u32,
                                body: &[u8]| {
                    let len = sc
                        .seal_frame_into(
                            MsgType::FileResp,
                            flags,
                            chunk_idx,
                            dh.seq_id,
                            lba,
                            body,
                            out,
                        )
                        .unwrap();
                    let _ = sock.send_to(&out[..len], peer);
                };
                let safe_path = |rel: &str| -> Result<PathBuf, FileStatus> {
                    if rel.contains("..") {
                        return Err(FileStatus::InvalidPath);
                    }
                    let trimmed = rel.trim_start_matches('/');
                    Ok(if trimmed.is_empty() {
                        root_srv.clone()
                    } else {
                        root_srv.join(trimmed)
                    })
                };
                let mk_meta = |p: &PathBuf| -> FileMeta {
                    let md = fs::metadata(p).unwrap();
                    FileMeta {
                        file_id: 2,
                        size: if md.is_dir() { 0 } else { md.len() },
                        modified_ms: 1_700_000_000_000,
                        created_ms: 1_700_000_000_000,
                        mode_flags: if md.is_dir() {
                            FILE_MODE_BIT_DIR | FILE_MODE_BIT_WRITABLE
                        } else {
                            FILE_MODE_BIT_WRITABLE
                        },
                    }
                };

                match FileOp::from_u8(op).unwrap() {
                    FileOp::Stat => {
                        let (rel, _) = decode_len_prefixed_str(args).unwrap();
                        let Ok(p) = safe_path(rel) else {
                            send_pkt(sc, &mut out, 0, 0, 0, &[op, FileStatus::InvalidPath as u8]);
                            continue;
                        };
                        if !p.exists() {
                            send_pkt(sc, &mut out, 0, 0, 0, &[op, FileStatus::NotFound as u8]);
                            continue;
                        }
                        let mut resp = vec![op, FileStatus::Ok as u8];
                        let mut mb = [0u8; FILE_META_SIZE];
                        mk_meta(&p).encode(&mut mb);
                        resp.extend_from_slice(&mb);
                        send_pkt(sc, &mut out, 0, 0, 0, &resp);
                    }
                    FileOp::ListDir => {
                        let cursor = u32::from_le_bytes(args[0..4].try_into().unwrap()) as usize;
                        let (rel, _) = decode_len_prefixed_str(&args[4..]).unwrap();
                        let p = safe_path(rel).unwrap();
                        let mut ents: Vec<_> = fs::read_dir(&p)
                            .unwrap()
                            .filter_map(|e| e.ok())
                            .map(|e| (e.file_name().into_string().unwrap(), mk_meta(&e.path())))
                            .collect();
                        ents.sort_by(|a, b| a.0.cmp(&b.0));
                        let mut resp = vec![op, FileStatus::Ok as u8, 0, 0, 0, 0, 0, 0, 0];
                        let mut idx = cursor.min(ents.len());
                        let mut packed = 0u16;
                        // Force multi-page test at <= 4 entries per packet!
                        while idx < ents.len() && packed < 4 {
                            let mut mb = [0u8; FILE_META_SIZE];
                            ents[idx].1.encode(&mut mb);
                            resp.extend_from_slice(&mb);
                            encode_len_prefixed_str(&mut resp, &ents[idx].0);
                            packed += 1;
                            idx += 1;
                        }
                        resp[2] = u8::from(idx >= ents.len());
                        resp[3..7].copy_from_slice(&(idx as u32).to_le_bytes());
                        resp[7..9].copy_from_slice(&packed.to_le_bytes());
                        send_pkt(sc, &mut out, 0, 0, 0, &resp);
                    }
                    FileOp::Open => {
                        let fl = u16::from_le_bytes([args[0], args[1]]);
                        let (rel, _) = decode_len_prefixed_str(&args[2..]).unwrap();
                        let p = safe_path(rel).unwrap();
                        let f = OpenOptions::new()
                            .read((fl & FILE_OPEN_READ) != 0)
                            .write((fl & (FILE_OPEN_WRITE | FILE_OPEN_CREATE | FILE_OPEN_TRUNCATE)) != 0)
                            .create((fl & FILE_OPEN_CREATE) != 0)
                            .truncate((fl & FILE_OPEN_TRUNCATE) != 0)
                            .open(&p)
                            .unwrap();
                        let hid = next_h;
                        next_h += 1;
                        handles.insert(hid, f);
                        let mut resp = vec![op, FileStatus::Ok as u8];
                        resp.extend_from_slice(&hid.to_le_bytes());
                        let mut mb = [0u8; FILE_META_SIZE];
                        mk_meta(&p).encode(&mut mb);
                        resp.extend_from_slice(&mb);
                        send_pkt(sc, &mut out, 0, 0, hid, &resp);
                    }
                    FileOp::Close => {
                        handles.remove(&dh.lba);
                        send_pkt(sc, &mut out, 0, 0, 0, &[op, FileStatus::Ok as u8]);
                    }
                    FileOp::WriteData => {
                        let off = u64::from_le_bytes(args[0..8].try_into().unwrap());
                        let data = &args[8..];
                        let f = handles.get(&dh.lba).unwrap();
                        f.write_all_at(data, off).unwrap();
                        if w_seq != dh.seq_id {
                            w_seq = dh.seq_id;
                            w_mask = 0;
                        }
                        w_mask |= 1u64 << dh.chunk_idx;
                        if (dh.flags & FILE_FLAG_ACK_REQ) != 0 {
                            let sz = f.metadata().unwrap().len();
                            let mut resp = [0u8; 18];
                            resp[0] = op;
                            resp[1] = FileStatus::Ok as u8;
                            resp[2..10].copy_from_slice(&w_mask.to_le_bytes());
                            resp[10..18].copy_from_slice(&sz.to_le_bytes());
                            send_pkt(sc, &mut out, 0, 0, dh.lba, &resp);
                        }
                    }
                    FileOp::ReadData => {
                        let off = u64::from_le_bytes(args[0..8].try_into().unwrap());
                        let rlen = u32::from_le_bytes(args[8..12].try_into().unwrap()) as usize;
                        let f = handles.get(&dh.lba).unwrap();
                        let mut data = vec![0u8; rlen];
                        let got = f.read_at(&mut data, off).unwrap();
                        data.truncate(got);
                        let nc = got.div_ceil(FILE_DATA_CHUNK_SIZE).max(1);
                        for c in 0..nc {
                            let s = c * FILE_DATA_CHUNK_SIZE;
                            let e = (s + FILE_DATA_CHUNK_SIZE).min(got);
                            let mut pkt = vec![op, FileStatus::Ok as u8];
                            pkt.extend_from_slice(&(got as u32).to_le_bytes());
                            if s < got {
                                pkt.extend_from_slice(&data[s..e]);
                            }
                            let fl = if c + 1 == nc { FILE_FLAG_LAST } else { 0 };
                            send_pkt(sc, &mut out, fl, c as u16, dh.lba, &pkt);
                        }
                    }
                    FileOp::Fsync => {
                        let mut resp = [0u8; 2 + FILE_META_SIZE];
                        resp[0] = op;
                        resp[1] = FileStatus::Ok as u8;
                        send_pkt(sc, &mut out, 0, 0, dh.lba, &resp);
                    }
                    FileOp::Truncate => {
                        let sz = u64::from_le_bytes(args[0..8].try_into().unwrap());
                        let f = handles.get(&dh.lba).unwrap();
                        f.set_len(sz).unwrap();
                        let mut resp = vec![op, FileStatus::Ok as u8];
                        resp.extend_from_slice(&[0u8; FILE_META_SIZE]);
                        resp[10..18].copy_from_slice(&sz.to_le_bytes());
                        send_pkt(sc, &mut out, 0, 0, dh.lba, &resp);
                    }
                    FileOp::Mkdir => {
                        let (rel, _) = decode_len_prefixed_str(args).unwrap();
                        let p = safe_path(rel).unwrap();
                        fs::create_dir(&p).unwrap();
                        let mut resp = vec![op, FileStatus::Ok as u8];
                        let mut mb = [0u8; FILE_META_SIZE];
                        mk_meta(&p).encode(&mut mb);
                        resp.extend_from_slice(&mb);
                        send_pkt(sc, &mut out, 0, 0, 0, &resp);
                    }
                    FileOp::Delete => {
                        let rec = args[0] != 0;
                        let (rel, _) = decode_len_prefixed_str(&args[1..]).unwrap();
                        let p = safe_path(rel).unwrap();
                        if p.is_dir() && rec {
                            fs::remove_dir_all(&p).unwrap();
                        } else if p.is_dir() {
                            fs::remove_dir(&p).unwrap();
                        } else {
                            fs::remove_file(&p).unwrap();
                        }
                        send_pkt(sc, &mut out, 0, 0, 0, &[op, FileStatus::Ok as u8]);
                    }
                    FileOp::Rename => {
                        let (old_r, rest) = decode_len_prefixed_str(args).unwrap();
                        let (new_r, _) = decode_len_prefixed_str(rest).unwrap();
                        let p1 = safe_path(old_r).unwrap();
                        let p2 = safe_path(new_r).unwrap();
                        fs::rename(&p1, &p2).unwrap();
                        let mut resp = vec![op, FileStatus::Ok as u8];
                        let mut mb = [0u8; FILE_META_SIZE];
                        mk_meta(&p2).encode(&mut mb);
                        resp.extend_from_slice(&mb);
                        send_pkt(sc, &mut out, 0, 0, 0, &resp);
                    }
                    FileOp::StatFs => {
                        let mut resp = [0u8; 26];
                        resp[0] = op;
                        resp[1] = FileStatus::Ok as u8;
                        resp[2..10].copy_from_slice(&(4_000_000u64).to_le_bytes());
                        resp[10..18].copy_from_slice(&(2_000_000u64).to_le_bytes());
                        resp[18..26].copy_from_slice(&(1_900_000u64).to_le_bytes());
                        send_pkt(sc, &mut out, 0, 0, 0, &resp);
                    }
                }
            }
        });

        let mut cfg = ClientConfig::new(server_addr);
        cfg.tofu = true;
        cfg.known_servers_path = known_path;
        let client = Arc::new(WblkClient::connect(cfg).unwrap());
        assert_eq!(client.info().server_pubkey_base64, server_pk_b64);
        assert!(client.info().file_mode);
        assert!(!client.info().read_only);

        let drive_fs = MountedDriveFs::open_remote_share(Arc::clone(&client));
        assert!(drive_fs.is_file_mode());
        assert!(drive_fs.is_writable());

        // Mkdir + Create + >100 KiB multi-batch Write & Read back
        let dir = drive_fs.mkdir(&drive_fs.root_doc_id(), "docs").unwrap();
        assert!(dir.is_dir);
        let file = drive_fs.create_file(&dir.doc_id, "big.bin").unwrap();
        let (h, sz) = drive_fs.open_file(&file.doc_id, true, true, false, false).unwrap();
        assert_eq!(sz, 0);

        let payload: Vec<u8> = (0..(110 * 1024)).map(|i| ((i * 13 + 5) & 0xFF) as u8).collect();
        let new_sz = drive_fs.write_handle(h, 0, &payload).unwrap();
        assert_eq!(new_sz, payload.len() as u64);
        drive_fs.fsync_handle(h).unwrap();

        let read_back = drive_fs.read_handle(h, 0, payload.len()).unwrap();
        assert_eq!(read_back, payload);

        // Truncate + Rename
        assert_eq!(drive_fs.truncate_handle(h, 1024).unwrap(), 1024);
        drive_fs.close_file(h).unwrap();
        let renamed = drive_fs.rename_entry(&file.doc_id, "small.bin").unwrap();
        assert_eq!(renamed.size, 1024);

        // Create 10 files to verify paginated ListDir
        for idx in 0..10 {
            let _ = drive_fs.create_file(&dir.doc_id, &format!("f_{idx:02}.txt")).unwrap();
        }
        let entries = drive_fs.list_dir(&dir.doc_id).unwrap();
        assert_eq!(entries.len(), 11);

        // Path traversal rejected
        assert!(matches!(
            client.file_stat("../secret"),
            Err(ClientError::RemoteFile(FileStatus::InvalidPath))
        ));

        // StatFs + Recursive delete
        assert_eq!(drive_fs.statfs().unwrap(), (4_000_000, 2_000_000, 1_900_000));
        drive_fs.delete_entry(&dir.doc_id, true).unwrap();
        assert!(drive_fs.list_dir(&drive_fs.root_doc_id()).unwrap().is_empty());

        stop.store(true, Ordering::SeqCst);
        let _ = srv_handle.join();
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn file_write_and_read_at_path_recover_from_invalid_handle() {
        let tmp = std::env::temp_dir().join(format!("wblk_fc_recover_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let root = tmp.join("share");
        fs::create_dir_all(&root).unwrap();
        let target = root.join("recover.bin");
        File::create(&target).unwrap();
        let known_path = tmp.join("known_servers");

        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        sock.set_read_timeout(Some(Duration::from_millis(20))).unwrap();
        let server_addr = sock.local_addr().unwrap();

        let id = MockServerIdentity::generate().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_srv = Arc::clone(&stop);
        let root_srv = root.clone();

        let srv_handle = thread::spawn(move || {
            let mut buf = [0u8; 2048];
            let mut out = [0u8; MAX_UDP_PAYLOAD];
            let mut sess: Option<(std::net::SocketAddr, SessionCrypto)> = None;
            let mut handles: HashMap<u32, File> = HashMap::new();
            let mut next_h = 1u32;
            let mut w_mask = 0u64;
            let mut w_seq = 0u32;
            let mut write_batches = 0u32;
            let mut read_batches = 0u32;

            while !stop_srv.load(Ordering::Relaxed) {
                let Ok((n, peer)) = sock.recv_from(&mut buf) else {
                    continue;
                };
                let Ok(hdr) = Header::parse(&buf[..n]) else {
                    continue;
                };
                if hdr.msg_type == MsgType::HandshakeInit {
                    let body = HandshakeBody {
                        protocol_version: PROTOCOL_VERSION,
                        max_window_blocks: MAX_WINDOW_BLOCKS as u16,
                        block_size: BLOCK_SIZE as u32,
                        total_blocks: 1024,
                        chunks_per_block: CHUNKS_PER_BLOCK as u16,
                        max_chunk_payload: CHUNK0_SIZE as u16,
                        capabilities: CAP_FILE_MODE | CAP_MULTI_DRIVE_CATALOG,
                        active_drive_id: 0,
                        drives: vec![DriveCatalogEntry {
                            drive_id: 0,
                            flags: DRIVE_FLAG_FILE_MODE,
                            block_size: 4096,
                            total_blocks: 1024,
                            label: "ShareRW".to_string(),
                        }],
                    };
                    if let Ok((resp, sc)) = server_process_handshake(&buf[..n], &id, 0, &body) {
                        let _ = sock.send_to(&resp, peer);
                        sess = Some((peer, sc));
                    }
                    continue;
                }
                let Some((sp, ref mut sc)) = sess else { continue };
                if sp != peer {
                    continue;
                }
                let Ok((dh, pt)) = sc.open_frame_in_place(&mut buf[..n]) else {
                    continue;
                };
                if dh.msg_type != MsgType::FileReq || pt.is_empty() {
                    continue;
                }
                let op = pt[0];
                let args = &pt[1..];
                let send_pkt = |sc: &mut SessionCrypto,
                                out: &mut [u8; MAX_UDP_PAYLOAD],
                                flags: u8,
                                chunk_idx: u16,
                                lba: u32,
                                body: &[u8]| {
                    let len = sc
                        .seal_frame_into(
                            MsgType::FileResp,
                            flags,
                            chunk_idx,
                            dh.seq_id,
                            lba,
                            body,
                            out,
                        )
                        .unwrap();
                    let _ = sock.send_to(&out[..len], peer);
                };

                match FileOp::from_u8(op).unwrap() {
                    FileOp::Open => {
                        let fl = u16::from_le_bytes([args[0], args[1]]);
                        let (rel, _) = decode_len_prefixed_str(&args[2..]).unwrap();
                        let p = root_srv.join(rel.trim_start_matches('/'));
                        let f = OpenOptions::new()
                            .read((fl & FILE_OPEN_READ) != 0)
                            .write((fl & (FILE_OPEN_WRITE | FILE_OPEN_CREATE | FILE_OPEN_TRUNCATE)) != 0)
                            .open(&p)
                            .unwrap();
                        let sz = f.metadata().unwrap().len();
                        let hid = next_h;
                        next_h += 1;
                        handles.insert(hid, f);
                        let mut resp = vec![op, FileStatus::Ok as u8];
                        resp.extend_from_slice(&hid.to_le_bytes());
                        let mut mb = [0u8; FILE_META_SIZE];
                        FileMeta {
                            file_id: 2,
                            size: sz,
                            modified_ms: 1_700_000_000_000,
                            created_ms: 1_700_000_000_000,
                            mode_flags: FILE_MODE_BIT_WRITABLE,
                        }
                        .encode(&mut mb);
                        resp.extend_from_slice(&mb);
                        send_pkt(sc, &mut out, 0, 0, hid, &resp);
                    }
                    FileOp::Close => {
                        handles.remove(&dh.lba);
                        send_pkt(sc, &mut out, 0, 0, 0, &[op, FileStatus::Ok as u8]);
                    }
                    FileOp::WriteData => {
                        // Drop handles once during the second batch to force mid-transfer InvalidHandle.
                        if w_seq != dh.seq_id {
                            w_seq = dh.seq_id;
                            w_mask = 0;
                            write_batches += 1;
                            if write_batches == 2 {
                                handles.clear();
                            }
                        }
                        let Some(f) = handles.get(&dh.lba) else {
                            send_pkt(sc, &mut out, 0, 0, dh.lba, &[op, FileStatus::InvalidHandle as u8]);
                            continue;
                        };
                        let off = u64::from_le_bytes(args[0..8].try_into().unwrap());
                        f.write_all_at(&args[8..], off).unwrap();
                        w_mask |= 1u64 << dh.chunk_idx;
                        if (dh.flags & FILE_FLAG_ACK_REQ) != 0 {
                            let sz = f.metadata().unwrap().len();
                            let mut resp = [0u8; 18];
                            resp[0] = op;
                            resp[1] = FileStatus::Ok as u8;
                            resp[2..10].copy_from_slice(&w_mask.to_le_bytes());
                            resp[10..18].copy_from_slice(&sz.to_le_bytes());
                            send_pkt(sc, &mut out, 0, 0, dh.lba, &resp);
                        }
                    }
                    FileOp::ReadData => {
                        read_batches += 1;
                        if read_batches == 2 {
                            handles.clear();
                        }
                        let Some(f) = handles.get(&dh.lba) else {
                            send_pkt(
                                sc,
                                &mut out,
                                FILE_FLAG_LAST,
                                0,
                                dh.lba,
                                &[op, FileStatus::InvalidHandle as u8],
                            );
                            continue;
                        };
                        let off = u64::from_le_bytes(args[0..8].try_into().unwrap());
                        let rlen = u32::from_le_bytes(args[8..12].try_into().unwrap()) as usize;
                        let mut data = vec![0u8; rlen];
                        let got = f.read_at(&mut data, off).unwrap();
                        data.truncate(got);
                        let nc = got.div_ceil(FILE_DATA_CHUNK_SIZE).max(1);
                        for c in 0..nc {
                            let s = c * FILE_DATA_CHUNK_SIZE;
                            let e = (s + FILE_DATA_CHUNK_SIZE).min(got);
                            let mut pkt = vec![op, FileStatus::Ok as u8];
                            pkt.extend_from_slice(&(got as u32).to_le_bytes());
                            if s < got {
                                pkt.extend_from_slice(&data[s..e]);
                            }
                            let fl = if c + 1 == nc { FILE_FLAG_LAST } else { 0 };
                            send_pkt(sc, &mut out, fl, c as u16, dh.lba, &pkt);
                        }
                    }
                    _ => {
                        send_pkt(sc, &mut out, 0, 0, 0, &[op, FileStatus::IoError as u8]);
                    }
                }
            }
        });

        let mut cfg = ClientConfig::new(server_addr);
        cfg.tofu = true;
        cfg.known_servers_path = known_path;
        let client = WblkClient::connect(cfg).unwrap();

        let payload: Vec<u8> = (0..(130 * 1024)).map(|i| ((i * 29 + 7) & 0xFF) as u8).collect();
        let new_sz = client.file_write_at_path("recover.bin", 0, &payload).unwrap();
        assert_eq!(new_sz, payload.len() as u64);

        let mut read_back = vec![0u8; payload.len()];
        let got = client
            .file_read_at_path("recover.bin", 0, &mut read_back)
            .unwrap();
        assert_eq!(got, payload.len());
        assert_eq!(read_back, payload);

        stop.store(true, Ordering::SeqCst);
        let _ = srv_handle.join();
        let _ = fs::remove_dir_all(&tmp);
    }
}
