//! Storage trait, error/stat types, and byte-to-4KB-LBA translation helpers.

use std::fmt;
use std::io;

use serde::Serialize;

use crate::crypto::CryptoError;
use crate::known_servers::PinError;
use crate::net::SocketBufReport;
use crate::protocol::{AlignedBlock, DriveCatalogEntry, FileStatus, ProtocolError, BLOCK_SIZE};

#[derive(Debug, Clone)]
pub struct DriveInfo {
    pub drive_id: u16,
    pub label: String,
    pub block_size: u32,
    pub total_blocks: u64,
    pub read_only: bool,
    pub o_direct: bool,
    pub file_mode: bool,
    pub capabilities: u32,
    pub catalog: Vec<DriveCatalogEntry>,
    pub session_fingerprint: String,
    pub server_pubkey_base64: String,
    pub socket_bufs: SocketBufReport,
}

impl DriveInfo {
    pub fn total_bytes(&self) -> u64 {
        self.total_blocks.saturating_mul(self.block_size as u64)
    }

    pub fn display_dir_name(&self) -> String {
        let mut clean: String = self
            .label
            .chars()
            .map(|c| {
                if c == '/' || c == ':' || c == '\0' || c.is_control() {
                    '_'
                } else {
                    c
                }
            })
            .collect();
        clean = clean.trim().to_string();
        while clean.starts_with('.') {
            clean.remove(0);
        }
        if clean.is_empty() {
            format!("drive-{}", self.drive_id)
        } else {
            clean
        }
    }

    pub fn original_img_name(&self) -> String {
        format!("{}.img", self.display_dir_name())
    }

    pub fn sanitized_img_name(&self) -> String {
        let clean: String = self
            .label
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else if c == ' ' {
                    '_'
                } else {
                    '_'
                }
            })
            .collect();
        let trimmed = clean.trim_matches('_');
        if trimmed.is_empty() {
            format!("wblk_drive_{}.img", self.drive_id)
        } else {
            format!("{trimmed}.img")
        }
    }
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ClientStats {
    pub blocks_read: u64,
    pub blocks_written: u64,
    pub bytes_read: u64,
    pub bytes_written: u64,
    pub chunks_received: u64,
    pub chunks_sent: u64,
    pub nacks_sent: u64,
    pub nacks_received: u64,
    pub retransmits_sent: u64,
    pub auth_failures: u64,
    pub replays_dropped: u64,
    pub rekeys: u64,
    pub cache_hits: u64,
    pub cache_misses: u64,
    pub prefetch_blocks: u64,
}

#[derive(Debug)]
pub enum ClientError {
    Io(io::Error),
    Crypto(CryptoError),
    Protocol(ProtocolError),
    Pin(PinError),
    Timeout(String),
    ReadOnly,
    OutOfRange { lba: u64, total_blocks: u64 },
    RemoteIoError,
    RemoteFile(FileStatus),
    InvalidConfig(String),
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "I/O error: {e}"),
            Self::Crypto(e) => write!(f, "crypto error: {e}"),
            Self::Protocol(e) => write!(f, "protocol error: {e}"),
            Self::Pin(e) => write!(f, "{e}"),
            Self::Timeout(msg) => write!(f, "timeout: {msg}"),
            Self::ReadOnly => write!(f, "remote drive is read-only"),
            Self::OutOfRange { lba, total_blocks } => {
                write!(f, "LBA {lba} out of range (total_blocks={total_blocks})")
            }
            Self::RemoteIoError => write!(f, "remote server reported disk I/O error"),
            Self::RemoteFile(st) => write!(f, "remote file error: {}", st.message()),
            Self::InvalidConfig(msg) => write!(f, "invalid configuration: {msg}"),
        }
    }
}

impl std::error::Error for ClientError {}

impl From<io::Error> for ClientError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<CryptoError> for ClientError {
    fn from(e: CryptoError) -> Self {
        Self::Crypto(e)
    }
}

impl From<ProtocolError> for ClientError {
    fn from(e: ProtocolError) -> Self {
        Self::Protocol(e)
    }
}

impl From<PinError> for ClientError {
    fn from(e: PinError) -> Self {
        Self::Pin(e)
    }
}

/// Clean block-storage abstraction shared by `wblk-bench`, `wblk-mount` (NFSv3 & FUSE),
/// and the sequential read-ahead prefetcher.
pub trait BlockStore: Send + Sync {
    fn info(&self) -> DriveInfo;
    fn read_blocks(&self, start_lba: u32, out: &mut [AlignedBlock]) -> Result<(), ClientError>;
    fn write_blocks(
        &self,
        start_lba: u32,
        data: &[AlignedBlock],
        sync_flush: bool,
    ) -> Result<(), ClientError>;
    fn flush(&self) -> Result<(), ClientError>;
    fn stats(&self) -> ClientStats;
}

/// Translates an arbitrary byte-range read into 4,096-byte aligned `BlockStore::read_blocks` calls.
pub fn read_bytes(store: &dyn BlockStore, offset: u64, out: &mut [u8]) -> Result<usize, ClientError> {
    let info = store.info();
    let total_bytes = info.total_bytes();
    if offset >= total_bytes || out.is_empty() {
        return Ok(0);
    }

    let to_read = (out.len() as u64).min(total_bytes - offset) as usize;
    let start_lba = offset / (BLOCK_SIZE as u64);
    let end_lba = (offset + to_read as u64 - 1) / (BLOCK_SIZE as u64);
    let block_count = (end_lba - start_lba + 1) as usize;

    let start_lba_u32 = u32::try_from(start_lba).map_err(|_| ClientError::OutOfRange {
        lba: start_lba,
        total_blocks: info.total_blocks,
    })?;

    let mut blocks = vec![AlignedBlock::zeroed(); block_count];
    store.read_blocks(start_lba_u32, &mut blocks)?;

    let first_off = (offset % (BLOCK_SIZE as u64)) as usize;
    let mut dst_pos = 0usize;
    for (idx, blk) in blocks.iter().enumerate() {
        let src_start = if idx == 0 { first_off } else { 0 };
        let avail = BLOCK_SIZE - src_start;
        let copy_len = avail.min(to_read - dst_pos);
        out[dst_pos..dst_pos + copy_len].copy_from_slice(&blk.data[src_start..src_start + copy_len]);
        dst_pos += copy_len;
        if dst_pos == to_read {
            break;
        }
    }
    Ok(to_read)
}

/// Translates an arbitrary byte-range write into 4,096-byte aligned `BlockStore::write_blocks` calls,
/// performing read-modify-write only on partial head/tail blocks.
pub fn write_bytes(
    store: &dyn BlockStore,
    offset: u64,
    data: &[u8],
    sync_flush: bool,
) -> Result<usize, ClientError> {
    let info = store.info();
    if info.read_only {
        return Err(ClientError::ReadOnly);
    }
    let total_bytes = info.total_bytes();
    if offset >= total_bytes {
        return Err(ClientError::OutOfRange {
            lba: offset / (BLOCK_SIZE as u64),
            total_blocks: info.total_blocks,
        });
    }
    if data.is_empty() {
        return Ok(0);
    }

    let to_write = (data.len() as u64).min(total_bytes - offset) as usize;
    let start_lba = offset / (BLOCK_SIZE as u64);
    let end_lba = (offset + to_write as u64 - 1) / (BLOCK_SIZE as u64);
    let block_count = (end_lba - start_lba + 1) as usize;

    let start_lba_u32 = u32::try_from(start_lba).map_err(|_| ClientError::OutOfRange {
        lba: start_lba,
        total_blocks: info.total_blocks,
    })?;
    let end_lba_u32 = u32::try_from(end_lba).map_err(|_| ClientError::OutOfRange {
        lba: end_lba,
        total_blocks: info.total_blocks,
    })?;

    let mut blocks = vec![AlignedBlock::zeroed(); block_count];
    let head_off = (offset % (BLOCK_SIZE as u64)) as usize;
    let end_off = ((offset + to_write as u64) % (BLOCK_SIZE as u64)) as usize;
    let need_head_rmw = head_off != 0 || to_write < BLOCK_SIZE;
    let need_tail_rmw = block_count > 1 && end_off != 0;

    if need_head_rmw {
        store.read_blocks(start_lba_u32, &mut blocks[0..1])?;
    }
    if need_tail_rmw {
        store.read_blocks(end_lba_u32, &mut blocks[block_count - 1..block_count])?;
    }

    let mut src_pos = 0usize;
    for (idx, blk) in blocks.iter_mut().enumerate() {
        let dst_start = if idx == 0 { head_off } else { 0 };
        let avail = BLOCK_SIZE - dst_start;
        let copy_len = avail.min(to_write - src_pos);
        blk.data[dst_start..dst_start + copy_len]
            .copy_from_slice(&data[src_pos..src_pos + copy_len]);
        src_pos += copy_len;
        if src_pos == to_write {
            break;
        }
    }

    store.write_blocks(start_lba_u32, &blocks, sync_flush)?;
    Ok(to_write)
}
