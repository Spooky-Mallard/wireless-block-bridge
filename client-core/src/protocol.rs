//! Binary wire protocol definitions for Wireless Block Bridge (`WBLK` v1).

use std::fmt;

pub const MAGIC: [u8; 4] = *b"WBLK";
pub const PROTOCOL_VERSION: u16 = 1;
pub const DEFAULT_PORT: u16 = 9876;

pub const BLOCK_SIZE: usize = 4096;
pub const CHUNKS_PER_BLOCK: usize = 3;
pub const CHUNK0_SIZE: usize = 1368;
pub const CHUNK1_SIZE: usize = 1368;
pub const CHUNK2_SIZE: usize = 1360;

pub const HEADER_SIZE: usize = 24;
pub const GCM_TAG_SIZE: usize = 16;
pub const GCM_NONCE_SIZE: usize = 12;
pub const NONCE_PREFIX_SIZE: usize = 4;
pub const MAX_UDP_PAYLOAD: usize = HEADER_SIZE + CHUNK0_SIZE + GCM_TAG_SIZE; // 1,408 B

pub const DEFAULT_WINDOW_BLOCKS: usize = 64;
pub const MAX_WINDOW_BLOCKS: usize = 128;
pub const DEFAULT_MAX_MBPS: u32 = 240;
pub const SERVER_RING_BLOCKS: usize = 256;
pub const REPLAY_WINDOW_PACKETS: u64 = 256;
pub const MAX_NACK_BITMAP_BYTES: usize = 48; // ceil(128 * 3 / 8)
pub const MAX_DRIVES: usize = 16;
pub const MAX_DRIVE_LABEL_LEN: usize = 31;
pub const DRIVE_ENTRY_SIZE: usize = 48;
pub const HANDSHAKE_BODY_FIXED_SIZE: usize = 28;

pub const HANDSHAKE_INIT_SIZE: usize = HEADER_SIZE + 32 + 16; // 72 B
pub const HANDSHAKE_RESP_AAD_SIZE: usize = HEADER_SIZE + 32 + 32 + 64; // 152 B

pub const FLAG_END_OF_BLOCK: u8 = 0x01;
pub const FLAG_SYNC_FLUSH: u8 = 0x02;

pub const CAP_READ_ONLY: u32 = 0x0001;
pub const CAP_O_DIRECT_ACTIVE: u32 = 0x0002;
pub const CAP_MULTI_DRIVE_CATALOG: u32 = 0x0004;
pub const CAP_FILE_MODE: u32 = 0x0008;

pub const DRIVE_FLAG_READ_ONLY: u16 = 0x0001;
pub const DRIVE_FLAG_O_DIRECT: u16 = 0x0002;
pub const DRIVE_FLAG_FILE_MODE: u16 = 0x0004;

pub const FILE_FLAG_LAST: u8 = 0x01;
pub const FILE_FLAG_ACK_REQ: u8 = 0x02;
pub const FILE_DATA_CHUNK_SIZE: usize = 1344;
pub const FILE_MAX_BATCH_CHUNKS: usize = 64;
pub const FILE_META_SIZE: usize = 36;

pub const FILE_OPEN_READ: u16 = 0x01;
pub const FILE_OPEN_WRITE: u16 = 0x02;
pub const FILE_OPEN_CREATE: u16 = 0x04;
pub const FILE_OPEN_TRUNCATE: u16 = 0x08;

pub const FILE_MODE_BIT_DIR: u32 = 0x01;
pub const FILE_MODE_BIT_WRITABLE: u32 = 0x02;

/// 4,096-byte aligned logical block buffer.
#[repr(C, align(4096))]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct AlignedBlock {
    pub data: [u8; BLOCK_SIZE],
}

impl Default for AlignedBlock {
    fn default() -> Self {
        Self::zeroed()
    }
}

impl AlignedBlock {
    pub const fn zeroed() -> Self {
        Self {
            data: [0u8; BLOCK_SIZE],
        }
    }
}

impl fmt::Debug for AlignedBlock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "AlignedBlock([..{} bytes])", self.data.len())
    }
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MsgType {
    ReadReq = 0x01,
    DataChunk = 0x02,
    WriteChunk = 0x03,
    NackBitmap = 0x04,
    WriteAck = 0x05,
    HandshakeInit = 0x06,
    HandshakeResp = 0x07,
    FileReq = 0x08,
    FileResp = 0x09,
}

impl MsgType {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0x01 => Some(Self::ReadReq),
            0x02 => Some(Self::DataChunk),
            0x03 => Some(Self::WriteChunk),
            0x04 => Some(Self::NackBitmap),
            0x05 => Some(Self::WriteAck),
            0x06 => Some(Self::HandshakeInit),
            0x07 => Some(Self::HandshakeResp),
            0x08 => Some(Self::FileReq),
            0x09 => Some(Self::FileResp),
            _ => None,
        }
    }
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileOp {
    Stat = 0x01,
    ListDir = 0x02,
    Open = 0x03,
    Close = 0x04,
    ReadData = 0x05,
    WriteData = 0x06,
    Fsync = 0x07,
    Truncate = 0x08,
    Mkdir = 0x09,
    Delete = 0x0A,
    Rename = 0x0B,
    StatFs = 0x0C,
}

impl FileOp {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0x01 => Some(Self::Stat),
            0x02 => Some(Self::ListDir),
            0x03 => Some(Self::Open),
            0x04 => Some(Self::Close),
            0x05 => Some(Self::ReadData),
            0x06 => Some(Self::WriteData),
            0x07 => Some(Self::Fsync),
            0x08 => Some(Self::Truncate),
            0x09 => Some(Self::Mkdir),
            0x0A => Some(Self::Delete),
            0x0B => Some(Self::Rename),
            0x0C => Some(Self::StatFs),
            _ => None,
        }
    }
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileStatus {
    Ok = 0,
    NotFound = 1,
    AlreadyExists = 2,
    PermissionDenied = 3,
    ReadOnly = 4,
    NotDir = 5,
    IsDir = 6,
    NotEmpty = 7,
    InvalidHandle = 8,
    InvalidPath = 9,
    NoSpace = 10,
    IoError = 11,
}

impl FileStatus {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Ok),
            1 => Some(Self::NotFound),
            2 => Some(Self::AlreadyExists),
            3 => Some(Self::PermissionDenied),
            4 => Some(Self::ReadOnly),
            5 => Some(Self::NotDir),
            6 => Some(Self::IsDir),
            7 => Some(Self::NotEmpty),
            8 => Some(Self::InvalidHandle),
            9 => Some(Self::InvalidPath),
            10 => Some(Self::NoSpace),
            11 => Some(Self::IoError),
            _ => None,
        }
    }

    pub fn message(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::NotFound => "not found",
            Self::AlreadyExists => "already exists",
            Self::PermissionDenied => "permission denied",
            Self::ReadOnly => "read-only filesystem",
            Self::NotDir => "not a directory",
            Self::IsDir => "is a directory",
            Self::NotEmpty => "directory not empty",
            Self::InvalidHandle => "invalid file handle",
            Self::InvalidPath => "invalid path",
            Self::NoSpace => "no space left on device",
            Self::IoError => "remote I/O error",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileMeta {
    pub file_id: u64,
    pub size: u64,
    pub modified_ms: i64,
    pub created_ms: i64,
    pub mode_flags: u32,
}

impl FileMeta {
    pub fn is_dir(&self) -> bool {
        (self.mode_flags & FILE_MODE_BIT_DIR) != 0
    }

    pub fn is_writable(&self) -> bool {
        (self.mode_flags & FILE_MODE_BIT_WRITABLE) != 0
    }

    pub fn encode(&self, out: &mut [u8]) {
        debug_assert!(out.len() >= FILE_META_SIZE);
        out[0..8].copy_from_slice(&self.file_id.to_le_bytes());
        out[8..16].copy_from_slice(&self.size.to_le_bytes());
        out[16..24].copy_from_slice(&self.modified_ms.to_le_bytes());
        out[24..32].copy_from_slice(&self.created_ms.to_le_bytes());
        out[32..36].copy_from_slice(&self.mode_flags.to_le_bytes());
    }

    pub fn decode(buf: &[u8]) -> Result<Self, ProtocolError> {
        if buf.len() < FILE_META_SIZE {
            return Err(ProtocolError::TooShort {
                expected: FILE_META_SIZE,
                actual: buf.len(),
            });
        }
        Ok(Self {
            file_id: u64::from_le_bytes(buf[0..8].try_into().unwrap()),
            size: u64::from_le_bytes(buf[8..16].try_into().unwrap()),
            modified_ms: i64::from_le_bytes(buf[16..24].try_into().unwrap()),
            created_ms: i64::from_le_bytes(buf[24..32].try_into().unwrap()),
            mode_flags: u32::from_le_bytes(buf[32..36].try_into().unwrap()),
        })
    }
}

pub fn decode_len_prefixed_str(buf: &[u8]) -> Option<(&str, &[u8])> {
    if buf.len() < 2 {
        return None;
    }
    let len = u16::from_le_bytes([buf[0], buf[1]]) as usize;
    if buf.len() < 2 + len {
        return None;
    }
    let s = std::str::from_utf8(&buf[2..2 + len]).ok()?;
    Some((s, &buf[2 + len..]))
}

pub fn encode_len_prefixed_str(out: &mut Vec<u8>, s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() > u16::MAX as usize {
        return false;
    }
    out.extend_from_slice(&(bytes.len() as u16).to_le_bytes());
    out.extend_from_slice(bytes);
    true
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteAckStatus {
    Ok = 0x00,
    OutOfRange = 0x01,
    IoError = 0x02,
    ReadOnly = 0x03,
}

impl WriteAckStatus {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0x00 => Some(Self::Ok),
            0x01 => Some(Self::OutOfRange),
            0x02 => Some(Self::IoError),
            0x03 => Some(Self::ReadOnly),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtocolError {
    TooShort { expected: usize, actual: usize },
    InvalidMagic([u8; 4]),
    UnknownMsgType(u8),
    InvalidChunkIndex(u16),
    InvalidBlockCount(u16),
    InvalidPayloadLength { expected: usize, actual: usize },
    TooManyDrives(usize),
    IncompatibleParameters(String),
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooShort { expected, actual } => {
                write!(f, "packet too short: expected >= {expected}, got {actual}")
            }
            Self::InvalidMagic(m) => write!(f, "invalid magic: {m:?}"),
            Self::UnknownMsgType(t) => write!(f, "unknown message type: 0x{t:02x}"),
            Self::InvalidChunkIndex(c) => write!(f, "invalid chunk index: {c}"),
            Self::InvalidBlockCount(n) => write!(f, "invalid block count: {n}"),
            Self::InvalidPayloadLength { expected, actual } => {
                write!(f, "invalid payload length: expected {expected}, got {actual}")
            }
            Self::TooManyDrives(n) => write!(f, "too many drives in catalog: {n}"),
            Self::IncompatibleParameters(msg) => write!(f, "incompatible protocol parameters: {msg}"),
        }
    }
}

impl std::error::Error for ProtocolError {}

/// Common 24-byte Little-Endian unencrypted header / AES-256-GCM AAD.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub msg_type: MsgType,
    pub flags: u8,
    pub chunk_idx: u16,
    pub seq_id: u32,
    pub lba: u32,
    pub pkt_counter: u64,
}

impl Header {
    pub fn new(
        msg_type: MsgType,
        flags: u8,
        chunk_idx: u16,
        seq_id: u32,
        lba: u32,
        pkt_counter: u64,
    ) -> Self {
        Self {
            msg_type,
            flags,
            chunk_idx,
            seq_id,
            lba,
            pkt_counter,
        }
    }

    pub fn parse(buf: &[u8]) -> Result<Self, ProtocolError> {
        if buf.len() < HEADER_SIZE {
            return Err(ProtocolError::TooShort {
                expected: HEADER_SIZE,
                actual: buf.len(),
            });
        }
        let magic: [u8; 4] = buf[0..4].try_into().unwrap();
        if magic != MAGIC {
            return Err(ProtocolError::InvalidMagic(magic));
        }
        let msg_type = MsgType::from_u8(buf[4]).ok_or(ProtocolError::UnknownMsgType(buf[4]))?;
        let flags = buf[5];
        let chunk_idx = u16::from_le_bytes([buf[6], buf[7]]);
        let seq_id = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]);
        let lba = u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]);
        let pkt_counter = u64::from_le_bytes(buf[16..24].try_into().unwrap());
        Ok(Self {
            msg_type,
            flags,
            chunk_idx,
            seq_id,
            lba,
            pkt_counter,
        })
    }

    pub fn write_to(&self, out: &mut [u8]) {
        debug_assert!(out.len() >= HEADER_SIZE);
        out[0..4].copy_from_slice(&MAGIC);
        out[4] = self.msg_type as u8;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.chunk_idx.to_le_bytes());
        out[8..12].copy_from_slice(&self.seq_id.to_le_bytes());
        out[12..16].copy_from_slice(&self.lba.to_le_bytes());
        out[16..24].copy_from_slice(&self.pkt_counter.to_le_bytes());
    }

    pub fn to_bytes(&self) -> [u8; HEADER_SIZE] {
        let mut buf = [0u8; HEADER_SIZE];
        self.write_to(&mut buf);
        buf
    }
}

/// Returns the byte offset and length inside a 4,096-byte logical block for `chunk_idx`.
#[inline]
pub fn chunk_range(chunk_idx: u16) -> Result<(usize, usize), ProtocolError> {
    match chunk_idx {
        0 => Ok((0, CHUNK0_SIZE)),
        1 => Ok((CHUNK0_SIZE, CHUNK1_SIZE)),
        2 => Ok((CHUNK0_SIZE + CHUNK1_SIZE, CHUNK2_SIZE)),
        _ => Err(ProtocolError::InvalidChunkIndex(chunk_idx)),
    }
}

/// Decodes a `READ_REQ` plaintext payload (empty defaults to `block_count = 1`).
pub fn decode_read_req(payload: &[u8]) -> Result<u16, ProtocolError> {
    let count = if payload.is_empty() {
        1
    } else if payload.len() == 4 {
        u16::from_le_bytes([payload[0], payload[1]])
    } else {
        return Err(ProtocolError::InvalidPayloadLength {
            expected: 4,
            actual: payload.len(),
        });
    };
    if count == 0 || (count as usize) > MAX_WINDOW_BLOCKS {
        return Err(ProtocolError::InvalidBlockCount(count));
    }
    Ok(count)
}

/// Encodes a 4-byte `READ_REQ` plaintext payload.
pub fn encode_read_req(block_count: u16) -> Result<[u8; 4], ProtocolError> {
    if block_count == 0 || (block_count as usize) > MAX_WINDOW_BLOCKS {
        return Err(ProtocolError::InvalidBlockCount(block_count));
    }
    let mut out = [0u8; 4];
    out[0..2].copy_from_slice(&block_count.to_le_bytes());
    Ok(out)
}

/// Encodes a 4-byte `WRITE_ACK` plaintext payload.
pub fn encode_write_ack(status: WriteAckStatus) -> [u8; 4] {
    [status as u8, 0, 0, 0]
}

/// Decodes a 4-byte `WRITE_ACK` plaintext payload.
pub fn decode_write_ack(payload: &[u8]) -> Result<WriteAckStatus, ProtocolError> {
    if payload.len() != 4 {
        return Err(ProtocolError::InvalidPayloadLength {
            expected: 4,
            actual: payload.len(),
        });
    }
    WriteAckStatus::from_u8(payload[0]).ok_or(ProtocolError::UnknownMsgType(payload[0]))
}

/// Returns required byte length for a `NACK_BITMAP` covering `block_count` blocks.
#[inline]
pub fn nack_bitmap_byte_len(block_count: u16) -> Result<usize, ProtocolError> {
    if block_count == 0 || (block_count as usize) > MAX_WINDOW_BLOCKS {
        return Err(ProtocolError::InvalidBlockCount(block_count));
    }
    Ok((block_count as usize * CHUNKS_PER_BLOCK).div_ceil(8))
}

/// Zero-allocation helper for building and iterating `NACK_BITMAP` payloads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NackBitmap {
    pub block_count: u16,
    pub len: usize,
    pub bytes: [u8; MAX_NACK_BITMAP_BYTES],
}

impl NackBitmap {
    pub fn new(block_count: u16) -> Result<Self, ProtocolError> {
        let len = nack_bitmap_byte_len(block_count)?;
        Ok(Self {
            block_count,
            len,
            bytes: [0u8; MAX_NACK_BITMAP_BYTES],
        })
    }

    pub fn from_bytes(block_count: u16, payload: &[u8]) -> Result<Self, ProtocolError> {
        let len = nack_bitmap_byte_len(block_count)?;
        if payload.len() != len {
            return Err(ProtocolError::InvalidPayloadLength {
                expected: len,
                actual: payload.len(),
            });
        }
        let mut bytes = [0u8; MAX_NACK_BITMAP_BYTES];
        bytes[..len].copy_from_slice(payload);
        Ok(Self {
            block_count,
            len,
            bytes,
        })
    }

    pub fn set_missing(&mut self, block_offset: u16, chunk_idx: u16) {
        if block_offset < self.block_count && (chunk_idx as usize) < CHUNKS_PER_BLOCK {
            let bit = block_offset as usize * CHUNKS_PER_BLOCK + chunk_idx as usize;
            self.bytes[bit / 8] |= 1 << (bit % 8);
        }
    }

    pub fn is_missing(&self, block_offset: u16, chunk_idx: u16) -> bool {
        if block_offset >= self.block_count || (chunk_idx as usize) >= CHUNKS_PER_BLOCK {
            return false;
        }
        let bit = block_offset as usize * CHUNKS_PER_BLOCK + chunk_idx as usize;
        (self.bytes[bit / 8] & (1 << (bit % 8))) != 0
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.bytes[..self.len]
    }

    pub fn is_empty(&self) -> bool {
        self.bytes[..self.len].iter().all(|&b| b == 0)
    }

    pub fn count_missing(&self) -> usize {
        let mut count = 0usize;
        self.for_each_missing(|_, _| count += 1);
        count
    }

    /// Calls `f(block_offset, chunk_idx)` for each missing chunk bit set in the bitmap.
    pub fn for_each_missing<F>(&self, mut f: F)
    where
        F: FnMut(u16, u16),
    {
        for b in 0..self.block_count {
            for c in 0..(CHUNKS_PER_BLOCK as u16) {
                let bit = b as usize * CHUNKS_PER_BLOCK + c as usize;
                if (self.bytes[bit / 8] & (1 << (bit % 8))) != 0 {
                    f(b, c);
                }
            }
        }
    }
}

/// Drive metadata advertised inside encrypted `HANDSHAKE_RESP`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DriveCatalogEntry {
    pub drive_id: u16,
    pub flags: u16,
    pub block_size: u32,
    pub total_blocks: u64,
    pub label: String,
}

impl DriveCatalogEntry {
    pub fn encode(&self, out: &mut [u8]) {
        debug_assert!(out.len() >= DRIVE_ENTRY_SIZE);
        out[0..2].copy_from_slice(&self.drive_id.to_le_bytes());
        out[2..4].copy_from_slice(&self.flags.to_le_bytes());
        out[4..8].copy_from_slice(&self.block_size.to_le_bytes());
        out[8..16].copy_from_slice(&self.total_blocks.to_le_bytes());

        let raw_label = self.label.as_bytes();
        let copy_len = truncate_utf8_len(raw_label, MAX_DRIVE_LABEL_LEN);
        out[16] = copy_len as u8;
        out[17..48].fill(0);
        out[17..17 + copy_len].copy_from_slice(&raw_label[..copy_len]);
    }

    pub fn decode(buf: &[u8]) -> Result<Self, ProtocolError> {
        if buf.len() < DRIVE_ENTRY_SIZE {
            return Err(ProtocolError::TooShort {
                expected: DRIVE_ENTRY_SIZE,
                actual: buf.len(),
            });
        }
        let drive_id = u16::from_le_bytes([buf[0], buf[1]]);
        let flags = u16::from_le_bytes([buf[2], buf[3]]);
        let block_size = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
        let total_blocks = u64::from_le_bytes(buf[8..16].try_into().unwrap());
        let label_len = (buf[16] as usize).min(MAX_DRIVE_LABEL_LEN);
        let label = String::from_utf8_lossy(&buf[17..17 + label_len]).into_owned();
        Ok(Self {
            drive_id,
            flags,
            block_size,
            total_blocks,
            label,
        })
    }
}

fn truncate_utf8_len(bytes: &[u8], max_len: usize) -> usize {
    if bytes.len() <= max_len {
        return bytes.len();
    }
    let mut len = max_len;
    while len > 0 && (bytes[len] & 0b1100_0000) == 0b1000_0000 {
        len -= 1;
    }
    len
}

/// Encrypted payload inside `HANDSHAKE_RESP` (`0x07`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandshakeBody {
    pub protocol_version: u16,
    pub max_window_blocks: u16,
    pub block_size: u32,
    pub total_blocks: u64,
    pub chunks_per_block: u16,
    pub max_chunk_payload: u16,
    pub capabilities: u32,
    pub active_drive_id: u16,
    pub drives: Vec<DriveCatalogEntry>,
}

impl HandshakeBody {
    pub fn encode(&self) -> Result<Vec<u8>, ProtocolError> {
        if self.drives.len() > MAX_DRIVES {
            return Err(ProtocolError::TooManyDrives(self.drives.len()));
        }
        let total_len = HANDSHAKE_BODY_FIXED_SIZE + self.drives.len() * DRIVE_ENTRY_SIZE;
        let mut out = vec![0u8; total_len];
        out[0..2].copy_from_slice(&self.protocol_version.to_le_bytes());
        out[2..4].copy_from_slice(&self.max_window_blocks.to_le_bytes());
        out[4..8].copy_from_slice(&self.block_size.to_le_bytes());
        out[8..16].copy_from_slice(&self.total_blocks.to_le_bytes());
        out[16..18].copy_from_slice(&self.chunks_per_block.to_le_bytes());
        out[18..20].copy_from_slice(&self.max_chunk_payload.to_le_bytes());
        out[20..24].copy_from_slice(&self.capabilities.to_le_bytes());
        out[24..26].copy_from_slice(&(self.drives.len() as u16).to_le_bytes());
        out[26..28].copy_from_slice(&self.active_drive_id.to_le_bytes());

        for (idx, drive) in self.drives.iter().enumerate() {
            let off = HANDSHAKE_BODY_FIXED_SIZE + idx * DRIVE_ENTRY_SIZE;
            drive.encode(&mut out[off..off + DRIVE_ENTRY_SIZE]);
        }
        Ok(out)
    }

    pub fn decode(buf: &[u8]) -> Result<Self, ProtocolError> {
        if buf.len() < HANDSHAKE_BODY_FIXED_SIZE {
            return Err(ProtocolError::TooShort {
                expected: HANDSHAKE_BODY_FIXED_SIZE,
                actual: buf.len(),
            });
        }
        let protocol_version = u16::from_le_bytes([buf[0], buf[1]]);
        let max_window_blocks = u16::from_le_bytes([buf[2], buf[3]]);
        let block_size = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
        let total_blocks = u64::from_le_bytes(buf[8..16].try_into().unwrap());
        let chunks_per_block = u16::from_le_bytes([buf[16], buf[17]]);
        let max_chunk_payload = u16::from_le_bytes([buf[18], buf[19]]);
        let capabilities = u32::from_le_bytes([buf[20], buf[21], buf[22], buf[23]]);
        let drive_count = u16::from_le_bytes([buf[24], buf[25]]) as usize;
        let active_drive_id = u16::from_le_bytes([buf[26], buf[27]]);

        if drive_count > MAX_DRIVES {
            return Err(ProtocolError::TooManyDrives(drive_count));
        }
        let expected_len = HANDSHAKE_BODY_FIXED_SIZE + drive_count * DRIVE_ENTRY_SIZE;
        if buf.len() != expected_len {
            return Err(ProtocolError::InvalidPayloadLength {
                expected: expected_len,
                actual: buf.len(),
            });
        }

        let mut drives = Vec::with_capacity(drive_count);
        for idx in 0..drive_count {
            let off = HANDSHAKE_BODY_FIXED_SIZE + idx * DRIVE_ENTRY_SIZE;
            drives.push(DriveCatalogEntry::decode(&buf[off..off + DRIVE_ENTRY_SIZE])?);
        }

        Ok(Self {
            protocol_version,
            max_window_blocks,
            block_size,
            total_blocks,
            chunks_per_block,
            max_chunk_payload,
            capabilities,
            active_drive_id,
            drives,
        })
    }

    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.protocol_version != PROTOCOL_VERSION {
            return Err(ProtocolError::IncompatibleParameters(format!(
                "unsupported protocol_version={}, expected {PROTOCOL_VERSION}",
                self.protocol_version
            )));
        }
        if self.block_size != BLOCK_SIZE as u32 {
            return Err(ProtocolError::IncompatibleParameters(format!(
                "unsupported block_size={}, expected {BLOCK_SIZE}",
                self.block_size
            )));
        }
        if self.chunks_per_block != CHUNKS_PER_BLOCK as u16 {
            return Err(ProtocolError::IncompatibleParameters(format!(
                "unsupported chunks_per_block={}, expected {CHUNKS_PER_BLOCK}",
                self.chunks_per_block
            )));
        }
        if self.max_window_blocks == 0 || (self.max_window_blocks as usize) > MAX_WINDOW_BLOCKS {
            return Err(ProtocolError::IncompatibleParameters(format!(
                "invalid max_window_blocks={}",
                self.max_window_blocks
            )));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_roundtrip() {
        let hdr = Header::new(MsgType::DataChunk, FLAG_END_OF_BLOCK, 2, 42, 1337, 987_654_321);
        let bytes = hdr.to_bytes();
        assert_eq!(&bytes[0..4], &MAGIC);
        let parsed = Header::parse(&bytes).unwrap();
        assert_eq!(parsed, hdr);
    }

    #[test]
    fn chunk_math_covers_exact_4k() {
        let (o0, l0) = chunk_range(0).unwrap();
        let (o1, l1) = chunk_range(1).unwrap();
        let (o2, l2) = chunk_range(2).unwrap();
        assert_eq!((o0, l0), (0, 1368));
        assert_eq!((o1, l1), (1368, 1368));
        assert_eq!((o2, l2), (2736, 1360));
        assert_eq!(l0 + l1 + l2, BLOCK_SIZE);
        assert_eq!(HEADER_SIZE + l0 + GCM_TAG_SIZE, MAX_UDP_PAYLOAD);
        assert!(chunk_range(3).is_err());
    }

    #[test]
    fn nack_bitmap_encode_and_iterate() {
        let mut bm = NackBitmap::new(128).unwrap();
        assert_eq!(bm.as_slice().len(), 48);
        bm.set_missing(0, 1);
        bm.set_missing(15, 2);
        bm.set_missing(127, 0);

        let decoded = NackBitmap::from_bytes(128, bm.as_slice()).unwrap();
        let mut hits = Vec::new();
        decoded.for_each_missing(|b, c| hits.push((b, c)));
        assert_eq!(hits, vec![(0, 1), (15, 2), (127, 0)]);
        assert_eq!(decoded.count_missing(), 3);
    }

    #[test]
    fn handshake_body_roundtrip() {
        let body = HandshakeBody {
            protocol_version: PROTOCOL_VERSION,
            max_window_blocks: MAX_WINDOW_BLOCKS as u16,
            block_size: BLOCK_SIZE as u32,
            total_blocks: 26_397_696,
            chunks_per_block: CHUNKS_PER_BLOCK as u16,
            max_chunk_payload: CHUNK0_SIZE as u16,
            capabilities: CAP_READ_ONLY | CAP_O_DIRECT_ACTIVE | CAP_MULTI_DRIVE_CATALOG,
            active_drive_id: 1,
            drives: vec![
                DriveCatalogEntry {
                    drive_id: 0,
                    flags: DRIVE_FLAG_READ_ONLY | DRIVE_FLAG_O_DIRECT,
                    block_size: 4096,
                    total_blocks: 26_397_696,
                    label: "Sage Cradle 2".to_string(),
                },
                DriveCatalogEntry {
                    drive_id: 1,
                    flags: DRIVE_FLAG_READ_ONLY | DRIVE_FLAG_O_DIRECT,
                    block_size: 4096,
                    total_blocks: 174_614_016,
                    label: "Sage's Cradle".to_string(),
                },
            ],
        };
        let encoded = body.encode().unwrap();
        let decoded = HandshakeBody::decode(&encoded).unwrap();
        decoded.validate().unwrap();
        assert_eq!(decoded, body);
    }

    #[test]
    fn aligned_block_alignment_is_4096() {
        let blk = AlignedBlock::zeroed();
        assert_eq!((&blk as *const AlignedBlock as usize) % 4096, 0);
    }
}
