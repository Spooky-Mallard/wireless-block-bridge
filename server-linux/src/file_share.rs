//! Safe kernel-VFS file-share backend (`--share <PATH>`) for WBLK v1.
//!
//! Exposes a host-mounted directory (such as a Linux kernel `ntfs3` mount) over encrypted
//! `FILE_REQ`/`FILE_RESP` frames so macOS, Android, and Linux can read and write simultaneously
//! with zero block-level cache conflicts or NTFS corruption risk.

use std::collections::HashMap;
use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::net::SocketAddr;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileExt, MetadataExt};
use std::path::{Component, Path, PathBuf};
use std::time::{Instant, UNIX_EPOCH};

use crate::crypto::SessionCrypto;
use crate::metrics::MetricsSnapshot;
use crate::net::{SendBatch, UdpBatchSocket};
use crate::pacer::TokenBucketPacer;
use crate::protocol::{
    decode_len_prefixed_str, encode_len_prefixed_str, FileMeta, FileOp, FileStatus, Header,
    MsgType, BLOCK_SIZE, FILE_DATA_CHUNK_SIZE, FILE_FLAG_ACK_REQ, FILE_FLAG_LAST,
    FILE_MAX_BATCH_CHUNKS, FILE_META_SIZE, FILE_MODE_BIT_DIR, FILE_MODE_BIT_WRITABLE,
    FILE_OPEN_CREATE, FILE_OPEN_READ, FILE_OPEN_TRUNCATE, FILE_OPEN_WRITE, MAX_UDP_PAYLOAD,
};

const MAX_OPEN_HANDLES: usize = 256;
const LIST_DIR_PACK_LIMIT: usize = 1360;

#[derive(Debug, Clone)]
pub struct FileShare {
    root: PathBuf,
    read_only: bool,
    total_bytes: u64,
    total_blocks: u64,
}

impl FileShare {
    pub fn open(path: &Path, read_only: bool) -> Result<Self, String> {
        let meta = fs::metadata(path)
            .map_err(|e| format!("failed to inspect share '{}': {e}", path.display()))?;
        if !meta.is_dir() {
            return Err(format!("share path '{}' is not a directory", path.display()));
        }
        let root = fs::canonicalize(path)
            .map_err(|e| format!("failed to canonicalize '{}': {e}", path.display()))?;
        let (total_bytes, _, _) = query_statfs(&root)
            .map_err(|e| format!("statvfs failed for '{}': {e}", root.display()))?;
        let effective_bytes = total_bytes.max(BLOCK_SIZE as u64);
        let total_blocks = (effective_bytes / BLOCK_SIZE as u64)
            .clamp(1, u32::MAX as u64);

        Ok(Self {
            root,
            read_only,
            total_bytes: effective_bytes,
            total_blocks,
        })
    }

    pub fn path(&self) -> &Path {
        &self.root
    }

    pub fn total_bytes(&self) -> u64 {
        self.total_bytes
    }

    pub fn total_blocks(&self) -> u64 {
        self.total_blocks
    }

    pub fn is_read_only(&self) -> bool {
        self.read_only
    }

    pub fn resolve_safe_path(&self, rel: &str) -> Result<(String, PathBuf), FileStatus> {
        if rel.contains('\0') || rel.contains('\\') {
            return Err(FileStatus::InvalidPath);
        }
        let trimmed = rel.trim_start_matches('/');
        let mut clean_parts: Vec<&str> = Vec::new();
        for comp in Path::new(trimmed).components() {
            match comp {
                Component::CurDir => {}
                Component::Normal(s) => {
                    let part = s.to_str().ok_or(FileStatus::InvalidPath)?;
                    if part.is_empty() {
                        continue;
                    }
                    clean_parts.push(part);
                }
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    return Err(FileStatus::InvalidPath);
                }
            }
        }

        let norm = clean_parts.join("/");
        let mut target = self.root.clone();
        for part in &clean_parts {
            target.push(part);
        }

        // Verify the nearest existing ancestor resolves inside `self.root` (blocks symlink escape).
        let mut probe = target.as_path();
        loop {
            match fs::symlink_metadata(probe) {
                Ok(md) => {
                    // If an intermediate or existing leaf is a symlink, verify its canonical target.
                    let canon = fs::canonicalize(probe).map_err(map_io_status)?;
                    if !canon.starts_with(&self.root) {
                        return Err(FileStatus::PermissionDenied);
                    }
                    if probe == target && md.file_type().is_symlink() {
                        // Already verified canonical target stays inside root.
                    }
                    break;
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    let Some(parent) = probe.parent() else {
                        return Err(FileStatus::InvalidPath);
                    };
                    probe = parent;
                }
                Err(e) => return Err(map_io_status(e)),
            }
        }

        Ok((norm, target))
    }

    fn meta_for_path(&self, norm_rel: &str, full: &Path) -> Result<FileMeta, FileStatus> {
        let md = fs::metadata(full).map_err(map_io_status)?;
        Ok(self.meta_from_metadata(norm_rel, &md))
    }

    fn meta_from_metadata(&self, norm_rel: &str, md: &fs::Metadata) -> FileMeta {
        let file_id = if norm_rel.is_empty() {
            1
        } else {
            let ino = md.ino();
            if ino > 1 {
                ino
            } else {
                fnv1a64(norm_rel.as_bytes()).max(2)
            }
        };
        let is_dir = md.is_dir();
        let mut mode_flags = 0u32;
        if is_dir {
            mode_flags |= FILE_MODE_BIT_DIR;
        }
        if !self.read_only && !md.permissions().readonly() {
            mode_flags |= FILE_MODE_BIT_WRITABLE;
        }
        let modified_ms = md
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        let created_ms = md
            .created()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_millis() as i64)
            .unwrap_or(modified_ms);

        FileMeta {
            file_id,
            size: if is_dir { 0 } else { md.len() },
            modified_ms,
            created_ms,
            mode_flags,
        }
    }
}

struct OpenHandle {
    file: File,
    norm_rel: String,
    writable: bool,
    last_used: Instant,
}

struct ReadBatchCache {
    req_id: u32,
    handle_id: u32,
    offset: u64,
    data: Vec<u8>,
}

struct WriteBatchState {
    req_id: u32,
    handle_id: u32,
    received_mask: u64,
}

pub struct SessionFileState {
    handles: HashMap<u32, OpenHandle>,
    next_handle_id: u32,
    last_read: Option<ReadBatchCache>,
    write_batch: Option<WriteBatchState>,
}

impl Default for SessionFileState {
    fn default() -> Self {
        Self::new()
    }
}

impl SessionFileState {
    pub fn new() -> Self {
        Self {
            handles: HashMap::new(),
            next_handle_id: 1,
            last_read: None,
            write_batch: None,
        }
    }

    pub fn clear(&mut self) {
        self.handles.clear();
        self.next_handle_id = 1;
        self.last_read = None;
        self.write_batch = None;
    }

    fn alloc_handle_id(&mut self) -> u32 {
        loop {
            let id = self.next_handle_id;
            self.next_handle_id = self.next_handle_id.wrapping_add(1).max(1);
            if !self.handles.contains_key(&id) {
                return id;
            }
        }
    }

    fn insert_handle(&mut self, handle: OpenHandle) -> u32 {
        if self.handles.len() >= MAX_OPEN_HANDLES {
            if let Some(oldest_id) = self
                .handles
                .iter()
                .min_by_key(|(_, h)| h.last_used)
                .map(|(id, _)| *id)
            {
                self.handles.remove(&oldest_id);
            }
        }
        let id = self.alloc_handle_id();
        self.handles.insert(id, handle);
        id
    }
}

#[allow(clippy::too_many_arguments)]
pub fn handle_file_req(
    sock: &UdpBatchSocket,
    send_batch: &mut SendBatch,
    pacer: &mut TokenBucketPacer,
    peer: SocketAddr,
    crypto: &mut SessionCrypto,
    file_state: &mut SessionFileState,
    share: &FileShare,
    hdr: &Header,
    plaintext: &[u8],
    stats: &mut MetricsSnapshot,
) {
    let Some(&op_byte) = plaintext.first() else {
        return;
    };
    let Some(op) = FileOp::from_u8(op_byte) else {
        send_file_status(sock, send_batch, pacer, peer, crypto, hdr, 0, op_byte, FileStatus::IoError);
        return;
    };
    let args = &plaintext[1..];

    match op {
        FileOp::Stat => {
            let Some((rel, _)) = decode_len_prefixed_str(args) else {
                send_file_status(sock, send_batch, pacer, peer, crypto, hdr, 0, op_byte, FileStatus::InvalidPath);
                return;
            };
            match share
                .resolve_safe_path(rel)
                .and_then(|(n, p)| share.meta_for_path(&n, &p))
            {
                Ok(meta) => {
                    let mut out = vec![op_byte, FileStatus::Ok as u8];
                    let mut mb = [0u8; FILE_META_SIZE];
                    meta.encode(&mut mb);
                    out.extend_from_slice(&mb);
                    send_file_resp_pkt(sock, send_batch, pacer, peer, crypto, hdr.seq_id, hdr.lba, 0, 0, &out);
                }
                Err(st) => send_file_status(sock, send_batch, pacer, peer, crypto, hdr, 0, op_byte, st),
            }
        }
        FileOp::ListDir => {
            if args.len() < 4 {
                send_file_status(sock, send_batch, pacer, peer, crypto, hdr, 0, op_byte, FileStatus::InvalidPath);
                return;
            }
            let cursor = u32::from_le_bytes(args[0..4].try_into().unwrap()) as usize;
            let Some((rel, _)) = decode_len_prefixed_str(&args[4..]) else {
                send_file_status(sock, send_batch, pacer, peer, crypto, hdr, 0, op_byte, FileStatus::InvalidPath);
                return;
            };
            let res = share.resolve_safe_path(rel).and_then(|(dir_norm, dir_path)| {
                let md = fs::metadata(&dir_path).map_err(map_io_status)?;
                if !md.is_dir() {
                    return Err(FileStatus::NotDir);
                }
                let rd = fs::read_dir(&dir_path).map_err(map_io_status)?;
                let mut entries: Vec<(String, FileMeta)> = Vec::new();
                for item in rd {
                    let Ok(ent) = item else { continue };
                    let Ok(name) = ent.file_name().into_string() else {
                        continue;
                    };
                    if name == "." || name == ".." {
                        continue;
                    }
                    let Ok(emd) = ent.metadata() else { continue };
                    let child_rel = if dir_norm.is_empty() {
                        name.clone()
                    } else {
                        format!("{dir_norm}/{name}")
                    };
                    let meta = share.meta_from_metadata(&child_rel, &emd);
                    entries.push((name, meta));
                }
                entries.sort_by(|a, b| {
                    b.1.is_dir()
                        .cmp(&a.1.is_dir())
                        .then_with(|| a.0.to_lowercase().cmp(&b.0.to_lowercase()))
                        .then_with(|| a.0.cmp(&b.0))
                });
                Ok(entries)
            });

            match res {
                Ok(entries) => {
                    let mut out = Vec::with_capacity(512);
                    out.push(op_byte);
                    out.push(FileStatus::Ok as u8);
                    // Reserve header slots: eof (1) + next_cursor (4) + count (2)
                    out.extend_from_slice(&[0u8; 7]);
                    let mut packed: u16 = 0;
                    let mut next_idx = cursor.min(entries.len());
                    while next_idx < entries.len() {
                        let (name, meta) = &entries[next_idx];
                        let name_bytes = name.as_bytes();
                        if name_bytes.len() > 1280 {
                            next_idx += 1;
                            continue;
                        }
                        let needed = FILE_META_SIZE + 2 + name_bytes.len();
                        if out.len() + needed > LIST_DIR_PACK_LIMIT && packed > 0 {
                            break;
                        }
                        let mut mb = [0u8; FILE_META_SIZE];
                        meta.encode(&mut mb);
                        out.extend_from_slice(&mb);
                        encode_len_prefixed_str(&mut out, name);
                        packed += 1;
                        next_idx += 1;
                    }
                    let eof = u8::from(next_idx >= entries.len());
                    out[2] = eof;
                    out[3..7].copy_from_slice(&(next_idx as u32).to_le_bytes());
                    out[7..9].copy_from_slice(&packed.to_le_bytes());
                    send_file_resp_pkt(sock, send_batch, pacer, peer, crypto, hdr.seq_id, hdr.lba, 0, 0, &out);
                }
                Err(st) => send_file_status(sock, send_batch, pacer, peer, crypto, hdr, 0, op_byte, st),
            }
        }
        FileOp::Open => {
            if args.len() < 2 {
                send_file_status(sock, send_batch, pacer, peer, crypto, hdr, 0, op_byte, FileStatus::InvalidPath);
                return;
            }
            let open_flags = u16::from_le_bytes([args[0], args[1]]);
            let Some((rel, _)) = decode_len_prefixed_str(&args[2..]) else {
                send_file_status(sock, send_batch, pacer, peer, crypto, hdr, 0, op_byte, FileStatus::InvalidPath);
                return;
            };
            let want_write = (open_flags & (FILE_OPEN_WRITE | FILE_OPEN_CREATE | FILE_OPEN_TRUNCATE)) != 0;
            if want_write && share.read_only {
                send_file_status(sock, send_batch, pacer, peer, crypto, hdr, 0, op_byte, FileStatus::ReadOnly);
                return;
            }
            let res = share.resolve_safe_path(rel).and_then(|(norm, full)| {
                let mut opts = OpenOptions::new();
                let want_read = (open_flags & FILE_OPEN_READ) != 0 || !want_write;
                opts.read(want_read);
                if want_write {
                    opts.write((open_flags & FILE_OPEN_WRITE) != 0 || (open_flags & FILE_OPEN_CREATE) != 0 || (open_flags & FILE_OPEN_TRUNCATE) != 0);
                    opts.create((open_flags & FILE_OPEN_CREATE) != 0);
                    opts.truncate((open_flags & FILE_OPEN_TRUNCATE) != 0);
                }
                let file = opts.open(&full).map_err(map_io_status)?;
                let md = file.metadata().map_err(map_io_status)?;
                if md.is_dir() {
                    return Err(FileStatus::IsDir);
                }
                let meta = share.meta_from_metadata(&norm, &md);
                let handle_id = file_state.insert_handle(OpenHandle {
                    file,
                    norm_rel: norm,
                    writable: want_write,
                    last_used: Instant::now(),
                });
                Ok((handle_id, meta))
            });

            match res {
                Ok((handle_id, meta)) => {
                    let mut out = vec![op_byte, FileStatus::Ok as u8];
                    out.extend_from_slice(&handle_id.to_le_bytes());
                    let mut mb = [0u8; FILE_META_SIZE];
                    meta.encode(&mut mb);
                    out.extend_from_slice(&mb);
                    send_file_resp_pkt(sock, send_batch, pacer, peer, crypto, hdr.seq_id, handle_id, 0, 0, &out);
                }
                Err(st) => send_file_status(sock, send_batch, pacer, peer, crypto, hdr, 0, op_byte, st),
            }
        }
        FileOp::Close => {
            let removed = file_state.handles.remove(&hdr.lba).is_some();
            if let Some(cache) = &file_state.last_read {
                if cache.handle_id == hdr.lba {
                    file_state.last_read = None;
                }
            }
            let st = if removed { FileStatus::Ok } else { FileStatus::InvalidHandle };
            send_file_status(sock, send_batch, pacer, peer, crypto, hdr, 0, op_byte, st);
        }
        FileOp::ReadData => {
            if args.len() < 20 {
                send_file_status(sock, send_batch, pacer, peer, crypto, hdr, 0, op_byte, FileStatus::IoError);
                return;
            }
            let offset = u64::from_le_bytes(args[0..8].try_into().unwrap());
            let req_len = (u32::from_le_bytes(args[8..12].try_into().unwrap()) as usize)
                .min(FILE_MAX_BATCH_CHUNKS * FILE_DATA_CHUNK_SIZE);
            let chunk_mask = u64::from_le_bytes(args[12..20].try_into().unwrap());
            let handle_id = hdr.lba;

            let cache_hit = chunk_mask != 0
                && file_state.last_read.as_ref().is_some_and(|c| {
                    c.req_id == hdr.seq_id && c.handle_id == handle_id && c.offset == offset
                });

            if !cache_hit {
                let Some(handle) = file_state.handles.get_mut(&handle_id) else {
                    send_file_status(sock, send_batch, pacer, peer, crypto, hdr, FILE_FLAG_LAST, op_byte, FileStatus::InvalidHandle);
                    return;
                };
                handle.last_used = Instant::now();
                let mut buf = vec![0u8; req_len];
                let mut read_total = 0usize;
                let mut read_err: Option<FileStatus> = None;
                while read_total < req_len {
                    match handle.file.read_at(&mut buf[read_total..], offset + read_total as u64) {
                        Ok(0) => break,
                        Ok(n) => read_total += n,
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(e) => {
                            read_err = Some(map_io_status(e));
                            break;
                        }
                    }
                }
                if let Some(st) = read_err {
                    send_file_status(sock, send_batch, pacer, peer, crypto, hdr, FILE_FLAG_LAST, op_byte, st);
                    return;
                }
                buf.truncate(read_total);
                stats.bytes_read += read_total as u64;
                file_state.last_read = Some(ReadBatchCache {
                    req_id: hdr.seq_id,
                    handle_id,
                    offset,
                    data: buf,
                });
            }

            let data = &file_state.last_read.as_ref().unwrap().data;
            let total_bytes = data.len() as u32;
            let num_chunks = if data.is_empty() {
                1
            } else {
                data.len().div_ceil(FILE_DATA_CHUNK_SIZE)
            };

            let mut to_send: Vec<usize> = Vec::with_capacity(num_chunks);
            for c in 0..num_chunks {
                if chunk_mask == 0 || (c < 64 && (chunk_mask & (1u64 << c)) != 0) {
                    to_send.push(c);
                }
            }
            if to_send.is_empty() {
                to_send.push(0);
            }

            let mut pkt_buf = [0u8; 6 + FILE_DATA_CHUNK_SIZE];
            pkt_buf[0] = op_byte;
            pkt_buf[1] = FileStatus::Ok as u8;
            pkt_buf[2..6].copy_from_slice(&total_bytes.to_le_bytes());

            for (pos, &c) in to_send.iter().enumerate() {
                let start = c * FILE_DATA_CHUNK_SIZE;
                let end = (start + FILE_DATA_CHUNK_SIZE).min(data.len());
                let chunk_len = if start < data.len() { end - start } else { 0 };
                if chunk_len > 0 {
                    pkt_buf[6..6 + chunk_len].copy_from_slice(&data[start..end]);
                }
                let flags = if pos + 1 == to_send.len() {
                    FILE_FLAG_LAST
                } else {
                    0
                };
                if !send_file_resp_pkt(
                    sock,
                    send_batch,
                    pacer,
                    peer,
                    crypto,
                    hdr.seq_id,
                    handle_id,
                    c as u16,
                    flags,
                    &pkt_buf[..6 + chunk_len],
                ) {
                    return;
                }
                if chunk_mask != 0 {
                    stats.nack_retransmits += 1;
                } else {
                    stats.data_chunks_sent += 1;
                }
                if (pos + 1).is_multiple_of(16) {
                    let _ = send_batch.flush(sock, pacer);
                }
            }
            let _ = send_batch.flush(sock, pacer);
        }
        FileOp::WriteData => {
            if share.read_only {
                send_file_status(sock, send_batch, pacer, peer, crypto, hdr, 0, op_byte, FileStatus::ReadOnly);
                return;
            }
            if args.len() < 8 {
                send_file_status(sock, send_batch, pacer, peer, crypto, hdr, 0, op_byte, FileStatus::IoError);
                return;
            }
            let offset = u64::from_le_bytes(args[0..8].try_into().unwrap());
            let chunk_bytes = &args[8..];
            let handle_id = hdr.lba;

            let Some(handle) = file_state.handles.get_mut(&handle_id) else {
                send_file_status(sock, send_batch, pacer, peer, crypto, hdr, 0, op_byte, FileStatus::InvalidHandle);
                return;
            };
            if !handle.writable {
                send_file_status(sock, send_batch, pacer, peer, crypto, hdr, 0, op_byte, FileStatus::PermissionDenied);
                return;
            }
            handle.last_used = Instant::now();

            let mut written = 0usize;
            while written < chunk_bytes.len() {
                match handle.file.write_at(&chunk_bytes[written..], offset + written as u64) {
                    Ok(0) => {
                        send_file_status(sock, send_batch, pacer, peer, crypto, hdr, 0, op_byte, FileStatus::IoError);
                        return;
                    }
                    Ok(n) => written += n,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => {
                        send_file_status(sock, send_batch, pacer, peer, crypto, hdr, 0, op_byte, map_io_status(e));
                        return;
                    }
                }
            }
            stats.bytes_written += written as u64;

            let batch = match file_state.write_batch.as_mut() {
                Some(b) if b.req_id == hdr.seq_id && b.handle_id == handle_id => b,
                _ => {
                    file_state.write_batch = Some(WriteBatchState {
                        req_id: hdr.seq_id,
                        handle_id,
                        received_mask: 0,
                    });
                    file_state.write_batch.as_mut().unwrap()
                }
            };
            if (hdr.chunk_idx as usize) < FILE_MAX_BATCH_CHUNKS {
                batch.received_mask |= 1u64 << hdr.chunk_idx;
            }

            if (hdr.flags & FILE_FLAG_ACK_REQ) != 0 {
                let new_size = handle.file.metadata().map(|m| m.len()).unwrap_or(0);
                let mut out = [0u8; 18];
                out[0] = op_byte;
                out[1] = FileStatus::Ok as u8;
                out[2..10].copy_from_slice(&batch.received_mask.to_le_bytes());
                out[10..18].copy_from_slice(&new_size.to_le_bytes());
                send_file_resp_pkt(sock, send_batch, pacer, peer, crypto, hdr.seq_id, handle_id, 0, 0, &out);
            }
        }
        FileOp::Fsync => {
            let Some(handle) = file_state.handles.get_mut(&hdr.lba) else {
                send_file_status(sock, send_batch, pacer, peer, crypto, hdr, 0, op_byte, FileStatus::InvalidHandle);
                return;
            };
            handle.last_used = Instant::now();
            match handle.file.sync_data().and_then(|_| handle.file.metadata()) {
                Ok(md) => {
                    let meta = share.meta_from_metadata(&handle.norm_rel, &md);
                    let mut out = vec![op_byte, FileStatus::Ok as u8];
                    let mut mb = [0u8; FILE_META_SIZE];
                    meta.encode(&mut mb);
                    out.extend_from_slice(&mb);
                    send_file_resp_pkt(sock, send_batch, pacer, peer, crypto, hdr.seq_id, hdr.lba, 0, 0, &out);
                }
                Err(e) => send_file_status(sock, send_batch, pacer, peer, crypto, hdr, 0, op_byte, map_io_status(e)),
            }
        }
        FileOp::Truncate => {
            if share.read_only {
                send_file_status(sock, send_batch, pacer, peer, crypto, hdr, 0, op_byte, FileStatus::ReadOnly);
                return;
            }
            if args.len() < 8 {
                send_file_status(sock, send_batch, pacer, peer, crypto, hdr, 0, op_byte, FileStatus::IoError);
                return;
            }
            let new_size = u64::from_le_bytes(args[0..8].try_into().unwrap());
            let res = if hdr.lba != 0 {
                let Some(handle) = file_state.handles.get_mut(&hdr.lba) else {
                    send_file_status(sock, send_batch, pacer, peer, crypto, hdr, 0, op_byte, FileStatus::InvalidHandle);
                    return;
                };
                if !handle.writable {
                    Err(FileStatus::PermissionDenied)
                } else {
                    handle.last_used = Instant::now();
                    handle
                        .file
                        .set_len(new_size)
                        .and_then(|_| handle.file.metadata())
                        .map(|md| share.meta_from_metadata(&handle.norm_rel, &md))
                        .map_err(map_io_status)
                }
            } else {
                let Some((rel, _)) = decode_len_prefixed_str(&args[8..]) else {
                    send_file_status(sock, send_batch, pacer, peer, crypto, hdr, 0, op_byte, FileStatus::InvalidPath);
                    return;
                };
                share.resolve_safe_path(rel).and_then(|(norm, full)| {
                    let f = OpenOptions::new().write(true).open(&full).map_err(map_io_status)?;
                    f.set_len(new_size).map_err(map_io_status)?;
                    let md = f.metadata().map_err(map_io_status)?;
                    Ok(share.meta_from_metadata(&norm, &md))
                })
            };

            match res {
                Ok(meta) => {
                    let mut out = vec![op_byte, FileStatus::Ok as u8];
                    let mut mb = [0u8; FILE_META_SIZE];
                    meta.encode(&mut mb);
                    out.extend_from_slice(&mb);
                    send_file_resp_pkt(sock, send_batch, pacer, peer, crypto, hdr.seq_id, hdr.lba, 0, 0, &out);
                }
                Err(st) => send_file_status(sock, send_batch, pacer, peer, crypto, hdr, 0, op_byte, st),
            }
        }
        FileOp::Mkdir => {
            if share.read_only {
                send_file_status(sock, send_batch, pacer, peer, crypto, hdr, 0, op_byte, FileStatus::ReadOnly);
                return;
            }
            let Some((rel, _)) = decode_len_prefixed_str(args) else {
                send_file_status(sock, send_batch, pacer, peer, crypto, hdr, 0, op_byte, FileStatus::InvalidPath);
                return;
            };
            let res = share.resolve_safe_path(rel).and_then(|(norm, full)| {
                if norm.is_empty() {
                    return Err(FileStatus::AlreadyExists);
                }
                fs::create_dir(&full).map_err(map_io_status)?;
                share.meta_for_path(&norm, &full)
            });
            match res {
                Ok(meta) => {
                    let mut out = vec![op_byte, FileStatus::Ok as u8];
                    let mut mb = [0u8; FILE_META_SIZE];
                    meta.encode(&mut mb);
                    out.extend_from_slice(&mb);
                    send_file_resp_pkt(sock, send_batch, pacer, peer, crypto, hdr.seq_id, hdr.lba, 0, 0, &out);
                }
                Err(st) => send_file_status(sock, send_batch, pacer, peer, crypto, hdr, 0, op_byte, st),
            }
        }
        FileOp::Delete => {
            if share.read_only {
                send_file_status(sock, send_batch, pacer, peer, crypto, hdr, 0, op_byte, FileStatus::ReadOnly);
                return;
            }
            if args.is_empty() {
                send_file_status(sock, send_batch, pacer, peer, crypto, hdr, 0, op_byte, FileStatus::InvalidPath);
                return;
            }
            let recursive = args[0] != 0;
            let Some((rel, _)) = decode_len_prefixed_str(&args[1..]) else {
                send_file_status(sock, send_batch, pacer, peer, crypto, hdr, 0, op_byte, FileStatus::InvalidPath);
                return;
            };
            let res = share.resolve_safe_path(rel).and_then(|(norm, full)| {
                if norm.is_empty() {
                    return Err(FileStatus::PermissionDenied);
                }
                let md = fs::symlink_metadata(&full).map_err(map_io_status)?;
                if md.is_dir() {
                    if recursive {
                        fs::remove_dir_all(&full).map_err(map_io_status)
                    } else {
                        fs::remove_dir(&full).map_err(map_io_status)
                    }
                } else {
                    fs::remove_file(&full).map_err(map_io_status)
                }
            });
            let st = match res {
                Ok(()) => FileStatus::Ok,
                Err(s) => s,
            };
            send_file_status(sock, send_batch, pacer, peer, crypto, hdr, 0, op_byte, st);
        }
        FileOp::Rename => {
            if share.read_only {
                send_file_status(sock, send_batch, pacer, peer, crypto, hdr, 0, op_byte, FileStatus::ReadOnly);
                return;
            }
            let Some((old_rel, rest)) = decode_len_prefixed_str(args) else {
                send_file_status(sock, send_batch, pacer, peer, crypto, hdr, 0, op_byte, FileStatus::InvalidPath);
                return;
            };
            let Some((new_rel, _)) = decode_len_prefixed_str(rest) else {
                send_file_status(sock, send_batch, pacer, peer, crypto, hdr, 0, op_byte, FileStatus::InvalidPath);
                return;
            };
            let res = share.resolve_safe_path(old_rel).and_then(|(old_norm, old_full)| {
                if old_norm.is_empty() {
                    return Err(FileStatus::PermissionDenied);
                }
                let (new_norm, new_full) = share.resolve_safe_path(new_rel)?;
                if new_norm.is_empty() {
                    return Err(FileStatus::InvalidPath);
                }
                fs::rename(&old_full, &new_full).map_err(map_io_status)?;
                // Update norm_rel on any open handles pointing to the old path.
                for handle in file_state.handles.values_mut() {
                    if handle.norm_rel == old_norm {
                        handle.norm_rel = new_norm.clone();
                    }
                }
                share.meta_for_path(&new_norm, &new_full)
            });
            match res {
                Ok(meta) => {
                    let mut out = vec![op_byte, FileStatus::Ok as u8];
                    let mut mb = [0u8; FILE_META_SIZE];
                    meta.encode(&mut mb);
                    out.extend_from_slice(&mb);
                    send_file_resp_pkt(sock, send_batch, pacer, peer, crypto, hdr.seq_id, hdr.lba, 0, 0, &out);
                }
                Err(st) => send_file_status(sock, send_batch, pacer, peer, crypto, hdr, 0, op_byte, st),
            }
        }
        FileOp::StatFs => match query_statfs(&share.root) {
            Ok((total, free, avail)) => {
                let mut out = [0u8; 26];
                out[0] = op_byte;
                out[1] = FileStatus::Ok as u8;
                out[2..10].copy_from_slice(&total.to_le_bytes());
                out[10..18].copy_from_slice(&free.to_le_bytes());
                out[18..26].copy_from_slice(&avail.to_le_bytes());
                send_file_resp_pkt(sock, send_batch, pacer, peer, crypto, hdr.seq_id, hdr.lba, 0, 0, &out);
            }
            Err(e) => send_file_status(sock, send_batch, pacer, peer, crypto, hdr, 0, op_byte, map_io_status(e)),
        },
    }
}

fn send_file_status(
    sock: &UdpBatchSocket,
    send_batch: &mut SendBatch,
    pacer: &mut TokenBucketPacer,
    peer: SocketAddr,
    crypto: &mut SessionCrypto,
    hdr: &Header,
    flags: u8,
    op_byte: u8,
    status: FileStatus,
) {
    let payload = [op_byte, status as u8];
    send_file_resp_pkt(sock, send_batch, pacer, peer, crypto, hdr.seq_id, hdr.lba, 0, flags, &payload);
}

#[allow(clippy::too_many_arguments)]
fn send_file_resp_pkt(
    sock: &UdpBatchSocket,
    send_batch: &mut SendBatch,
    pacer: &mut TokenBucketPacer,
    peer: SocketAddr,
    crypto: &mut SessionCrypto,
    seq_id: u32,
    lba: u32,
    chunk_idx: u16,
    flags: u8,
    plaintext: &[u8],
) -> bool {
    let Ok((out_buf, slot_idx)) = send_batch.alloc_slot(sock, peer, pacer) else {
        return false;
    };
    let Ok(pkt_len) = crypto.seal_frame_into(
        MsgType::FileResp,
        flags,
        chunk_idx,
        seq_id,
        lba,
        plaintext,
        &mut out_buf[..MAX_UDP_PAYLOAD],
    ) else {
        return false;
    };
    send_batch.commit_slot(slot_idx, pkt_len);
    true
}

fn query_statfs(path: &Path) -> io::Result<(u64, u64, u64)> {
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in path"))?;
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut st) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    let frsize = if st.f_frsize > 0 {
        st.f_frsize as u64
    } else {
        st.f_bsize as u64
    };
    let total = (st.f_blocks as u64).saturating_mul(frsize);
    let free = (st.f_bfree as u64).saturating_mul(frsize);
    let avail = (st.f_bavail as u64).saturating_mul(frsize);
    Ok((total, free, avail))
}

fn map_io_status(e: io::Error) -> FileStatus {
    match e.kind() {
        io::ErrorKind::NotFound => FileStatus::NotFound,
        io::ErrorKind::AlreadyExists => FileStatus::AlreadyExists,
        io::ErrorKind::PermissionDenied => FileStatus::PermissionDenied,
        io::ErrorKind::ReadOnlyFilesystem => FileStatus::ReadOnly,
        io::ErrorKind::DirectoryNotEmpty => FileStatus::NotEmpty,
        io::ErrorKind::IsADirectory => FileStatus::IsDir,
        io::ErrorKind::NotADirectory => FileStatus::NotDir,
        io::ErrorKind::StorageFull => FileStatus::NoSpace,
        _ => match e.raw_os_error() {
            Some(libc::EROFS) => FileStatus::ReadOnly,
            Some(libc::ENOSPC) => FileStatus::NoSpace,
            Some(libc::ENOTEMPTY) => FileStatus::NotEmpty,
            Some(libc::ENOTDIR) => FileStatus::NotDir,
            Some(libc::EISDIR) => FileStatus::IsDir,
            _ => FileStatus::IoError,
        },
    }
}

fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}
