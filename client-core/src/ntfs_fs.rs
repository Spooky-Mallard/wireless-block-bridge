//! High-performance read-only NTFS (with cached cluster-run extents) & RAW filesystem
//! adapter over `BlockStore`, shared by macOS direct NFSv3 mounts and Android SAF.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io::{self, Read, Seek, SeekFrom};
use std::sync::{Arc, Mutex};

use ntfs::attribute_value::NtfsAttributeValue;
use ntfs::structured_values::NtfsFileNamespace;
use ntfs::{Ntfs, NtfsReadSeek};
use serde::Serialize;

use crate::client::WblkClient;
use crate::protocol::{
    FileMeta, FileStatus, FILE_OPEN_CREATE, FILE_OPEN_READ, FILE_OPEN_TRUNCATE, FILE_OPEN_WRITE,
};
use crate::storage::{read_bytes, BlockStore, ClientError, ClientStats, DriveInfo};

const MAX_DIR_CACHE: usize = 2048;
const MAX_NODE_CACHE: usize = 16384;
const MAX_EXTENT_CACHE: usize = 256;
const NTFS_EPOCH_DIFF_100NS: u64 = 116_444_736_000_000_000;

/// Adapts any `BlockStore` (at optional `base_offset`) into a `std::io::Read + std::io::Seek` stream.
pub struct BlockReadSeek {
    store: Arc<dyn BlockStore>,
    base_offset: u64,
    pos: u64,
    len: u64,
}

impl BlockReadSeek {
    pub fn new(store: Arc<dyn BlockStore>) -> Self {
        Self::with_offset(store, 0)
    }

    pub fn with_offset(store: Arc<dyn BlockStore>, base_offset: u64) -> Self {
        let len = store.info().total_bytes().saturating_sub(base_offset);
        Self {
            store,
            base_offset,
            pos: 0,
            len,
        }
    }
}

impl Read for BlockReadSeek {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.len || buf.is_empty() {
            return Ok(0);
        }
        let max_avail = (self.len - self.pos).min(buf.len() as u64) as usize;
        let abs_off = self.base_offset.saturating_add(self.pos);
        let n = read_bytes(&*self.store, abs_off, &mut buf[..max_avail])
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?;
        self.pos = self.pos.saturating_add(n as u64);
        Ok(n)
    }
}

impl Seek for BlockReadSeek {
    fn seek(&mut self, style: SeekFrom) -> io::Result<u64> {
        let new_pos: i128 = match style {
            SeekFrom::Start(off) => off as i128,
            SeekFrom::End(delta) => (self.len as i128) + (delta as i128),
            SeekFrom::Current(delta) => (self.pos as i128) + (delta as i128),
        };
        if new_pos < 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cannot seek before byte 0",
            ));
        }
        self.pos = new_pos as u64;
        Ok(self.pos)
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FsEntry {
    pub doc_id: String,
    pub name: String,
    pub is_dir: bool,
    pub size: u64,
    pub modified_ms: i64,
    pub writable: bool,
    #[serde(skip)]
    pub rec_num: u64,
    #[serde(skip)]
    pub modified_secs: u32,
    #[serde(skip)]
    pub created_secs: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiskExtent {
    pub file_offset: u64,
    /// Byte offset from the start of the NTFS partition (`None` for sparse/zero runs).
    pub disk_offset: Option<u64>,
    pub len: u64,
}

#[derive(Debug, Clone)]
pub enum FileDataLayout {
    Resident(Vec<u8>),
    Extents {
        total_len: u64,
        runs: Vec<DiskExtent>,
    },
}

impl FileDataLayout {
    pub fn total_len(&self) -> u64 {
        match self {
            Self::Resident(bytes) => bytes.len() as u64,
            Self::Extents { total_len, .. } => *total_len,
        }
    }

    pub fn read_at(
        &self,
        store: &dyn BlockStore,
        partition_base_offset: u64,
        offset: u64,
        out: &mut [u8],
    ) -> Result<usize, String> {
        let total = self.total_len();
        if offset >= total || out.is_empty() {
            return Ok(0);
        }
        let target = (total - offset).min(out.len() as u64) as usize;
        let dst = &mut out[..target];

        match self {
            Self::Resident(bytes) => {
                let start = offset as usize;
                dst.copy_from_slice(&bytes[start..start + target]);
                Ok(target)
            }
            Self::Extents { runs, .. } => {
                let mut pos = 0usize;
                while pos < target {
                    let cur_off = offset + pos as u64;
                    let idx = runs.partition_point(|r| r.file_offset <= cur_off);
                    if idx == 0 {
                        // Before first extent (treat as zeroes)
                        let next_off = runs.first().map(|r| r.file_offset).unwrap_or(total);
                        let zlen = ((next_off - cur_off) as usize).min(target - pos).max(1);
                        dst[pos..pos + zlen].fill(0);
                        pos += zlen;
                        continue;
                    }
                    let run = &runs[idx - 1];
                    let run_end = run.file_offset.saturating_add(run.len);
                    if cur_off >= run_end {
                        // Gap or unallocated tail past last run -> zeroes up to next run or EOF.
                        let next_off = runs
                            .get(idx)
                            .map(|r| r.file_offset)
                            .unwrap_or(total)
                            .min(total);
                        let zlen = (next_off.saturating_sub(cur_off) as usize)
                            .min(target - pos)
                            .max(1);
                        dst[pos..pos + zlen].fill(0);
                        pos += zlen;
                        continue;
                    }

                    let in_run_off = cur_off - run.file_offset;
                    let take = ((run.len - in_run_off) as usize).min(target - pos);
                    match run.disk_offset {
                        Some(disk_off) => {
                            let abs_disk_off = partition_base_offset
                                .saturating_add(disk_off)
                                .saturating_add(in_run_off);
                            let read_n = read_bytes(store, abs_disk_off, &mut dst[pos..pos + take])
                                .map_err(|e| format!("WBLK read error: {e}"))?;
                            if read_n == 0 {
                                return Err("unexpected EOF reading WBLK extent".to_string());
                            }
                            pos += read_n;
                        }
                        None => {
                            dst[pos..pos + take].fill(0);
                            pos += take;
                        }
                    }
                }
                Ok(target)
            }
        }
    }
}

struct NtfsCachedState {
    reader: BlockReadSeek,
    ntfs: Ntfs,
    root_rec: u64,
    total_size_bytes: u64,
    node_cache: HashMap<u64, FsEntry>,
    dir_cache: HashMap<u64, Vec<u64>>,
    parent_map: HashMap<u64, u64>,
    extent_cache: HashMap<u64, Arc<FileDataLayout>>,
    extent_lru: VecDeque<u64>,
}

struct RemoteShareState {
    client: Arc<WblkClient>,
    writable: bool,
    path_to_id: HashMap<String, u64>,
    id_to_path: HashMap<u64, String>,
    parent_map: HashMap<u64, u64>,
    next_rec_id: u64,
}

impl RemoteShareState {
    fn new(client: Arc<WblkClient>, writable: bool) -> Self {
        let mut path_to_id = HashMap::new();
        let mut id_to_path = HashMap::new();
        let mut parent_map = HashMap::new();
        path_to_id.insert(String::new(), 1);
        id_to_path.insert(1, String::new());
        parent_map.insert(1, 1);
        Self {
            client,
            writable,
            path_to_id,
            id_to_path,
            parent_map,
            next_rec_id: 2,
        }
    }

    fn ensure_id(&mut self, norm_rel: &str, parent_rec: Option<u64>) -> u64 {
        if let Some(&id) = self.path_to_id.get(norm_rel) {
            if let Some(p) = parent_rec {
                self.parent_map.insert(id, p);
            }
            return id;
        }
        let id = self.next_rec_id.max(2);
        self.next_rec_id = id.saturating_add(1);
        let owned = norm_rel.to_string();
        self.path_to_id.insert(owned.clone(), id);
        self.id_to_path.insert(id, owned);
        if let Some(p) = parent_rec {
            self.parent_map.insert(id, p);
        }
        id
    }

    fn remove_rel(&mut self, norm_rel: &str) {
        if norm_rel.is_empty() {
            return;
        }
        let prefix = format!("{norm_rel}/");
        let victims: Vec<(String, u64)> = self
            .path_to_id
            .iter()
            .filter(|(p, _)| *p == norm_rel || p.starts_with(&prefix))
            .map(|(p, &id)| (p.clone(), id))
            .collect();
        for (p, id) in victims {
            self.path_to_id.remove(&p);
            self.id_to_path.remove(&id);
            self.parent_map.remove(&id);
        }
    }

    fn rename_rel(&mut self, old_rel: &str, new_rel: &str, new_parent: u64) {
        if old_rel.is_empty() || new_rel.is_empty() {
            return;
        }
        let old_prefix = format!("{old_rel}/");
        let updates: Vec<(String, String, u64)> = self
            .path_to_id
            .iter()
            .filter(|(p, _)| *p == old_rel || p.starts_with(&old_prefix))
            .map(|(p, &id)| {
                let updated = if p == old_rel {
                    new_rel.to_string()
                } else {
                    format!("{new_rel}{}", &p[old_rel.len()..])
                };
                (p.clone(), updated, id)
            })
            .collect();
        for (old_p, new_p, id) in updates {
            self.path_to_id.remove(&old_p);
            self.path_to_id.insert(new_p.clone(), id);
            self.id_to_path.insert(id, new_p);
            if old_p == old_rel {
                self.parent_map.insert(id, new_parent);
            }
        }
    }
}

enum FsBackend {
    Ntfs(Box<NtfsCachedState>),
    RawImage {
        img_name: String,
        info_bytes: Vec<u8>,
    },
    RemoteShare(RemoteShareState),
}

pub struct MountedDriveFs {
    pub drive_id: u16,
    pub info: DriveInfo,
    pub fs_type: String,
    store: Arc<dyn BlockStore>,
    base_offset: u64,
    backend: Mutex<FsBackend>,
}

impl MountedDriveFs {
    pub fn open_remote_share(client: Arc<WblkClient>) -> Self {
        let info = client.info();
        let drive_id = info.drive_id;
        let writable = !info.read_only;
        let fs_type = if writable {
            "SHARE-RW".to_string()
        } else {
            "SHARE-RO".to_string()
        };
        let store: Arc<dyn BlockStore> = client.clone();
        Self {
            drive_id,
            info,
            fs_type,
            store,
            base_offset: 0,
            backend: Mutex::new(FsBackend::RemoteShare(RemoteShareState::new(client, writable))),
        }
    }

    pub fn open(store: Arc<dyn BlockStore>) -> Self {
        let info = store.info();
        let drive_id = info.drive_id;

        if let Some(part_off) = detect_ntfs_partition_offset(&*store) {
            let mut reader = BlockReadSeek::with_offset(Arc::clone(&store), part_off);
            if let Ok(mut ntfs) = Ntfs::new(&mut reader) {
                let _ = ntfs.read_upcase_table(&mut reader);
                let total_size_bytes = reader.len;
                let root_rec = ntfs
                    .root_directory(&mut reader)
                    .map(|f| f.file_record_number())
                    .unwrap_or(5);

                let root_entry = FsEntry {
                    doc_id: format!("d:{drive_id}:root"),
                    name: info.display_dir_name(),
                    is_dir: true,
                    size: 0,
                    modified_ms: 0,
                    writable: false,
                    rec_num: root_rec,
                    modified_secs: 0,
                    created_secs: 0,
                };
                let mut node_cache = HashMap::new();
                node_cache.insert(root_rec, root_entry);
                let mut parent_map = HashMap::new();
                parent_map.insert(root_rec, root_rec);

                let state = NtfsCachedState {
                    reader,
                    ntfs,
                    root_rec,
                    total_size_bytes,
                    node_cache,
                    dir_cache: HashMap::new(),
                    parent_map,
                    extent_cache: HashMap::new(),
                    extent_lru: VecDeque::new(),
                };

                return Self {
                    drive_id,
                    info,
                    fs_type: "NTFS".to_string(),
                    store,
                    base_offset: part_off,
                    backend: Mutex::new(FsBackend::Ntfs(Box::new(state))),
                };
            }
        }

        let img_name = info.original_img_name();
        let info_txt = format!(
            "Wireless Block Bridge (WBLK v1)\nDrive ID: {}\nLabel: {}\nSize: {} blocks x {} B\n",
            info.drive_id, info.label, info.total_blocks, info.block_size
        );
        Self {
            drive_id,
            info,
            fs_type: "RAW".to_string(),
            store,
            base_offset: 0,
            backend: Mutex::new(FsBackend::RawImage {
                img_name,
                info_bytes: info_txt.into_bytes(),
            }),
        }
    }

    pub fn is_ntfs(&self) -> bool {
        self.fs_type == "NTFS"
    }

    pub fn is_file_mode(&self) -> bool {
        matches!(&*self.backend.lock().unwrap(), FsBackend::RemoteShare(_))
    }

    pub fn is_writable(&self) -> bool {
        matches!(
            &*self.backend.lock().unwrap(),
            FsBackend::RemoteShare(s) if s.writable
        )
    }

    pub fn stats(&self) -> ClientStats {
        self.store.stats()
    }

    pub fn volume_bytes(&self) -> u64 {
        let share_client = {
            let guard = self.backend.lock().unwrap();
            match &*guard {
                FsBackend::Ntfs(s) => return s.total_size_bytes,
                FsBackend::RawImage { .. } => return self.info.total_bytes(),
                FsBackend::RemoteShare(s) => Arc::clone(&s.client),
            }
        };
        share_client
            .file_statfs()
            .map(|(total, _, _)| total)
            .unwrap_or_else(|_| self.info.total_bytes())
    }

    pub fn root_rec(&self) -> u64 {
        let guard = self.backend.lock().unwrap();
        match &*guard {
            FsBackend::Ntfs(s) => s.root_rec,
            FsBackend::RawImage { .. } => 0,
            FsBackend::RemoteShare(_) => 1,
        }
    }

    pub fn root_doc_id(&self) -> String {
        format!("d:{}:root", self.drive_id)
    }

    pub fn parent_rec(&self, rec_num: u64) -> Option<u64> {
        let guard = self.backend.lock().unwrap();
        match &*guard {
            FsBackend::Ntfs(s) => s.parent_map.get(&rec_num).copied(),
            FsBackend::RawImage { .. } => Some(0),
            FsBackend::RemoteShare(s) => s.parent_map.get(&rec_num).copied(),
        }
    }

    pub fn stat_rec(&self, rec_num: u64) -> Result<FsEntry, String> {
        let share_ctx = {
            let mut guard = self.backend.lock().unwrap();
            match &mut *guard {
                FsBackend::Ntfs(state) => {
                    if let Some(cached) = state.node_cache.get(&rec_num) {
                        return Ok(cached.clone());
                    }
                    let doc_id = if rec_num == state.root_rec {
                        format!("d:{}:root", self.drive_id)
                    } else {
                        format!("d:{}:rec:{rec_num}", self.drive_id)
                    };
                    let entry = read_ntfs_entry(
                        state,
                        rec_num,
                        doc_id,
                        if rec_num == state.root_rec {
                            Some(self.info.display_dir_name())
                        } else {
                            None
                        },
                    )?;
                    cache_node(state, rec_num, entry.clone());
                    return Ok(entry);
                }
                FsBackend::RemoteShare(state) => {
                    let rel = state
                        .id_to_path
                        .get(&rec_num)
                        .cloned()
                        .ok_or_else(|| format!("unknown share rec {rec_num}"))?;
                    Some((Arc::clone(&state.client), state.writable, rel))
                }
                FsBackend::RawImage { .. } => None,
            }
        };

        let Some((client, drive_writable, norm_rel)) = share_ctx else {
            return Err("stat_rec requires NTFS or file-share backend".to_string());
        };
        let meta = client.file_stat(&norm_rel).map_err(|e| e.to_string())?;
        Ok(self.share_meta_to_entry(rec_num, &norm_rel, None, meta, drive_writable))
    }

    pub fn list_dir_rec(&self, dir_rec: u64) -> Result<Vec<FsEntry>, String> {
        let share_ctx = {
            let mut guard = self.backend.lock().unwrap();
            match &mut *guard {
                FsBackend::Ntfs(state) => {
                    return list_dir_rec_locked(
                        self.drive_id,
                        &self.info.display_dir_name(),
                        state,
                        dir_rec,
                    );
                }
                FsBackend::RemoteShare(state) => {
                    let rel = state
                        .id_to_path
                        .get(&dir_rec)
                        .cloned()
                        .ok_or_else(|| format!("unknown share dir rec {dir_rec}"))?;
                    Some((Arc::clone(&state.client), state.writable, rel))
                }
                FsBackend::RawImage { .. } => None,
            }
        };

        let Some((client, drive_writable, dir_rel)) = share_ctx else {
            return Err("list_dir_rec requires NTFS or file-share backend".to_string());
        };
        let raw_items = client.file_list_dir(&dir_rel).map_err(|e| e.to_string())?;
        let mut guard = self.backend.lock().unwrap();
        let FsBackend::RemoteShare(state) = &mut *guard else {
            return Err("backend mismatch".to_string());
        };
        let mut out = Vec::with_capacity(raw_items.len());
        for (name, meta) in raw_items {
            let child_rel = join_rel(&dir_rel, &name);
            let cid = state.ensure_id(&child_rel, Some(dir_rec));
            out.push(self.share_meta_to_entry(
                cid,
                &child_rel,
                Some(name),
                meta,
                drive_writable,
            ));
        }
        Ok(out)
    }

    pub fn lookup_child_rec(&self, dir_rec: u64, name: &str) -> Result<Option<FsEntry>, String> {
        if name == "." {
            return self.stat_rec(dir_rec).map(Some);
        }
        if name == ".." {
            let parent = self.parent_rec(dir_rec).unwrap_or_else(|| self.root_rec());
            return self.stat_rec(parent).map(Some);
        }

        let share_ctx = {
            let guard = self.backend.lock().unwrap();
            match &*guard {
                FsBackend::RemoteShare(state) => {
                    let dir_rel = state
                        .id_to_path
                        .get(&dir_rec)
                        .cloned()
                        .ok_or_else(|| format!("unknown share dir rec {dir_rec}"))?;
                    Some((Arc::clone(&state.client), state.writable, dir_rel))
                }
                _ => None,
            }
        };

        if let Some((client, drive_writable, dir_rel)) = share_ctx {
            let child_rel = join_rel(&dir_rel, name);
            match client.file_stat(&child_rel) {
                Ok(meta) => {
                    let mut guard = self.backend.lock().unwrap();
                    let FsBackend::RemoteShare(state) = &mut *guard else {
                        return Err("backend mismatch".to_string());
                    };
                    let cid = state.ensure_id(&child_rel, Some(dir_rec));
                    return Ok(Some(self.share_meta_to_entry(
                        cid,
                        &child_rel,
                        Some(name.to_string()),
                        meta,
                        drive_writable,
                    )));
                }
                Err(ClientError::RemoteFile(FileStatus::NotFound)) => return Ok(None),
                Err(e) => return Err(e.to_string()),
            }
        }

        let children = self.list_dir_rec(dir_rec)?;
        if let Some(exact) = children.iter().find(|e| e.name == name) {
            return Ok(Some(exact.clone()));
        }
        // NTFS filenames are case-insensitive by default on Windows.
        Ok(children
            .into_iter()
            .find(|e| e.name.eq_ignore_ascii_case(name)))
    }

    /// Reads bytes from record `rec_num` (NTFS cached extents or RemoteShare handle/path read).
    pub fn read_file_rec(
        &self,
        rec_num: u64,
        offset: u64,
        out: &mut [u8],
    ) -> Result<usize, String> {
        if out.is_empty() {
            return Ok(0);
        }

        enum Plan {
            FastLayout(Arc<FileDataLayout>),
            SlowNtfsFallback,
            SharePath(Arc<WblkClient>, String),
        }

        let plan = {
            let mut guard = self.backend.lock().unwrap();
            match &mut *guard {
                FsBackend::Ntfs(state) => {
                    if let Some(layout) = state.extent_cache.get(&rec_num) {
                        Plan::FastLayout(Arc::clone(layout))
                    } else {
                        match build_file_layout(state, rec_num)? {
                            Some(layout) => {
                                let arc = Arc::new(layout);
                                cache_extent(state, rec_num, Arc::clone(&arc));
                                Plan::FastLayout(arc)
                            }
                            None => Plan::SlowNtfsFallback,
                        }
                    }
                }
                FsBackend::RemoteShare(state) => {
                    let rel = state
                        .id_to_path
                        .get(&rec_num)
                        .cloned()
                        .ok_or_else(|| format!("unknown share rec {rec_num}"))?;
                    Plan::SharePath(Arc::clone(&state.client), rel)
                }
                FsBackend::RawImage { .. } => {
                    return Err("read_file_rec requires NTFS or file-share backend".to_string());
                }
            }
        };

        match plan {
            Plan::FastLayout(layout) => layout.read_at(&*self.store, self.base_offset, offset, out),
            Plan::SlowNtfsFallback => {
                let mut guard = self.backend.lock().unwrap();
                let FsBackend::Ntfs(state) = &mut *guard else {
                    return Err("read_file_rec requires NTFS backend".to_string());
                };
                read_ntfs_fallback(state, rec_num, offset, out)
            }
            Plan::SharePath(client, rel) => client
                .file_read_at_path(&rel, offset, out)
                .map_err(|e| e.to_string()),
        }
    }

    pub fn stat_entry(&self, doc_id: &str) -> Result<FsEntry, String> {
        let share_ctx = {
            let mut guard = self.backend.lock().unwrap();
            match &mut *guard {
                FsBackend::RawImage {
                    img_name,
                    info_bytes,
                } => {
                    if doc_id == self.root_doc_id() {
                        return Ok(FsEntry {
                            doc_id: doc_id.to_string(),
                            name: self.info.display_dir_name(),
                            is_dir: true,
                            size: 0,
                            modified_ms: 0,
                            writable: false,
                            rec_num: 0,
                            modified_secs: 0,
                            created_secs: 0,
                        });
                    } else if doc_id == format!("d:{}:raw", self.drive_id) {
                        return Ok(FsEntry {
                            doc_id: doc_id.to_string(),
                            name: img_name.clone(),
                            is_dir: false,
                            size: self.info.total_bytes(),
                            modified_ms: 0,
                            writable: false,
                            rec_num: 2,
                            modified_secs: 0,
                            created_secs: 0,
                        });
                    } else if doc_id == format!("d:{}:info", self.drive_id) {
                        return Ok(FsEntry {
                            doc_id: doc_id.to_string(),
                            name: "INFO.txt".to_string(),
                            is_dir: false,
                            size: info_bytes.len() as u64,
                            modified_ms: 0,
                            writable: false,
                            rec_num: 3,
                            modified_secs: 0,
                            created_secs: 0,
                        });
                    } else {
                        return Err(format!("unknown doc_id: {doc_id}"));
                    }
                }
                FsBackend::Ntfs(state) => {
                    if doc_id == self.root_doc_id() {
                        let root_rec = state.root_rec;
                        drop(guard);
                        return self.stat_rec(root_rec);
                    }
                    let rec = parse_ntfs_rec(self.drive_id, doc_id)?;
                    drop(guard);
                    return self.stat_rec(rec);
                }
                FsBackend::RemoteShare(state) => {
                    let norm_rel = parse_share_rel(self.drive_id, doc_id)?;
                    (Arc::clone(&state.client), state.writable, norm_rel)
                }
            }
        };

        let (client, drive_writable, norm_rel) = share_ctx;
        let meta = client.file_stat(&norm_rel).map_err(|e| e.to_string())?;
        let mut guard = self.backend.lock().unwrap();
        let FsBackend::RemoteShare(state) = &mut *guard else {
            return Err("backend mismatch".to_string());
        };
        let parent_rec = parent_rel(&norm_rel).map(|p| state.ensure_id(p, None));
        let rec_num = state.ensure_id(&norm_rel, parent_rec);
        Ok(self.share_meta_to_entry(rec_num, &norm_rel, None, meta, drive_writable))
    }

    pub fn list_dir(&self, doc_id: &str) -> Result<Vec<FsEntry>, String> {
        let share_ctx = {
            let mut guard = self.backend.lock().unwrap();
            match &mut *guard {
                FsBackend::RawImage {
                    img_name,
                    info_bytes,
                } => {
                    if doc_id != self.root_doc_id() {
                        return Err(format!("not a directory: {doc_id}"));
                    }
                    return Ok(vec![
                        FsEntry {
                            doc_id: format!("d:{}:raw", self.drive_id),
                            name: img_name.clone(),
                            is_dir: false,
                            size: self.info.total_bytes(),
                            modified_ms: 0,
                            writable: false,
                            rec_num: 2,
                            modified_secs: 0,
                            created_secs: 0,
                        },
                        FsEntry {
                            doc_id: format!("d:{}:info", self.drive_id),
                            name: "INFO.txt".to_string(),
                            is_dir: false,
                            size: info_bytes.len() as u64,
                            modified_ms: 0,
                            writable: false,
                            rec_num: 3,
                            modified_secs: 0,
                            created_secs: 0,
                        },
                    ]);
                }
                FsBackend::Ntfs(state) => {
                    let dir_rec = if doc_id == self.root_doc_id() {
                        state.root_rec
                    } else {
                        parse_ntfs_rec(self.drive_id, doc_id)?
                    };
                    return list_dir_rec_locked(
                        self.drive_id,
                        &self.info.display_dir_name(),
                        state,
                        dir_rec,
                    );
                }
                FsBackend::RemoteShare(state) => {
                    let norm_rel = parse_share_rel(self.drive_id, doc_id)?;
                    let parent_rec = parent_rel(&norm_rel).map(|p| state.ensure_id(p, None));
                    let dir_rec = state.ensure_id(&norm_rel, parent_rec);
                    dir_rec
                }
            }
        };

        self.list_dir_rec(share_ctx)
    }

    pub fn read_file_chunk(
        &self,
        doc_id: &str,
        offset: u64,
        len: usize,
    ) -> Result<Vec<u8>, String> {
        if len == 0 {
            return Ok(Vec::new());
        }
        let capped = len.min(1024 * 1024);

        let backend_plan = {
            let mut guard = self.backend.lock().unwrap();
            match &mut *guard {
                FsBackend::Ntfs(_) => None,
                FsBackend::RemoteShare(state) => {
                    let rel = parse_share_rel(self.drive_id, doc_id)?;
                    Some((Arc::clone(&state.client), rel))
                }
                FsBackend::RawImage { info_bytes, .. } => {
                    if doc_id == format!("d:{}:raw", self.drive_id) {
                        let total = self.info.total_bytes();
                        if offset >= total {
                            return Ok(Vec::new());
                        }
                        let to_read = (capped as u64).min(total - offset) as usize;
                        let mut buf = vec![0u8; to_read];
                        let n = read_bytes(&*self.store, offset, &mut buf)
                            .map_err(|e| e.to_string())?;
                        buf.truncate(n);
                        return Ok(buf);
                    } else if doc_id == format!("d:{}:info", self.drive_id) {
                        let total = info_bytes.len() as u64;
                        if offset >= total {
                            return Ok(Vec::new());
                        }
                        let end = (offset + capped as u64).min(total) as usize;
                        return Ok(info_bytes[offset as usize..end].to_vec());
                    } else {
                        return Err(format!("unknown doc_id: {doc_id}"));
                    }
                }
            }
        };

        if let Some((client, rel)) = backend_plan {
            let mut buf = vec![0u8; capped];
            let got = client
                .file_read_at_path(&rel, offset, &mut buf)
                .map_err(|e| e.to_string())?;
            buf.truncate(got);
            Ok(buf)
        } else {
            let rec = parse_ntfs_rec(self.drive_id, doc_id)?;
            let mut buf = vec![0u8; capped];
            let got = self.read_file_rec(rec, offset, &mut buf)?;
            buf.truncate(got);
            Ok(buf)
        }
    }

    // ---------- File-Share Handle & Read/Write Operations ----------

    fn share_client_and_writable(&self) -> Result<(Arc<WblkClient>, bool), ClientError> {
        let guard = self.backend.lock().unwrap();
        match &*guard {
            FsBackend::RemoteShare(state) => Ok((Arc::clone(&state.client), state.writable)),
            _ => Err(ClientError::ReadOnly),
        }
    }

    fn share_meta_to_entry(
        &self,
        rec_num: u64,
        norm_rel: &str,
        override_name: Option<String>,
        meta: FileMeta,
        drive_writable: bool,
    ) -> FsEntry {
        let doc_id = if norm_rel.is_empty() {
            format!("d:{}:root", self.drive_id)
        } else {
            format!("d:{}:p:{norm_rel}", self.drive_id)
        };
        let name = if let Some(n) = override_name {
            n
        } else if norm_rel.is_empty() {
            self.info.display_dir_name()
        } else {
            norm_rel
                .rsplit('/')
                .next()
                .unwrap_or(norm_rel)
                .to_string()
        };
        let modified_secs = (meta.modified_ms.max(0) / 1000) as u32;
        let created_secs = (meta.created_ms.max(0) / 1000) as u32;
        FsEntry {
            doc_id,
            name,
            is_dir: meta.is_dir(),
            size: meta.size,
            modified_ms: meta.modified_ms,
            writable: drive_writable && meta.is_writable(),
            rec_num,
            modified_secs,
            created_secs,
        }
    }

    pub fn statfs(&self) -> Result<(u64, u64, u64), ClientError> {
        let (client, _) = self.share_client_and_writable()?;
        client.file_statfs()
    }

    pub fn open_file(
        &self,
        doc_id: &str,
        read: bool,
        write: bool,
        create: bool,
        truncate: bool,
    ) -> Result<(u32, u64), ClientError> {
        let (client, writable) = self.share_client_and_writable()?;
        if (write || create || truncate) && !writable {
            return Err(ClientError::ReadOnly);
        }
        let rel = parse_share_rel(self.drive_id, doc_id)
            .map_err(|_| ClientError::RemoteFile(FileStatus::InvalidPath))?;
        let mut flags = 0u16;
        if read || !write {
            flags |= FILE_OPEN_READ;
        }
        if write {
            flags |= FILE_OPEN_WRITE;
        }
        if create {
            flags |= FILE_OPEN_CREATE;
        }
        if truncate {
            flags |= FILE_OPEN_TRUNCATE;
        }
        let (handle, meta) = client.file_open(&rel, flags)?;
        Ok((handle, meta.size))
    }

    pub fn close_file(&self, handle_id: u32) -> Result<(), ClientError> {
        let (client, _) = self.share_client_and_writable()?;
        client.file_close(handle_id)
    }

    pub fn read_handle(
        &self,
        handle_id: u32,
        offset: u64,
        len: usize,
    ) -> Result<Vec<u8>, ClientError> {
        if len == 0 {
            return Ok(Vec::new());
        }
        let (client, _) = self.share_client_and_writable()?;
        let capped = len.min(1024 * 1024);
        let mut buf = vec![0u8; capped];
        let got = client.file_read_handle(handle_id, offset, &mut buf)?;
        buf.truncate(got);
        Ok(buf)
    }

    pub fn write_handle(
        &self,
        handle_id: u32,
        offset: u64,
        data: &[u8],
    ) -> Result<u64, ClientError> {
        let (client, writable) = self.share_client_and_writable()?;
        if !writable {
            return Err(ClientError::ReadOnly);
        }
        client.file_write_handle(handle_id, offset, data)
    }

    pub fn fsync_handle(&self, handle_id: u32) -> Result<(), ClientError> {
        let (client, _) = self.share_client_and_writable()?;
        let _ = client.file_fsync(handle_id)?;
        Ok(())
    }

    pub fn truncate_handle(&self, handle_id: u32, new_size: u64) -> Result<u64, ClientError> {
        let (client, writable) = self.share_client_and_writable()?;
        if !writable {
            return Err(ClientError::ReadOnly);
        }
        let meta = client.file_truncate_handle(handle_id, new_size)?;
        Ok(meta.size)
    }

    pub fn create_file(&self, parent_doc_id: &str, name: &str) -> Result<FsEntry, ClientError> {
        let (client, writable) = self.share_client_and_writable()?;
        if !writable {
            return Err(ClientError::ReadOnly);
        }
        validate_child_name(name)?;
        let parent_rel = parse_share_rel(self.drive_id, parent_doc_id)
            .map_err(|_| ClientError::RemoteFile(FileStatus::InvalidPath))?;
        let child_rel = join_rel(&parent_rel, name);
        if client.file_stat(&child_rel).is_ok() {
            return Err(ClientError::RemoteFile(FileStatus::AlreadyExists));
        }
        let (h, meta) = client.file_open(
            &child_rel,
            FILE_OPEN_READ | FILE_OPEN_WRITE | FILE_OPEN_CREATE,
        )?;
        let _ = client.file_close(h);

        let mut guard = self.backend.lock().unwrap();
        let FsBackend::RemoteShare(state) = &mut *guard else {
            return Err(ClientError::RemoteIoError);
        };
        let parent_rec = state.ensure_id(&parent_rel, None);
        let rec_num = state.ensure_id(&child_rel, Some(parent_rec));
        Ok(self.share_meta_to_entry(rec_num, &child_rel, Some(name.to_string()), meta, writable))
    }

    pub fn mkdir(&self, parent_doc_id: &str, name: &str) -> Result<FsEntry, ClientError> {
        let (client, writable) = self.share_client_and_writable()?;
        if !writable {
            return Err(ClientError::ReadOnly);
        }
        validate_child_name(name)?;
        let parent_rel = parse_share_rel(self.drive_id, parent_doc_id)
            .map_err(|_| ClientError::RemoteFile(FileStatus::InvalidPath))?;
        let child_rel = join_rel(&parent_rel, name);
        let meta = client.file_mkdir(&child_rel)?;

        let mut guard = self.backend.lock().unwrap();
        let FsBackend::RemoteShare(state) = &mut *guard else {
            return Err(ClientError::RemoteIoError);
        };
        let parent_rec = state.ensure_id(&parent_rel, None);
        let rec_num = state.ensure_id(&child_rel, Some(parent_rec));
        Ok(self.share_meta_to_entry(rec_num, &child_rel, Some(name.to_string()), meta, writable))
    }

    pub fn delete_entry(&self, doc_id: &str, recursive: bool) -> Result<(), ClientError> {
        let (client, writable) = self.share_client_and_writable()?;
        if !writable {
            return Err(ClientError::ReadOnly);
        }
        let rel = parse_share_rel(self.drive_id, doc_id)
            .map_err(|_| ClientError::RemoteFile(FileStatus::InvalidPath))?;
        if rel.is_empty() {
            return Err(ClientError::RemoteFile(FileStatus::PermissionDenied));
        }
        client.file_delete(&rel, recursive)?;
        let mut guard = self.backend.lock().unwrap();
        if let FsBackend::RemoteShare(state) = &mut *guard {
            state.remove_rel(&rel);
        }
        Ok(())
    }

    pub fn rename_entry(&self, doc_id: &str, new_name: &str) -> Result<FsEntry, ClientError> {
        let (client, writable) = self.share_client_and_writable()?;
        if !writable {
            return Err(ClientError::ReadOnly);
        }
        validate_child_name(new_name)?;
        let old_rel = parse_share_rel(self.drive_id, doc_id)
            .map_err(|_| ClientError::RemoteFile(FileStatus::InvalidPath))?;
        if old_rel.is_empty() {
            return Err(ClientError::RemoteFile(FileStatus::PermissionDenied));
        }
        let parent = parent_rel(&old_rel).unwrap_or("");
        let new_rel = join_rel(parent, new_name);
        let meta = client.file_rename(&old_rel, &new_rel)?;

        let mut guard = self.backend.lock().unwrap();
        let FsBackend::RemoteShare(state) = &mut *guard else {
            return Err(ClientError::RemoteIoError);
        };
        let parent_rec = state.ensure_id(parent, None);
        state.rename_rel(&old_rel, &new_rel, parent_rec);
        let rec_num = state.ensure_id(&new_rel, Some(parent_rec));
        Ok(self.share_meta_to_entry(
            rec_num,
            &new_rel,
            Some(new_name.to_string()),
            meta,
            writable,
        ))
    }

    // ---------- rec_num RW Helpers (for macOS NFSv3 FileShare Mode) ----------

    pub fn stat_rec_client(&self, rec_num: u64) -> Result<FsEntry, ClientError> {
        let (client, writable, norm_rel) = {
            let guard = self.backend.lock().unwrap();
            let FsBackend::RemoteShare(state) = &*guard else {
                return Err(ClientError::ReadOnly);
            };
            let rel = state
                .id_to_path
                .get(&rec_num)
                .cloned()
                .ok_or(ClientError::RemoteFile(FileStatus::NotFound))?;
            (Arc::clone(&state.client), state.writable, rel)
        };
        let meta = client.file_stat(&norm_rel)?;
        Ok(self.share_meta_to_entry(rec_num, &norm_rel, None, meta, writable))
    }

    pub fn write_file_rec(
        &self,
        rec_num: u64,
        offset: u64,
        data: &[u8],
    ) -> Result<FsEntry, ClientError> {
        let (client, writable, rel) = self.resolve_share_rec(rec_num)?;
        if !writable {
            return Err(ClientError::ReadOnly);
        }
        let _ = client.file_write_at_path(&rel, offset, data)?;
        let meta = client.file_stat(&rel)?;
        Ok(self.share_meta_to_entry(rec_num, &rel, None, meta, writable))
    }

    pub fn truncate_rec(&self, rec_num: u64, new_size: u64) -> Result<FsEntry, ClientError> {
        let (client, writable, rel) = self.resolve_share_rec(rec_num)?;
        if !writable {
            return Err(ClientError::ReadOnly);
        }
        let meta = client.file_truncate_path(&rel, new_size)?;
        Ok(self.share_meta_to_entry(rec_num, &rel, None, meta, writable))
    }

    pub fn create_in_dir_rec(
        &self,
        dir_rec: u64,
        name: &str,
        exclusive: bool,
    ) -> Result<FsEntry, ClientError> {
        let (client, writable, dir_rel) = self.resolve_share_rec(dir_rec)?;
        if !writable {
            return Err(ClientError::ReadOnly);
        }
        validate_child_name(name)?;
        let child_rel = join_rel(&dir_rel, name);
        if exclusive && client.file_stat(&child_rel).is_ok() {
            return Err(ClientError::RemoteFile(FileStatus::AlreadyExists));
        }
        let flags = FILE_OPEN_READ | FILE_OPEN_WRITE | FILE_OPEN_CREATE;
        let (h, meta) = client.file_open(&child_rel, flags)?;
        let _ = client.file_close(h);

        let mut guard = self.backend.lock().unwrap();
        let FsBackend::RemoteShare(state) = &mut *guard else {
            return Err(ClientError::RemoteIoError);
        };
        let rec_num = state.ensure_id(&child_rel, Some(dir_rec));
        Ok(self.share_meta_to_entry(rec_num, &child_rel, Some(name.to_string()), meta, writable))
    }

    pub fn mkdir_in_dir_rec(&self, dir_rec: u64, name: &str) -> Result<FsEntry, ClientError> {
        let (client, writable, dir_rel) = self.resolve_share_rec(dir_rec)?;
        if !writable {
            return Err(ClientError::ReadOnly);
        }
        validate_child_name(name)?;
        let child_rel = join_rel(&dir_rel, name);
        let meta = client.file_mkdir(&child_rel)?;

        let mut guard = self.backend.lock().unwrap();
        let FsBackend::RemoteShare(state) = &mut *guard else {
            return Err(ClientError::RemoteIoError);
        };
        let rec_num = state.ensure_id(&child_rel, Some(dir_rec));
        Ok(self.share_meta_to_entry(rec_num, &child_rel, Some(name.to_string()), meta, writable))
    }

    pub fn remove_in_dir_rec(
        &self,
        dir_rec: u64,
        name: &str,
        is_dir: bool,
    ) -> Result<(), ClientError> {
        let (client, writable, dir_rel) = self.resolve_share_rec(dir_rec)?;
        if !writable {
            return Err(ClientError::ReadOnly);
        }
        validate_child_name(name)?;
        let child_rel = join_rel(&dir_rel, name);
        let meta = client.file_stat(&child_rel)?;
        if is_dir && !meta.is_dir() {
            return Err(ClientError::RemoteFile(FileStatus::NotDir));
        }
        if !is_dir && meta.is_dir() {
            return Err(ClientError::RemoteFile(FileStatus::IsDir));
        }
        client.file_delete(&child_rel, false)?;
        let mut guard = self.backend.lock().unwrap();
        if let FsBackend::RemoteShare(state) = &mut *guard {
            state.remove_rel(&child_rel);
        }
        Ok(())
    }

    pub fn rename_in_dir_rec(
        &self,
        from_dir: u64,
        from_name: &str,
        to_dir: u64,
        to_name: &str,
    ) -> Result<(), ClientError> {
        validate_child_name(from_name)?;
        validate_child_name(to_name)?;
        let (client, writable, from_dir_rel, to_dir_rel) = {
            let guard = self.backend.lock().unwrap();
            let FsBackend::RemoteShare(state) = &*guard else {
                return Err(ClientError::ReadOnly);
            };
            let f_rel = state
                .id_to_path
                .get(&from_dir)
                .cloned()
                .ok_or(ClientError::RemoteFile(FileStatus::NotFound))?;
            let t_rel = state
                .id_to_path
                .get(&to_dir)
                .cloned()
                .ok_or(ClientError::RemoteFile(FileStatus::NotFound))?;
            (Arc::clone(&state.client), state.writable, f_rel, t_rel)
        };
        if !writable {
            return Err(ClientError::ReadOnly);
        }
        let old_rel = join_rel(&from_dir_rel, from_name);
        let new_rel = join_rel(&to_dir_rel, to_name);
        let _ = client.file_rename(&old_rel, &new_rel)?;

        let mut guard = self.backend.lock().unwrap();
        if let FsBackend::RemoteShare(state) = &mut *guard {
            state.rename_rel(&old_rel, &new_rel, to_dir);
        }
        Ok(())
    }

    pub fn commit_rec(&self, rec_num: u64) -> Result<FsEntry, ClientError> {
        self.stat_rec_client(rec_num)
    }

    fn resolve_share_rec(&self, rec_num: u64) -> Result<(Arc<WblkClient>, bool, String), ClientError> {
        let guard = self.backend.lock().unwrap();
        let FsBackend::RemoteShare(state) = &*guard else {
            return Err(ClientError::ReadOnly);
        };
        let rel = state
            .id_to_path
            .get(&rec_num)
            .cloned()
            .ok_or(ClientError::RemoteFile(FileStatus::NotFound))?;
        Ok((Arc::clone(&state.client), state.writable, rel))
    }
}

fn read_ntfs_entry(
    state: &mut NtfsCachedState,
    rec_num: u64,
    doc_id: String,
    override_name: Option<String>,
) -> Result<FsEntry, String> {
    let reader = &mut state.reader;
    let file = state
        .ntfs
        .file(reader, rec_num)
        .map_err(|e| format!("ntfs file error: {e}"))?;
    let is_dir = file.is_directory();
    let name = if let Some(n) = override_name {
        n
    } else {
        file.name(reader, None, None)
            .and_then(|r| r.ok())
            .map(|n| n.name().to_string_lossy())
            .unwrap_or_else(|| format!("record_{rec_num}"))
    };
    let size = if is_dir {
        0
    } else {
        file.data(reader, "")
            .and_then(|r| r.ok())
            .and_then(|item| item.to_attribute().ok().map(|attr| attr.value_length()))
            .unwrap_or(0)
    };
    let (modified_ms, modified_secs, created_secs) = file
        .info()
        .map(|si| {
            let (m_ms, m_s) = nt_time_to_unix(si.modification_time().nt_timestamp());
            let (_, c_s) = nt_time_to_unix(si.creation_time().nt_timestamp());
            (m_ms, m_s, c_s)
        })
        .unwrap_or((0, 0, 0));

    Ok(FsEntry {
        doc_id,
        name,
        is_dir,
        size,
        modified_ms,
        writable: false,
        rec_num,
        modified_secs,
        created_secs,
    })
}

fn list_dir_rec_locked(
    drive_id: u16,
    root_name: &str,
    state: &mut NtfsCachedState,
    dir_rec: u64,
) -> Result<Vec<FsEntry>, String> {
    if let Some(child_recs) = state.dir_cache.get(&dir_rec) {
        let mut out = Vec::with_capacity(child_recs.len());
        let mut all_present = true;
        for &rec in child_recs {
            if let Some(entry) = state.node_cache.get(&rec) {
                out.push(entry.clone());
            } else {
                all_present = false;
                break;
            }
        }
        if all_present {
            return Ok(out);
        }
    }

    let dedup: BTreeMap<u64, (bool, String)> = {
        let reader = &mut state.reader;
        let dir_file = state
            .ntfs
            .file(reader, dir_rec)
            .map_err(|e| format!("ntfs dir error: {e}"))?;
        let index = dir_file
            .directory_index(reader)
            .map_err(|e| format!("ntfs index error: {e}"))?;
        let mut entries_iter = index.entries();

        let mut map: BTreeMap<u64, (bool, String)> = BTreeMap::new();
        while let Some(entry_res) = entries_iter.next(reader) {
            let Ok(entry) = entry_res else { continue };
            let Some(Ok(fname)) = entry.key() else {
                continue;
            };
            let name_str = fname.name().to_string_lossy();
            if name_str.is_empty()
                || name_str == "."
                || name_str == ".."
                || name_str.starts_with('$')
            {
                continue;
            }
            let rec_num = entry.file_reference().file_record_number();
            let is_dos = fname.namespace() == NtfsFileNamespace::Dos;
            match map.get(&rec_num) {
                None => {
                    map.insert(rec_num, (is_dos, name_str));
                }
                Some((prev_is_dos, _)) if *prev_is_dos && !is_dos => {
                    map.insert(rec_num, (false, name_str));
                }
                _ => {}
            }
        }
        map
    };

    let mut out = Vec::with_capacity(dedup.len());
    for (rec_num, (_, name)) in dedup {
        let override_name = if rec_num == state.root_rec {
            Some(root_name.to_string())
        } else {
            Some(name)
        };
        let doc_id = format!("d:{drive_id}:rec:{rec_num}");
        let Ok(entry) = read_ntfs_entry(state, rec_num, doc_id, override_name) else {
            continue;
        };
        state.parent_map.insert(rec_num, dir_rec);
        cache_node(state, rec_num, entry.clone());
        out.push(entry);
    }

    out.sort_by(|a, b| {
        b.is_dir
            .cmp(&a.is_dir)
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });

    if state.dir_cache.len() >= MAX_DIR_CACHE {
        if let Some(k) = state.dir_cache.keys().next().copied() {
            state.dir_cache.remove(&k);
        }
    }
    state
        .dir_cache
        .insert(dir_rec, out.iter().map(|e| e.rec_num).collect());
    Ok(out)
}

fn build_file_layout(
    state: &mut NtfsCachedState,
    rec_num: u64,
) -> Result<Option<FileDataLayout>, String> {
    let reader = &mut state.reader;
    let file = state
        .ntfs
        .file(reader, rec_num)
        .map_err(|e| format!("ntfs file error: {e}"))?;
    let data_item = file
        .data(reader, "")
        .ok_or_else(|| "file has no $DATA stream".to_string())?
        .map_err(|e| format!("ntfs data error: {e}"))?;
    let attr = data_item
        .to_attribute()
        .map_err(|e| format!("ntfs attr error: {e}"))?;

    let val = attr
        .value(reader)
        .map_err(|e| format!("ntfs value error: {e}"))?;
    match val {
        NtfsAttributeValue::Resident(mut res) => {
            let total = res.len() as usize;
            let mut buf = vec![0u8; total];
            let mut got = 0usize;
            while got < total {
                let n = res
                    .read(reader, &mut buf[got..])
                    .map_err(|e| format!("ntfs resident read error: {e}"))?;
                if n == 0 {
                    break;
                }
                got += n;
            }
            buf.truncate(got);
            Ok(Some(FileDataLayout::Resident(buf)))
        }
        NtfsAttributeValue::NonResident(nr) => {
            let total_len = nr.len();
            let mut runs = Vec::new();
            let mut cur_file_off = 0u64;
            for dr_res in nr.data_runs() {
                let dr = dr_res.map_err(|e| format!("ntfs data run error: {e}"))?;
                let alloc = dr.allocated_size();
                if alloc == 0 || cur_file_off >= total_len {
                    break;
                }
                let len = alloc.min(total_len - cur_file_off);
                let disk_offset = dr.data_position().value().map(|nz| nz.get());
                runs.push(DiskExtent {
                    file_offset: cur_file_off,
                    disk_offset,
                    len,
                });
                cur_file_off += len;
            }
            Ok(Some(FileDataLayout::Extents { total_len, runs }))
        }
        NtfsAttributeValue::AttributeListNonResident(_) => Ok(None),
    }
}

fn read_ntfs_fallback(
    state: &mut NtfsCachedState,
    rec_num: u64,
    offset: u64,
    out: &mut [u8],
) -> Result<usize, String> {
    let reader = &mut state.reader;
    let file = state
        .ntfs
        .file(reader, rec_num)
        .map_err(|e| format!("ntfs file error: {e}"))?;
    let data_item = file
        .data(reader, "")
        .ok_or_else(|| "file has no $DATA stream".to_string())?
        .map_err(|e| format!("ntfs data error: {e}"))?;
    let attr = data_item
        .to_attribute()
        .map_err(|e| format!("ntfs attr error: {e}"))?;
    let total = attr.value_length();
    if offset >= total {
        return Ok(0);
    }
    let to_read = (out.len() as u64).min(total - offset) as usize;
    let mut val = attr
        .value(reader)
        .map_err(|e| format!("ntfs value error: {e}"))?;
    val.seek(reader, SeekFrom::Start(offset))
        .map_err(|e| format!("ntfs seek error: {e}"))?;
    let mut got = 0usize;
    while got < to_read {
        let n = val
            .read(reader, &mut out[got..to_read])
            .map_err(|e| format!("ntfs read error: {e}"))?;
        if n == 0 {
            break;
        }
        got += n;
    }
    Ok(got)
}

fn cache_node(state: &mut NtfsCachedState, rec_num: u64, entry: FsEntry) {
    if state.node_cache.len() >= MAX_NODE_CACHE && !state.node_cache.contains_key(&rec_num) {
        if let Some(k) = state.node_cache.keys().find(|&&k| k != state.root_rec).copied() {
            state.node_cache.remove(&k);
        }
    }
    state.node_cache.insert(rec_num, entry);
}

fn cache_extent(state: &mut NtfsCachedState, rec_num: u64, layout: Arc<FileDataLayout>) {
    if state.extent_cache.contains_key(&rec_num) {
        state.extent_cache.insert(rec_num, layout);
        return;
    }
    while state.extent_lru.len() >= MAX_EXTENT_CACHE {
        if let Some(old) = state.extent_lru.pop_front() {
            state.extent_cache.remove(&old);
        } else {
            break;
        }
    }
    state.extent_lru.push_back(rec_num);
    state.extent_cache.insert(rec_num, layout);
}

fn has_ntfs_oem_id(store: &dyn BlockStore, offset: u64) -> bool {
    let mut boot = [0u8; 16];
    read_bytes(store, offset, &mut boot).is_ok() && &boot[3..11] == b"NTFS    "
}

/// Detects an NTFS volume either at LBA 0 (raw partition export) or inside an MBR/GPT partition table.
pub fn detect_ntfs_partition_offset(store: &dyn BlockStore) -> Option<u64> {
    if has_ntfs_oem_id(store, 0) {
        return Some(0);
    }

    let mut mbr = [0u8; 512];
    if read_bytes(store, 0, &mut mbr).is_err() {
        return None;
    }
    if mbr[510] != 0x55 || mbr[511] != 0xAA {
        return None;
    }

    let mut is_gpt = false;
    for i in 0..4 {
        let off = 446 + i * 16;
        let ptype = mbr[off + 4];
        if ptype == 0xEE {
            is_gpt = true;
            continue;
        }
        if ptype == 0x07 {
            let start_lba = u32::from_le_bytes(mbr[off + 8..off + 12].try_into().ok()?) as u64;
            let byte_off = start_lba.saturating_mul(512);
            if has_ntfs_oem_id(store, byte_off) {
                return Some(byte_off);
            }
        }
    }

    if is_gpt {
        let mut hdr = [0u8; 512];
        if read_bytes(store, 512, &mut hdr).is_ok() && &hdr[0..8] == b"EFI PART" {
            let entry_lba = u64::from_le_bytes(hdr[72..80].try_into().ok()?);
            let num_entries = u32::from_le_bytes(hdr[80..84].try_into().ok()?).min(32) as usize;
            let entry_size = u32::from_le_bytes(hdr[84..88].try_into().ok()?) as usize;
            if entry_size >= 128 && entry_size <= 512 && num_entries > 0 {
                let mut entries = vec![0u8; num_entries * entry_size];
                if read_bytes(store, entry_lba.saturating_mul(512), &mut entries).is_ok() {
                    for i in 0..num_entries {
                        let e = &entries[i * entry_size..(i + 1) * entry_size];
                        if e[0..16].iter().all(|&b| b == 0) {
                            continue;
                        }
                        let first_lba = u64::from_le_bytes(e[32..40].try_into().ok()?);
                        let byte_off = first_lba.saturating_mul(512);
                        if byte_off > 0 && has_ntfs_oem_id(store, byte_off) {
                            return Some(byte_off);
                        }
                    }
                }
            }
        }
    }

    None
}

fn join_rel(parent: &str, name: &str) -> String {
    let clean_name = name.trim_matches('/');
    if parent.is_empty() {
        clean_name.to_string()
    } else if clean_name.is_empty() {
        parent.to_string()
    } else {
        format!("{parent}/{clean_name}")
    }
}

fn parent_rel(rel: &str) -> Option<&str> {
    if rel.is_empty() {
        None
    } else {
        match rel.rfind('/') {
            Some(pos) => Some(&rel[..pos]),
            None => Some(""),
        }
    }
}

fn validate_child_name(name: &str) -> Result<(), ClientError> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.contains('\0')
    {
        return Err(ClientError::RemoteFile(FileStatus::InvalidPath));
    }
    Ok(())
}

fn parse_share_rel(drive_id: u16, doc_id: &str) -> Result<String, String> {
    if doc_id == format!("d:{drive_id}:root") {
        return Ok(String::new());
    }
    let prefix = format!("d:{drive_id}:p:");
    let rel = doc_id
        .strip_prefix(&prefix)
        .ok_or_else(|| format!("invalid share doc_id '{doc_id}' for drive {drive_id}"))?;
    Ok(rel.trim_matches('/').to_string())
}

fn parse_ntfs_rec(drive_id: u16, doc_id: &str) -> Result<u64, String> {
    let prefix = format!("d:{drive_id}:rec:");
    let rest = doc_id
        .strip_prefix(&prefix)
        .ok_or_else(|| format!("invalid doc_id '{doc_id}' for drive {drive_id}"))?;
    rest.parse::<u64>()
        .map_err(|_| format!("invalid record id in '{doc_id}'"))
}

fn nt_time_to_unix(nt_100ns: u64) -> (i64, u32) {
    let ms = if nt_100ns < NTFS_EPOCH_DIFF_100NS {
        0
    } else {
        ((nt_100ns - NTFS_EPOCH_DIFF_100NS) / 10_000) as i64
    };
    let secs = (ms.max(0) / 1000) as u32;
    (ms, secs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::SocketBufReport;
    use crate::protocol::{AlignedBlock, BLOCK_SIZE};

    struct MemStore {
        blocks: Vec<AlignedBlock>,
        info: DriveInfo,
    }

    impl BlockStore for MemStore {
        fn info(&self) -> DriveInfo {
            self.info.clone()
        }
        fn read_blocks(
            &self,
            start_lba: u32,
            out: &mut [AlignedBlock],
        ) -> Result<(), crate::storage::ClientError> {
            let s = start_lba as usize;
            out.copy_from_slice(&self.blocks[s..s + out.len()]);
            Ok(())
        }
        fn write_blocks(
            &self,
            _start_lba: u32,
            _data: &[AlignedBlock],
            _sync: bool,
        ) -> Result<(), crate::storage::ClientError> {
            Err(crate::storage::ClientError::ReadOnly)
        }
        fn flush(&self) -> Result<(), crate::storage::ClientError> {
            Ok(())
        }
        fn stats(&self) -> ClientStats {
            ClientStats::default()
        }
    }

    fn make_mem_store(blocks: Vec<AlignedBlock>) -> Arc<MemStore> {
        let total = blocks.len() as u64;
        Arc::new(MemStore {
            blocks,
            info: DriveInfo {
                drive_id: 0,
                label: "TestStore".to_string(),
                block_size: BLOCK_SIZE as u32,
                total_blocks: total,
                read_only: true,
                o_direct: false,
                file_mode: false,
                capabilities: 1,
                catalog: vec![],
                session_fingerprint: "abcd".to_string(),
                server_pubkey_base64: "AAAA".to_string(),
                socket_bufs: SocketBufReport {
                    rcvbuf_bytes: 0,
                    sndbuf_bytes: 0,
                    maxsockbuf_bytes: 0,
                },
            },
        })
    }

    #[test]
    fn raw_fallback_and_block_read_seek() {
        let mut blocks = vec![AlignedBlock::zeroed(); 8];
        for (i, b) in blocks.iter_mut().enumerate() {
            b.data.fill(0x20 + i as u8);
        }
        let store = make_mem_store(blocks);

        let fs = MountedDriveFs::open(store);
        assert_eq!(fs.fs_type, "RAW");
        assert!(!fs.is_ntfs());
        let entries = fs.list_dir(&fs.root_doc_id()).unwrap();
        assert_eq!(entries.len(), 2);
        let chunk = fs.read_file_chunk(&entries[0].doc_id, 4090, 12).unwrap();
        assert_eq!(&chunk[..6], &[0x20; 6]);
        assert_eq!(&chunk[6..], &[0x21; 6]);
    }

    #[test]
    fn cached_extents_read_across_allocated_and_sparse_runs() {
        let mut blocks = vec![AlignedBlock::zeroed(); 8];
        for (i, byte) in blocks[2].data.iter_mut().enumerate() {
            *byte = (i & 0xFF) as u8;
        }
        for (i, byte) in blocks[5].data.iter_mut().enumerate() {
            *byte = 0xAA ^ ((i & 0xFF) as u8);
        }
        let store = make_mem_store(blocks);

        let layout = FileDataLayout::Extents {
            total_len: 10000,
            runs: vec![
                DiskExtent {
                    file_offset: 0,
                    disk_offset: Some(2 * 4096),
                    len: 4096,
                },
                DiskExtent {
                    file_offset: 4096,
                    disk_offset: None, // sparse hole
                    len: 4096,
                },
                DiskExtent {
                    file_offset: 8192,
                    disk_offset: Some(5 * 4096),
                    len: 4096,
                },
            ],
        };

        let mut out = vec![0xFFu8; 2000];
        // Read spanning across end of extent 0 (4000..4096), sparse extent 1 (4096..8192) -> test smaller window across 4000..6000
        let n = layout.read_at(&*store, 0, 4000, &mut out).unwrap();
        assert_eq!(n, 2000);
        for i in 0..96 {
            assert_eq!(out[i], ((4000 + i) & 0xFF) as u8);
        }
        assert!(out[96..2000].iter().all(|&b| b == 0));

        // Read spanning across sparse end + extent 2
        let mut out2 = vec![0u8; 600];
        let n2 = layout.read_at(&*store, 0, 8000, &mut out2).unwrap();
        assert_eq!(n2, 600);
        assert!(out2[..192].iter().all(|&b| b == 0));
        for i in 0..408 {
            assert_eq!(out2[192 + i], 0xAA ^ ((i & 0xFF) as u8));
        }
    }

    #[test]
    fn detects_mbr_partition_offset_for_ntfs() {
        let mut blocks = vec![AlignedBlock::zeroed(); 32];
        // MBR partition 0: type 0x07 at start LBA 8 (8 * 512 = 4096 = block 1)
        blocks[0].data[446 + 4] = 0x07;
        blocks[0].data[446 + 8..446 + 12].copy_from_slice(&8u32.to_le_bytes());
        blocks[0].data[510] = 0x55;
        blocks[0].data[511] = 0xAA;
        blocks[1].data[3..11].copy_from_slice(b"NTFS    ");

        let store = make_mem_store(blocks);
        assert_eq!(detect_ntfs_partition_offset(&*store), Some(4096));
    }
}
