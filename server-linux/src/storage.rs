//! O_DIRECT 4,096-byte aligned block storage backend, sparse test image helper,
//! and mounted-partition / active-swap safety guard.

use std::collections::{HashMap, HashSet};
use std::ffi::CString;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use crate::protocol::{BLOCK_SIZE, MAX_WINDOW_BLOCKS};

/// Linux x86_64 `BLKGETSIZE64` (`_IOR(0x12, 114, size_t)`).
const BLKGETSIZE64: libc::c_ulong = 0x8008_1272;

/// 4,096-byte aligned block buffer required for Linux `O_DIRECT`.
#[repr(C, align(4096))]
#[derive(Clone, Copy)]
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

#[derive(Debug)]
pub enum StorageError {
    Io(io::Error),
    MountedDeviceProtected { path: PathBuf, reason: String },
    DeviceTooSmall(u64),
    OutOfRange { lba: u32, total_blocks: u64 },
    ReadOnly,
    InvalidPath,
}

impl fmt::Display for StorageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "storage I/O error: {e}"),
            Self::MountedDeviceProtected { path, reason } => write!(
                f,
                "refusing to expose {} ({}): mount safety guard active (pass --allow-mounted to override)",
                path.display(),
                reason
            ),
            Self::DeviceTooSmall(bytes) => {
                write!(f, "target device/image too small ({bytes} bytes < {BLOCK_SIZE})")
            }
            Self::OutOfRange { lba, total_blocks } => {
                write!(f, "LBA {lba} out of range (total_blocks={total_blocks})")
            }
            Self::ReadOnly => write!(f, "device opened read-only"),
            Self::InvalidPath => write!(f, "invalid device path"),
        }
    }
}

impl std::error::Error for StorageError {}

impl From<io::Error> for StorageError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

/// Inspects `/proc/mounts` and `/proc/swaps` to prevent accidental corruption of mounted OS volumes.
#[derive(Debug, Clone)]
pub struct MountGuard {
    mounted_targets: HashMap<PathBuf, String>,
    protected_parent_disks: HashMap<String, String>,
}

impl MountGuard {
    pub fn scan() -> Self {
        let mut mounted_targets = HashMap::new();
        let mut protected_parent_disks = HashMap::new();

        if let Ok(contents) = fs::read_to_string("/proc/mounts") {
            for line in contents.lines() {
                let mut parts = line.split_whitespace();
                if let (Some(src), Some(mountpoint)) = (parts.next(), parts.next()) {
                    if src.starts_with("/dev/") {
                        let p = fs::canonicalize(src).unwrap_or_else(|_| PathBuf::from(src));
                        let reason = format!("mounted at {mountpoint}");
                        if let Some(parent) = parent_disk_kname(&p) {
                            protected_parent_disks
                                .entry(parent)
                                .or_insert_with(|| format!("contains {src} ({reason})"));
                        }
                        mounted_targets.insert(p, reason);
                    }
                }
            }
        }

        if let Ok(swaps) = fs::read_to_string("/proc/swaps") {
            for line in swaps.lines().skip(1) {
                if let Some(src) = line.split_whitespace().next() {
                    if src.starts_with("/dev/") {
                        let p = fs::canonicalize(src).unwrap_or_else(|_| PathBuf::from(src));
                        let reason = "active [SWAP]".to_string();
                        if let Some(parent) = parent_disk_kname(&p) {
                            protected_parent_disks
                                .entry(parent)
                                .or_insert_with(|| format!("contains {src} ({reason})"));
                        }
                        mounted_targets.insert(p, reason);
                    }
                }
            }
        }

        Self {
            mounted_targets,
            protected_parent_disks,
        }
    }

    pub fn check_safe(&self, path: &Path) -> Option<String> {
        let canon = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        if let Some(reason) = self.mounted_targets.get(&canon) {
            return Some(reason.clone());
        }
        if let Some(kname) = canon.file_name().and_then(|s| s.to_str()) {
            // If this is a whole disk whose sysfs directory has no `partition` file,
            // refuse if any partition on it is mounted/swap.
            let sys_block = Path::new("/sys/class/block").join(kname);
            if sys_block.exists() && !sys_block.join("partition").exists() {
                if let Some(reason) = self.protected_parent_disks.get(kname) {
                    return Some(reason.clone());
                }
            }
        }
        None
    }
}

fn parent_disk_kname(dev_path: &Path) -> Option<String> {
    let kname = dev_path.file_name()?.to_str()?;
    let sys_entry = Path::new("/sys/class/block").join(kname);
    if !sys_entry.join("partition").exists() {
        return None;
    }
    let link_target = fs::canonicalize(&sys_entry).ok()?;
    let parent_name = link_target.parent()?.file_name()?.to_str()?;
    Some(parent_name.to_string())
}

/// Decodes udev `/dev/disk/by-label` escaped label names (e.g., `\x20`, `\x27`).
fn decode_udev_label(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if i + 3 < bytes.len() && bytes[i] == b'\\' && bytes[i + 1] == b'x' {
            if let Ok(hex) = std::str::from_utf8(&bytes[i + 2..i + 4]) {
                if let Ok(val) = u8::from_str_radix(hex, 16) {
                    out.push(val);
                    i += 4;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn load_disk_labels() -> HashMap<PathBuf, String> {
    let mut labels = HashMap::new();
    let dir = Path::new("/dev/disk/by-label");
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            if let Ok(target) = fs::canonicalize(entry.path()) {
                if let Some(name) = entry.file_name().to_str() {
                    labels.insert(target, decode_udev_label(name));
                }
            }
        }
    }
    labels
}

#[derive(Debug, Clone)]
pub struct DiscoveredDrive {
    pub path: PathBuf,
    pub kname: String,
    pub label: Option<String>,
    pub size_bytes: u64,
    pub is_partition: bool,
    pub protected_reason: Option<String>,
}

/// Enumerates local block devices and partitions, reporting mount safety status.
pub fn discover_local_drives() -> Vec<DiscoveredDrive> {
    let guard = MountGuard::scan();
    let labels = load_disk_labels();
    let mut drives = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    if let Ok(entries) = fs::read_dir("/sys/class/block") {
        for entry in entries.flatten() {
            let kname = entry.file_name().to_string_lossy().into_owned();
            if kname.starts_with("loop")
                || kname.starts_with("ram")
                || kname.starts_with("zram")
                || !seen.insert(kname.clone())
            {
                continue;
            }
            let sys_path = entry.path();
            let sectors = fs::read_to_string(sys_path.join("size"))
                .ok()
                .and_then(|s| s.trim().parse::<u64>().ok())
                .unwrap_or(0);
            let size_bytes = sectors.saturating_mul(512);
            if size_bytes < BLOCK_SIZE as u64 {
                continue;
            }
            let dev_path = PathBuf::from("/dev").join(&kname);
            let canon = fs::canonicalize(&dev_path).unwrap_or_else(|_| dev_path.clone());
            let label = labels.get(&canon).cloned();
            let is_partition = sys_path.join("partition").exists();
            let protected_reason = guard.check_safe(&dev_path);
            drives.push(DiscoveredDrive {
                path: dev_path,
                kname,
                label,
                size_bytes,
                is_partition,
                protected_reason,
            });
        }
    }
    drives.sort_by(|a, b| a.kname.cmp(&b.kname));
    drives
}

/// Raw Linux block device or raw image file opened with `O_DIRECT`.
pub struct BlockDevice {
    fd: libc::c_int,
    path: PathBuf,
    total_bytes: u64,
    total_blocks: u64,
    read_only: bool,
    o_direct: bool,
}

impl BlockDevice {
    pub fn open_device(
        path: &Path,
        read_only: bool,
        allow_mounted: bool,
        allow_buffered_fallback: bool,
    ) -> Result<Self, StorageError> {
        if !allow_mounted {
            let guard = MountGuard::scan();
            if let Some(reason) = guard.check_safe(path) {
                return Err(StorageError::MountedDeviceProtected {
                    path: path.to_path_buf(),
                    reason,
                });
            }
        }
        Self::open_raw(path, read_only, allow_buffered_fallback)
    }

    pub fn create_or_open_test_image(
        path: &Path,
        size_mb: u64,
        read_only: bool,
        allow_buffered_fallback: bool,
    ) -> Result<Self, StorageError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        if !path.exists() {
            let target_bytes = size_mb.saturating_mul(1024 * 1024);
            if target_bytes < BLOCK_SIZE as u64 {
                return Err(StorageError::DeviceTooSmall(target_bytes));
            }
            let file = OpenOptions::new()
                .create(true)
                .truncate(false)
                .read(true)
                .write(true)
                .open(path)?;
            file.set_len(target_bytes)?;
            file.sync_all()?;
        }
        Self::open_raw(path, read_only, allow_buffered_fallback)
    }

    fn open_raw(
        path: &Path,
        read_only: bool,
        allow_buffered_fallback: bool,
    ) -> Result<Self, StorageError> {
        let c_path =
            CString::new(path.as_os_str().as_bytes()).map_err(|_| StorageError::InvalidPath)?;
        let acc_mode = if read_only {
            libc::O_RDONLY
        } else {
            libc::O_RDWR
        };

        let mut o_direct = true;
        let mut fd = unsafe {
            libc::open(
                c_path.as_ptr(),
                acc_mode | libc::O_DIRECT | libc::O_CLOEXEC,
                0o644,
            )
        };
        if fd < 0 {
            let err = io::Error::last_os_error();
            if allow_buffered_fallback && err.raw_os_error() == Some(libc::EINVAL) {
                o_direct = false;
                fd = unsafe { libc::open(c_path.as_ptr(), acc_mode | libc::O_CLOEXEC, 0o644) };
                if fd < 0 {
                    return Err(StorageError::Io(io::Error::last_os_error()));
                }
            } else {
                return Err(StorageError::Io(err));
            }
        }

        let total_bytes = match query_total_bytes(fd) {
            Ok(b) => b,
            Err(e) => {
                unsafe { libc::close(fd) };
                return Err(e);
            }
        };

        if total_bytes < BLOCK_SIZE as u64 {
            unsafe { libc::close(fd) };
            return Err(StorageError::DeviceTooSmall(total_bytes));
        }

        let total_blocks = (total_bytes / BLOCK_SIZE as u64).min(u32::MAX as u64);

        Ok(Self {
            fd,
            path: path.to_path_buf(),
            total_bytes,
            total_blocks,
            read_only,
            o_direct,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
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

    pub fn is_o_direct(&self) -> bool {
        self.o_direct
    }

    pub fn read_block(&self, lba: u32, buf: &mut AlignedBlock) -> Result<(), StorageError> {
        if (lba as u64) >= self.total_blocks {
            return Err(StorageError::OutOfRange {
                lba,
                total_blocks: self.total_blocks,
            });
        }
        let base_offset = (lba as u64) * (BLOCK_SIZE as u64);
        let mut done = 0usize;
        while done < BLOCK_SIZE {
            let n = unsafe {
                libc::pread(
                    self.fd,
                    buf.data[done..].as_mut_ptr() as *mut libc::c_void,
                    BLOCK_SIZE - done,
                    (base_offset + done as u64) as libc::off_t,
                )
            };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(StorageError::Io(err));
            }
            if n == 0 {
                return Err(StorageError::Io(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "unexpected EOF during O_DIRECT pread",
                )));
            }
            done += n as usize;
        }
        Ok(())
    }

    /// Reads multiple contiguous 4,096-byte aligned blocks in a single coalesced `pread` loop.
    pub fn read_blocks_contiguous(
        &self,
        start_lba: u32,
        dst: &mut [AlignedBlock],
    ) -> Result<(), StorageError> {
        if dst.is_empty() {
            return Ok(());
        }
        let end_lba = (start_lba as u64)
            .checked_add(dst.len() as u64)
            .ok_or(StorageError::OutOfRange {
                lba: start_lba,
                total_blocks: self.total_blocks,
            })?;
        if end_lba > self.total_blocks {
            return Err(StorageError::OutOfRange {
                lba: end_lba.saturating_sub(1).min(u32::MAX as u64) as u32,
                total_blocks: self.total_blocks,
            });
        }
        debug_assert_eq!(std::mem::size_of::<AlignedBlock>(), BLOCK_SIZE);

        let base_offset = (start_lba as u64) * (BLOCK_SIZE as u64);
        let total_len = dst.len() * BLOCK_SIZE;
        let buf_ptr = dst.as_mut_ptr() as *mut u8;
        let mut done = 0usize;
        while done < total_len {
            let n = unsafe {
                libc::pread(
                    self.fd,
                    buf_ptr.add(done) as *mut libc::c_void,
                    total_len - done,
                    (base_offset + done as u64) as libc::off_t,
                )
            };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(StorageError::Io(err));
            }
            if n == 0 {
                return Err(StorageError::Io(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "unexpected EOF during O_DIRECT pread",
                )));
            }
            done += n as usize;
        }
        Ok(())
    }

    /// Reads `bufs.len()` contiguous blocks starting at `start_lba` directly into
    /// 4,096-byte aligned buffers using a single `O_DIRECT` `preadv()` syscall when possible.
    pub fn read_blocks_scatter(
        &self,
        start_lba: u32,
        bufs: &mut [&mut AlignedBlock],
    ) -> Result<(), StorageError> {
        if bufs.is_empty() {
            return Ok(());
        }
        let total_blocks_req = bufs.len();
        let end_lba = (start_lba as u64).saturating_add(total_blocks_req as u64);
        if end_lba > self.total_blocks {
            return Err(StorageError::OutOfRange {
                lba: start_lba.saturating_add(total_blocks_req as u32 - 1),
                total_blocks: self.total_blocks,
            });
        }
        if total_blocks_req == 1 {
            return self.read_block(start_lba, bufs[0]);
        }

        let mut iovs = [libc::iovec {
            iov_base: std::ptr::null_mut(),
            iov_len: 0,
        }; MAX_WINDOW_BLOCKS];

        let mut done_blocks = 0usize;
        while done_blocks < total_blocks_req {
            let rem_blocks = (total_blocks_req - done_blocks).min(MAX_WINDOW_BLOCKS);
            for i in 0..rem_blocks {
                iovs[i].iov_base = bufs[done_blocks + i].data.as_mut_ptr() as *mut libc::c_void;
                iovs[i].iov_len = BLOCK_SIZE;
            }
            let offset = ((start_lba as u64) + (done_blocks as u64)) * (BLOCK_SIZE as u64);
            let n = unsafe {
                libc::preadv(
                    self.fd,
                    iovs.as_ptr(),
                    rem_blocks as libc::c_int,
                    offset as libc::off_t,
                )
            };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(StorageError::Io(err));
            }
            if n == 0 {
                return Err(StorageError::Io(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "unexpected EOF during O_DIRECT preadv",
                )));
            }
            let bytes = n as usize;
            if bytes % BLOCK_SIZE == 0 {
                done_blocks += bytes / BLOCK_SIZE;
            } else {
                // Rare sub-block partial read: finish remaining blocks individually with read_block.
                done_blocks += bytes / BLOCK_SIZE;
                for i in done_blocks..total_blocks_req {
                    self.read_block(start_lba + i as u32, bufs[i])?;
                }
                break;
            }
        }
        Ok(())
    }

    pub fn write_block(&self, lba: u32, buf: &AlignedBlock) -> Result<(), StorageError> {
        if self.read_only {
            return Err(StorageError::ReadOnly);
        }
        if (lba as u64) >= self.total_blocks {
            return Err(StorageError::OutOfRange {
                lba,
                total_blocks: self.total_blocks,
            });
        }
        let base_offset = (lba as u64) * (BLOCK_SIZE as u64);
        let mut done = 0usize;
        while done < BLOCK_SIZE {
            let n = unsafe {
                libc::pwrite(
                    self.fd,
                    buf.data[done..].as_ptr() as *const libc::c_void,
                    BLOCK_SIZE - done,
                    (base_offset + done as u64) as libc::off_t,
                )
            };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(StorageError::Io(err));
            }
            if n == 0 {
                return Err(StorageError::Io(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "write returned 0 bytes during O_DIRECT pwrite",
                )));
            }
            done += n as usize;
        }
        Ok(())
    }

    pub fn flush(&self) -> Result<(), StorageError> {
        let rc = unsafe { libc::fdatasync(self.fd) };
        if rc < 0 {
            return Err(StorageError::Io(io::Error::last_os_error()));
        }
        Ok(())
    }
}

impl Drop for BlockDevice {
    fn drop(&mut self) {
        if self.fd >= 0 {
            unsafe {
                libc::close(self.fd);
            }
            self.fd = -1;
        }
    }
}

fn query_total_bytes(fd: libc::c_int) -> Result<u64, StorageError> {
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut stat) } < 0 {
        return Err(StorageError::Io(io::Error::last_os_error()));
    }
    let file_type = stat.st_mode & libc::S_IFMT;
    if file_type == libc::S_IFBLK {
        let mut bytes: u64 = 0;
        let rc = unsafe { libc::ioctl(fd, BLKGETSIZE64 as _, &mut bytes as *mut u64) };
        if rc < 0 {
            return Err(StorageError::Io(io::Error::last_os_error()));
        }
        Ok(bytes)
    } else {
        Ok(stat.st_size.max(0) as u64)
    }
}

/// Exported target with assigned protocol `drive_id` and human-readable label.
pub struct ExportedDrive {
    pub drive_id: u16,
    pub label: String,
    pub device: BlockDevice,
}

pub fn resolve_drive_label(path: &Path, labels: &HashMap<PathBuf, String>) -> String {
    let canon = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    if let Some(lbl) = labels.get(&canon) {
        return lbl.clone();
    }
    path.file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("drive")
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn o_direct_sparse_image_roundtrip_and_bounds() {
        let dir = PathBuf::from("target/test-images/unit-storage");
        let _ = fs::remove_dir_all(&dir);
        let img = dir.join("sparse.img");

        let dev = BlockDevice::create_or_open_test_image(&img, 4, false, false).unwrap();
        assert!(dev.is_o_direct(), "expected O_DIRECT on ext4 workspace");
        assert_eq!(dev.total_blocks(), 1024);

        let mut wbuf = AlignedBlock::zeroed();
        for (i, b) in wbuf.data.iter_mut().enumerate() {
            *b = ((i * 7 + 13) & 0xFF) as u8;
        }
        dev.write_block(5, &wbuf).unwrap();
        dev.flush().unwrap();

        let mut rbuf = AlignedBlock::zeroed();
        dev.read_block(5, &mut rbuf).unwrap();
        assert_eq!(rbuf.data, wbuf.data);

        assert!(matches!(
            dev.read_block(1024, &mut rbuf),
            Err(StorageError::OutOfRange { .. })
        ));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn o_direct_contiguous_multi_block_read() {
        let dir = PathBuf::from("target/test-images/unit-storage-contig");
        let _ = fs::remove_dir_all(&dir);
        let img = dir.join("contig.img");

        let dev = BlockDevice::create_or_open_test_image(&img, 4, false, false).unwrap();
        assert!(dev.is_o_direct(), "expected O_DIRECT on ext4 workspace");
        assert_eq!(dev.total_blocks(), 1024);

        for i in 0..4u32 {
            let mut wbuf = AlignedBlock::zeroed();
            wbuf.data.fill((0xA0 + i as u8).wrapping_add(1));
            wbuf.data[0..4].copy_from_slice(&i.to_le_bytes());
            dev.write_block(10 + i, &wbuf).unwrap();
        }
        dev.flush().unwrap();

        let mut rbufs = vec![AlignedBlock::zeroed(); 4];
        dev.read_blocks_contiguous(10, &mut rbufs).unwrap();
        for (i, blk) in rbufs.iter().enumerate() {
            assert_eq!(&blk.data[0..4], &(i as u32).to_le_bytes());
            assert_eq!(blk.data[4], (0xA0 + i as u8).wrapping_add(1));
        }

        // Empty slice succeeds immediately.
        dev.read_blocks_contiguous(10, &mut []).unwrap();

        // Out-of-range multi-block read is rejected.
        assert!(matches!(
            dev.read_blocks_contiguous(1022, &mut rbufs),
            Err(StorageError::OutOfRange { .. })
        ));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn mount_guard_protects_root_mount() {
        if let Ok(mounts) = fs::read_to_string("/proc/mounts") {
            let root_src = mounts
                .lines()
                .filter_map(|l| {
                    let mut p = l.split_whitespace();
                    Some((p.next()?, p.next()?))
                })
                .find(|(src, mp)| *mp == "/" && src.starts_with("/dev/"))
                .map(|(src, _)| PathBuf::from(src));
            if let Some(root_dev) = root_src {
                let guard = MountGuard::scan();
                assert!(
                    guard.check_safe(&root_dev).is_some(),
                    "MountGuard must protect root device {}",
                    root_dev.display()
                );
            }
        }
    }
}
