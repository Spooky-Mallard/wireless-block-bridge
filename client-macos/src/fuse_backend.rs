//! Optional macFUSE (`--features fuse`) backend over the `BlockStore` trait.

use std::ffi::OsStr;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

use fuser::{
    FileAttr, FileType, Filesystem, MountOption, ReplyAttr, ReplyData, ReplyDirectory,
    ReplyEmpty, ReplyEntry, ReplyWrite, Request,
};

use crate::storage::{read_bytes, write_bytes, BlockStore, ClientError};

const TTL: Duration = Duration::from_secs(1);
const INO_ROOT: u64 = 1;
const INO_DISK: u64 = 2;
const INO_INFO: u64 = 3;

pub struct WblkFuseFs {
    store: Arc<dyn BlockStore>,
    img_name: String,
    info_bytes: Vec<u8>,
    uid: u32,
    gid: u32,
}

impl WblkFuseFs {
    pub fn new(store: Arc<dyn BlockStore>) -> Self {
        let info = store.info();
        let img_name = info.sanitized_img_name();
        let info_text = format!(
            "Wireless Block Bridge (WBLK v1)\nDrive ID: {}\nLabel: {}\nSize: {} blocks x {} B\n",
            info.drive_id, info.label, info.total_blocks, info.block_size
        );
        let uid = unsafe { libc::getuid() as u32 };
        let gid = unsafe { libc::getgid() as u32 };
        Self {
            store,
            img_name,
            info_bytes: info_text.into_bytes(),
            uid,
            gid,
        }
    }

    fn attr_for(&self, ino: u64) -> Option<FileAttr> {
        let info = self.store.info();
        let (kind, size, perm, nlink) = match ino {
            INO_ROOT => (
                FileType::Directory,
                4096,
                if info.read_only { 0o555 } else { 0o755 },
                2,
            ),
            INO_DISK => (
                FileType::RegularFile,
                info.total_bytes(),
                if info.read_only { 0o444 } else { 0o644 },
                1,
            ),
            INO_INFO => (FileType::RegularFile, self.info_bytes.len() as u64, 0o444, 1),
            _ => return None,
        };
        Some(FileAttr {
            ino,
            size,
            blocks: size.div_ceil(512),
            atime: UNIX_EPOCH,
            mtime: UNIX_EPOCH,
            ctime: UNIX_EPOCH,
            crtime: UNIX_EPOCH,
            kind,
            perm,
            nlink,
            uid: self.uid,
            gid: self.gid,
            rdev: 0,
            blksize: info.block_size,
            flags: 0,
        })
    }
}

impl Filesystem for WblkFuseFs {
    fn lookup(&mut self, _req: &Request<'_>, parent: u64, name: &OsStr, reply: ReplyEntry) {
        if parent != INO_ROOT {
            reply.error(libc::ENOENT);
            return;
        }
        let ino = match name.to_str() {
            Some(n) if n == self.img_name => INO_DISK,
            Some("INFO.txt") => INO_INFO,
            _ => {
                reply.error(libc::ENOENT);
                return;
            }
        };
        if let Some(attr) = self.attr_for(ino) {
            reply.entry(&TTL, &attr, 0);
        } else {
            reply.error(libc::ENOENT);
        }
    }

    fn getattr(&mut self, _req: &Request<'_>, ino: u64, reply: ReplyAttr) {
        match self.attr_for(ino) {
            Some(attr) => reply.attr(&TTL, &attr),
            None => reply.error(libc::ENOENT),
        }
    }

    fn read(
        &mut self,
        _req: &Request<'_>,
        ino: u64,
        _fh: u64,
        offset: i64,
        size: u32,
        _flags: i32,
        _lock_owner: Option<u64>,
        reply: ReplyData,
    ) {
        if offset < 0 {
            reply.error(libc::EINVAL);
            return;
        }
        let off = offset as u64;
        match ino {
            INO_INFO => {
                if off >= self.info_bytes.len() as u64 {
                    reply.data(&[]);
                } else {
                    let end = (off + size as u64).min(self.info_bytes.len() as u64) as usize;
                    reply.data(&self.info_bytes[off as usize..end]);
                }
            }
            INO_DISK => {
                let mut buf = vec![0u8; size as usize];
                match read_bytes(&*self.store, off, &mut buf) {
                    Ok(n) => reply.data(&buf[..n]),
                    Err(_) => reply.error(libc::EIO),
                }
            }
            _ => reply.error(libc::ENOENT),
        }
    }

    fn write(
        &mut self,
        _req: &Request<'_>,
        ino: u64,
        _fh: u64,
        offset: i64,
        data: &[u8],
        _write_flags: u32,
        _flags: i32,
        _lock_owner: Option<u64>,
        reply: ReplyWrite,
    ) {
        if ino != INO_DISK {
            reply.error(libc::EROFS);
            return;
        }
        if offset < 0 {
            reply.error(libc::EINVAL);
            return;
        }
        match write_bytes(&*self.store, offset as u64, data, false) {
            Ok(n) => reply.written(n as u32),
            Err(ClientError::ReadOnly) => reply.error(libc::EROFS),
            Err(_) => reply.error(libc::EIO),
        }
    }

    fn fsync(
        &mut self,
        _req: &Request<'_>,
        _ino: u64,
        _fh: u64,
        _datasync: bool,
        reply: ReplyEmpty,
    ) {
        match self.store.flush() {
            Ok(()) => reply.ok(),
            Err(_) => reply.error(libc::EIO),
        }
    }

    fn readdir(
        &mut self,
        _req: &Request<'_>,
        ino: u64,
        _fh: u64,
        offset: i64,
        mut reply: ReplyDirectory,
    ) {
        if ino != INO_ROOT {
            reply.error(libc::ENOTDIR);
            return;
        }
        let entries = [
            (INO_ROOT, FileType::Directory, "."),
            (INO_ROOT, FileType::Directory, ".."),
            (INO_DISK, FileType::RegularFile, self.img_name.as_str()),
            (INO_INFO, FileType::RegularFile, "INFO.txt"),
        ];
        for (idx, (eid, kind, name)) in entries.into_iter().enumerate().skip(offset as usize) {
            if reply.add(eid, (idx + 1) as i64, kind, name) {
                break;
            }
        }
        reply.ok();
    }
}

pub fn mount_fuse(
    store: Arc<dyn BlockStore>,
    mountpoint: &Path,
    read_only: bool,
) -> std::io::Result<()> {
    std::fs::create_dir_all(mountpoint)?;
    let fs = WblkFuseFs::new(store);
    let mut opts = vec![
        MountOption::FSName("wblk".to_string()),
        MountOption::NoAtime,
    ];
    if read_only {
        opts.push(MountOption::RO);
    }
    fuser::mount2(fs, mountpoint, &opts)
}
