//! JNI bridge exposing `WblkClient` + `MountedDriveFs` + benchmark runner to Kotlin.

use std::collections::BTreeMap;
use std::net::{SocketAddr, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Instant;

use jni::objects::{JByteArray, JClass, JString};
use jni::sys::{jboolean, jbyteArray, jint, jlong, jstring, JNI_FALSE, JNI_TRUE};
use jni::JNIEnv;
use serde::Serialize;

use wblk_core::client::{ClientConfig, WblkClient};
use wblk_core::crypto::parse_pubkey_base64;
use wblk_core::ntfs_fs::{FsEntry, MountedDriveFs};
use wblk_core::prefetch::PrefetchBlockStore;
use wblk_core::protocol::{
    AlignedBlock, FileStatus, BLOCK_SIZE, DEFAULT_WINDOW_BLOCKS, DRIVE_FLAG_FILE_MODE,
    DRIVE_FLAG_O_DIRECT, DRIVE_FLAG_READ_ONLY,
};
use wblk_core::storage::{BlockStore, ClientError, ClientStats};

static MOUNTED_DRIVES: OnceLock<Mutex<BTreeMap<u16, Arc<MountedDriveFs>>>> = OnceLock::new();

fn mounts_map() -> &'static Mutex<BTreeMap<u16, Arc<MountedDriveFs>>> {
    MOUNTED_DRIVES.get_or_init(|| Mutex::new(BTreeMap::new()))
}

fn jstr(env: &mut JNIEnv, s: JString) -> String {
    env.get_string(&s)
        .map(|js| js.to_string_lossy().into_owned())
        .unwrap_or_default()
}

fn to_jstring(env: &mut JNIEnv, s: &str) -> jstring {
    env.new_string(s)
        .map(|js| js.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

fn resolve_addr(addr: &str) -> Result<SocketAddr, String> {
    addr.trim()
        .to_socket_addrs()
        .map_err(|e| format!("invalid server address '{addr}': {e}"))?
        .next()
        .ok_or_else(|| format!("could not resolve '{addr}'"))
}

fn build_client_config(
    server_addr: &str,
    drive_id: u16,
    pubkey: &str,
    tofu: bool,
    known_servers_path: &str,
    window_blocks: usize,
) -> Result<ClientConfig, String> {
    let sock_addr = resolve_addr(server_addr)?;
    let mut cfg = ClientConfig::new(sock_addr);
    cfg.desired_drive_id = drive_id;
    cfg.tofu = tofu;
    cfg.window_blocks = window_blocks.clamp(1, 128);
    if !known_servers_path.trim().is_empty() {
        cfg.known_servers_path = PathBuf::from(known_servers_path.trim());
    }
    if !pubkey.trim().is_empty() {
        let pk = parse_pubkey_base64(pubkey.trim()).map_err(|e| e.to_string())?;
        cfg.server_pubkey = Some(pk);
    }
    Ok(cfg)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ScanDriveItem {
    drive_id: u16,
    label: String,
    total_blocks: u64,
    block_size: u32,
    size_gib: f64,
    writable: bool,
    o_direct: bool,
    file_mode: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ScanResponse {
    ok: bool,
    error: Option<String>,
    server_pubkey: String,
    session_fp: String,
    handshake_ms: f64,
    drives: Vec<ScanDriveItem>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct MountResponse {
    ok: bool,
    error: Option<String>,
    drive_id: u16,
    label: String,
    fs_type: String,
    total_bytes: u64,
    root_doc_id: String,
    file_mode: bool,
    writable: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct MountedSummary {
    drive_id: u16,
    label: String,
    fs_type: String,
    total_bytes: u64,
    root_doc_id: String,
    file_mode: bool,
    writable: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct OpenFileResponse {
    ok: bool,
    error: Option<String>,
    handle_id: u32,
    size: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct MutateEntryResponse {
    ok: bool,
    error: Option<String>,
    already_exists: bool,
    entry: Option<FsEntry>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct BasicResponse {
    ok: bool,
    error: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct StatFsResponse {
    ok: bool,
    error: Option<String>,
    total_bytes: u64,
    free_bytes: u64,
    avail_bytes: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DirResponse {
    ok: bool,
    error: Option<String>,
    entries: Vec<FsEntry>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct StatResponse {
    ok: bool,
    error: Option<String>,
    entry: Option<FsEntry>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct StatsResponse {
    ok: bool,
    error: Option<String>,
    stats: Option<ClientStats>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct BenchPhase {
    name: String,
    mb_per_sec: f64,
    ops_per_sec: f64,
    avg_ms: f64,
    p95_ms: f64,
    nacks: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct BenchResponse {
    ok: bool,
    error: Option<String>,
    handshake_ms: f64,
    phases: Vec<BenchPhase>,
}

#[no_mangle]
pub extern "system" fn Java_com_spookymallard_wblk_nativecore_WblkNative_nativeScanDrives(
    mut env: JNIEnv,
    _cls: JClass,
    server_addr: JString,
    pubkey: JString,
    tofu: jboolean,
    known_servers_path: JString,
) -> jstring {
    let addr = jstr(&mut env, server_addr);
    let pk = jstr(&mut env, pubkey);
    let ks = jstr(&mut env, known_servers_path);
    let use_tofu = tofu != JNI_FALSE;

    let res = (|| -> Result<ScanResponse, String> {
        let cfg = build_client_config(&addr, 0, &pk, use_tofu, &ks, DEFAULT_WINDOW_BLOCKS)?;
        let t0 = Instant::now();
        let client = WblkClient::connect(cfg).map_err(|e| e.to_string())?;
        let hs_ms = t0.elapsed().as_secs_f64() * 1000.0;
        let info = client.info();
        let drives = info
            .catalog
            .iter()
            .map(|d| ScanDriveItem {
                drive_id: d.drive_id,
                label: d.label.clone(),
                total_blocks: d.total_blocks,
                block_size: d.block_size,
                size_gib: (d.total_blocks as f64 * d.block_size as f64)
                    / (1024.0 * 1024.0 * 1024.0),
                writable: (d.flags & DRIVE_FLAG_READ_ONLY) == 0,
                o_direct: (d.flags & DRIVE_FLAG_O_DIRECT) != 0,
                file_mode: (d.flags & DRIVE_FLAG_FILE_MODE) != 0,
            })
            .collect();
        Ok(ScanResponse {
            ok: true,
            error: None,
            server_pubkey: info.server_pubkey_base64,
            session_fp: info.session_fingerprint,
            handshake_ms: hs_ms,
            drives,
        })
    })();

    let resp = match res {
        Ok(r) => r,
        Err(e) => ScanResponse {
            ok: false,
            error: Some(e),
            server_pubkey: String::new(),
            session_fp: String::new(),
            handshake_ms: 0.0,
            drives: Vec::new(),
        },
    };
    let json = serde_json::to_string(&resp).unwrap_or_else(|_| "{\"ok\":false}".to_string());
    to_jstring(&mut env, &json)
}

#[no_mangle]
pub extern "system" fn Java_com_spookymallard_wblk_nativecore_WblkNative_nativeMountDrive(
    mut env: JNIEnv,
    _cls: JClass,
    server_addr: JString,
    drive_id: jint,
    pubkey: JString,
    tofu: jboolean,
    known_servers_path: JString,
) -> jstring {
    let addr = jstr(&mut env, server_addr);
    let pk = jstr(&mut env, pubkey);
    let ks = jstr(&mut env, known_servers_path);
    let use_tofu = tofu != JNI_FALSE;
    let did = drive_id.max(0) as u16;

    let res = (|| -> Result<MountResponse, String> {
        let cfg = build_client_config(&addr, did, &pk, use_tofu, &ks, DEFAULT_WINDOW_BLOCKS)?;
        let client = Arc::new(WblkClient::connect(cfg).map_err(|e| e.to_string())?);
        let info = client.info();
        let fs = if info.file_mode {
            Arc::new(MountedDriveFs::open_remote_share(client))
        } else {
            let store: Arc<dyn BlockStore> = Arc::new(PrefetchBlockStore::new(client));
            Arc::new(MountedDriveFs::open(store))
        };
        let resp = MountResponse {
            ok: true,
            error: None,
            drive_id: did,
            label: fs.info.display_dir_name(),
            fs_type: fs.fs_type.clone(),
            total_bytes: fs.volume_bytes(),
            root_doc_id: fs.root_doc_id(),
            file_mode: fs.is_file_mode(),
            writable: fs.is_writable(),
        };
        mounts_map().lock().unwrap().insert(did, fs);
        Ok(resp)
    })();

    let resp = match res {
        Ok(r) => r,
        Err(e) => MountResponse {
            ok: false,
            error: Some(e),
            drive_id: did,
            label: String::new(),
            fs_type: String::new(),
            total_bytes: 0,
            root_doc_id: String::new(),
            file_mode: false,
            writable: false,
        },
    };
    let json = serde_json::to_string(&resp).unwrap_or_else(|_| "{\"ok\":false}".to_string());
    to_jstring(&mut env, &json)
}

#[no_mangle]
pub extern "system" fn Java_com_spookymallard_wblk_nativecore_WblkNative_nativeUnmountDrive(
    _env: JNIEnv,
    _cls: JClass,
    drive_id: jint,
) -> jboolean {
    let did = drive_id.max(0) as u16;
    let removed = mounts_map().lock().unwrap().remove(&did).is_some();
    if removed { JNI_TRUE } else { JNI_FALSE }
}

#[no_mangle]
pub extern "system" fn Java_com_spookymallard_wblk_nativecore_WblkNative_nativeUnmountAll(
    _env: JNIEnv,
    _cls: JClass,
) -> jboolean {
    mounts_map().lock().unwrap().clear();
    JNI_TRUE
}

#[no_mangle]
pub extern "system" fn Java_com_spookymallard_wblk_nativecore_WblkNative_nativeMountedDrivesJson(
    mut env: JNIEnv,
    _cls: JClass,
) -> jstring {
    let list: Vec<MountedSummary> = {
        let guard = mounts_map().lock().unwrap();
        guard
            .values()
            .map(|fs| MountedSummary {
                drive_id: fs.drive_id,
                label: fs.info.display_dir_name(),
                fs_type: fs.fs_type.clone(),
                total_bytes: fs.info.total_bytes(),
                root_doc_id: fs.root_doc_id(),
                file_mode: fs.is_file_mode(),
                writable: fs.is_writable(),
            })
            .collect()
    };
    let json = serde_json::to_string(&list).unwrap_or_else(|_| "[]".to_string());
    to_jstring(&mut env, &json)
}

#[no_mangle]
pub extern "system" fn Java_com_spookymallard_wblk_nativecore_WblkNative_nativeListDir(
    mut env: JNIEnv,
    _cls: JClass,
    drive_id: jint,
    doc_id: JString,
) -> jstring {
    let did = drive_id.max(0) as u16;
    let doc = jstr(&mut env, doc_id);
    let fs_opt = mounts_map().lock().unwrap().get(&did).cloned();

    let resp = match fs_opt {
        None => DirResponse {
            ok: false,
            error: Some(format!("drive {did} not mounted")),
            entries: Vec::new(),
        },
        Some(fs) => match fs.list_dir(&doc) {
            Ok(entries) => DirResponse {
                ok: true,
                error: None,
                entries,
            },
            Err(e) => DirResponse {
                ok: false,
                error: Some(e),
                entries: Vec::new(),
            },
        },
    };
    let json = serde_json::to_string(&resp).unwrap_or_else(|_| "{\"ok\":false}".to_string());
    to_jstring(&mut env, &json)
}

#[no_mangle]
pub extern "system" fn Java_com_spookymallard_wblk_nativecore_WblkNative_nativeStatEntry(
    mut env: JNIEnv,
    _cls: JClass,
    drive_id: jint,
    doc_id: JString,
) -> jstring {
    let did = drive_id.max(0) as u16;
    let doc = jstr(&mut env, doc_id);
    let fs_opt = mounts_map().lock().unwrap().get(&did).cloned();

    let resp = match fs_opt {
        None => StatResponse {
            ok: false,
            error: Some(format!("drive {did} not mounted")),
            entry: None,
        },
        Some(fs) => match fs.stat_entry(&doc) {
            Ok(entry) => StatResponse {
                ok: true,
                error: None,
                entry: Some(entry),
            },
            Err(e) => StatResponse {
                ok: false,
                error: Some(e),
                entry: None,
            },
        },
    };
    let json = serde_json::to_string(&resp).unwrap_or_else(|_| "{\"ok\":false}".to_string());
    to_jstring(&mut env, &json)
}

#[no_mangle]
pub extern "system" fn Java_com_spookymallard_wblk_nativecore_WblkNative_nativeReadFileChunk(
    mut env: JNIEnv,
    _cls: JClass,
    drive_id: jint,
    doc_id: JString,
    offset: jlong,
    length: jint,
) -> jbyteArray {
    let did = drive_id.max(0) as u16;
    let doc = jstr(&mut env, doc_id);
    let off = offset.max(0) as u64;
    let len = length.max(0) as usize;

    let fs_opt = mounts_map().lock().unwrap().get(&did).cloned();
    let bytes = match fs_opt {
        Some(fs) => fs.read_file_chunk(&doc, off, len).unwrap_or_default(),
        None => Vec::new(),
    };
    env.byte_array_from_slice(&bytes)
        .map(JByteArray::into_raw)
        .unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_com_spookymallard_wblk_nativecore_WblkNative_nativeGetStats(
    mut env: JNIEnv,
    _cls: JClass,
    drive_id: jint,
) -> jstring {
    let did = drive_id.max(0) as u16;
    let fs_opt = mounts_map().lock().unwrap().get(&did).cloned();
    let resp = match fs_opt {
        None => StatsResponse {
            ok: false,
            error: Some(format!("drive {did} not mounted")),
            stats: None,
        },
        Some(fs) => StatsResponse {
            ok: true,
            error: None,
            stats: Some(fs.stats()),
        },
    };
    let json = serde_json::to_string(&resp).unwrap_or_else(|_| "{\"ok\":false}".to_string());
    to_jstring(&mut env, &json)
}

#[no_mangle]
pub extern "system" fn Java_com_spookymallard_wblk_nativecore_WblkNative_nativeRunBenchmark(
    mut env: JNIEnv,
    _cls: JClass,
    server_addr: JString,
    drive_id: jint,
    pubkey: JString,
    tofu: jboolean,
    known_servers_path: JString,
    size_mb: jint,
    window_blocks: jint,
    prefetch: jboolean,
) -> jstring {
    let addr = jstr(&mut env, server_addr);
    let pk = jstr(&mut env, pubkey);
    let ks = jstr(&mut env, known_servers_path);
    let use_tofu = tofu != JNI_FALSE;
    let use_prefetch = prefetch != JNI_FALSE;
    let did = drive_id.max(0) as u16;
    let win = (window_blocks.max(1) as usize).min(128);
    let mb = size_mb.clamp(4, 64) as usize;

    let res = (|| -> Result<BenchResponse, String> {
        let cfg = build_client_config(&addr, did, &pk, use_tofu, &ks, win)?;
        let hs_t0 = Instant::now();
        let client = Arc::new(WblkClient::connect(cfg).map_err(|e| e.to_string())?);
        if client.info().file_mode {
            return Err("Drive is exported in FILE-SHARE mode; benchmark applies to raw block mode only".to_string());
        }
        let handshake_ms = hs_t0.elapsed().as_secs_f64() * 1000.0;

        let store: Arc<dyn BlockStore> = if use_prefetch {
            Arc::new(PrefetchBlockStore::new(client))
        } else {
            client
        };

        let mut phases = Vec::new();
        let seq_blocks = (mb * 1024 * 1024) / BLOCK_SIZE;

        // Seq 1 MB Read
        let before = store.stats();
        let mut buf_1m = vec![AlignedBlock::zeroed(); 256];
        let mut lats = Vec::new();
        let t0 = Instant::now();
        let mut done = 0usize;
        while done < seq_blocks {
            let n = (seq_blocks - done).min(256);
            let op_t = Instant::now();
            store
                .read_blocks(done as u32, &mut buf_1m[..n])
                .map_err(|e| e.to_string())?;
            lats.push(op_t.elapsed().as_secs_f64() * 1000.0);
            done += n;
        }
        let dt = t0.elapsed().as_secs_f64().max(1e-9);
        let after = store.stats();
        lats.sort_by(|a, b| a.partial_cmp(b).unwrap());
        let avg = lats.iter().sum::<f64>() / lats.len().max(1) as f64;
        let p95 = lats[((lats.len().saturating_sub(1)) as f64 * 0.95) as usize];
        phases.push(BenchPhase {
            name: "Seq 1 MB Read".to_string(),
            mb_per_sec: (seq_blocks * BLOCK_SIZE) as f64 / (1024.0 * 1024.0) / dt,
            ops_per_sec: lats.len() as f64 / dt,
            avg_ms: avg,
            p95_ms: p95,
            nacks: after.nacks_sent.saturating_sub(before.nacks_sent),
        });

        // Rand 4 KB Read (150 ops)
        let before2 = store.stats();
        let mut one = [AlignedBlock::zeroed(); 1];
        let mut lats2 = Vec::with_capacity(150);
        let mut rng = 0x9E37_79B9_7F4A_7C15u64;
        let t1 = Instant::now();
        for _ in 0..150 {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            let lba = (rng as usize % seq_blocks.max(1)) as u32;
            let op_t = Instant::now();
            store.read_blocks(lba, &mut one).map_err(|e| e.to_string())?;
            lats2.push(op_t.elapsed().as_secs_f64() * 1000.0);
        }
        let dt2 = t1.elapsed().as_secs_f64().max(1e-9);
        let after2 = store.stats();
        lats2.sort_by(|a, b| a.partial_cmp(b).unwrap());
        let avg2 = lats2.iter().sum::<f64>() / lats2.len().max(1) as f64;
        let p95_2 = lats2[((lats2.len().saturating_sub(1)) as f64 * 0.95) as usize];
        phases.push(BenchPhase {
            name: "Rand 4 KB Read".to_string(),
            mb_per_sec: (150 * BLOCK_SIZE) as f64 / (1024.0 * 1024.0) / dt2,
            ops_per_sec: 150.0 / dt2,
            avg_ms: avg2,
            p95_ms: p95_2,
            nacks: after2.nacks_sent.saturating_sub(before2.nacks_sent),
        });

        Ok(BenchResponse {
            ok: true,
            error: None,
            handshake_ms,
            phases,
        })
    })();

    let resp = match res {
        Ok(r) => r,
        Err(e) => BenchResponse {
            ok: false,
            error: Some(e),
            handshake_ms: 0.0,
            phases: Vec::new(),
        },
    };
    let json = serde_json::to_string(&resp).unwrap_or_else(|_| "{\"ok\":false}".to_string());
    to_jstring(&mut env, &json)
}

#[no_mangle]
pub extern "system" fn Java_com_spookymallard_wblk_nativecore_WblkNative_nativeOpenFile(
    mut env: JNIEnv,
    _cls: JClass,
    drive_id: jint,
    doc_id: JString,
    read: jboolean,
    write: jboolean,
    create: jboolean,
    truncate: jboolean,
) -> jstring {
    let did = drive_id.max(0) as u16;
    let doc = jstr(&mut env, doc_id);
    let fs_opt = mounts_map().lock().unwrap().get(&did).cloned();

    let resp = match fs_opt {
        None => OpenFileResponse {
            ok: false,
            error: Some(format!("drive {did} not mounted")),
            handle_id: 0,
            size: 0,
        },
        Some(fs) => match fs.open_file(
            &doc,
            read != JNI_FALSE,
            write != JNI_FALSE,
            create != JNI_FALSE,
            truncate != JNI_FALSE,
        ) {
            Ok((handle_id, size)) => OpenFileResponse {
                ok: true,
                error: None,
                handle_id,
                size,
            },
            Err(e) => OpenFileResponse {
                ok: false,
                error: Some(e.to_string()),
                handle_id: 0,
                size: 0,
            },
        },
    };
    let json = serde_json::to_string(&resp).unwrap_or_else(|_| "{\"ok\":false}".to_string());
    to_jstring(&mut env, &json)
}

#[no_mangle]
pub extern "system" fn Java_com_spookymallard_wblk_nativecore_WblkNative_nativeCloseFile(
    _env: JNIEnv,
    _cls: JClass,
    drive_id: jint,
    handle_id: jint,
) -> jboolean {
    let did = drive_id.max(0) as u16;
    let hid = handle_id.max(0) as u32;
    let fs_opt = mounts_map().lock().unwrap().get(&did).cloned();
    let ok = fs_opt.is_some_and(|fs| fs.close_file(hid).is_ok());
    if ok { JNI_TRUE } else { JNI_FALSE }
}

#[no_mangle]
pub extern "system" fn Java_com_spookymallard_wblk_nativecore_WblkNative_nativeReadHandle(
    env: JNIEnv,
    _cls: JClass,
    drive_id: jint,
    handle_id: jint,
    offset: jlong,
    length: jint,
) -> jbyteArray {
    let did = drive_id.max(0) as u16;
    let hid = handle_id.max(0) as u32;
    let off = offset.max(0) as u64;
    let len = length.max(0) as usize;
    let fs_opt = mounts_map().lock().unwrap().get(&did).cloned();
    let Some(fs) = fs_opt else {
        return std::ptr::null_mut();
    };
    match fs.read_handle(hid, off, len) {
        Ok(bytes) => env
            .byte_array_from_slice(&bytes)
            .map(JByteArray::into_raw)
            .unwrap_or(std::ptr::null_mut()),
        Err(_) => std::ptr::null_mut(),
    }
}

#[no_mangle]
pub extern "system" fn Java_com_spookymallard_wblk_nativecore_WblkNative_nativeWriteHandle(
    env: JNIEnv,
    _cls: JClass,
    drive_id: jint,
    handle_id: jint,
    offset: jlong,
    data: JByteArray,
    length: jint,
) -> jint {
    let did = drive_id.max(0) as u16;
    let hid = handle_id.max(0) as u32;
    let off = offset.max(0) as u64;
    let want_len = length.max(0) as usize;
    let fs_opt = mounts_map().lock().unwrap().get(&did).cloned();
    let Some(fs) = fs_opt else {
        return -1;
    };
    let Ok(raw) = env.convert_byte_array(&data) else {
        return -1;
    };
    let send_len = want_len.min(raw.len());
    match fs.write_handle(hid, off, &raw[..send_len]) {
        Ok(_) => send_len as jint,
        Err(_) => -1,
    }
}

#[no_mangle]
pub extern "system" fn Java_com_spookymallard_wblk_nativecore_WblkNative_nativeFsyncHandle(
    _env: JNIEnv,
    _cls: JClass,
    drive_id: jint,
    handle_id: jint,
) -> jboolean {
    let did = drive_id.max(0) as u16;
    let hid = handle_id.max(0) as u32;
    let fs_opt = mounts_map().lock().unwrap().get(&did).cloned();
    let ok = fs_opt.is_some_and(|fs| fs.fsync_handle(hid).is_ok());
    if ok { JNI_TRUE } else { JNI_FALSE }
}

#[no_mangle]
pub extern "system" fn Java_com_spookymallard_wblk_nativecore_WblkNative_nativeCreateFile(
    mut env: JNIEnv,
    _cls: JClass,
    drive_id: jint,
    parent_doc_id: JString,
    name: JString,
) -> jstring {
    let did = drive_id.max(0) as u16;
    let parent = jstr(&mut env, parent_doc_id);
    let fname = jstr(&mut env, name);
    let fs_opt = mounts_map().lock().unwrap().get(&did).cloned();
    let resp = match fs_opt {
        None => MutateEntryResponse {
            ok: false,
            error: Some(format!("drive {did} not mounted")),
            already_exists: false,
            entry: None,
        },
        Some(fs) => match fs.create_file(&parent, &fname) {
            Ok(entry) => MutateEntryResponse {
                ok: true,
                error: None,
                already_exists: false,
                entry: Some(entry),
            },
            Err(e) => MutateEntryResponse {
                ok: false,
                already_exists: matches!(e, ClientError::RemoteFile(FileStatus::AlreadyExists)),
                error: Some(e.to_string()),
                entry: None,
            },
        },
    };
    let json = serde_json::to_string(&resp).unwrap_or_else(|_| "{\"ok\":false}".to_string());
    to_jstring(&mut env, &json)
}

#[no_mangle]
pub extern "system" fn Java_com_spookymallard_wblk_nativecore_WblkNative_nativeMkdir(
    mut env: JNIEnv,
    _cls: JClass,
    drive_id: jint,
    parent_doc_id: JString,
    name: JString,
) -> jstring {
    let did = drive_id.max(0) as u16;
    let parent = jstr(&mut env, parent_doc_id);
    let dname = jstr(&mut env, name);
    let fs_opt = mounts_map().lock().unwrap().get(&did).cloned();
    let resp = match fs_opt {
        None => MutateEntryResponse {
            ok: false,
            error: Some(format!("drive {did} not mounted")),
            already_exists: false,
            entry: None,
        },
        Some(fs) => match fs.mkdir(&parent, &dname) {
            Ok(entry) => MutateEntryResponse {
                ok: true,
                error: None,
                already_exists: false,
                entry: Some(entry),
            },
            Err(e) => MutateEntryResponse {
                ok: false,
                already_exists: matches!(e, ClientError::RemoteFile(FileStatus::AlreadyExists)),
                error: Some(e.to_string()),
                entry: None,
            },
        },
    };
    let json = serde_json::to_string(&resp).unwrap_or_else(|_| "{\"ok\":false}".to_string());
    to_jstring(&mut env, &json)
}

#[no_mangle]
pub extern "system" fn Java_com_spookymallard_wblk_nativecore_WblkNative_nativeDeleteEntry(
    mut env: JNIEnv,
    _cls: JClass,
    drive_id: jint,
    doc_id: JString,
    recursive: jboolean,
) -> jstring {
    let did = drive_id.max(0) as u16;
    let doc = jstr(&mut env, doc_id);
    let fs_opt = mounts_map().lock().unwrap().get(&did).cloned();
    let resp = match fs_opt {
        None => BasicResponse {
            ok: false,
            error: Some(format!("drive {did} not mounted")),
        },
        Some(fs) => match fs.delete_entry(&doc, recursive != JNI_FALSE) {
            Ok(()) => BasicResponse {
                ok: true,
                error: None,
            },
            Err(e) => BasicResponse {
                ok: false,
                error: Some(e.to_string()),
            },
        },
    };
    let json = serde_json::to_string(&resp).unwrap_or_else(|_| "{\"ok\":false}".to_string());
    to_jstring(&mut env, &json)
}

#[no_mangle]
pub extern "system" fn Java_com_spookymallard_wblk_nativecore_WblkNative_nativeRenameEntry(
    mut env: JNIEnv,
    _cls: JClass,
    drive_id: jint,
    doc_id: JString,
    new_name: JString,
) -> jstring {
    let did = drive_id.max(0) as u16;
    let doc = jstr(&mut env, doc_id);
    let nname = jstr(&mut env, new_name);
    let fs_opt = mounts_map().lock().unwrap().get(&did).cloned();
    let resp = match fs_opt {
        None => MutateEntryResponse {
            ok: false,
            error: Some(format!("drive {did} not mounted")),
            already_exists: false,
            entry: None,
        },
        Some(fs) => match fs.rename_entry(&doc, &nname) {
            Ok(entry) => MutateEntryResponse {
                ok: true,
                error: None,
                already_exists: false,
                entry: Some(entry),
            },
            Err(e) => MutateEntryResponse {
                ok: false,
                already_exists: matches!(e, ClientError::RemoteFile(FileStatus::AlreadyExists)),
                error: Some(e.to_string()),
                entry: None,
            },
        },
    };
    let json = serde_json::to_string(&resp).unwrap_or_else(|_| "{\"ok\":false}".to_string());
    to_jstring(&mut env, &json)
}

#[no_mangle]
pub extern "system" fn Java_com_spookymallard_wblk_nativecore_WblkNative_nativeStatFs(
    mut env: JNIEnv,
    _cls: JClass,
    drive_id: jint,
) -> jstring {
    let did = drive_id.max(0) as u16;
    let fs_opt = mounts_map().lock().unwrap().get(&did).cloned();
    let resp = match fs_opt {
        None => StatFsResponse {
            ok: false,
            error: Some(format!("drive {did} not mounted")),
            total_bytes: 0,
            free_bytes: 0,
            avail_bytes: 0,
        },
        Some(fs) => match fs.statfs() {
            Ok((total_bytes, free_bytes, avail_bytes)) => StatFsResponse {
                ok: true,
                error: None,
                total_bytes,
                free_bytes,
                avail_bytes,
            },
            Err(e) => StatFsResponse {
                ok: false,
                error: Some(e.to_string()),
                total_bytes: 0,
                free_bytes: 0,
                avail_bytes: 0,
            },
        },
    };
    let json = serde_json::to_string(&resp).unwrap_or_else(|_| "{\"ok\":false}".to_string());
    to_jstring(&mut env, &json)
}
