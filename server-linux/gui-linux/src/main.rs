//! Compiled Rust JSON helper (`wblk-gui-helper`) for the GTK4 + Libadwaita console.
//! Handles WBLK v1 cryptography, X25519+Ed25519 handshakes, UDP benchmarking,
//! `MountGuard` local drive discovery, and `~/.config/wblk/known_servers` management.

mod backend;
mod known_servers;
mod wblk_client;

use std::env;
use std::process;

use serde::Serialize;

use backend::{
    check_net_buffers, detect_lan_ipv4, find_launch_file_share_script, find_setup_net_script,
    find_wblk_server_bin, load_or_create_server_pubkey, scan_local_drives, LocalDriveItem,
    NetBufferStatus,
};
use known_servers::{parse_pubkey_base64, KnownServerEntry, KnownServers};
use wblk_client::{probe_remote_server, run_remote_benchmark, TrustMode};

#[derive(Serialize)]
struct HelperInfo {
    lan_ip: String,
    identity_key_path: String,
    pubkey_b64: String,
    wblk_server_bin: Option<String>,
    setup_net_script: Option<String>,
    launch_file_share_script: Option<String>,
    net_buffers: NetBufferStatus,
    drives: Vec<LocalDriveItem>,
    known_servers: Vec<KnownServerEntry>,
}

fn print_json<T: Serialize>(val: &T) {
    match serde_json::to_string(val) {
        Ok(s) => println!("{s}"),
        Err(e) => {
            eprintln!("JSON serialization error: {e}");
            process::exit(1);
        }
    }
}

fn fail(msg: &str) -> ! {
    eprintln!("{msg}");
    process::exit(1);
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let cmd = args.get(1).map(|s| s.as_str()).unwrap_or("info");

    match cmd {
        "info" => {
            let lan_ip = detect_lan_ipv4();
            let (id_path, pubkey_b64) = match load_or_create_server_pubkey() {
                Ok(v) => (v.0.display().to_string(), v.1),
                Err(e) => fail(&e),
            };
            let wblk_server_bin = find_wblk_server_bin().map(|p| p.display().to_string());
            let setup_net_script = find_setup_net_script().map(|p| p.display().to_string());
            let launch_file_share_script =
                find_launch_file_share_script().map(|p| p.display().to_string());
            let net_buffers = check_net_buffers();
            let drives = scan_local_drives();
            let known = KnownServers::load(&KnownServers::default_path())
                .map(|k| k.to_json_list())
                .unwrap_or_default();

            print_json(&HelperInfo {
                lan_ip,
                identity_key_path: id_path,
                pubkey_b64,
                wblk_server_bin,
                setup_net_script,
                launch_file_share_script,
                net_buffers,
                drives,
                known_servers: known,
            });
        }
        "scan-drives" => {
            print_json(&scan_local_drives());
        }
        "net-check" => {
            print_json(&check_net_buffers());
        }
        "known-list" => {
            let store = KnownServers::load(&KnownServers::default_path())
                .unwrap_or_else(|e| fail(&format!("failed to read known_servers: {e}")));
            print_json(&store.to_json_list());
        }
        "known-pin" => {
            let endpoint = args.get(2).unwrap_or_else(|| fail("usage: known-pin <endpoint> <pubkey_b64>"));
            let b64 = args.get(3).unwrap_or_else(|| fail("usage: known-pin <endpoint> <pubkey_b64>"));
            let pk = parse_pubkey_base64(b64).unwrap_or_else(|e| fail(&e));
            let mut store = KnownServers::load(&KnownServers::default_path())
                .unwrap_or_else(|e| fail(&format!("failed to load known_servers: {e}")));
            store
                .pin(endpoint, &pk)
                .unwrap_or_else(|e| fail(&format!("failed to save known_servers: {e}")));
            print_json(&store.to_json_list());
        }
        "known-remove" => {
            let endpoint = args
                .get(2)
                .unwrap_or_else(|| fail("usage: known-remove <endpoint>"));
            let mut store = KnownServers::load(&KnownServers::default_path())
                .unwrap_or_else(|e| fail(&format!("failed to load known_servers: {e}")));
            store
                .remove(endpoint)
                .unwrap_or_else(|e| fail(&format!("failed to save known_servers: {e}")));
            print_json(&store.to_json_list());
        }
        "probe" => {
            let endpoint = args
                .get(2)
                .unwrap_or_else(|| fail("usage: probe <endpoint> [--tofu | --pubkey <b64>]"));
            let mut tofu = false;
            let mut explicit_pk: Option<[u8; 32]> = None;
            let mut i = 3;
            while i < args.len() {
                match args[i].as_str() {
                    "--tofu" => tofu = true,
                    "--pubkey" => {
                        let b64 = args.get(i + 1).unwrap_or_else(|| fail("--pubkey requires value"));
                        explicit_pk = Some(parse_pubkey_base64(b64).unwrap_or_else(|e| fail(&e)));
                        i += 1;
                    }
                    other => fail(&format!("unknown flag: {other}")),
                }
                i += 1;
            }

            let mut store = KnownServers::load(&KnownServers::default_path())
                .unwrap_or_else(|e| fail(&format!("failed to load known_servers: {e}")));

            let trust = if let Some(pk) = explicit_pk {
                TrustMode::PinnedKey(pk)
            } else if let Some(pinned) = store.lookup(endpoint.trim()) {
                TrustMode::PinnedKey(pinned)
            } else if tofu {
                TrustMode::TrustOnFirstUse
            } else {
                fail(&format!(
                    "server '{endpoint}' is not in known_servers; enable TOFU or pin its Ed25519 key"
                ));
            };

            let res = probe_remote_server(endpoint, 0, trust).unwrap_or_else(|e| fail(&e));
            store
                .pin(&res.endpoint, &res.server_pubkey)
                .unwrap_or_else(|e| fail(&format!("failed to pin server key: {e}")));
            print_json(&res);
        }
        "bench" => {
            let endpoint = args
                .get(2)
                .unwrap_or_else(|| fail("usage: bench <endpoint> <drive_id> <window> <mib> <read_ahead_0_or_1>"));
            let drive_id: u16 = args
                .get(3)
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            let window: u16 = args
                .get(4)
                .and_then(|s| s.parse().ok())
                .unwrap_or(64);
            let transfer_mib: u64 = args
                .get(5)
                .and_then(|s| s.parse().ok())
                .unwrap_or(16);
            let read_ahead = args.get(6).map(|s| s == "1" || s == "true").unwrap_or(true);

            let store = KnownServers::load(&KnownServers::default_path())
                .unwrap_or_else(|e| fail(&format!("failed to load known_servers: {e}")));
            let pinned_pk = store.lookup(endpoint.trim()).unwrap_or_else(|| {
                fail(&format!(
                    "server '{endpoint}' is not pinned in known_servers; scan/probe first"
                ))
            });

            let report = run_remote_benchmark(
                endpoint,
                pinned_pk,
                drive_id,
                window,
                transfer_mib,
                read_ahead,
                |msg| eprintln!("{msg}"),
            )
            .unwrap_or_else(|e| fail(&e));
            print_json(&report);
        }
        other => fail(&format!("unknown command '{other}'")),
    }
}
