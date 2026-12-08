//! Local drive discovery, LAN IP detection, sysctl UDP buffer checking, and server binary lookup.

use std::fs;
use std::net::UdpSocket;
use std::path::PathBuf;
use std::process::Command;

use serde::Serialize;
use wblk_server::crypto::IdentityKey;
use wblk_server::storage::discover_local_drives;

#[derive(Debug, Clone, Serialize)]
pub struct LocalDriveItem {
    pub path: String,
    pub kname: String,
    pub label: String,
    pub size_bytes: u64,
    pub is_partition: bool,
    pub protected_reason: Option<String>,
    pub default_selected: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct NetBufferStatus {
    pub rmem_max: u64,
    pub wmem_max: u64,
    pub netdev_max_backlog: u64,
    pub tuned: bool,
}

pub fn detect_lan_ipv4() -> String {
    if let Ok(sock) = UdpSocket::bind("0.0.0.0:0") {
        if sock.connect("1.1.1.1:80").is_ok() {
            if let Ok(addr) = sock.local_addr() {
                let ip = addr.ip().to_string();
                if ip != "0.0.0.0" && !ip.starts_with("127.") {
                    return ip;
                }
            }
        }
    }
    if let Ok(out) = Command::new("ip").args(["-4", "-br", "addr"]).output() {
        let text = String::from_utf8_lossy(&out.stdout);
        for line in text.lines() {
            let mut parts = line.split_whitespace();
            let iface = parts.next().unwrap_or("");
            let state = parts.next().unwrap_or("");
            let cidr = parts.next().unwrap_or("");
            if iface != "lo" && state == "UP" {
                if let Some((ip, _)) = cidr.split_once('/') {
                    return ip.to_string();
                }
            }
        }
    }
    "127.0.0.1".to_string()
}

pub fn find_wblk_server_bin() -> Option<PathBuf> {
    let mut candidates = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join("wblk-server"));
            if let Some(target_dir) = dir.parent() {
                if let Some(gui_dir) = target_dir.parent() {
                    if let Some(server_dir) = gui_dir.parent() {
                        candidates.push(server_dir.join("target/release/wblk-server"));
                        candidates.push(server_dir.join("target/debug/wblk-server"));
                    }
                }
            }
        }
    }
    candidates.push(PathBuf::from("/usr/local/bin/wblk-server"));
    candidates.push(PathBuf::from("/usr/bin/wblk-server"));
    candidates.push(PathBuf::from(
        "/home/spooky/Projects/wireless-block-bridge/server-linux/target/release/wblk-server",
    ));
    candidates.push(PathBuf::from(
        "/home/spooky/Projects/wireless-block-bridge/server-linux/target/debug/wblk-server",
    ));

    for c in candidates {
        if c.is_file() {
            return Some(c);
        }
    }
    if let Ok(out) = Command::new("which").arg("wblk-server").output() {
        if out.status.success() {
            let p = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
            if p.is_file() {
                return Some(p);
            }
        }
    }
    None
}

pub fn find_setup_net_script() -> Option<PathBuf> {
    let mut candidates = vec![
        PathBuf::from("/usr/local/share/wireless-block-bridge/setup_net.sh"),
        PathBuf::from(
            "/home/spooky/Projects/wireless-block-bridge/server-linux/scripts/setup_net.sh",
        ),
    ];
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            if let Some(p) = dir.parent().and_then(|d| d.parent()).and_then(|d| d.parent()) {
                candidates.push(p.join("scripts/setup_net.sh"));
            }
        }
    }
    candidates.into_iter().find(|p| p.is_file())
}

pub fn check_net_buffers() -> NetBufferStatus {
    let read_u64 = |path: &str| -> u64 {
        fs::read_to_string(path)
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0)
    };
    let rmem_max = read_u64("/proc/sys/net/core/rmem_max");
    let wmem_max = read_u64("/proc/sys/net/core/wmem_max");
    let netdev_max_backlog = read_u64("/proc/sys/net/core/netdev_max_backlog");
    let tuned = rmem_max >= 16_777_216 && wmem_max >= 16_777_216;
    NetBufferStatus {
        rmem_max,
        wmem_max,
        netdev_max_backlog,
        tuned,
    }
}

fn is_rotational_device(kname: &str) -> bool {
    let sys_entry = PathBuf::from("/sys/class/block").join(kname);
    let direct = sys_entry.join("queue/rotational");
    if let Ok(s) = fs::read_to_string(&direct) {
        return s.trim() == "1";
    }
    if let Ok(canon) = fs::canonicalize(&sys_entry) {
        if let Some(parent) = canon.parent() {
            if let Ok(s) = fs::read_to_string(parent.join("queue/rotational")) {
                return s.trim() == "1";
            }
        }
    }
    false
}

pub fn scan_local_drives() -> Vec<LocalDriveItem> {
    let mut discovered = discover_local_drives();
    discovered.sort_by(|a, b| {
        let a_safe = a.protected_reason.is_none();
        let b_safe = b.protected_reason.is_none();
        let a_rot = is_rotational_device(&a.kname);
        let b_rot = is_rotational_device(&b.kname);
        b_safe
            .cmp(&a_safe)
            .then_with(|| b.is_partition.cmp(&a.is_partition))
            .then_with(|| a_rot.cmp(&b_rot))
            .then_with(|| b.size_bytes.cmp(&a.size_bytes))
            .then_with(|| a.kname.cmp(&b.kname))
    });

    discovered
        .into_iter()
        .map(|d| {
            let label = d.label.unwrap_or_else(|| d.kname.clone());
            let default_selected = d.protected_reason.is_none()
                && d.is_partition
                && d.size_bytes >= 10 * 1024 * 1024 * 1024
                && !label.eq_ignore_ascii_case("Windows");
            LocalDriveItem {
                path: d.path.display().to_string(),
                kname: d.kname,
                label,
                size_bytes: d.size_bytes,
                is_partition: d.is_partition,
                protected_reason: d.protected_reason,
                default_selected,
            }
        })
        .collect()
}

pub fn load_or_create_server_pubkey() -> Result<(PathBuf, String), String> {
    let path = IdentityKey::default_path();
    let key = IdentityKey::load_or_generate(&path)
        .map_err(|e| format!("failed to load/create Ed25519 key: {e}"))?;
    Ok((path, key.public_key_base64()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scans_local_drives_with_mount_guard() {
        let items = scan_local_drives();
        assert!(!items.is_empty());
        assert!(items.iter().any(|d| d.protected_reason.is_some()));

        let safe_parts: Vec<&LocalDriveItem> = items
            .iter()
            .filter(|d| d.protected_reason.is_none() && d.is_partition)
            .collect();
        if let (Some(first_hdd), Some(last_ssd)) = (
            safe_parts.iter().position(|d| is_rotational_device(&d.kname)),
            safe_parts.iter().rposition(|d| !is_rotational_device(&d.kname)),
        ) {
            assert!(
                last_ssd < first_hdd,
                "SSD partitions must sort ahead of rotational HDD partitions"
            );
        }
    }
}
