//! Local server process manager, drive discovery, LAN IP detection,
//! sysctl UDP buffer checking/tuning, and live telemetry parsing.

use std::collections::VecDeque;
use std::fs;
use std::io::{BufRead, BufReader};
use std::net::UdpSocket;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::Sender;
use std::time::{SystemTime, UNIX_EPOCH};

use wblk_server::crypto::IdentityKey;
use wblk_server::storage::discover_local_drives;

use crate::wblk_client::{BenchmarkReport, RemoteProbeResult};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogLevel {
    Info,
    Warn,
    Error,
    Success,
}

#[derive(Debug, Clone)]
pub struct LogEntry {
    pub timestamp: String,
    pub source: String,
    pub level: LogLevel,
    pub message: String,
}

#[derive(Debug, Clone, Default)]
pub struct HostTelemetry {
    pub read_mb_s: f64,
    pub write_mb_s: f64,
    pub nack_retx: u64,
    pub nack_pct: f64,
    pub ring_misses: u64,
    pub auth_failures: u64,
    pub replays_dropped: u64,
    pub sessions: usize,
    pub key_fingerprint: String,
    pub read_history: VecDeque<f64>,
    pub write_history: VecDeque<f64>,
}

#[derive(Debug, Clone)]
pub struct LocalDriveItem {
    pub path: PathBuf,
    pub label: String,
    pub size_bytes: u64,
    pub is_partition: bool,
    pub protected_reason: Option<String>,
    pub selected: bool,
}

#[derive(Debug, Clone)]
pub struct NetBufferStatus {
    pub rmem_max: u64,
    pub wmem_max: u64,
    pub netdev_max_backlog: u64,
    pub tuned: bool,
}

#[derive(Debug, Clone)]
pub enum BackendEvent {
    Log(LogEntry),
    Metrics(HostTelemetry),
    SessionConnected {
        peer: String,
        drive_id: u16,
        label: String,
        fingerprint: String,
    },
    ServerStopped(Option<i32>),
    NetBuffersChecked(NetBufferStatus),
    RemoteProbeDone(Result<RemoteProbeResult, String>),
    BenchmarkProgress(String),
    BenchmarkDone(Result<BenchmarkReport, String>),
}

pub fn now_hms() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let h = (secs / 3600) % 24;
    let m = (secs / 60) % 60;
    let s = secs % 60;
    format!("{h:02}:{m:02}:{s:02}")
}

pub fn make_log(source: &str, level: LogLevel, message: impl Into<String>) -> LogEntry {
    LogEntry {
        timestamp: now_hms(),
        source: source.to_string(),
        level,
        message: message.into(),
    }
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
    // Check PATH via `which`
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

pub fn scan_local_drives(prev: &[LocalDriveItem]) -> Vec<LocalDriveItem> {
    let mut discovered = discover_local_drives();
    discovered.sort_by(|a, b| {
        let a_safe = a.protected_reason.is_none();
        let b_safe = b.protected_reason.is_none();
        b_safe
            .cmp(&a_safe)
            .then_with(|| b.is_partition.cmp(&a.is_partition))
            .then_with(|| b.size_bytes.cmp(&a.size_bytes))
            .then_with(|| a.kname.cmp(&b.kname))
    });

    discovered
        .into_iter()
        .map(|d| {
            let label = d.label.unwrap_or_else(|| d.kname.clone());
            let prev_sel = prev.iter().find(|p| p.path == d.path).map(|p| p.selected);
            let default_sel = d.protected_reason.is_none()
                && d.is_partition
                && d.size_bytes >= 10 * 1024 * 1024 * 1024
                && !label.eq_ignore_ascii_case("Windows");
            let is_protected = d.protected_reason.is_some();
            LocalDriveItem {
                path: d.path,
                label,
                size_bytes: d.size_bytes,
                is_partition: d.is_partition,
                protected_reason: d.protected_reason,
                selected: if is_protected {
                    false
                } else {
                    prev_sel.unwrap_or(default_sel)
                },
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

#[derive(Debug, Clone)]
pub enum HostTarget {
    Devices(Vec<PathBuf>),
    TestImage { path: PathBuf, size_mb: u64 },
}

pub struct ServerController {
    child: Option<Child>,
    used_pkexec: bool,
}

impl Default for ServerController {
    fn default() -> Self {
        Self::new()
    }
}

impl ServerController {
    pub fn new() -> Self {
        Self {
            child: None,
            used_pkexec: false,
        }
    }

    pub fn is_running(&self) -> bool {
        self.child.is_some()
    }

    pub fn mark_stopped(&mut self) {
        self.child = None;
        self.used_pkexec = false;
    }

    pub fn start(
        &mut self,
        server_bin: &Path,
        bind_port: u16,
        read_only: bool,
        identity_key_path: &Path,
        target: HostTarget,
        tx: Sender<BackendEvent>,
    ) -> Result<(), String> {
        if self.child.is_some() {
            return Err("server is already running".to_string());
        }

        let mut args: Vec<String> = Vec::new();
        let needs_root = match &target {
            HostTarget::Devices(devs) => {
                if devs.is_empty() {
                    return Err("select at least one safe unmounted drive to export".to_string());
                }
                for d in devs {
                    args.push("--device".to_string());
                    args.push(d.display().to_string());
                }
                unsafe { libc::geteuid() != 0 }
            }
            HostTarget::TestImage { path, size_mb } => {
                args.push("--test-image".to_string());
                args.push(path.display().to_string());
                args.push("--test-image-size-mb".to_string());
                args.push(size_mb.to_string());
                false
            }
        };

        args.push("--bind".to_string());
        args.push(format!("0.0.0.0:{bind_port}"));
        args.push("--identity-key".to_string());
        args.push(identity_key_path.display().to_string());
        args.push("--metrics-interval-ms".to_string());
        args.push("1000".to_string());
        if read_only {
            args.push("--read-only".to_string());
        }

        let mut cmd = if needs_root {
            let mut c = Command::new("pkexec");
            c.arg(server_bin);
            c.args(&args);
            c
        } else {
            let mut c = Command::new(server_bin);
            c.args(&args);
            c
        };

        cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
        let _ = tx.send(BackendEvent::Log(make_log(
            "Server",
            LogLevel::Info,
            format!(
                "Launching {}{} {}",
                if needs_root { "pkexec " } else { "" },
                server_bin.display(),
                args.join(" ")
            ),
        )));

        let mut child = cmd
            .spawn()
            .map_err(|e| format!("failed to spawn wblk-server: {e}"))?;

        let stdout = child.stdout.take();
        let stderr = child.stderr.take();
        self.used_pkexec = needs_root;
        self.child = Some(child);

        if let Some(out) = stdout {
            let tx_out = tx.clone();
            std::thread::spawn(move || {
                let reader = BufReader::new(out);
                for line in reader.lines().map_while(Result::ok) {
                    if let Some(m) = parse_metrics_line(&line) {
                        let _ = tx_out.send(BackendEvent::Metrics(m));
                    } else if let Some((peer, drive_id, label, fp)) = parse_session_line(&line) {
                        let _ = tx_out.send(BackendEvent::SessionConnected {
                            peer,
                            drive_id,
                            label,
                            fingerprint: fp,
                        });
                        let _ = tx_out.send(BackendEvent::Log(make_log(
                            "Server",
                            LogLevel::Success,
                            line,
                        )));
                    } else {
                        let lvl = if line.contains("[Hint]") {
                            LogLevel::Warn
                        } else {
                            LogLevel::Info
                        };
                        let _ = tx_out.send(BackendEvent::Log(make_log("Server", lvl, line)));
                    }
                }
            });
        }

        if let Some(err) = stderr {
            let tx_err = tx;
            std::thread::spawn(move || {
                let reader = BufReader::new(err);
                for line in reader.lines().map_while(Result::ok) {
                    let _ = tx_err.send(BackendEvent::Log(make_log(
                        "Server",
                        LogLevel::Error,
                        line,
                    )));
                }
            });
        }

        Ok(())
    }

    pub fn poll_exit(&mut self) -> Option<Option<i32>> {
        let child = self.child.as_mut()?;
        match child.try_wait() {
            Ok(Some(status)) => {
                let code = status.code();
                self.mark_stopped();
                Some(code)
            }
            Ok(None) => None,
            Err(_) => {
                self.mark_stopped();
                Some(None)
            }
        }
    }

    pub fn stop(&mut self, tx: &Sender<BackendEvent>) {
        if let Some(mut child) = self.child.take() {
            let pid = child.id() as libc::pid_t;
            let rc = unsafe { libc::kill(pid, libc::SIGTERM) };
            if rc != 0 && self.used_pkexec {
                // `pkexec` is setuid root, so unprivileged SIGTERM returns EPERM;
                // terminate the child cleanly via pkexec pkill/kill.
                let tx_stop = tx.clone();
                std::thread::spawn(move || {
                    let _ = Command::new("pkexec")
                        .args(["kill", "-TERM", &pid.to_string()])
                        .status();
                    let _ = tx_stop.send(BackendEvent::Log(make_log(
                        "Server",
                        LogLevel::Info,
                        format!("Sent SIGTERM to elevated server PID {pid}"),
                    )));
                });
            }
            for _ in 0..20 {
                if let Ok(Some(st)) = child.try_wait() {
                    self.used_pkexec = false;
                    let _ = tx.send(BackendEvent::ServerStopped(st.code()));
                    return;
                }
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
            if !self.used_pkexec {
                let _ = child.kill();
                let code = child.wait().ok().and_then(|s| s.code());
                let _ = tx.send(BackendEvent::ServerStopped(code));
            } else {
                let tx_wait = tx.clone();
                std::thread::spawn(move || {
                    let code = child.wait().ok().and_then(|s| s.code());
                    let _ = tx_wait.send(BackendEvent::ServerStopped(code));
                });
            }
            self.used_pkexec = false;
        }
    }
}

impl Drop for ServerController {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let pid = child.id() as libc::pid_t;
            unsafe {
                libc::kill(pid, libc::SIGTERM);
            }
            let _ = child.try_wait();
        }
    }
}

/// Parses `wblk-server` 2-second/1-second stdout telemetry line:
/// `[WBLK] Read:  12.34 MB/s | Write:   0.50 MB/s | NACK Retx: 2 ( 0.15%) | Ring Miss: 0 | Auth/Replay Drop: 1/3 | Sessions: 1 | KeyFP: 0123456789abcdef`
pub fn parse_metrics_line(line: &str) -> Option<HostTelemetry> {
    let trimmed = line.trim();
    if !trimmed.starts_with("[WBLK] Read:") {
        return None;
    }

    let mut out = HostTelemetry::default();
    for segment in trimmed.split('|') {
        let s = segment.trim();
        if let Some(rest) = s.strip_prefix("[WBLK] Read:") {
            if let Some(num) = rest.split_whitespace().next() {
                out.read_mb_s = num.parse().unwrap_or(0.0);
            }
        } else if let Some(rest) = s.strip_prefix("Write:") {
            if let Some(num) = rest.split_whitespace().next() {
                out.write_mb_s = num.parse().unwrap_or(0.0);
            }
        } else if let Some(rest) = s.strip_prefix("NACK Retx:") {
            if let Some((cnt_part, pct_part)) = rest.split_once('(') {
                out.nack_retx = cnt_part.trim().parse().unwrap_or(0);
                let pct_clean = pct_part.trim().trim_end_matches([')', '%', ' ']);
                out.nack_pct = pct_clean.parse().unwrap_or(0.0);
            } else if let Some(cnt) = rest.split_whitespace().next() {
                out.nack_retx = cnt.parse().unwrap_or(0);
            }
        } else if let Some(rest) = s.strip_prefix("Ring Miss:") {
            out.ring_misses = rest.trim().parse().unwrap_or(0);
        } else if let Some(rest) = s.strip_prefix("Auth/Replay Drop:") {
            if let Some((a, r)) = rest.trim().split_once('/') {
                out.auth_failures = a.trim().parse().unwrap_or(0);
                out.replays_dropped = r.trim().parse().unwrap_or(0);
            }
        } else if let Some(rest) = s.strip_prefix("Sessions:") {
            out.sessions = rest.trim().parse().unwrap_or(0);
        } else if let Some(rest) = s.strip_prefix("KeyFP:") {
            out.key_fingerprint = rest.trim().to_string();
        }
    }
    Some(out)
}

/// Parses `[WBLK] Session established with 192.168.100.55:51420 -> drive_id=0 (Sage Cradle 2) KeyFP=0123abcd...`
pub fn parse_session_line(line: &str) -> Option<(String, u16, String, String)> {
    let rest = line.trim().strip_prefix("[WBLK] Session established with ")?;
    let (peer, rhs) = rest.split_once(" -> drive_id=")?;
    let (id_str, after_id) = rhs.split_once(" (")?;
    let (label, after_lbl) = after_id.split_once(") KeyFP=")?;
    Some((
        peer.trim().to_string(),
        id_str.trim().parse().ok()?,
        label.to_string(),
        after_lbl.trim().to_string(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_wblk_server_metrics_and_session_lines() {
        let mline = "[WBLK] Read:  45.25 MB/s | Write:  12.50 MB/s | NACK Retx: 3 ( 0.42%) | Ring Miss: 1 | Auth/Replay Drop: 2/5 | Sessions: 1 | KeyFP: deadbeefcafebabe";
        let m = parse_metrics_line(mline).unwrap();
        assert!((m.read_mb_s - 45.25).abs() < 0.001);
        assert!((m.write_mb_s - 12.50).abs() < 0.001);
        assert_eq!(m.nack_retx, 3);
        assert!((m.nack_pct - 0.42).abs() < 0.001);
        assert_eq!(m.ring_misses, 1);
        assert_eq!(m.auth_failures, 2);
        assert_eq!(m.replays_dropped, 5);
        assert_eq!(m.sessions, 1);
        assert_eq!(m.key_fingerprint, "deadbeefcafebabe");

        let sline = "[WBLK] Session established with 192.168.100.42:55123 -> drive_id=1 (Sage's Cradle) KeyFP=aabbccdd11223344";
        let (peer, did, lbl, fp) = parse_session_line(sline).unwrap();
        assert_eq!(peer, "192.168.100.42:55123");
        assert_eq!(did, 1);
        assert_eq!(lbl, "Sage's Cradle");
        assert_eq!(fp, "aabbccdd11223344");
    }
}
