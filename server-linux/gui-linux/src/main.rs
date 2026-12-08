//! Entry point for Wireless Block Bridge Linux Desktop Console (`wblk-server-gui`).

mod app;
mod backend;
mod known_servers;
mod theme;
mod wblk_client;

use std::sync::Arc;

use eframe::egui;

use app::WblkGuiApp;
use backend::{
    check_net_buffers, detect_lan_ipv4, find_setup_net_script, find_wblk_server_bin,
    load_or_create_server_pubkey, scan_local_drives,
};
use theme::build_window_icon_rgba;

fn run_self_check() -> Result<(), String> {
    let lan_ip = detect_lan_ipv4();
    let bin = find_wblk_server_bin();
    let script = find_setup_net_script();
    let bufs = check_net_buffers();
    let drives = scan_local_drives(&[]);
    let (key_path, pubkey) = load_or_create_server_pubkey()?;

    let safe_count = drives.iter().filter(|d| d.protected_reason.is_none()).count();
    println!("=== Wireless Block Bridge Linux GUI Self-Check ===");
    println!("LAN IPv4     : {lan_ip}");
    println!(
        "wblk-server  : {}",
        bin.as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "NOT FOUND".to_string())
    );
    println!(
        "setup_net.sh : {}",
        script
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "NOT FOUND".to_string())
    );
    println!(
        "UDP Buffers  : rmem_max={} wmem_max={} backlog={} tuned={}",
        bufs.rmem_max, bufs.wmem_max, bufs.netdev_max_backlog, bufs.tuned
    );
    println!("Identity Key : {}", key_path.display());
    println!("Pin PubKey   : {pubkey}");
    println!(
        "Local Drives : {} total ({} safe unmounted)",
        drives.len(),
        safe_count
    );
    for d in drives.iter().filter(|d| d.protected_reason.is_none()) {
        println!("  [SAFE] {} ({})", d.path.display(), d.label);
    }
    Ok(())
}

fn main() -> eframe::Result<()> {
    if std::env::args().any(|a| a == "--self-check") {
        if let Err(e) = run_self_check() {
            eprintln!("Self-check failed: {e}");
            std::process::exit(1);
        }
        return Ok(());
    }

    let icon = build_window_icon_rgba();
    let native_options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("Wireless Block Bridge")
            .with_inner_size([1220.0, 780.0])
            .with_min_inner_size([1000.0, 660.0])
            .with_icon(Arc::new(icon)),
        ..Default::default()
    };

    eframe::run_native(
        "Wireless Block Bridge",
        native_options,
        Box::new(|cc| Ok(Box::new(WblkGuiApp::new(cc)))),
    )
}
