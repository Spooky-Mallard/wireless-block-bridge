# Wireless Block Bridge — Linux Desktop GUI (`GTK4 + Libadwaita`)

Native **GTK4 + Libadwaita** desktop console (`wblk-server-gui`) paired with a compiled Rust WBLK v1 protocol helper (`wblk-gui-helper`) for Debian/Ubuntu (`x86_64`). Implements the shared **Precision Storage Console** design system (`/design-system/tokens.json` & `/design-system/DESIGN_PATTERNS.md`).

## Architecture
- **Frontend (`ui/wblk_gui.py` + `assets/style.css`):** Native GTK4 (`4.24`) + Libadwaita (`1.10`) UI with Pango/HarfBuzz subpixel typography, native `Gtk.Switch` controls, `Adw.HeaderBar`, `Adw.ToastOverlay`, and custom dark obsidian/cyan styling.
- **Rust Helper (`src/` -> `wblk-gui-helper`):** Reuses `wblk-server` crates directly for Ed25519 identity management, X25519 + AES-256-GCM handshakes, encrypted UDP benchmarking, `MountGuard` drive scanning, and `~/.config/wblk/known_servers` (`0600`) pinning.
- **Server Engine (`wblk-server`):** Spawned directly for rootless `--test-image` hosting or via `pkexec` for exporting raw unmounted `/dev/...` drives.

## Build & Run

```bash
cd /home/spooky/Projects/wireless-block-bridge/server-linux/gui-linux
cargo test
cargo build --release
./ui/wblk_gui.py
```

## Build `.deb` Package (`amd64`)

```bash
./scripts/make_deb.sh
# Outputs: ./dist/wireless-block-bridge-server_1.0.0_amd64.deb
```

Install locally:
```bash
sudo dpkg -i ./dist/wireless-block-bridge-server_1.0.0_amd64.deb
```
