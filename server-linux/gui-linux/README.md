# Wireless Block Bridge — Linux Desktop GUI (`wblk-server-gui`)

Native `x86_64` Debian/Ubuntu desktop console for **Wireless Block Bridge (`WBLK` v1)** implementing the shared **Precision Storage Console** design system (`/design-system/tokens.json` & `/design-system/DESIGN_PATTERNS.md`).

## Features
- **First-Run & Connection Setup Wizard:** Auto-opens on first run (and accessible via **"Setup Connection..."** in the sidebar) for either hosting this Linux machine or connecting as a client to another WBLK host (such as `wblk-server-mac`).
- **Host Server & Local Drives:** Discovers local unmounted drives (`Sage Cradle 2`, `Sage's Cradle`, `New Volume`, etc.) with `MountGuard` safety protection against mounted OS partitions, supports `pkexec` elevation for raw `/dev/...` exports and rootless `--test-image` hosting, plus one-click `setup_net.sh` 16 MB UDP buffer checks/tuning.
- **Remote Drives & Encrypted Benchmark:** Connects to remote WBLK v1 endpoints over UDP with TOFU or pinned Ed25519 keys, inspects remote drive catalogs, and runs sequential & random 4 KB encrypted UDP benchmarks (`MB/s`, `IOPS`, `avg/p50/p95/p99 ms`, NACKs, loss %).
- **Live Server Telemetry & Security/Trust:** Streams real-time throughput and security drop counters from `wblk-server`, displays persistent `Pin PubKey` (`~/.config/wblk/server_ed25519.key`), and manages `~/.config/wblk/known_servers` (`0600`).
- **Activity & Logs:** Live filterable monospace log viewer with Copy All and Clear controls.

## Build & Run

```bash
cd /home/spooky/Projects/wireless-block-bridge/server-linux/gui-linux
cargo test
cargo build --release
./target/release/wblk-server-gui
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
