# Wireless Block Bridge — macOS Apple Silicon Client (`client-macos`)

The Apple Silicon (`M4`, macOS Sequoia) Rust client half of **Wireless Block Bridge (`WBLK` v1)**, matching [`../protocol-spec/PROTOCOL.md`](../protocol-spec/PROTOCOL.md) and [`../server-linux`](../server-linux/NETWORK_STATUS.md) bit-for-bit.

## Architecture

- **`wblk-client` library (`src/`):**
  - **Hardware-Accelerated Cryptography (`ring` ARMv8 AES/SHA256):** 1-RTT X25519 ephemeral ECDH, Ed25519 identity signature verification + persistent pinning (`~/.config/wblk/known_servers`), HKDF-SHA256 directional key derivation (`WBLK-v1-c2s`, `WBLK-v1-s2c`, `WBLK-v1-id`), AES-256-GCM AEAD (24-byte header AAD, 16-byte tag, 96-bit nonce), and 256-packet sliding anti-replay window.
  - **High-Throughput UDP Transport (`net.rs`, `window.rs`, `client.rs`):** Auto-tunes `SO_RCVBUF` / `SO_SNDBUF` up to `kern.ipc.maxsockbuf`, maintains up to **128 blocks in flight** in pre-allocated 4,096-byte aligned buffers, emits encrypted `NACK_BITMAP`s immediately on gaps or on a **2 ms timer**, and automatically re-keys near `2^32` packets or after a server restart.
  - **32-Block Sequential Read-Ahead (`prefetch.rs`):** Coalescing + asynchronous lookahead cache (`256` × 4 KB aligned slots) with write-through coherence for fast LLM weight and game asset streaming.
- **`wblk-mount` (`src/bin/wblk-mount.rs`):** Zero-kext, zero-reboot userspace loopback daemon. Defaults to a pure-Rust **NFSv3 + MOUNTv3 TCP loopback server** mounted natively via `/sbin/mount_nfs`, exposing `<drive_label>.img` and `INFO.txt` (optional `--features fuse` enables macFUSE).
- **`wblk-bench` (`src/bin/wblk-bench.rs`):** Direct encrypted UDP benchmark CLI measuring sequential & random **4 KB** and **1 MB** throughput (MB/s, IOPS), RTT latency percentiles (avg/p50/p95/p99), NACK retransmits, and packet loss.

---

## Build & Test (macOS Apple Silicon)

```bash
cd client-macos

# Run unit + loopback integration tests (Ed25519 rejection, AEAD tamper, 5% loss NACK recovery, auto-rekey, read-ahead, NFSv3 RPC)
cargo test -- --nocapture

# Build release binaries
cargo build --release
```

### Optional macOS UDP Socket Buffer Tuning

macOS defaults `kern.ipc.maxsockbuf` to `8388608` (8 MiB), which `wblk-client` automatically probes and uses. To raise it to 16 MiB for heavy multi-window Wi-Fi bursts:

```bash
sudo sysctl -w kern.ipc.maxsockbuf=16777216
```

---

## Connecting to the HP Pavilion Server (`192.168.100.118:9876`)

1. Start `wblk-server` on your HP Pavilion and copy the Base64 **`Pin PubKey`** printed in its startup banner.

2. **Inspect available remote drives:**
   ```bash
   ./target/release/wblk-bench \
     --server 192.168.100.118:9876 \
     --server-pubkey '<BASE64_PUBKEY>' \
     --list-drives
   ```
   *(After the first verified handshake, the server's key is pinned to `~/.config/wblk/known_servers`, so subsequent commands do not require `--server-pubkey`.)*

3. **Run encrypted wireless throughput & latency benchmarks:**
   ```bash
   # Safe read-only benchmark against drive 0
   ./target/release/wblk-bench \
     --server 192.168.100.118:9876 \
     --drive-id 0 \
     --read-only

   # Sequential read-ahead benchmark (with 32-block prefetcher enabled)
   ./target/release/wblk-bench \
     --server 192.168.100.118:9876 \
     --drive-id 0 \
     --read-only \
     --prefetch

   # Full read/write + payload verification benchmark (against --test-image or RW drive)
   ./target/release/wblk-bench \
     --server 192.168.100.118:9876 \
     --drive-id 0 \
     --verify
   ```

4. **Mount a remote drive (or all exported drives) in userspace (no kext / no reboot):**
   ```bash
   # Mount a single drive
   ./target/release/wblk-mount \
     --server 192.168.100.118:9876 \
     --drive-id 0 \
     --mountpoint ~/mnt/wblk

   # Or mount ALL exported drives in RW mode under their original names
   ./target/release/wblk-mount \
     --server 192.168.100.118:9876 \
     --all-drives \
     --mountpoint ~/mnt/wblk
   ```
   Once mounted, `<Drive Label>.img` appears inside `~/mnt/wblk/` (or `~/mnt/wblk/<Drive Label>/<Drive Label>.img` with `--all-drives`). You can read/write it directly, stream files from it, or attach it as a raw macOS disk device via `hdiutil`:
   ```bash
   hdiutil attach -imagekey diskimage-class=CRawDiskImage "~/mnt/wblk/<Drive Label>.img"
   ```
   Press `Ctrl+C` in `wblk-mount` to unmount cleanly and shut down.

### Optional macFUSE Build
If you have `macFUSE` kernel/FSKit extensions enabled and want to use `--backend fuse`:
```bash
cargo build --release --features fuse
./target/release/wblk-mount --backend fuse --server 192.168.100.118:9876 --drive-id 0 --mountpoint ~/mnt/wblk
```

---

## Native macOS GUI (`gui-macos`)

A native SwiftUI application (`Wireless Block Bridge.app`) implementing [`../design-system/DESIGN_PATTERNS.md`](../design-system/DESIGN_PATTERNS.md) and [`../design-system/tokens.json`](../design-system/tokens.json):

```bash
cd client-macos/gui-macos
./scripts/make_app_bundle.sh
open "dist/Wireless Block Bridge.app"

# When ready to package a distributable .dmg:
./scripts/make_dmg.sh
```
