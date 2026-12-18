# Wireless Block Bridge (`WBLK`)

A secure, ultra-low-overhead raw block-storage bridge written in Rust that exposes local unmounted drives or an attached external USB Type-C SSD from an Ubuntu Linux host (`x86_64`) to a macOS Apple Silicon client over LAN/Wi-Fi.

Instead of TCP, SMB, or NFS, Wireless Block Bridge streams 4,096-byte logical blocks directly over raw UDP using:
- **1-RTT Cryptographic Handshake:** Persistent TOFU-pinned **Ed25519** identity key + ephemeral **X25519** ECDH + **HKDF-SHA256** directional key derivation.
- **Per-Packet Authenticated Encryption:** **AES-256-GCM** with hardware AES-NI/PCLMULQDQ acceleration, 24-byte header authenticated as AAD, 16-byte GCM authentication tag, and a **256-packet sliding anti-replay window**.
- **NACK-Based Selective Repeat ARQ:** Sliding window of 128 blocks in flight (`NACK_BITMAP` retransmission for dropped/corrupted chunks without per-packet ACKs).
- **Zero-Page-Cache `O_DIRECT` + Batch Syscalls:** 4,096-byte aligned `pread`/`pwrite` directly between SSD/disk and a pre-allocated 256-block RAM ring buffer, combined with `recvmmsg`/`sendmmsg` UDP batching.
- **Multi-Drive Catalog + Mount Safety Guard:** Discovers and exports unmounted local partitions (`Sage's Cradle`, `Sage Cradle 2`, `New Volume`, etc.) immediately while refusing mounted OS partitions (`/`, `/boot/efi`, swap).

## Repository Layout

| Directory | Purpose |
|---|---|
| [`protocol-spec/`](./protocol-spec/PROTOCOL.md) | Binary wire specification (`WBLK` v1), shared constants JSON, and packed C header for the macOS client |
| [`server-linux/`](./server-linux/NETWORK_STATUS.md) | Rust `wblk-server` daemon, `O_DIRECT` multi-drive exporter, network diagnostics, and `sysctl` tuning scripts |
| [`client-macos/`](./client-macos/README.md) | Implementation guide and connection details for the Apple Silicon macOS client |

## Quick Start (Linux Server)

1. Apply 16 MB UDP socket buffer tuning (recommended for Gigabit Ethernet + 5 GHz Wi-Fi):
   ```bash
   sudo ./server-linux/scripts/setup_net.sh --persist
   ```
2. Build and test the server:
   ```bash
   cd server-linux
   cargo test -- --nocapture
   cargo build --release
   ```
3. Inspect safe unmounted local drives on this HP Pavilion:
   ```bash
   ./target/release/wblk-server --list-drives
   ```
4. Expose local unmounted drives safely (read-only first) on `192.168.100.118:9876`:
   ```bash
   sudo ./scripts/start_local_drives.sh
   ```
   Or test safely using a 1 GiB sparse image without root:
   ```bash
   ./target/release/wblk-server --test-image ./target/test-1gb.img --bind 0.0.0.0:9876
   ```
5. Attach an external USB-C SSD later and export it directly (or alongside local drives):
   ```bash
   sudo ./target/release/wblk-server --device /dev/sdX --bind 0.0.0.0:9876
   ```

## License

Copyright 2026 Matthew Mumbere (Spooky-Mallard)

Licensed under the Apache License, Version 2.0 (the "License"); you may not use this project except in compliance with the License. See [LICENSE](./LICENSE) and [NOTICE](./NOTICE) for details.
