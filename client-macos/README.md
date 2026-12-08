# Wireless Block Bridge — macOS Apple Silicon Client

This directory is the landing zone for the macOS Apple Silicon client implementation.

## Protocol & Wire Definitions
Implement the client strictly against the authoritative specification in `../protocol-spec/`:
- [`../protocol-spec/PROTOCOL.md`](../protocol-spec/PROTOCOL.md) — Complete cryptographic handshake, HKDF-SHA256 key schedule, AES-256-GCM AEAD framing, anti-replay rules, and Selective Repeat ARQ state machine.
- [`../protocol-spec/constants.json`](../protocol-spec/constants.json) — Machine-readable wire constants.
- [`../protocol-spec/wblk_wire.h`](../protocol-spec/wblk_wire.h) — Packed Little-Endian C header suitable for direct Swift bridging (`Objective-C/Swift bridging header` or C FFI).

## Linux Server Connection Details (HP Pavilion 15)
- **Active LAN Interface:** `eno1` (1000 Mb/s Full Duplex Ethernet to router)
- **Server IPv4 / UDP Port:** `192.168.100.118:9876`
- **Transport Path:** HP Pavilion (`eno1` 1GbE) → Router → macOS (`5 GHz Wi-Fi`)
- **Max UDP Payload:** `1,408` bytes (24B header/AAD + 1,368B ciphertext + 16B GCM tag; MTU-safe on 1500-byte LAN/Wi-Fi)

## Recommended Apple Silicon Implementation Stack
- **Cryptography:** Apple `CryptoKit` (hardware-accelerated on Apple Silicon):
  - `Curve25519.Signing.PublicKey` to verify the server's pinned Ed25519 identity key (TOFU; server prints its Base64 public key on startup).
  - `Curve25519.KeyAgreement.PrivateKey` for ephemeral X25519 ECDH.
  - `HKDF<SHA256>` with `salt = client_nonce` and exact domain-separated `info` labels (`WBLK-v1-c2s`, `WBLK-v1-s2c`, `WBLK-v1-id`).
  - `AES.GCM` with 96-bit nonce (`nonce_prefix[4] || pkt_counter_le[8]`) and the 24-byte `wblk_header_t` passed as authenticating `additionalData`.
- **Networking:** BSD UDP sockets (`recvmsg` / `sendmsg` or `Network.framework` UDP `NWConnection`) with `SO_RCVBUF` / `SO_SNDBUF` tuned >= 4 MB.
- **Virtual Block Device / Drive Exposure on macOS:**
  - User-space **NBD / FUSE / virtual disk image** (`hdiutil attach` / DriverKit `IOUserBlockStorageDevice` / FUSE raw device file) backed by a 128-block sliding window over `WBLK`.
  - Use `DriveCatalog` returned inside `HANDSHAKE_RESP` to discover and select available Linux drives (`drive_id` 0, 1, 2, ... such as `Sage Cradle 2`, `Sage's Cradle`, `New Volume`, or a newly attached external USB-C SSD).

## Handshake & Verification Checklist
1. Pin the Base64 Ed25519 public key printed by `wblk-server` on first launch.
2. Send a 72-byte `HANDSHAKE_INIT` (`0x06`) with `chunk_idx = desired_drive_id` (or `0` to inspect the catalog).
3. Verify the 64-byte Ed25519 signature over `client_ephemeral_pk (32) || server_ephemeral_pk (32) || client_nonce (16)` using the pinned identity key **before** trusting `HandshakeBody`.
4. Decrypt `HandshakeBody` using `s2c_key` with `pkt_counter = 0` and verify `block_size == 4096` and `max_window_blocks == 128`.
5. Start sending `READ_REQ` (`0x01`) and `WRITE_CHUNK` (`0x03`) frames with strictly increasing `pkt_counter >= 1`.
