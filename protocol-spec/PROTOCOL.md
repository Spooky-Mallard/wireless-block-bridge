# Wireless Block Bridge (`WBLK`) Protocol Specification — v1

This document is the authoritative wire specification for **Wireless Block Bridge (`WBLK` v1)**, a raw UDP chunk-streaming block storage protocol with 1-RTT Ed25519/X25519 authentication, per-packet AES-256-GCM encryption, 256-packet sliding anti-replay protection, NACK-based Selective Repeat ARQ, and multi-drive catalog discovery.

---

## 1. Transport & Framing Constants

| Parameter | Value | Rationale |
|---|---|---|
| Transport | Raw UDP (IPv4 / IPv6) | Zero TCP head-of-line blocking or retransmit timer stall |
| Default Port | `9876` | Server bind port |
| Endianness | **Little-Endian** | Native on both `x86_64` Linux and Apple Silicon macOS |
| Magic Bytes | `b"WBLK"` (`0x57, 0x42, 0x4C, 0x4B`) | Fast frame validation |
| Logical Block Size | `4,096` bytes | Matches Linux `O_DIRECT` alignment & macOS/NVMe 4K pages |
| Chunks per Block | `3` | `1,368 B + 1,368 B + 1,360 B = 4,096 B` |
| Max Chunk Plaintext | `1,368` bytes | Chunks 0 & 1 = `1,368 B`; Chunk 2 = `1,360 B` |
| Header / AAD Size | `24` bytes | Unencrypted header authenticated as GCM AAD |
| GCM Auth Tag Size | `16` bytes | AES-256-GCM integrity & authenticity |
| Max UDP Payload | `1,408` bytes | `24 + 1368 + 16 = 1408 B` (64 B under 1500B IPv4 MTU, 44 B under IPv6 MTU; zero IP fragmentation) |
| Default Sliding Window | `64` blocks (`256 KiB`) | Default per-request / in-flight burst optimizing 5 GHz Wi-Fi A-MPDU efficiency without starving concurrent LAN traffic |
| Max In-Flight Window | `128` blocks (`512 KiB`) | Protocol ceiling requested per `READ_REQ` or covered by `NACK_BITMAP` |
| Default Server TX Pacing | `240` Mbps (`30 MB/s`) | Optional token-bucket ceiling (`--max-mbps`, `0` = uncapped) preserving shared Wi-Fi internet headroom |
| Server TX RAM Ring | `256` blocks (`1 MiB`) | Stores recently served plaintext blocks for zero-SSD-I/O NACK retransmits |
| Anti-Replay Window | `256` packets | Sliding bitmask tracking `pkt_counter` per direction |
| Max Drives / Catalog | `16` drives | Advertised in encrypted `HANDSHAKE_RESP` (`drive_count <= 16`) |

---

## 2. Common 24-Byte Header / AAD

Every datagram starts with a fixed **24-byte Little-Endian header**. For post-handshake encrypted frames (`0x01`–`0x05`), this 24-byte header is transmitted **in the clear** and passed directly as **Additional Authenticated Data (AAD)** into AES-256-GCM so any tampering with `msg_type`, `flags`, `chunk_idx`, `seq_id`, `lba`, or `pkt_counter` fails tag verification.

```text
 0               1               2               3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                    magic = "WBLK" (0x4B4C4257 LE)             |  0..4
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|   msg_type    |     flags     |           chunk_idx           |  4..8
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                            seq_id                             |  8..12
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                             lba                               | 12..16
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                      pkt_counter (low 32)                     | 16..20
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                      pkt_counter (high 32)                    | 20..24
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

### Field Definitions

- **`magic` (`[u8; 4]`)**: Must equal `[0x57, 0x42, 0x4C, 0x4B]` (`"WBLK"`).
- **`msg_type` (`u8`)**:
  - `0x01` — `READ_REQ` (Client → Server)
  - `0x02` — `DATA_CHUNK` (Server → Client)
  - `0x03` — `WRITE_CHUNK` (Client → Server)
  - `0x04` — `NACK_BITMAP` (Bidirectional)
  - `0x05` — `WRITE_ACK` (Server → Client)
  - `0x06` — `HANDSHAKE_INIT` (Client → Server)
  - `0x07` — `HANDSHAKE_RESP` (Server → Client)
  - `0x08` — `FILE_REQ` (Client → Server, encrypted file-share operation)
  - `0x09` — `FILE_RESP` (Server → Client, encrypted file-share response)
- **`flags` (`u8`)**:
  - For `DATA_CHUNK` / `WRITE_CHUNK`:
    - `0x01` — `END_OF_BLOCK`: MUST be set when `chunk_idx == 2`.
    - `0x02` — `SYNC_FLUSH`: Optional on `WRITE_CHUNK` (`chunk_idx == 2`); asks server to issue `fdatasync()` after writing the block.
  - For `FILE_REQ` / `FILE_RESP`:
    - `0x01` — `FILE_FLAG_LAST`: Last `FILE_RESP` chunk in a `ReadData` batch.
    - `0x02` — `FILE_FLAG_ACK_REQ`: Requests `WriteData` bitmap acknowledgement on the final/periodic `FILE_REQ` chunk.
- **`chunk_idx` (`u16`)**:
  - `DATA_CHUNK` / `WRITE_CHUNK`: `0`, `1`, or `2`.
  - `NACK_BITMAP`: `block_count` (`1..=128`).
  - `FILE_REQ` (`WriteData`) / `FILE_RESP` (`ReadData`): chunk index within batch (`0..64`).
  - `HANDSHAKE_INIT`: requested `drive_id` (`0..16`, default `0`).
  - `HANDSHAKE_RESP`: active `drive_id` bound to this session.
  - Other message types: `0`.
- **`seq_id` (`u32`)**: Monotonic per-block sequence ID (or per-request ID for `FILE_REQ`/`FILE_RESP`). On `NACK_BITMAP`, holds `base_seq_id`.
- **`lba` (`u32`)**: 4,096-byte Logical Block Address (`0 .. total_blocks - 1`; or `handle_id` for file-handle operations).
- **`pkt_counter` (`u64`)**: Strict monotonic per-direction packet counter.
  - `0` is **strictly reserved** for `HANDSHAKE_INIT` (`0x06`) and `HANDSHAKE_RESP` (`0x07` body encryption).
  - Post-handshake frames (`0x01`–`0x05`) MUST start at `1` and strictly increase (`1, 2, 3, ...`) for every encrypted packet transmitted (including NACK retransmissions).

---

## 3. Cryptographic Architecture

### 3.1 Server Identity & Trust-On-First-Use (TOFU)
- On first startup, `wblk-server` generates a persistent **Ed25519** signing keypair and writes the 32-byte private seed to `~/.config/wblk/server_ed25519.key` (directory mode `0700`, file mode `0600`).
- On every startup, the server logs the **Base64-encoded 32-byte Ed25519 public key**.
- The macOS client MUST pin this public key (via CLI/config or TOFU prompt on first connection) and verify the Ed25519 signature inside `HANDSHAKE_RESP` before accepting session keys or block data.

### 3.2 1-RTT Key Exchange (`HANDSHAKE_INIT` → `HANDSHAKE_RESP`)

#### Client → Server: `HANDSHAKE_INIT` (`0x06`, 72 bytes)
| Offset | Size | Field | Description |
|---|---|---|---|
| `0` | `24` | `header` | `magic="WBLK"`, `msg_type=0x06`, `flags=0`, `chunk_idx=desired_drive_id`, `seq_id=0`, `lba=0`, `pkt_counter=0` |
| `24` | `32` | `client_ephemeral_pk` | Client's fresh ephemeral **X25519** public key |
| `56` | `16` | `client_nonce` | Fresh 128-bit CSPRNG nonce |

#### Server Key Derivation (HKDF-SHA256)
Upon receiving `HANDSHAKE_INIT`:
1. Server generates an ephemeral **X25519** keypair `(server_ephemeral_sk, server_ephemeral_pk)`.
2. Server computes `shared_secret = X25519(server_ephemeral_sk, client_ephemeral_pk)` and aborts if the output is the all-zero low-order point.
3. Server constructs the exact **80-byte handshake transcript**:
   ```text
   transcript = client_ephemeral_pk (32B) || server_ephemeral_pk (32B) || client_nonce (16B)
   ```
4. Server signs `transcript` with its persistent Ed25519 identity private key:
   ```text
   ed25519_sig = Ed25519_Sign(server_identity_sk, transcript)  // 64 bytes
   ```
5. Server derives independent **directional** AES-256-GCM keys and 32-bit nonce prefixes using **HKDF-SHA256** (preventing cross-direction nonce reuse):
   ```text
   PRK = HKDF-SHA256-Extract(salt = client_nonce, ikm = shared_secret)

   c2s_material (36B) = HKDF-SHA256-Expand(PRK, info = b"WBLK-v1-c2s" || transcript)
     -> c2s_key (32B) || c2s_nonce_prefix (4B)

   s2c_material (36B) = HKDF-SHA256-Expand(PRK, info = b"WBLK-v1-s2c" || transcript)
     -> s2c_key (32B) || s2c_nonce_prefix (4B)

   session_fingerprint (8B) = HKDF-SHA256-Expand(PRK, info = b"WBLK-v1-id" || transcript)
   ```

#### Server → Client: `HANDSHAKE_RESP` (`0x07`)
| Offset | Size | Field | Description |
|---|---|---|---|
| `0` | `24` | `header` | `magic="WBLK"`, `msg_type=0x07`, `flags=0`, `chunk_idx=active_drive_id`, `seq_id=0`, `lba=0`, `pkt_counter=0` |
| `24` | `32` | `server_ephemeral_pk` | Server's ephemeral X25519 public key |
| `56` | `32` | `server_identity_pk` | Server's Ed25519 public key (must match client's pinned key) |
| `88` | `64` | `ed25519_sig` | Ed25519 signature over `transcript` |
| `152` | `N` | `enc_handshake_body` | AES-256-GCM encrypted `HandshakeBody` (`s2c_key`, `nonce = s2c_nonce_prefix || 0u64_le`, AAD = bytes `0..152`) |
| `152+N` | `16` | `gcm_tag` | AES-256-GCM authentication tag |

#### Plaintext `HandshakeBody` Layout (28 bytes + `drive_count * 48` bytes)
| Offset | Size | Field | Description |
|---|---|---|---|
| `0` | `2` | `protocol_version` | `1` |
| `2` | `2` | `max_window_blocks` | `128` |
| `4` | `4` | `block_size` | `4096` |
| `8` | `8` | `total_blocks` | Total 4KB blocks of the selected `active_drive_id` |
| `16` | `2` | `chunks_per_block` | `3` |
| `18` | `2` | `max_chunk_payload` | `1368` |
| `20` | `4` | `capabilities` | Bit `0x01`: `READ_ONLY`; Bit `0x02`: `O_DIRECT_ACTIVE`; Bit `0x04`: `MULTI_DRIVE_CATALOG`; Bit `0x08`: `FILE_MODE` |
| `24` | `2` | `drive_count` | Number of `DriveCatalogEntry` items (`1..=16`) |
| `26` | `2` | `active_drive_id` | Active drive index for this session |
| `28..` | `48 * drive_count` | `drives[]` | Catalog of all exported drives/partitions |

Each `DriveCatalogEntry` (`48` bytes):
- `0..2`   `drive_id`: `u16`
- `2..4`   `flags`: `u16` (`0x01 = READ_ONLY`, `0x02 = O_DIRECT_ACTIVE`, `0x04 = FILE_MODE`)
- `4..8`   `block_size`: `u32` (`4096`)
- `8..16`  `total_blocks`: `u64`
- `16`     `label_len`: `u8` (`0..=31`)
- `17..48` `label`: `[u8; 31]` (UTF-8 partition/volume label, zero-padded, e.g. `"Sage's Cradle"`, `"Sage Cradle 2"`)

### 3.3 Per-Packet AES-256-GCM Framing & Nonce Construction
For every frame with `msg_type` in `0x01..=0x05` or `0x08..=0x09`:
```text
nonce (12 bytes) = nonce_prefix (4 bytes) || pkt_counter.to_le_bytes() (8 bytes)
```
- Client → Server frames use `c2s_key` and `c2s_nonce_prefix`.
- Server → Client frames use `s2c_key` and `s2c_nonce_prefix`.
- Wire layout:
  ```text
  [ 24-byte Header (AAD) ] [ AES-256-GCM Ciphertext (M bytes) ] [ 16-byte GCM Tag ]
  ```
- Decryption verifies the 16-byte GCM tag over `ciphertext` and the 24-byte `header` AAD. Any bit flip or truncation fails authentication and is silently dropped.

### 3.4 256-Packet Sliding Anti-Replay Window
Each session maintains `highest_counter: u64` and `bitmap: [u64; 4]` (256 bits) for incoming `pkt_counter`:
1. Reject if `pkt_counter == 0`.
2. Reject if `highest_counter >= 256` and `pkt_counter <= highest_counter - 256` (stale packet outside 256-packet window).
3. If `pkt_counter <= highest_counter`, let `delta = (highest_counter - pkt_counter) as usize` (`0..256`); reject if bit `delta` is already `1` (replay).
4. **Critical Security Invariant:** Do **NOT** update `highest_counter` or `bitmap` until **after** AES-256-GCM authentication succeeds. An attacker sending a forged packet with `pkt_counter = u64::MAX` MUST NOT advance the anti-replay window.

---

## 4. Data & Control Payloads (Inside AES-256-GCM Ciphertext)

### `0x01` — `READ_REQ` (Client → Server)
Plaintext payload (4 bytes; 0 bytes allowed as legacy single-block read `block_count = 1`):
- `0..2` `block_count`: `u16` (`1..=128`; default client batch `64` blocks / `256 KiB`)
- `2..4` `reserved`: `u16` (`0`)

Coalesced multi-block read: a single uplink `READ_REQ` requests up to 64 (max 128) contiguous 4,096-byte blocks `[lba .. lba + block_count)` assigned sequential IDs `[seq_id .. seq_id.wrapping_add(block_count))`. On the Linux server, contiguous blocks are fetched via coalesced `O_DIRECT` `preadv()` into the TX ring buffer and streamed back-to-back via `sendmmsg` (with per-packet AES-256-GCM encryption, optional TX token-bucket pacing, and NACK Selective Repeat recovery).

### `0x02` — `DATA_CHUNK` (Server → Client)
Plaintext payload is the raw slice of the 4,096-byte logical block at `lba`:
- `chunk_idx == 0`: bytes `[0..1368]` (`1,368 B`), `flags = 0x00`
- `chunk_idx == 1`: bytes `[1368..2736]` (`1,368 B`), `flags = 0x00`
- `chunk_idx == 2`: bytes `[2736..4096]` (`1,360 B`), `flags = 0x01` (`END_OF_BLOCK`)

### `0x03` — `WRITE_CHUNK` (Client → Server)
Plaintext payload is the raw slice of the 4,096-byte logical block to write at `lba`:
- Same chunk offsets and lengths (`1368 / 1368 / 1360`).
- Server validates `chunk_idx <= 2` and decrypted payload length equals the expected slice length for `chunk_idx`.
- Once all 3 chunks (`0b111`) for `(seq_id, lba)` arrive and decrypt cleanly, the server writes the 4,096-byte aligned buffer via `O_DIRECT` `pwrite` (plus `fdatasync` if `SYNC_FLUSH` `0x02` was set on chunk 2) and replies with `WRITE_ACK`.

### `0x04` — `NACK_BITMAP` (Bidirectional)
Header sets `chunk_idx = block_count` (`1..=128`) and `seq_id = base_seq_id`.
Plaintext payload length: `ceil((block_count * 3) / 8)` bytes (1 to 48 bytes).
Bit indexing for block offset `b` (`0 <= b < block_count`) and chunk `c` (`0 <= c < 3`):
```text
bit_index = b * 3 + c
byte_idx  = bit_index / 8
bit_mask  = 1 << (bit_index % 8)
```
- If bit == `1`, chunk `c` of block `seq_id = base_seq_id.wrapping_add(b)` was missed/dropped and MUST be retransmitted (re-encrypted with a fresh monotonic `pkt_counter`).
- Server fulfills read NACKs from its 256-block plaintext `TxRingBuffer` in RAM without hitting the SSD unless evicted (`ring_miss`).
- Server emits a `NACK_BITMAP` (`block_count = 1`) toward the client if `WRITE_CHUNK` `chunk_idx == 2` (`END_OF_BLOCK`) arrives while chunks `0` or `1` are missing in the `WriteReassembler`.

### `0x05` — `WRITE_ACK` (Server → Client)
Plaintext payload (4 bytes):
- `0` `status`: `u8`:
  - `0x00` — `OK`
  - `0x01` — `OUT_OF_RANGE` (`lba >= total_blocks`)
  - `0x02` — `IO_ERROR`
  - `0x03` — `READ_ONLY`
- `1..4` `reserved`: `[u8; 3]` (`[0, 0, 0]`)

---

## 5. Server-Side File Share Operations (`0x08` `FILE_REQ` / `0x09` `FILE_RESP`)

When a target is exported with `CAP_FILE_MODE` (`0x08`) / `DRIVE_FLAG_FILE_MODE` (`0x04`), the Linux host mounts the underlying filesystem (such as `ntfs3`) in its own kernel VFS and serves concurrent, safe read/write file operations over the same AES-256-GCM + anti-replay UDP session (`FILE_DATA_CHUNK_SIZE = 1344` bytes, `FILE_MAX_BATCH_CHUNKS = 64`).

### `FileOp` (`u8` plaintext byte `0`)
| Code | Name | Request Plaintext | Response Plaintext (`[op, status, ...]`) |
|---|---|---|---|
| `0x01` | `Stat` | `[path_len:u16][path]` | `[FileMeta(36)]` |
| `0x02` | `ListDir` | `[cursor:u32][path_len:u16][path]` | `[eof:u8][next_cursor:u32][count:u16][([FileMeta(36)][name_len:u16][name])*]` |
| `0x03` | `Open` | `[open_flags:u16][path_len:u16][path]` | `[handle_id:u32][FileMeta(36)]` |
| `0x04` | `Close` | *(empty; `hdr.lba = handle_id`)* | *(no extra payload)* |
| `0x05` | `ReadData` | `[offset:u64][len:u32][chunk_mask:u64]` (`hdr.lba = handle_id`) | Burst of `FileResp` (`hdr.chunk_idx = c`, `FILE_FLAG_LAST` on last): `[total_bytes_in_batch:u32][chunk_bytes]` |
| `0x06` | `WriteData` | Burst of `FileReq` (`hdr.lba = handle_id`, `hdr.chunk_idx = c`, `FILE_FLAG_ACK_REQ` on final): `[offset:u64][chunk_bytes]` | `[received_mask:u64][new_file_size:u64]` |
| `0x07` | `Fsync` | *(empty; `hdr.lba = handle_id`)* | `[FileMeta(36)]` |
| `0x08` | `Truncate` | `[new_size:u64][path_len:u16][path]` (uses `hdr.lba` handle if `!= 0`) | `[FileMeta(36)]` |
| `0x09` | `Mkdir` | `[path_len:u16][path]` | `[FileMeta(36)]` |
| `0x0A` | `Delete` | `[recursive:u8][path_len:u16][path]` | *(no extra payload)* |
| `0x0B` | `Rename` | `[old_len:u16][old_path][new_len:u16][new_path]` | `[FileMeta(36)]` |
| `0x0C` | `StatFs` | *(empty)* | `[total_bytes:u64][free_bytes:u64][avail_bytes:u64]` |

- **`FileMeta` (36 bytes LE)**: `file_id: u64`, `size: u64`, `modified_ms: i64`, `created_ms: i64`, `mode_flags: u32` (`bit 0 = is_dir`, `bit 1 = writable`).
- **`FileStatus` (`u8`)**: `0=Ok`, `1=NotFound`, `2=AlreadyExists`, `3=PermissionDenied`, `4=ReadOnly`, `5=NotDir`, `6=IsDir`, `7=NotEmpty`, `8=InvalidHandle`, `9=InvalidPath`, `10=NoSpace`, `11=IoError`.
