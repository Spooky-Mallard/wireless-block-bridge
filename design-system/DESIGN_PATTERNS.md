# Wireless Block Bridge (`WBLK`) — Cross-Platform GUI Design Patterns

This specification defines the **Precision Storage Console** design language for both the **macOS Apple Silicon SwiftUI client** (`client-macos/gui-macos`) and the **Linux / Debian (`x86_64`) desktop client** (GTK4 / Libadwaita or Qt6).

Machine-readable tokens live in [`./tokens.json`](./tokens.json).

---

## 1. Visual Language & Color Tokens

WBLK interfaces use a dark-first obsidian/graphite surface hierarchy designed to mirror hardware storage analyzers and developer consoles while maintaining crisp contrast (`>= 4.5:1` for primary copy).

| Token | Value | Usage |
|---|---|---|
| `bgCanvas` | `#0E1116` | Main window & scroll canvas |
| `bgSidebar` | `#12161D` | Left navigation rail |
| `bgSurface` | `#161B22` | Drive cards, benchmark cards, security panels |
| `bgSurfaceHover` | `#1D242E` | Interactive hover states |
| `bgElevated` | `#1F2630` | Input fields, badges, modal/popover surfaces |
| `borderSubtle` | `rgba(255,255,255,0.08)` | 1px card & panel hairline borders |
| `borderAccent` | `rgba(56,189,248,0.35)` | Active/focused drive or selected control |
| `textPrimary` | `#F0F6FC` | Primary headings, labels, metric values |
| `textSecondary` | `#8B949E` | Metadata, RTT breakdown, helper copy |
| `textMuted` | `#6E7681` | Timestamps, disabled states |
| `accentPrimary` | `#38BDF8` | Encrypted tunnel badges, throughput bars, wireless indicators |
| `accentCobalt` | `#2F81F7` | Primary action CTA (`Scan Drives`, `Mount`, `Run Benchmark`) |
| `statusSuccess` | `#3FB950` | Mounted / Ed25519 pinned / `0%` loss |
| `statusWarning` | `#F0B429` | Read-only mode / NACK retransmits |
| `statusDanger` | `#F85149` | Eject / Error / Ed25519 mismatch |

### Typography
- **UI Sans:** `SF Pro` (macOS) / `Inter` or `Cantarell` (Linux)
- **Monospace:** `SF Mono` (macOS) / `JetBrains Mono` (Linux) for **all** IPv4:port endpoints, Ed25519 Base64 keys, session fingerprints, `MB/s` / `IOPS` / `ms` readouts, device paths (`/dev/diskN`, `/dev/nbdN`), and logs (`tabular-nums` enabled).

---

## 2. Application Shell & Navigation

- **Minimum Window Size:** `960 × 620 px` (`220 px` persistent left sidebar + flexible detail canvas).
- **Sidebar Tabs (5):**
  1. **Drives** (`externaldrive.connected.to.line.below` / `drive-harddisk-symbolic`) — Remote client connection bar, exported drive grid, per-drive RO/RW & mount controls.
  2. **Host Server** (`server.rack` / `network-server-symbolic`) — Publish this machine over encrypted WBLK UDP (LAN IPv4, UDP port, Ed25519 `Pin PubKey`, drive/sparse-image target, Start/Stop, live TX/RX telemetry).
  3. **Benchmark** (`gauge.with.dots.needle.67percent` / `speedometer`) — Direct encrypted UDP throughput & RTT percentile analyzer (`wblk-bench`).
  4. **Security & Trust** (`lock.shield` / `security-high-symbolic`) — Cipher summary, active Ed25519 pubkey, session fingerprint, and `~/.config/wblk/known_servers` management.
  5. **Activity & Logs** (`terminal` / `utilities-terminal-symbolic`) — Live monospace subprocess & protocol event stream.
- **Persistent Setup Action:** Bottom of the sidebar provides **"Setup Connection..."** (`⌘⇧N`) to launch the **Setup & Initialization Wizard** anytime (and auto-opens on first run when `~/.config/wblk/known_servers` has no pinned servers).
- **System Tray / Menu Bar Quick Widget:**
  - Displays connection status (`Connected` / `Offline`), clickable mounted drives (opens mount point in Finder / File Manager), `Scan Drives`, `Open Console`, and `Eject All`.

---

## 3. Core Component Patterns

### 3.0 First-Run & Connection Setup Wizard (Dual-Role Initialization)
A dedicated modal setup wizard (`640 × 520 px`) initializes the app cleanly instead of assuming a hardcoded server:
1. **Role Selection:** Two visual cards — **Connect to Remote Server (Client)** vs **Publish This Machine (Host Server)**.
2. **Client Initialization:**
   - Server IPv4/Port field + Trust Method segmented picker (**Paste Server Ed25519 Public Key** vs **Trust on First Use (TOFU)**).
   - **Test Connection & Pin Key** button runs a live 1-RTT X25519 handshake, verifies/pins the server key, displays `Handshake RTT` + drive count, and saves the endpoint before entering **Drives**.
3. **Host Initialization:**
   - UDP listen port (`9876`), share target (sparse disk image path + size MiB, or external unmounted disk), Read-Only toggle, preview of LAN IPv4 + Base64 `Pin PubKey`, and **Start Hosting Now** CTA.

### 3.1 Connection Header Bar (Top of Drives View)
- Monospace `host:port` input (default `192.168.100.118:9876`).
- Live status pill:
  - **Connected:** Green dot + `AES-256-GCM • Ed25519` + handshake RTT (`14 ms`).
  - **Offline / Error:** Muted/Red dot + status text.
- Actions: **Scan Drives** (primary cobalt button), **Mount All**, **Eject All** (danger/outline when >= 1 drive is mounted).

### 3.2 Drive Card (`12 px` radius, `16 px` padding)
Each exported drive renders as a card in a responsive 2-column grid (`14 px` gap):
- **Header:** Storage icon + Original Drive Label (`Sage Cradle 2`, `Sage's Cradle`, etc.) + `drive_id` badge (`ID #0`).
- **Specs Row:** Formatted size (`100.66 GiB`), block geometry (`4096 B`), `O_DIRECT` pill if active on server, and `RW` / `RO` segmented toggle (locked while mounted).
- **Status Strip:** Color-coded status pill:
  - `Offline` (muted)
  - `Mounting...` (cyan spinner)
  - `Loopback Ready` (amber/cyan, path shown)
  - `Mounted • /Volumes/<Name>` (green)
  - `Error` (red)
- **Action Footer:**
  - When offline: **Mount** (primary).
  - When mounted: **Open** (opens `/Volumes/<Name>` or loopback path) + **Eject** (detaches block volume first, then stops daemon).

### 3.3 Benchmark Runner
- **Configuration Strip:** Drive selector, Window size (`16 / 32 / 64 / 128`), Transfer size (`8 / 16 / 32 / 64 MiB`), Read-Only safety toggle (default ON), and `32-Block Read-Ahead` toggle.
- **Phase Result Cards:**
  - Phase title (`Seq 1 MB Read`, `Rand 4 KB Read`, etc.)
  - Proportional horizontal bar (`MB/s` scaled cleanly against Gigabit Wi-Fi ceiling)
  - Monospace metrics: `MB/s`, `ops/s`, `avg / p50 / p95 / p99 ms`, `nacks`, `retx`, `loss %`.

### 3.4 Security & Trust Panel
- Displays the immutable WBLK v1 cipher profile:
  - `X25519 Ephemeral ECDH`
  - `Ed25519 Server Pinning (TOFU)`
  - `HKDF-SHA256 Directional Keys`
  - `AES-256-GCM (24B Header AAD + 16B Tag)`
  - `256-Packet Sliding Anti-Replay`
- Current server Base64 Ed25519 public key + Session Fingerprint with 1-click Copy.
- Interactive editor for `~/.config/wblk/known_servers` (view, add/pin key, remove entry).

### 3.5 Host Server Panel (Publish This Machine)
- **Header Banner:** Status pill (`HOSTING ON <LAN_IP>:<PORT>` or `STOPPED`), Start/Stop CTA, and 1-click **Copy Client Command** (`wblk-mount --server <LAN_IP>:<PORT> --server-pubkey '<KEY>'`).
- **Server Identity Card:** Persistent Ed25519 `Pin PubKey` (`~/.config/wblk/server_ed25519.key`) + Copy button.
- **Target Configuration Card:** Toggle between **Sparse Raw Image** (path + size selector) and **External Unmounted Device** (with safety guard blocking OS boot disks and mounted partitions), plus Read-Only switch.
- **Live Telemetry Grid:** Active Sessions, TX MB/s, RX MB/s, Blocks Read/Written, NACKs Handled, Auth Failures.

---

## 4. Platform Mapping (macOS vs. Debian/Ubuntu `x86_64`)

| Responsibility | macOS (`gui-macos`, SwiftUI) | Linux / Debian (`x86_64`, GTK4 / Qt6) |
|---|---|---|
| **Client Engine** | `wblk-mount` + `wblk-bench` (`arm64`) | `wblk-server` (host) or `wblk-mount` / NBD client (`x86_64`) |
| **Block Attachment** | Pure-Rust NFSv3 loopback + `hdiutil attach -imagekey diskimage-class=CRawDiskImage` | Userspace `NBD` (`/dev/nbdX`) or FUSE / loop device + `udisksctl` |
| **Safe Eject Order** | `hdiutil detach /dev/diskN` → `SIGINT wblk-mount` | `umount` → `nbd-client -d` → `SIGINT` |
| **File Manager Launch** | `NSWorkspace.shared.open(...)` (Finder) | `xdg-open` / `gio open` |
| **Key Pin Store** | `~/.config/wblk/known_servers` (`0600`) | `~/.config/wblk/known_servers` (`0600`) |
| **Packaging** | `.app` bundle → `.dmg` (`arm64`) | `.deb` package (`amd64` / `x86_64`) |
