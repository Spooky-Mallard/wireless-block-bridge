# HP Pavilion 15 Network & Local Storage Status

## Active Server Endpoint (Selected Path)

- **Selected Topology:** **Gigabit Ethernet (`eno1`) to Router + 5 GHz Wi-Fi to macOS Client**
- **Active Interface:** `eno1` (`netplan-eno1`)
- **Active IPv4 Address:** `192.168.100.118/24`
- **UDP Listen Port:** `9876` (`0.0.0.0:9876`)
- **Link Speed / Duplex:** `1000Mb/s`, `Full` (`Link detected: yes`)

---

## Wireless Hardware Diagnostics (`iw list`, `iw reg get`, `nmcli device`, `lspci`)

| Property | Observed Value |
|---|---|
| PCI Device | `Realtek Semiconductor Co., Ltd. RTL8821CE 802.11ac PCIe Wireless Network Adapter [10ec:c821]` |
| Kernel Driver | `rtw88_8821ce` |
| Interface Name / State | `wlo1` (`disconnected`, link `DOWN`) |
| Spatial Streams / Antennas | `TX 0x1 RX 0x1` (1x1 SISO) |
| Max PHY Rate (VHT80) | `390 Mbps` (1 stream, MCS 0–9) |
| Supported Modes | `IBSS`, `managed`, `AP`, `AP/VLAN`, `monitor` |
| Interface Combinations | **`interface combinations are not supported`** (no simultaneous `managed + AP`) |
| Regulatory Domain | `country 00: DFS-UNSET` (5 GHz Ch 36 allowed; Ch 40–165 marked `no IR`, Ch 52–144 require `radar detection`) |
| Installed AP Packages | `/usr/sbin/dnsmasq` present; **`hostapd` not installed** |

### Why Gigabit `eno1` + Router 5 GHz Wi-Fi Was Chosen Over `wlo1` Soft-AP
1. `wlo1` is a 1x1 SISO `RTL8821CE` limited to 390 Mbps raw PHY (~200–250 Mbps real UDP ceiling) and `interface combinations are not supported`, so starting an AP would disable Wi-Fi station mode completely.
2. Under `country 00`, 5 GHz channels `40..165` carry `(no IR)` restrictions (blocking 80 MHz VHT AP beaconing without changing regulatory domain + installing `hostapd`).
3. `eno1` (`Realtek RTL8111/8168/8211/8411`, driver `r8169`) is already linked at **1000 Mb/s Full Duplex** on **`192.168.100.118/24`**, giving the macOS Apple Silicon client full 5 GHz router bandwidth without a 1x1 SISO Linux AP bottleneck.

---

## Kernel UDP Socket Buffer Tuning

| Parameter | Default Observed | Target (`setup_net.sh`) | Purpose |
|---|---|---|---|
| `net.core.rmem_max` | `4194304` (4 MB) | `16777216` (16 MB) | Prevents `recvmmsg` burst drops on 128-block write windows |
| `net.core.wmem_max` | `4194304` (4 MB) | `16777216` (16 MB) | Supports high-rate `sendmmsg` chunk bursts |
| `net.core.rmem_default` | `212992` | `4194304` (4 MB) | Larger default socket receive buffer |
| `net.core.wmem_default` | `212992` | `4194304` (4 MB) | Larger default socket send buffer |
| `net.core.netdev_max_backlog` | `1000` | `16384` | Absorbs NIC RX bursts before softirq drain |
| `net.core.optmem_max` | — | `65536` | Extra ancillary socket control buffer headroom |

Apply live + persistently across reboots:
```bash
sudo ./scripts/setup_net.sh --persist
```
Verify without root:
```bash
./scripts/setup_net.sh --check
```

---

## Local Drives Available Before Connecting External USB-C SSD

Observed via `lsblk`:

| Device | Size | Type / FS | Label | Mount Status | Server Safety Guard |
|---|---|---|---|---|---|
| `/dev/nvme0n1p3` | `100.7G` | NVMe / `ntfs` | `Sage Cradle 2` | Unmounted | **Safe to export** |
| `/dev/sda2` | `666.1G` | SATA / `ntfs` | `Sage's Cradle` | Unmounted | **Safe to export** |
| `/dev/sda8` | `45.9G` | SATA / `ntfs` | `New Volume` | Unmounted | **Safe to export** |
| `/dev/nvme0n1p2` | `137.1G` | NVMe / `ntfs` | — | Unmounted | **Safe to export** |
| `/dev/sda5` | `105.8G` | SATA / `ntfs` | `Windows` | Unmounted | Safe to export (optional) |
| `/dev/sda9` | `93.1G` | SATA / `ext4` | — | Mounted at `/` | **Refused by MountGuard** |
| `/dev/sda4` | `345M` | SATA / `vfat` | — | Mounted at `/boot/efi` | **Refused by MountGuard** |
| `/dev/sda10` | `1.9G` | SATA / `swap` | — | `[SWAP]` | **Refused by MountGuard** |
| `/dev/sda` | `931.5G` | Whole SATA disk | — | Contains `/`, `/boot/efi`, `[SWAP]` | **Refused by MountGuard** |
