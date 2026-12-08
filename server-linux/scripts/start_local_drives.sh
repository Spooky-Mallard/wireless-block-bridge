#!/usr/bin/env bash
set -euo pipefail

# Convenience launcher to expose this HP Pavilion's unmounted local drives
# directly to the macOS client on 0.0.0.0:9876 before attaching a USB-C SSD.
#
# Defaults to --read-only for safety; pass --rw to allow writes.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SERVER_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
BIN="${SERVER_DIR}/target/release/wblk-server"

MODE_FLAG="--read-only"
BIND_ADDR="0.0.0.0:9876"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --rw|--read-write)
            MODE_FLAG=""
            shift
            ;;
        --ro|--read-only)
            MODE_FLAG="--read-only"
            shift
            ;;
        --bind)
            BIND_ADDR="${2:?--bind requires <ADDR:PORT>}"
            shift 2
            ;;
        -h|--help)
            cat <<'EOF'
Usage: start_local_drives.sh [--read-only | --rw] [--bind <ADDR:PORT>]

Exports unmounted local drives on this HP Pavilion:
  drive_id 0: /dev/nvme0n1p3  ("Sage Cradle 2", 100.7 GiB NVMe)
  drive_id 1: /dev/sda2       ("Sage's Cradle", 666.1 GiB SATA)
  drive_id 2: /dev/sda8       ("New Volume", 45.9 GiB SATA)
  drive_id 3: /dev/nvme0n1p2  ("nvme0n1p2", 137.1 GiB NVMe)

Defaults to --read-only and --bind 0.0.0.0:9876.
EOF
            exit 0
            ;;
        *)
            echo "Unknown argument: $1" >&2
            exit 2
            ;;
    esac
done

if [[ ! -x "$BIN" ]]; then
    echo "Release binary not found at $BIN; building..."
    cargo build --release --manifest-path "${SERVER_DIR}/Cargo.toml"
fi

if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
    echo "Note: raw block device access typically requires root (sudo $0 $*)" >&2
fi

DEVICES=(
    --device /dev/nvme0n1p3
    --device /dev/sda2
    --device /dev/sda8
    --device /dev/nvme0n1p2
)

KEY_HOME="${HOME}"
if [[ -n "${SUDO_USER:-}" && "${SUDO_USER}" != "root" ]]; then
    RESOLVED_HOME="$(getent passwd "$SUDO_USER" | cut -d: -f6 || true)"
    if [[ -n "$RESOLVED_HOME" ]]; then
        KEY_HOME="$RESOLVED_HOME"
    fi
fi
IDENTITY_KEY="${KEY_HOME}/.config/wblk/server_ed25519.key"

CMD=("$BIN" "${DEVICES[@]}" --bind "$BIND_ADDR" --identity-key "$IDENTITY_KEY")
if [[ -n "$MODE_FLAG" ]]; then
    CMD+=("$MODE_FLAG")
fi

exec "${CMD[@]}"
