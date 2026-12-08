#!/usr/bin/env bash
set -euo pipefail

# Dynamic auto-mount + WBLK File Mode (--share) launcher for Linux.
#
# Supports any local NVMe/SATA partition or external USB drive (ntfs3 RW, exfat,
# vfat, ext4, btrfs, xfs) without hardcoding device paths or labels:
#   - With --device <PATH> (repeatable): prepares & mounts each specified partition.
#   - Without --device: auto-discovers all safe non-system data partitions (>= 1 GiB).
#   - Reuses already-mounted non-system volumes safely; cleanly unmounts drives it
#     mounted on SIGINT/SIGTERM/EXIT (unless --keep-mounted is passed).

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SERVER_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"

DEVICES=()
SERVER_BIN=""
BIND_ADDR="0.0.0.0:9876"
IDENTITY_KEY=""
TARGET_UID=""
TARGET_GID=""
METRICS_MS="1000"
MAX_MBPS="240"
READ_ONLY=0
MOUNT_ROOT="/mnt/wblk"
KEEP_MOUNTED=0

usage() {
    cat <<'EOF'
Usage: launch_file_share.sh [OPTIONS]

Dynamically mounts any specified (or auto-discovered) data partitions read-write
using the optimal kernel driver (ntfs3 for NTFS, exfat/vfat, ext4/xfs/btrfs)
under /mnt/wblk/<DriveLabel> and starts `wblk-server --share ...`.

Options:
  --device <PATH>               Partition/block device to mount & share (repeatable).
                                If omitted, auto-discovers safe data partitions (>= 1 GiB).
  --server-bin <PATH>           Path to `wblk-server` binary.
  --bind <ADDR:PORT>            UDP bind address (default: 0.0.0.0:9876).
  --identity-key <PATH>         Ed25519 identity key path (default: caller's ~/.config/wblk/server_ed25519.key).
  --uid <UID>                   Owner UID for ntfs3/exfat/vfat mounts & server process.
  --gid <GID>                   Owner GID for ntfs3/exfat/vfat mounts & server process.
  --metrics-interval-ms <MS>    Metrics print interval in ms (default: 1000).
  --max-mbps <MBPS>             TX pacer rate limit in Mbps, 0=uncapped (default: 240).
  --read-only                   Mount and export all shares read-only.
  --mount-root <DIR>            Base mount directory (default: /mnt/wblk).
  --keep-mounted                Leave newly mounted partitions mounted on exit.
  -h, --help                    Show this help message.
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --device)
            DEVICES+=("${2:?--device requires <PATH>}")
            shift 2
            ;;
        --server-bin)
            SERVER_BIN="${2:?--server-bin requires <PATH>}"
            shift 2
            ;;
        --bind)
            BIND_ADDR="${2:?--bind requires <ADDR:PORT>}"
            shift 2
            ;;
        --identity-key)
            IDENTITY_KEY="${2:?--identity-key requires <PATH>}"
            shift 2
            ;;
        --uid)
            TARGET_UID="${2:?--uid requires <UID>}"
            shift 2
            ;;
        --gid)
            TARGET_GID="${2:?--gid requires <GID>}"
            shift 2
            ;;
        --metrics-interval-ms)
            METRICS_MS="${2:?--metrics-interval-ms requires <MS>}"
            shift 2
            ;;
        --max-mbps)
            MAX_MBPS="${2:?--max-mbps requires <MBPS>}"
            shift 2
            ;;
        --read-only)
            READ_ONLY=1
            shift
            ;;
        --mount-root)
            MOUNT_ROOT="${2:?--mount-root requires <DIR>}"
            shift 2
            ;;
        --keep-mounted)
            KEEP_MOUNTED=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "[WBLK] Error: unknown option '$1'" >&2
            usage >&2
            exit 2
            ;;
    esac
done

resolve_caller_ids() {
    if [[ -z "$TARGET_UID" ]]; then
        if [[ -n "${PKEXEC_UID:-}" ]]; then
            TARGET_UID="$PKEXEC_UID"
        elif [[ -n "${SUDO_UID:-}" ]]; then
            TARGET_UID="$SUDO_UID"
        elif [[ -n "${SUDO_USER:-}" && "${SUDO_USER}" != "root" ]]; then
            TARGET_UID="$(id -u "$SUDO_USER" 2>/dev/null || echo 0)"
        else
            TARGET_UID="$(id -u)"
        fi
    fi
    if [[ -z "$TARGET_GID" ]]; then
        if [[ -n "${SUDO_GID:-}" ]]; then
            TARGET_GID="$SUDO_GID"
        elif [[ "$TARGET_UID" != "0" ]]; then
            TARGET_GID="$(getent passwd "$TARGET_UID" 2>/dev/null | cut -d: -f4 || echo "$TARGET_UID")"
        else
            TARGET_GID="$(id -g)"
        fi
    fi
    if [[ -z "$IDENTITY_KEY" ]]; then
        local key_home="${HOME}"
        if [[ "$TARGET_UID" != "0" ]]; then
            local resolved
            resolved="$(getent passwd "$TARGET_UID" 2>/dev/null | cut -d: -f6 || true)"
            if [[ -n "$resolved" ]]; then
                key_home="$resolved"
            fi
        fi
        IDENTITY_KEY="${key_home}/.config/wblk/server_ed25519.key"
    fi
}

resolve_server_bin() {
    if [[ -n "$SERVER_BIN" ]]; then
        if [[ -x "$SERVER_BIN" ]]; then
            return 0
        fi
        echo "[WBLK] Error: wblk-server binary not executable: $SERVER_BIN" >&2
        exit 1
    fi
    local candidates=(
        "/usr/local/bin/wblk-server"
        "/usr/bin/wblk-server"
        "${SERVER_DIR}/target/release/wblk-server"
        "${SERVER_DIR}/target/debug/wblk-server"
    )
    local c
    for c in "${candidates[@]}"; do
        if [[ -x "$c" ]]; then
            SERVER_BIN="$c"
            return 0
        fi
    done
    if command -v wblk-server >/dev/null 2>&1; then
        SERVER_BIN="$(command -v wblk-server)"
        return 0
    fi
    echo "[WBLK] Error: could not locate wblk-server binary (pass --server-bin)" >&2
    exit 1
}

is_system_mount() {
    local mp="$1"
    [[ -z "$mp" ]] && return 1
    case "$mp" in
        /|/boot|/boot/*|/home|/usr|/usr/*|/var|/var/*|/etc|/etc/*|"[SWAP]"|/snap/*)
            return 0
            ;;
    esac
    return 1
}

is_rotational() {
    local kname="$1"
    local sys_entry="/sys/class/block/${kname}"
    if [[ -r "${sys_entry}/queue/rotational" ]]; then
        [[ "$(<"${sys_entry}/queue/rotational")" == "1" ]]
        return
    fi
    local canon
    canon="$(readlink -f "$sys_entry" 2>/dev/null || true)"
    if [[ -n "$canon" ]]; then
        local parent_rot
        parent_rot="$(dirname "$canon")/queue/rotational"
        if [[ -r "$parent_rot" ]]; then
            [[ "$(<"$parent_rot")" == "1" ]]
            return
        fi
    fi
    return 1
}

lsblk_field() {
    local field="$1"
    local dev="$2"
    lsblk -dn -o "$field" "$dev" 2>/dev/null | head -n1 || true
}

sanitize_dir_name() {
    local raw="$1"
    local fallback="$2"
    local cleaned
    cleaned="$(printf '%s' "$raw" | tr '/:\000' '_' | sed -e 's/^[[:space:].]*//' -e 's/[[:space:]]*$//')"
    if [[ -z "$cleaned" ]]; then
        printf '%s' "$fallback"
    else
        printf '%s' "$cleaned"
    fi
}

auto_discover_devices() {
    local ssd_devs=()
    local hdd_devs=()
    local p
    while IFS= read -r p; do
        [[ -n "$p" && -b "$p" ]] || continue
        local dtype fstype mp size label kname
        dtype="$(lsblk_field TYPE "$p")"
        [[ "$dtype" == "part" ]] || continue
        fstype="$(lsblk_field FSTYPE "$p")"
        [[ -n "$fstype" && "${fstype,,}" != "swap" ]] || continue
        mp="$(lsblk_field MOUNTPOINT "$p")"
        if is_system_mount "$mp"; then
            continue
        fi
        size="$(lsblk -dn -b -o SIZE "$p" 2>/dev/null | head -n1 || echo 0)"
        if [[ ! "$size" =~ ^[0-9]+$ ]] || (( size < 1073741824 )); then
            continue
        fi
        label="$(lsblk_field LABEL "$p")"
        if [[ "${label,,}" == "windows" ]]; then
            continue
        fi
        kname="$(lsblk_field KNAME "$p")"
        if is_rotational "$kname"; then
            hdd_devs+=("$p")
        else
            ssd_devs+=("$p")
        fi
    done < <(lsblk -ln -o PATH 2>/dev/null || true)

    DEVICES=("${ssd_devs[@]}" "${hdd_devs[@]}")
}

MOUNTED_BY_US=()
SHARES=()
USED_SHARE_DIRS=()
SERVER_PID=""

cleanup() {
    local rc=$?
    trap - INT TERM EXIT
    if [[ -n "$SERVER_PID" ]] && kill -0 "$SERVER_PID" 2>/dev/null; then
        kill -TERM "$SERVER_PID" 2>/dev/null || true
        wait "$SERVER_PID" 2>/dev/null || true
    fi
    if [[ "$KEEP_MOUNTED" -eq 0 && ${#MOUNTED_BY_US[@]} -gt 0 ]]; then
        local idx
        for (( idx=${#MOUNTED_BY_US[@]}-1; idx>=0; idx-- )); do
            local mp="${MOUNTED_BY_US[$idx]}"
            echo "[WBLK] Unmounting share directory: $mp"
            if ! umount "$mp" 2>/dev/null; then
                umount -l "$mp" 2>/dev/null || true
            fi
            rmdir "$mp" 2>/dev/null || true
        done
    fi
    exit "$rc"
}
trap cleanup INT TERM EXIT

reserve_unique_mp() {
    local base="$1"
    local kname="$2"
    local candidate="${MOUNT_ROOT}/${base}"
    local existing
    local collision=0
    for existing in "${USED_SHARE_DIRS[@]}"; do
        if [[ "$existing" == "$candidate" ]]; then
            collision=1
            break
        fi
    done
    if [[ "$collision" -eq 1 ]]; then
        candidate="${MOUNT_ROOT}/${base} (${kname})"
    fi
    USED_SHARE_DIRS+=("$candidate")
    printf '%s' "$candidate"
}

mount_dynamic_drive() {
    local dev="$1"
    if [[ ! -b "$dev" ]]; then
        echo "[WBLK] Error: not a block device: $dev" >&2
        return 1
    fi

    local kname fstype label mp
    kname="$(lsblk_field KNAME "$dev")"
    [[ -n "$kname" ]] || kname="$(basename "$dev")"
    fstype="$(lsblk_field FSTYPE "$dev")"
    if [[ -z "$fstype" ]] && command -v blkid >/dev/null 2>&1; then
        fstype="$(blkid -o value -s TYPE "$dev" 2>/dev/null || true)"
    fi
    label="$(lsblk_field LABEL "$dev")"
    mp="$(lsblk_field MOUNTPOINT "$dev")"

    if is_system_mount "$mp"; then
        echo "[WBLK] Refusing system-mounted device $dev ($mp)" >&2
        return 1
    fi
    if [[ -z "$fstype" || "${fstype,,}" == "swap" ]]; then
        echo "[WBLK] Skipping $dev: unsupported or empty filesystem (${fstype:-none})" >&2
        return 1
    fi

    if [[ -n "$mp" ]]; then
        echo "[WBLK] Reusing existing mount: $dev ($fstype) -> $mp"
        if [[ "$READ_ONLY" -eq 0 && "$mp" == "${MOUNT_ROOT}/"* ]]; then
            mount -o remount,rw "$mp" 2>/dev/null || true
        fi
        if [[ "$READ_ONLY" -eq 0 ]]; then
            if touch "$mp/.wblk_rw_check" 2>/dev/null && rm -f "$mp/.wblk_rw_check"; then
                echo "[WBLK] Verified RW access: $mp"
            else
                echo "[WBLK] Warning: existing mount $mp is not writable by current permissions" >&2
            fi
        fi
        SHARES+=("$mp")
        return 0
    fi

    if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
        echo "[WBLK] Error: mounting $dev requires root privileges (run via sudo or pkexec)." >&2
        return 1
    fi

    local dir_name target_mp mode_opt
    dir_name="$(sanitize_dir_name "$label" "$kname")"
    target_mp="$(reserve_unique_mp "$dir_name" "$kname")"
    mkdir -p "$target_mp"
    mode_opt="$([[ "$READ_ONLY" -eq 1 ]] && echo "ro" || echo "rw")"

    local mounted_ok=0
    case "${fstype,,}" in
        ntfs|ntfs3)
            local ntfs_opts="${mode_opt},uid=${TARGET_UID},gid=${TARGET_GID},iocharset=utf8"
            if mount -t ntfs3 -o "$ntfs_opts" "$dev" "$target_mp" 2>/dev/null; then
                mounted_ok=1
            elif [[ "$READ_ONLY" -eq 0 ]]; then
                echo "[WBLK] Initial ntfs3 RW mount failed on $dev (checking dirty flag / ntfsfix)..."
                if command -v ntfsfix >/dev/null 2>&1; then
                    ntfsfix -d "$dev" >/dev/null 2>&1 || true
                fi
                if mount -t ntfs3 -o "$ntfs_opts" "$dev" "$target_mp" 2>/dev/null; then
                    mounted_ok=1
                elif mount -t ntfs3 -o "${ntfs_opts},force" "$dev" "$target_mp" 2>/dev/null; then
                    echo "[WBLK] Mounted $dev with ntfs3 force flag"
                    mounted_ok=1
                fi
            fi
            ;;
        exfat|vfat|fat|msdos)
            local fat_opts="${mode_opt},uid=${TARGET_UID},gid=${TARGET_GID},iocharset=utf8"
            if mount -t "${fstype,,}" -o "$fat_opts" "$dev" "$target_mp" 2>/dev/null; then
                mounted_ok=1
            elif mount -t "${fstype,,}" -o "${mode_opt},uid=${TARGET_UID},gid=${TARGET_GID}" "$dev" "$target_mp" 2>/dev/null; then
                mounted_ok=1
            fi
            ;;
        *)
            if mount -o "$mode_opt" "$dev" "$target_mp" 2>/dev/null; then
                mounted_ok=1
            fi
            ;;
    esac

    if [[ "$mounted_ok" -ne 1 ]]; then
        rmdir "$target_mp" 2>/dev/null || true
        echo "[WBLK] Error: failed to mount $dev ($fstype) at $target_mp" >&2
        return 1
    fi

    MOUNTED_BY_US+=("$target_mp")

    if [[ "$READ_ONLY" -eq 0 ]]; then
        if touch "$target_mp/.wblk_rw_check" 2>/dev/null && rm -f "$target_mp/.wblk_rw_check"; then
            echo "[WBLK] Mounted $dev ($fstype) -> $target_mp [RW verified]"
        else
            echo "[WBLK] Error: $target_mp mounted but write verification failed" >&2
            return 1
        fi
    else
        echo "[WBLK] Mounted $dev ($fstype) -> $target_mp [RO]"
    fi

    SHARES+=("$target_mp")
    return 0
}

resolve_caller_ids
resolve_server_bin

if [[ ${#DEVICES[@]} -eq 0 ]]; then
    auto_discover_devices
fi

if [[ ${#DEVICES[@]} -eq 0 ]]; then
    echo "[WBLK] Error: no eligible data partitions found (specify --device <PATH>)." >&2
    exit 1
fi

echo "[WBLK] Dynamic File Share preparing ${#DEVICES[@]} drive(s) (uid=${TARGET_UID}, gid=${TARGET_GID})..."
for dev in "${DEVICES[@]}"; do
    mount_dynamic_drive "$dev" || true
done

if [[ ${#SHARES[@]} -eq 0 ]]; then
    echo "[WBLK] Error: no drives could be mounted for File Share." >&2
    exit 1
fi

SERVER_CMD=(
    "$SERVER_BIN"
    --bind "$BIND_ADDR"
    --identity-key "$IDENTITY_KEY"
    --metrics-interval-ms "$METRICS_MS"
    --max-mbps "$MAX_MBPS"
)
if [[ "$READ_ONLY" -eq 1 ]]; then
    SERVER_CMD+=(--read-only)
fi
for mp in "${SHARES[@]}"; do
    SERVER_CMD+=(--share "$mp")
done

CAN_DROP_PRIVS=0
if [[ "${EUID:-$(id -u)}" -eq 0 && "$TARGET_UID" != "0" ]] && command -v setpriv >/dev/null 2>&1; then
    CAN_DROP_PRIVS=1
    for mp in "${SHARES[@]}"; do
        if [[ "$READ_ONLY" -eq 0 ]]; then
            if ! setpriv --reuid="$TARGET_UID" --regid="$TARGET_GID" --init-groups -- test -w "$mp" 2>/dev/null; then
                CAN_DROP_PRIVS=0
                break
            fi
        else
            if ! setpriv --reuid="$TARGET_UID" --regid="$TARGET_GID" --init-groups -- test -r "$mp" 2>/dev/null; then
                CAN_DROP_PRIVS=0
                break
            fi
        fi
    done
fi

if [[ "$CAN_DROP_PRIVS" -eq 1 ]]; then
    key_dir="$(dirname "$IDENTITY_KEY")"
    mkdir -p "$key_dir"
    if [[ ! -e "$IDENTITY_KEY" ]]; then
        chown "$TARGET_UID:$TARGET_GID" "$key_dir" 2>/dev/null || true
    fi
    setpriv --reuid="$TARGET_UID" --regid="$TARGET_GID" --init-groups -- "${SERVER_CMD[@]}" &
else
    "${SERVER_CMD[@]}" &
fi

SERVER_PID=$!
wait "$SERVER_PID"
