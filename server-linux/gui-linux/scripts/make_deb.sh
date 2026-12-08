#!/usr/bin/env bash
set -euo pipefail

# Packages wblk-server and wblk-server-gui into an amd64 .deb archive under ./dist/.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
GUI_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
SERVER_DIR="$(cd "$GUI_DIR/.." && pwd)"
DIST_DIR="${GUI_DIR}/dist"
VERSION="1.0.0"
PKG_NAME="wireless-block-bridge-server"
ARCH="amd64"
DEB_FILE="${DIST_DIR}/${PKG_NAME}_${VERSION}_${ARCH}.deb"
STAGE_DIR="${DIST_DIR}/pkg-root"

echo "=== 1. Generating desktop icons ==="
python3 "${SCRIPT_DIR}/generate_icon.py" "${GUI_DIR}/assets"

echo "=== 2. Building wblk-server (release) ==="
cargo build --release --manifest-path "${SERVER_DIR}/Cargo.toml"

echo "=== 3. Building wblk-server-gui (release) ==="
cargo build --release --manifest-path "${GUI_DIR}/Cargo.toml"

SERVER_BIN="${SERVER_DIR}/target/release/wblk-server"
GUI_BIN="${GUI_DIR}/target/release/wblk-server-gui"

echo "=== 4. Staging Debian package filesystem ==="
rm -rf "$STAGE_DIR"
mkdir -p \
    "${STAGE_DIR}/DEBIAN" \
    "${STAGE_DIR}/usr/local/bin" \
    "${STAGE_DIR}/usr/local/share/wireless-block-bridge" \
    "${STAGE_DIR}/usr/share/applications" \
    "${STAGE_DIR}/usr/share/icons/hicolor/256x256/apps" \
    "${STAGE_DIR}/usr/share/icons/hicolor/scalable/apps"

install -m 0755 "$SERVER_BIN" "${STAGE_DIR}/usr/local/bin/wblk-server"
install -m 0755 "$GUI_BIN" "${STAGE_DIR}/usr/local/bin/wblk-server-gui"
install -m 0755 "${SERVER_DIR}/scripts/setup_net.sh" "${STAGE_DIR}/usr/local/share/wireless-block-bridge/setup_net.sh"
install -m 0644 "${GUI_DIR}/assets/wireless-block-bridge.desktop" "${STAGE_DIR}/usr/share/applications/wireless-block-bridge.desktop"
install -m 0644 "${GUI_DIR}/assets/wireless-block-bridge.png" "${STAGE_DIR}/usr/share/icons/hicolor/256x256/apps/wireless-block-bridge.png"
install -m 0644 "${GUI_DIR}/assets/wireless-block-bridge.svg" "${STAGE_DIR}/usr/share/icons/hicolor/scalable/apps/wireless-block-bridge.svg"

INSTALLED_KB="$(du -sk "${STAGE_DIR}/usr" | awk '{print $1}')"

cat >"${STAGE_DIR}/DEBIAN/control" <<EOF
Package: ${PKG_NAME}
Version: ${VERSION}
Section: utils
Priority: optional
Architecture: ${ARCH}
Installed-Size: ${INSTALLED_KB}
Maintainer: Spooky-Mallard <matthewmumbere@gmail.com>
Depends: libc6, libgcc-s1, iproute2
Recommends: pkexec, wl-clipboard | xclip
Homepage: https://github.com/Spooky-Mallard/wireless-block-bridge
Description: Wireless Block Bridge (WBLK v1) Linux Server & Desktop Console
 High-performance, AES-256-GCM encrypted UDP raw block storage server
 (O_DIRECT + recvmmsg/sendmmsg + NACK ARQ) and Precision Storage Console
 desktop GUI for Debian/Ubuntu x86_64.
EOF

cat >"${STAGE_DIR}/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database /usr/share/applications >/dev/null 2>&1 || true
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -q -t -f /usr/share/icons/hicolor >/dev/null 2>&1 || true
fi
exit 0
EOF
chmod 0755 "${STAGE_DIR}/DEBIAN/postinst"

echo "=== 5. Building .deb archive ==="
dpkg-deb --build --root-owner-group "$STAGE_DIR" "$DEB_FILE"

echo ""
echo "=== Package Metadata ==="
dpkg-deb --info "$DEB_FILE"
echo ""
echo "=== Package Contents ==="
dpkg-deb --contents "$DEB_FILE"
echo ""
echo "=== SHA256 ==="
sha256sum "$DEB_FILE"
