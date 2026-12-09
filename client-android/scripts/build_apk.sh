#!/usr/bin/env bash
set -euo pipefail

BUILD_MODE="${1:-debug}"
if [ "$BUILD_MODE" != "debug" ] && [ "$BUILD_MODE" != "release" ]; then
  echo "Usage: $0 [debug|release]" >&2
  exit 2
fi

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ANDROID_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
VOL_ANDROID="/Volumes/New Volume/Android"
if [ ! -d "$VOL_ANDROID/sdk" ] && [ -d "/Users/spooky/mnt/wblk/New Volume/Android/sdk" ]; then
  VOL_ANDROID="/Users/spooky/mnt/wblk/New Volume/Android"
fi
SYMLINK_VOL="/tmp/wblk_android_vol"

if [ ! -d "$VOL_ANDROID/sdk" ]; then
  echo "Error: Android SDK not found in '/Volumes/New Volume/Android/sdk' or '/Users/spooky/mnt/wblk/New Volume/Android/sdk'." >&2
  exit 1
fi

ln -sfn "$VOL_ANDROID" "$SYMLINK_VOL"

# Use local APFS temp dirs for Cargo targets and Gradle cache so /Volumes/New Volume
# stays strictly read-only (avoiding Tuxera NTFS synchronous write watchdog panics).
export CARGO_TARGET_DIR="$(mktemp -d /tmp/wblk_rust_target.XXXXXX)"
GRADLE_TMP="$(mktemp -d /tmp/wblk_gradle_home.XXXXXX)"
trap 'rm -rf "$CARGO_TARGET_DIR" "$GRADLE_TMP"' EXIT

export ANDROID_HOME="$SYMLINK_VOL/sdk"
export GRADLE_USER_HOME="$GRADLE_TMP"
APP_ROOT="$(cd "$VOL_ANDROID/.." && pwd)"
export JAVA_HOME="$APP_ROOT/Android Studio Preview.app/Contents/jbr/Contents/Home"

NDK_LLVM="$ANDROID_HOME/ndk/28.2.13676358/toolchains/llvm/prebuilt/darwin-x86_64"
NDK_BIN="$NDK_LLVM/bin"

# Local NDK shims inside temp dir bypass Windows/NTFS XSym stubs on external NTFS drives.
SHIM_DIR="$CARGO_TARGET_DIR/ndk-bin"
mkdir -p "$SHIM_DIR"
ln -sf "$NDK_BIN/clang-19" "$SHIM_DIR/clang"
ln -sf "$NDK_BIN/lld" "$SHIM_DIR/ld.lld"

cat > "$SHIM_DIR/aarch64-linux-android29-clang" <<SHIM
#!/usr/bin/env bash
exec "$NDK_BIN/clang-19" --target=aarch64-linux-android29 --sysroot="$NDK_LLVM/sysroot" -fuse-ld="$SHIM_DIR/ld.lld" "\$@"
SHIM
cat > "$SHIM_DIR/armv7a-linux-androideabi29-clang" <<SHIM
#!/usr/bin/env bash
exec "$NDK_BIN/clang-19" --target=armv7a-linux-androideabi29 --sysroot="$NDK_LLVM/sysroot" -fuse-ld="$SHIM_DIR/ld.lld" "\$@"
SHIM
chmod +x "$SHIM_DIR/aarch64-linux-android29-clang" "$SHIM_DIR/armv7a-linux-androideabi29-clang"

export CC_aarch64_linux_android="$SHIM_DIR/aarch64-linux-android29-clang"
export AR_aarch64_linux_android="$NDK_BIN/llvm-ar"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$SHIM_DIR/aarch64-linux-android29-clang"

export CC_armv7_linux_androideabi="$SHIM_DIR/armv7a-linux-androideabi29-clang"
export AR_armv7_linux_androideabi="$NDK_BIN/llvm-ar"
export CARGO_TARGET_ARMV7_LINUX_ANDROIDEABI_LINKER="$SHIM_DIR/armv7a-linux-androideabi29-clang"

echo "==> 1. Building Rust ARM64 + ARMv7 JNI core (libwblk_android.so)..."
(cd "$ANDROID_DIR/rust-core" && \
  cargo build --target aarch64-linux-android --release -j 2 && \
  cargo build --target armv7-linux-androideabi --release -j 2)

JNI_ARM64="$ANDROID_DIR/app/src/main/jniLibs/arm64-v8a"
JNI_ARMV7="$ANDROID_DIR/app/src/main/jniLibs/armeabi-v7a"
mkdir -p "$JNI_ARM64" "$JNI_ARMV7"
cp "$CARGO_TARGET_DIR/aarch64-linux-android/release/libwblk_android.so" "$JNI_ARM64/libwblk_android.so"
cp "$CARGO_TARGET_DIR/armv7-linux-androideabi/release/libwblk_android.so" "$JNI_ARMV7/libwblk_android.so"

echo "==> 2. Building Android APK ($BUILD_MODE, minSdk 29 / Android 10)..."
printf 'sdk.dir=%s\n' "$ANDROID_HOME" > "$ANDROID_DIR/local.properties"

if [ "$BUILD_MODE" = "release" ]; then
  if [ -z "${WBLK_KEYSTORE_PATH:-}" ] && [ -f "$HOME/.config/wblk/android-release.env" ]; then
    set -a
    # shellcheck disable=SC1091
    . "$HOME/.config/wblk/android-release.env"
    set +a
  fi
  if [ -z "${WBLK_KEYSTORE_PATH:-}" ] || [ ! -f "${WBLK_KEYSTORE_PATH:-}" ]; then
    echo "Error: WBLK_KEYSTORE_PATH not set or missing ($HOME/.config/wblk/android-release.env)." >&2
    exit 1
  fi
  (cd "$ANDROID_DIR" && ./gradlew assembleRelease --no-daemon --max-workers=2 --console=plain)
  APK="$ANDROID_DIR/app/build/outputs/apk/release/app-release.apk"
  APKSIGNER="$(ls -1d "$ANDROID_HOME"/build-tools/*/apksigner 2>/dev/null | sort -V | tail -n 1 || true)"
  if [ -n "$APKSIGNER" ]; then
    echo "==> Verifying APK signature..."
    "$APKSIGNER" verify --print-certs "$APK"
  fi
else
  (cd "$ANDROID_DIR" && ./gradlew assembleDebug --no-daemon --max-workers=2 --console=plain)
  APK="$ANDROID_DIR/app/build/outputs/apk/debug/app-debug.apk"
fi

echo "==> Built APK: $APK"
ls -lh "$APK"
