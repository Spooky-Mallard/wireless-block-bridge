# Wireless Block Bridge — Android Client (`client-android`)

Native Android (`arm64-v8a`, Android 8.0+) client for **Wireless Block Bridge (`WBLK` v1)** using a Rust JNI + pure-Rust NTFS core (`libwblk_android.so`) and Android's Storage Access Framework (`WblkDocumentsProvider`).

## How Mounting Works Without Root or Termux

Non-rooted Android restricts kernel `mount()`, so `WblkDocumentsProvider` registers as an official Android **Storage Access Framework (SAF)** `DocumentsProvider` backed by a foreground service (`WblkMountService`) and `StorageManager.openProxyFileDescriptor`:
1. Scan your HP Pavilion (`192.168.100.118:9876`) or Mac host server and pin its Ed25519 key (`TOFU` or explicit key).
2. Tap **Mount in Files App** on any NTFS or raw drive (`Sage Cradle 2`, `Sage's Cradle`, `New Volume`, etc.).
3. Tap **Open in Files** (or open Android's built-in **Files / My Files** app → sidebar) to browse folders and stream/seek files directly over encrypted WBLK UDP without downloading whole drives first.

## Build (Using External `/Volumes/New Volume` SDK & Caches)

```bash
cd client-android
./scripts/build_apk.sh
```

Outputs `app/build/outputs/apk/debug/app-debug.apk` while keeping `GRADLE_USER_HOME` and `CARGO_TARGET_DIR` on `/Volumes/New Volume/Android/`.

## Install on Android Phone via USB Debugging

```bash
"/Volumes/New Volume/Android/sdk/platform-tools/adb" install -r app/build/outputs/apk/debug/app-debug.apk
```
