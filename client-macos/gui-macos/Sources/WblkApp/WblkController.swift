import AppKit
import Foundation
import SwiftUI

@MainActor
final class WblkController: ObservableObject {
    @Published var selectedTab: AppTab = .drives
    @Published var serverAddress: String = "192.168.100.118:9876"
    @Published var serverPubkeyInput: String = ""
    @Published var tofuEnabled: Bool = true
    @Published var windowBlocks: Int = 64
    @Published var mountBaseDir: String = (NSHomeDirectory() as NSString).appendingPathComponent("mnt/wblk")

    @Published var isScanning: Bool = false
    @Published var isConnected: Bool = false
    @Published var lastHandshakeMs: Double?
    @Published var activeServerPubkey: String = ""
    @Published var sessionFingerprint: String = ""
    @Published var lastError: String?

    @Published var drives: [RemoteDrive] = []
    @Published var knownServers: [KnownServerEntry] = []

    @Published var isBenchmarking: Bool = false
    @Published var benchDriveId: Int = 0
    @Published var benchSizeMB: Int = 16
    @Published var benchWindow: Int = 64
    @Published var benchReadOnly: Bool = true
    @Published var benchPrefetch: Bool = true
    @Published var benchResults: [BenchPhaseResult] = []

    @Published var showSetupWizard: Bool = false
    @Published var isHosting: Bool = false
    @Published var hostBindPort: String = "9876"
    @Published var hostLanIP: String = ""
    @Published var hostUseCustomDevice: Bool = false
    @Published var hostImagePath: String = (NSHomeDirectory() as NSString).appendingPathComponent("wblk-share.img")
    @Published var hostImageSizeMB: Int = 1024
    @Published var hostCustomDevice: String = ""
    @Published var hostReadOnly: Bool = false
    @Published var hostPubkey: String = ""
    @Published var hostMetrics: HostMetrics = HostMetrics()

    @Published var logs: [LogEntry] = []

    private var mountProcesses: [Int: Process] = [:]
    private var mountingDriveIds: Set<Int> = []
    private var benchmarkProcess: Process?
    private var hostProcess: Process?

    init() {
        loadKnownServers()
        loadHostIdentity()
        detectLanIP()
        Task {
            await refreshSystemMounts()
            if knownServers.isEmpty {
                showSetupWizard = true
            } else {
                if let first = knownServers.first {
                    serverAddress = first.endpoint
                }
                await scanDrives()
            }
        }
    }

    var knownServersPath: String {
        (NSHomeDirectory() as NSString).appendingPathComponent(".config/wblk/known_servers")
    }

    var mountedCount: Int {
        drives.filter { $0.status.isBusyOrMounted }.count
    }

    func log(_ level: LogLevel, source: String, _ message: String) {
        let entry = LogEntry(timestamp: Date(), level: level, source: source, message: message)
        logs.append(entry)
        if logs.count > 1000 {
            logs.removeFirst(logs.count - 1000)
        }
    }

    func clearLogs() {
        logs.removeAll()
    }

    func copyToClipboard(_ text: String) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
    }

    func openInFinder(path: String) {
        NSWorkspace.shared.open(URL(fileURLWithPath: path))
    }

    // MARK: - Binary Lookup

    nonisolated func findBinary(_ name: String) -> URL? {
        var candidates: [URL] = []

        if let res = Bundle.main.resourceURL {
            candidates.append(res.appendingPathComponent("bin").appendingPathComponent(name))
        }

        // Walk up from executable URL in case running via `swift run`
        var dir = Bundle.main.executableURL?.deletingLastPathComponent()
        for _ in 0..<8 {
            guard let d = dir else { break }
            candidates.append(d.appendingPathComponent("target/release/\(name)"))
            candidates.append(d.appendingPathComponent("client-macos/target/release/\(name)"))
            dir = d.deletingLastPathComponent()
        }

        // Workspace default fallback
        let home = FileManager.default.homeDirectoryForCurrentUser
        candidates.append(
            home.appendingPathComponent("Spooky/Programming/Projects/wireless-block-bridge/client-macos/target/release/\(name)")
        )

        for url in candidates {
            if FileManager.default.isExecutableFile(atPath: url.path) {
                return url
            }
        }
        return nil
    }

    // MARK: - Known Servers (~/.config/wblk/known_servers)

    func loadKnownServers() {
        let path = knownServersPath
        guard FileManager.default.fileExists(atPath: path),
              let content = try? String(contentsOfFile: path, encoding: .utf8)
        else {
            knownServers = []
            return
        }

        var items: [KnownServerEntry] = []
        for line in content.components(separatedBy: .newlines) {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed.isEmpty || trimmed.hasPrefix("#") { continue }
            let parts = trimmed.split(whereSeparator: { $0.isWhitespace })
            if parts.count >= 2 {
                items.append(KnownServerEntry(endpoint: String(parts[0]), pubkey: String(parts[1])))
            }
        }
        knownServers = items
    }

    func saveKnownServer(endpoint: String, pubkey: String) {
        let ep = endpoint.trimmingCharacters(in: .whitespacesAndNewlines)
        let pk = pubkey.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !ep.isEmpty, !pk.isEmpty else { return }

        var updated = knownServers.filter { $0.endpoint != ep }
        updated.append(KnownServerEntry(endpoint: ep, pubkey: pk))
        updated.sort { $0.endpoint < $1.endpoint }
        writeKnownServersFile(updated)
        knownServers = updated
        log(.ok, source: "trust", "Pinned Ed25519 key for \(ep)")
    }

    func removeKnownServer(endpoint: String) {
        let updated = knownServers.filter { $0.endpoint != endpoint }
        writeKnownServersFile(updated)
        knownServers = updated
        log(.warn, source: "trust", "Removed pinned key for \(endpoint)")
    }

    private func writeKnownServersFile(_ items: [KnownServerEntry]) {
        let url = URL(fileURLWithPath: knownServersPath)
        let dir = url.deletingLastPathComponent()
        try? FileManager.default.createDirectory(
            at: dir,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
        var text = "# Wireless Block Bridge (WBLK) pinned Ed25519 server identity keys\n"
        for item in items {
            text += "\(item.endpoint) \(item.pubkey)\n"
        }
        try? text.write(to: url, atomically: true, encoding: .utf8)
        try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
    }

    // MARK: - Scan Drives

    func scanDrives() async {
        guard !isScanning else { return }
        guard let benchBin = findBinary("wblk-bench") else {
            let msg = "Could not locate wblk-bench binary."
            lastError = msg
            log(.err, source: "scan", msg)
            return
        }

        isScanning = true
        lastError = nil
        let targetAddr = serverAddress.trimmingCharacters(in: .whitespacesAndNewlines)
        let manualKey = serverPubkeyInput.trimmingCharacters(in: .whitespacesAndNewlines)
        let isPinned = knownServers.contains { $0.endpoint == targetAddr }
        let useTofu = tofuEnabled && manualKey.isEmpty && !isPinned

        var args = ["--server", targetAddr, "--list-drives"]
        if !manualKey.isEmpty {
            args.append(contentsOf: ["--server-pubkey", manualKey])
        } else if useTofu {
            args.append("--tofu")
        }

        log(.info, source: "scan", "Connecting to \(targetAddr)...")

        let result = await Task.detached(priority: .userInitiated) {
            Self.runSimpleCommand(executable: benchBin, arguments: args)
        }.value

        isScanning = false

        if result.exitCode != 0 {
            isConnected = false
            let errText = result.stderr.isEmpty ? result.stdout : result.stderr
            let msg = errText.trimmingCharacters(in: .whitespacesAndNewlines)
            lastError = msg
            log(.err, source: "scan", msg)
            return
        }

        parseCatalogOutput(result.stdout)
        isConnected = true
        loadKnownServers()
        await refreshSystemMounts()
        log(.ok, source: "scan", "Discovered \(drives.count) exported drive(s) on \(targetAddr)")
    }

    private func parseCatalogOutput(_ output: String) {
        let prevStates = Dictionary(uniqueKeysWithValues: drives.map { ($0.id, ($0.mountReadOnly, $0.status)) })
        var parsedDrives: [RemoteDrive] = []

        let drivePattern = try? NSRegularExpression(
            pattern: #"drive_id=(\d+)\s*\|\s*(.+?)\s*\|\s*([0-9.]+)\s+GiB\s+\((\d+)\s+x\s+(\d+)B\)\s*\|\s*(RW|RO)\s*\|\s*(O_DIRECT=(?:true|false)|FILE-SHARE)"#
        )

        for rawLine in output.components(separatedBy: .newlines) {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            if line.hasPrefix("Server PubKey") {
                activeServerPubkey = line.components(separatedBy: ":").dropFirst().joined(separator: ":").trimmingCharacters(in: .whitespaces)
            } else if line.hasPrefix("Session FP") {
                sessionFingerprint = line.components(separatedBy: ":").dropFirst().joined(separator: ":").trimmingCharacters(in: .whitespaces)
            } else if line.hasPrefix("Handshake RTT") {
                let val = line.components(separatedBy: ":").last?
                    .replacingOccurrences(of: "ms", with: "")
                    .trimmingCharacters(in: .whitespaces)
                if let ms = val.flatMap(Double.init) {
                    lastHandshakeMs = ms
                }
            } else if let regex = drivePattern,
                      let match = regex.firstMatch(in: line, range: NSRange(line.startIndex..., in: line)),
                      match.numberOfRanges == 8 {
                let str: (Int) -> String = { idx in
                    guard let r = Range(match.range(at: idx), in: line) else { return "" }
                    return String(line[r])
                }
                let id = Int(str(1)) ?? 0
                let label = str(2).trimmingCharacters(in: .whitespaces)
                let sizeGiB = Double(str(3)) ?? 0
                let totalBlocks = UInt64(str(4)) ?? 0
                let blockSize = Int(str(5)) ?? 4096
                let writable = str(6) == "RW"
                let backend = str(7)
                let fileMode = backend == "FILE-SHARE"
                let oDirect = backend == "O_DIRECT=true"

                let prev = prevStates[id]
                let ro = prev?.0 ?? !writable
                let st = prev?.1 ?? .offline
                parsedDrives.append(
                    RemoteDrive(
                        id: id,
                        label: label,
                        sizeGiB: sizeGiB,
                        totalBlocks: totalBlocks,
                        blockSize: blockSize,
                        serverWritable: writable,
                        oDirect: oDirect,
                        fileMode: fileMode,
                        mountReadOnly: !writable || ro,
                        status: st
                    )
                )
            }
        }

        drives = parsedDrives
        if !drives.contains(where: { $0.id == benchDriveId }), let first = drives.first {
            benchDriveId = first.id
        }
    }

    // MARK: - Live Mount Inspection & Mount/Eject

    func refreshSystemMounts() async {
        let snapshot = await Task.detached(priority: .userInitiated) {
            Self.inspectSystemMounts()
        }.value

        for idx in drives.indices {
            let drive = drives[idx]
            if mountingDriveIds.contains(drive.id) {
                continue
            }
            let expectedImgName = drive.imageFileName
            let expectedMp = (mountBaseDir as NSString).appendingPathComponent(drive.sanitizedBaseName)

            // Check attached disk images first
            if let attached = snapshot.attachedImages.first(where: {
                ($0.imagePath as NSString).lastPathComponent == expectedImgName ||
                $0.imagePath.hasPrefix(expectedMp + "/")
            }) {
                let mp = (attached.imagePath as NSString).deletingLastPathComponent
                if let vol = attached.volumePath, !vol.isEmpty {
                    drives[idx].status = .mountedVolume(
                        device: attached.device,
                        volumePath: vol,
                        loopbackPath: mp,
                        readOnly: !attached.writable
                    )
                    drives[idx].mountReadOnly = !attached.writable
                    continue
                }
            }

            // Check raw NFS or direct userspace NTFS loopback mounts
            if let nfsMp = snapshot.nfsMountpoints.first(where: { mp in
                mp == expectedMp || (mp as NSString).lastPathComponent == drive.sanitizedBaseName
            }) {
                let img = (nfsMp as NSString).appendingPathComponent(expectedImgName)
                if FileManager.default.fileExists(atPath: img) {
                    drives[idx].status = .loopbackOnly(mountpoint: nfsMp, imgPath: img)
                } else {
                    let nfsRo = snapshot.nfsReadOnlyByPath[nfsMp] ?? (!drive.fileMode || !drive.serverWritable)
                    drives[idx].status = .mountedVolume(
                        device: drive.fileMode ? "wblk-share" : "wblk-ntfs",
                        volumePath: nfsMp,
                        loopbackPath: nfsMp,
                        readOnly: nfsRo
                    )
                    drives[idx].mountReadOnly = nfsRo
                }
            } else {
                if case .error = drives[idx].status {
                    // keep explicit error until user clears or retries
                } else {
                    drives[idx].status = .offline
                }
            }
        }
    }

    func setReadOnly(driveId: Int, readOnly: Bool) {
        guard let idx = drives.firstIndex(where: { $0.id == driveId }) else { return }
        guard !drives[idx].status.isBusyOrMounted else { return }
        drives[idx].mountReadOnly = !drives[idx].serverWritable || readOnly
    }

    func mountDrive(_ drive: RemoteDrive) async {
        guard let idx = drives.firstIndex(where: { $0.id == drive.id }) else { return }
        guard !mountingDriveIds.contains(drive.id) else { return }
        if case .mountedVolume = drives[idx].status { return }
        guard let mountBin = findBinary("wblk-mount") else {
            drives[idx].status = .error("wblk-mount binary missing")
            return
        }

        let targetAddr = serverAddress.trimmingCharacters(in: .whitespacesAndNewlines)
        let manualKey = serverPubkeyInput.trimmingCharacters(in: .whitespacesAndNewlines)
        let readOnly = !drive.serverWritable || drive.mountReadOnly
        let mp = (mountBaseDir as NSString).appendingPathComponent(drive.sanitizedBaseName)
        let imgPath = (mp as NSString).appendingPathComponent(drive.imageFileName)

        mountingDriveIds.insert(drive.id)
        defer { mountingDriveIds.remove(drive.id) }
        drives[idx].status = .mounting
        log(.info, source: "mount", "Mounting drive #\(drive.id) (\(drive.label)) [\(readOnly ? "RO" : "RW")] at \(mp)...")

        // Ensure NFS loopback mount is up
        let existingNfs = await Task.detached {
            Self.inspectSystemMounts().nfsMountpoints.contains(mp)
        }.value

        if !existingNfs {
            try? FileManager.default.createDirectory(atPath: mp, withIntermediateDirectories: true)

            var args = [
                "--server", targetAddr,
                "--drive-id", String(drive.id),
                "--mode", "auto",
                "--window", String(windowBlocks),
                "--mountpoint", mp,
            ]
            if readOnly { args.append("--read-only") }
            if !manualKey.isEmpty {
                args.append(contentsOf: ["--server-pubkey", manualKey])
            } else if tofuEnabled && !knownServers.contains(where: { $0.endpoint == targetAddr }) {
                args.append("--tofu")
            }

            let proc = Process()
            proc.executableURL = mountBin
            proc.arguments = args

            let pipe = Pipe()
            proc.standardOutput = pipe
            proc.standardError = pipe

            let driveLabel = drive.label
            pipe.fileHandleForReading.readabilityHandler = { [weak self] handle in
                let data = handle.availableData
                guard !data.isEmpty, let str = String(data: data, encoding: .utf8) else { return }
                let lines = str.components(separatedBy: .newlines)
                    .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                    .filter { !$0.isEmpty }
                Task { @MainActor [weak self] in
                    for line in lines {
                        self?.log(.info, source: driveLabel, line)
                    }
                }
            }

            proc.terminationHandler = { [weak self] p in
                pipe.fileHandleForReading.readabilityHandler = nil
                Task { @MainActor [weak self] in
                    self?.mountProcesses.removeValue(forKey: drive.id)
                    self?.log(p.terminationStatus == 0 ? .info : .warn, source: driveLabel, "wblk-mount exited (\(p.terminationStatus))")
                    await self?.refreshSystemMounts()
                }
            }

            do {
                try proc.run()
                mountProcesses[drive.id] = proc
            } catch {
                drives[idx].status = .error("Launch failed: \(error.localizedDescription)")
                log(.err, source: "mount", "Failed to launch wblk-mount: \(error.localizedDescription)")
                return
            }

            // Wait up to 8 seconds for NFS mount to appear (lightweight /sbin/mount check only)
            var nfsReady = false
            for _ in 0..<80 {
                if !proc.isRunning { break }
                let mounted = await Task.detached {
                    Self.isNfsMounted(mp)
                }.value
                if mounted {
                    nfsReady = true
                    break
                }
                try? await Task.sleep(nanoseconds: 100_000_000)
            }

            if !nfsReady {
                if proc.isRunning { proc.interrupt() }
                let reason = logs.last(where: { $0.source == driveLabel })?.message
                    ?? "Timed out waiting for NFS loopback mount"
                mountingDriveIds.remove(drive.id)
                if let i = drives.firstIndex(where: { $0.id == drive.id }) {
                    drives[i].status = .error(reason)
                }
                log(.err, source: "mount", "Mount failed at \(mp): \(reason)")
                return
            }
        }

        // If raw .img exists, attach via hdiutil; otherwise File Share or direct userspace NTFS is live at `mp`.
        if !FileManager.default.fileExists(atPath: imgPath) {
            if drive.fileMode {
                log(.ok, source: drive.label, "Mounted File Share (\(readOnly ? "RO" : "RW")) at \(mp)")
            } else {
                log(.ok, source: drive.label, "Direct userspace NTFS mounted at \(mp) (bypassing Tuxera & diskimagesiod)")
            }
            mountingDriveIds.remove(drive.id)
            await refreshSystemMounts()
            return
        }

        // Attach raw image into /Volumes via hdiutil (35s watchdog so UI never hangs)
        var hdiArgs = ["attach", "-imagekey", "diskimage-class=CRawDiskImage", "-noverify"]
        if readOnly { hdiArgs.append("-readonly") }
        hdiArgs.append(imgPath)

        log(.info, source: drive.label, "Attaching raw volume via hdiutil...")
        let attachRes = await Task.detached(priority: .userInitiated) {
            Self.runSimpleCommand(
                executable: URL(fileURLWithPath: "/usr/bin/hdiutil"),
                arguments: hdiArgs,
                timeoutSeconds: 35
            )
        }.value

        if attachRes.exitCode != 0 {
            let errText = attachRes.stderr.isEmpty ? attachRes.stdout : attachRes.stderr
            log(.warn, source: drive.label, "hdiutil attach note: \(errText.trimmingCharacters(in: .whitespacesAndNewlines)) (raw .img remains available at \(mp))")
        } else {
            log(.ok, source: drive.label, "Attached in Finder: \(attachRes.stdout.trimmingCharacters(in: .whitespacesAndNewlines))")
        }

        mountingDriveIds.remove(drive.id)
        await refreshSystemMounts()
    }

    func mountAllDrives() async {
        for drive in drives {
            if case .mountedVolume = drive.status { continue }
            if mountingDriveIds.contains(drive.id) { continue }
            await mountDrive(drive)
        }
    }

    func ejectDrive(_ drive: RemoteDrive) async {
        log(.info, source: drive.label, "Ejecting \(drive.label)...")
        let expectedMp = (mountBaseDir as NSString).appendingPathComponent(drive.sanitizedBaseName)
        let expectedImgName = drive.imageFileName

        let snapshot = await Task.detached {
            Self.inspectSystemMounts()
        }.value

        // 1. Detach any hdiutil disk backed by this drive's loopback image
        for att in snapshot.attachedImages where
            (att.imagePath as NSString).lastPathComponent == expectedImgName ||
            att.imagePath.hasPrefix(expectedMp + "/")
        {
            let res = await Task.detached {
                var r = Self.runSimpleCommand(
                    executable: URL(fileURLWithPath: "/usr/bin/hdiutil"),
                    arguments: ["detach", att.device],
                    timeoutSeconds: 6
                )
                if r.exitCode != 0 {
                    r = Self.runSimpleCommand(
                        executable: URL(fileURLWithPath: "/usr/bin/hdiutil"),
                        arguments: ["detach", "-force", att.device],
                        timeoutSeconds: 6
                    )
                }
                if r.exitCode != 0, let vol = att.volumePath, !vol.isEmpty {
                    _ = Self.runSimpleCommand(
                        executable: URL(fileURLWithPath: "/sbin/umount"),
                        arguments: ["-f", vol],
                        timeoutSeconds: 5
                    )
                }
                return r
            }.value
            if res.exitCode == 0 {
                log(.ok, source: drive.label, "Detached \(att.device)")
            } else {
                log(.warn, source: drive.label, "Detach \(att.device): \(res.stderr)")
            }
        }

        // 2. Stop managed process or unmount external NFS mount
        if let proc = mountProcesses[drive.id], proc.isRunning {
            proc.interrupt()
            for _ in 0..<10 {
                if !proc.isRunning { break }
                try? await Task.sleep(nanoseconds: 150_000_000)
            }
            if proc.isRunning { proc.terminate() }
        }
        let stillMounted = await Task.detached { Self.isNfsMounted(expectedMp) }.value
        if stillMounted || snapshot.nfsMountpoints.contains(expectedMp) {
            _ = await Task.detached {
                var r = Self.runSimpleCommand(
                    executable: URL(fileURLWithPath: "/sbin/umount"),
                    arguments: [expectedMp],
                    timeoutSeconds: 4
                )
                if r.exitCode != 0 {
                    r = Self.runSimpleCommand(
                        executable: URL(fileURLWithPath: "/sbin/umount"),
                        arguments: ["-f", expectedMp],
                        timeoutSeconds: 5
                    )
                }
                if r.exitCode != 0 {
                    _ = Self.runSimpleCommand(
                        executable: URL(fileURLWithPath: "/usr/sbin/diskutil"),
                        arguments: ["unmount", "force", expectedMp],
                        timeoutSeconds: 5
                    )
                }
                return r
            }.value
        }

        await refreshSystemMounts()
    }

    func ejectAllDrives() async {
        for drive in drives where drive.status.isBusyOrMounted {
            await ejectDrive(drive)
        }

        // Also stop external `--all-drives` daemon if running via /tmp/wblk-mount-all.pid
        let pidPath = "/tmp/wblk-mount-all.pid"
        if let pidStr = try? String(contentsOfFile: pidPath, encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines),
           let pid = Int32(pidStr), pid > 0 {
            kill(pid, SIGINT)
            try? FileManager.default.removeItem(atPath: pidPath)
            log(.info, source: "mount", "Sent SIGINT to external wblk-mount daemon (PID \(pid))")
            try? await Task.sleep(nanoseconds: 500_000_000)
        }

        await refreshSystemMounts()
    }

    func cleanupManagedMountsSync() {
        if let hp = hostProcess, hp.isRunning {
            hp.interrupt()
            hp.waitUntilExit()
        }
        hostProcess = nil

        let snapshot = Self.inspectSystemMounts()
        for (driveId, proc) in mountProcesses {
            if let drive = drives.first(where: { $0.id == driveId }) {
                let mp = (mountBaseDir as NSString).appendingPathComponent(drive.sanitizedBaseName)
                for att in snapshot.attachedImages where att.imagePath.hasPrefix(mp + "/") {
                    _ = Self.runSimpleCommand(
                        executable: URL(fileURLWithPath: "/usr/bin/hdiutil"),
                        arguments: ["detach", "-force", att.device],
                        timeoutSeconds: 4
                    )
                }
                if snapshot.nfsMountpoints.contains(mp) {
                    _ = Self.runSimpleCommand(
                        executable: URL(fileURLWithPath: "/sbin/umount"),
                        arguments: ["-f", mp],
                        timeoutSeconds: 4
                    )
                }
            }
            if proc.isRunning {
                proc.interrupt()
                Thread.sleep(forTimeInterval: 0.4)
                if proc.isRunning { proc.terminate() }
            }
        }
        mountProcesses.removeAll()
    }

    // MARK: - Setup Wizard & Host Server

    func openSetupWizard() {
        loadHostIdentity()
        detectLanIP()
        showSetupWizard = true
    }

    func testAndInitializeClient(
        endpoint: String,
        explicitPubkey: String,
        useTofu: Bool
    ) async -> (Bool, String) {
        let cleanAddr = endpoint.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanKey = explicitPubkey.trimmingCharacters(in: .whitespacesAndNewlines)
        serverAddress = cleanAddr
        serverPubkeyInput = cleanKey
        tofuEnabled = useTofu

        guard let benchBin = findBinary("wblk-bench") else {
            return (false, "Could not locate wblk-bench binary.")
        }

        var args = ["--server", cleanAddr, "--list-drives"]
        if !cleanKey.isEmpty {
            args.append(contentsOf: ["--server-pubkey", cleanKey])
        } else if useTofu {
            args.append("--tofu")
        }

        log(.info, source: "setup", "Testing 1-RTT X25519+Ed25519 handshake with \(cleanAddr)...")
        let res = await Task.detached(priority: .userInitiated) {
            Self.runSimpleCommand(executable: benchBin, arguments: args)
        }.value

        if res.exitCode != 0 {
            let err = (res.stderr.isEmpty ? res.stdout : res.stderr).trimmingCharacters(in: .whitespacesAndNewlines)
            log(.err, source: "setup", err)
            return (false, err)
        }

        parseCatalogOutput(res.stdout)
        isConnected = true
        serverPubkeyInput = ""
        loadKnownServers()
        await refreshSystemMounts()
        let rttStr = lastHandshakeMs.map { String(format: "%.1f ms", $0) } ?? "OK"
        let msg = "Verified & pinned! Found \(drives.count) drive(s) (RTT \(rttStr))."
        log(.ok, source: "setup", msg)
        return (true, msg)
    }

    func detectLanIP() {
        Task.detached(priority: .utility) {
            for iface in ["en0", "en1", "en2"] {
                let res = Self.runSimpleCommand(
                    executable: URL(fileURLWithPath: "/usr/sbin/ipconfig"),
                    arguments: ["getifaddr", iface]
                )
                let ip = res.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
                if res.exitCode == 0 && !ip.isEmpty {
                    await MainActor.run { self.hostLanIP = ip }
                    return
                }
            }
        }
    }

    func loadHostIdentity() {
        guard let srvBin = findBinary("wblk-server-mac") else { return }
        Task.detached(priority: .utility) {
            let res = Self.runSimpleCommand(executable: srvBin, arguments: ["--print-pubkey"])
            guard res.exitCode == 0 else { return }
            for line in res.stdout.components(separatedBy: .newlines) {
                if line.hasPrefix("Pin PubKey") {
                    let key = line.components(separatedBy: ":").dropFirst().joined(separator: ":").trimmingCharacters(in: .whitespaces)
                    if !key.isEmpty {
                        await MainActor.run { self.hostPubkey = key }
                    }
                }
            }
        }
    }

    func listExternalMacDisks() async {
        guard let srvBin = findBinary("wblk-server-mac") else { return }
        let res = await Task.detached(priority: .userInitiated) {
            Self.runSimpleCommand(executable: srvBin, arguments: ["--list-local-drives"])
        }.value
        for line in res.stdout.components(separatedBy: .newlines) where !line.trimmingCharacters(in: .whitespaces).isEmpty {
            log(.info, source: "host-disks", line)
        }
        selectedTab = .logs
    }

    func startHostServer() {
        guard !isHosting else { return }
        guard let srvBin = findBinary("wblk-server-mac") else {
            log(.err, source: "host", "Could not locate wblk-server-mac binary.")
            return
        }

        let port = hostBindPort.trimmingCharacters(in: .whitespacesAndNewlines)
        let bindArg = "0.0.0.0:\(port.isEmpty ? "9876" : port)"
        var args = ["--bind", bindArg, "--metrics-interval-ms", "2000"]

        if hostUseCustomDevice {
            let dev = hostCustomDevice.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !dev.isEmpty else {
                log(.err, source: "host", "Enter an unmounted external disk path (e.g. /dev/rdisk4).")
                return
            }
            args.append(contentsOf: ["--device", dev])
        } else {
            let img = hostImagePath.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !img.isEmpty else {
                log(.err, source: "host", "Enter a path for the sparse raw disk image.")
                return
            }
            args.append(contentsOf: ["--test-image", img, "--test-image-size-mb", String(hostImageSizeMB)])
        }

        if hostReadOnly {
            args.append("--read-only")
        }

        let proc = Process()
        proc.executableURL = srvBin
        proc.arguments = args

        let pipe = Pipe()
        proc.standardOutput = pipe
        proc.standardError = pipe
        hostProcess = proc
        hostMetrics = HostMetrics()

        var lineBuf = ""
        pipe.fileHandleForReading.readabilityHandler = { [weak self] handle in
            let data = handle.availableData
            guard !data.isEmpty, let chunk = String(data: data, encoding: .utf8) else { return }
            Task { @MainActor [weak self] in
                guard let self else { return }
                lineBuf += chunk
                while let nl = lineBuf.firstIndex(of: "\n") {
                    let line = String(lineBuf[..<nl])
                    lineBuf = String(lineBuf[lineBuf.index(after: nl)...])
                    self.handleHostLine(line)
                }
            }
        }

        proc.terminationHandler = { [weak self] p in
            pipe.fileHandleForReading.readabilityHandler = nil
            Task { @MainActor [weak self] in
                self?.isHosting = false
                self?.hostProcess = nil
                self?.log(p.terminationStatus == 0 ? .info : .warn, source: "host", "macOS WBLK server stopped (exit \(p.terminationStatus))")
            }
        }

        do {
            try proc.run()
            isHosting = true
            log(.ok, source: "host", "Started macOS WBLK host server on \(bindArg)")
        } catch {
            hostProcess = nil
            isHosting = false
            log(.err, source: "host", "Failed to start macOS server: \(error.localizedDescription)")
        }
    }

    func stopHostServer() {
        if let p = hostProcess, p.isRunning {
            p.interrupt()
        }
    }

    private func handleHostLine(_ raw: String) {
        let line = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !line.isEmpty else { return }

        if line.hasPrefix("Pin PubKey") {
            let key = line.components(separatedBy: ":").dropFirst().joined(separator: ":").trimmingCharacters(in: .whitespaces)
            if !key.isEmpty { hostPubkey = key }
        } else if line.hasPrefix("[METRICS]") {
            var m = hostMetrics
            for token in line.dropFirst("[METRICS]".count).split(separator: " ") {
                let kv = token.split(separator: "=", maxSplits: 1)
                guard kv.count == 2 else { continue }
                let k = kv[0], v = String(kv[1])
                switch k {
                case "sessions": m.sessions = Int(v) ?? m.sessions
                case "tx_mbs": m.txMBps = Double(v) ?? m.txMBps
                case "rx_mbs": m.rxMBps = Double(v) ?? m.rxMBps
                case "read_blks": m.readBlocks = UInt64(v) ?? m.readBlocks
                case "write_blks": m.writeBlocks = UInt64(v) ?? m.writeBlocks
                case "nacks": m.nacks = UInt64(v) ?? m.nacks
                case "auth_fail": m.authFailures = UInt64(v) ?? m.authFailures
                default: break
                }
            }
            hostMetrics = m
            return
        }
        log(.info, source: "host", line)
    }

    func restartFinder() {
        log(.warn, source: "system", "Restarting Finder...")
        Task.detached {
            _ = Self.runSimpleCommand(
                executable: URL(fileURLWithPath: "/usr/bin/killall"),
                arguments: ["Finder"],
                timeoutSeconds: 5
            )
            await MainActor.run {
                self.log(.ok, source: "system", "Finder restarted.")
            }
        }
    }

    // MARK: - Benchmark Runner

    func runBenchmark() {
        guard !isBenchmarking else { return }
        guard let benchBin = findBinary("wblk-bench") else {
            log(.err, source: "bench", "Could not locate wblk-bench binary.")
            return
        }

        benchResults.removeAll()
        isBenchmarking = true

        let targetAddr = serverAddress.trimmingCharacters(in: .whitespacesAndNewlines)
        let manualKey = serverPubkeyInput.trimmingCharacters(in: .whitespacesAndNewlines)

        var args = [
            "--server", targetAddr,
            "--drive-id", String(benchDriveId),
            "--window", String(benchWindow),
            "--size-mb", String(benchSizeMB),
            "--rand-4k-ops", "200",
            "--rand-1m-ops", "8",
        ]
        if benchReadOnly { args.append("--read-only") }
        if benchPrefetch { args.append("--prefetch") }
        if !manualKey.isEmpty {
            args.append(contentsOf: ["--server-pubkey", manualKey])
        } else if tofuEnabled && !knownServers.contains(where: { $0.endpoint == targetAddr }) {
            args.append("--tofu")
        }

        log(.info, source: "bench", "Starting benchmark on drive #\(benchDriveId) (window=\(benchWindow), size=\(benchSizeMB) MiB, prefetch=\(benchPrefetch))")

        let proc = Process()
        proc.executableURL = benchBin
        proc.arguments = args
        let pipe = Pipe()
        proc.standardOutput = pipe
        proc.standardError = pipe
        benchmarkProcess = proc

        var lineBuffer = ""
        pipe.fileHandleForReading.readabilityHandler = { [weak self] handle in
            let data = handle.availableData
            guard !data.isEmpty, let chunk = String(data: data, encoding: .utf8) else { return }
            Task { @MainActor [weak self] in
                guard let self else { return }
                lineBuffer += chunk
                while let nl = lineBuffer.firstIndex(of: "\n") {
                    let line = String(lineBuffer[..<nl])
                    lineBuffer = String(lineBuffer[lineBuffer.index(after: nl)...])
                    self.handleBenchmarkLine(line)
                }
            }
        }

        proc.terminationHandler = { [weak self] p in
            pipe.fileHandleForReading.readabilityHandler = nil
            Task { @MainActor [weak self] in
                self?.isBenchmarking = false
                self?.benchmarkProcess = nil
                self?.log(p.terminationStatus == 0 ? .ok : .err, source: "bench", "Benchmark finished (exit \(p.terminationStatus))")
            }
        }

        do {
            try proc.run()
        } catch {
            isBenchmarking = false
            benchmarkProcess = nil
            log(.err, source: "bench", "Failed to run wblk-bench: \(error.localizedDescription)")
        }
    }

    func stopBenchmark() {
        benchmarkProcess?.interrupt()
    }

    private func handleBenchmarkLine(_ rawLine: String) {
        let trimmed = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        log(.info, source: "bench", trimmed)

        // Parse row: "Seq 1 MB Read | 16.69 MB/s | 16.7 ops/s | avg= 59.93 p50= 60.55 p95= 65.71 p99= 67.08 ms | nacks=7 retx=0 loss= 0.06%"
        let pattern = #"^(.+?)\s*\|\s*([0-9.]+)\s+MB/s\s*\|\s*([0-9.]+)\s+ops/s\s*\|\s*avg=\s*([0-9.]+)\s+p50=\s*([0-9.]+)\s+p95=\s*([0-9.]+)\s+p99=\s*([0-9.]+)\s+ms\s*\|\s*nacks=\s*(\d+)\s+retx=\s*(\d+)\s+loss=\s*([0-9.]+)%"#
        guard let regex = try? NSRegularExpression(pattern: pattern),
              let m = regex.firstMatch(in: trimmed, range: NSRange(trimmed.startIndex..., in: trimmed)),
              m.numberOfRanges == 11
        else { return }

        let s: (Int) -> String = { idx in
            guard let r = Range(m.range(at: idx), in: trimmed) else { return "" }
            return String(trimmed[r]).trimmingCharacters(in: .whitespaces)
        }

        let phase = BenchPhaseResult(
            name: s(1),
            mbPerSec: Double(s(2)) ?? 0,
            opsPerSec: Double(s(3)) ?? 0,
            avgMs: Double(s(4)) ?? 0,
            p50Ms: Double(s(5)) ?? 0,
            p95Ms: Double(s(6)) ?? 0,
            p99Ms: Double(s(7)) ?? 0,
            nacks: Int(s(8)) ?? 0,
            retx: Int(s(9)) ?? 0,
            lossPct: Double(s(10)) ?? 0
        )
        benchResults.append(phase)
    }

    // MARK: - Subprocess & Mount Inspection Helpers

    private struct CommandOutput {
        let exitCode: Int32
        let stdout: String
        let stderr: String
    }

    private struct AttachedImage {
        let imagePath: String
        let writable: Bool
        let device: String
        let volumePath: String?
    }

    private struct SystemMountSnapshot {
        let nfsMountpoints: [String]
        let nfsReadOnlyByPath: [String: Bool]
        let attachedImages: [AttachedImage]
    }

    nonisolated private static func runSimpleCommand(
        executable: URL,
        arguments: [String],
        timeoutSeconds: Double? = nil
    ) -> CommandOutput {
        let proc = Process()
        proc.executableURL = executable
        proc.arguments = arguments

        let outPipe = Pipe()
        let errPipe = Pipe()
        proc.standardOutput = outPipe
        proc.standardError = errPipe

        do {
            try proc.run()
        } catch {
            return CommandOutput(exitCode: -1, stdout: "", stderr: error.localizedDescription)
        }

        var timedOut = false
        var watchdog: DispatchWorkItem?
        if let timeoutSeconds {
            let item = DispatchWorkItem {
                if proc.isRunning {
                    timedOut = true
                    proc.terminate()
                }
            }
            watchdog = item
            DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + timeoutSeconds, execute: item)
        }

        let outData = outPipe.fileHandleForReading.readDataToEndOfFile()
        let errData = errPipe.fileHandleForReading.readDataToEndOfFile()
        proc.waitUntilExit()
        watchdog?.cancel()

        let stderrStr = String(data: errData, encoding: .utf8) ?? ""
        return CommandOutput(
            exitCode: timedOut ? -2 : proc.terminationStatus,
            stdout: String(data: outData, encoding: .utf8) ?? "",
            stderr: timedOut ? "Command timed out after \(Int(timeoutSeconds ?? 0))s. \(stderrStr)" : stderrStr
        )
    }

    nonisolated private static func isNfsMounted(_ mp: String) -> Bool {
        let mountOut = runSimpleCommand(
            executable: URL(fileURLWithPath: "/sbin/mount"),
            arguments: [],
            timeoutSeconds: 3
        )
        let needle = "127.0.0.1:/ on \(mp) (nfs"
        return mountOut.stdout.components(separatedBy: .newlines).contains { $0.contains(needle) }
    }

    nonisolated private static func inspectSystemMounts() -> SystemMountSnapshot {
        let mountOut = runSimpleCommand(
            executable: URL(fileURLWithPath: "/sbin/mount"),
            arguments: [],
            timeoutSeconds: 4
        )
        var nfsMountpoints: [String] = []
        var nfsReadOnlyByPath: [String: Bool] = [:]
        for line in mountOut.stdout.components(separatedBy: .newlines) {
            // Format: "127.0.0.1:/ on /Users/spooky/mnt/wblk/Sage Cradle 2 (nfs, ...)"
            guard line.hasPrefix("127.0.0.1:/ on "),
                  let parenIdx = line.range(of: " (nfs", options: .backwards)
            else { continue }
            let startIdx = line.index(line.startIndex, offsetBy: "127.0.0.1:/ on ".count)
            if startIdx < parenIdx.lowerBound {
                let mp = String(line[startIdx..<parenIdx.lowerBound])
                let opts = String(line[parenIdx.lowerBound...]).lowercased()
                nfsMountpoints.append(mp)
                nfsReadOnlyByPath[mp] = opts.contains("read-only")
            }
        }

        var attachedImages: [AttachedImage] = []
        let hdiOut = runSimpleCommand(
            executable: URL(fileURLWithPath: "/usr/bin/hdiutil"),
            arguments: ["info", "-plist"],
            timeoutSeconds: 6
        )
        if hdiOut.exitCode == 0,
           let plistData = hdiOut.stdout.data(using: .utf8),
           let root = try? PropertyListSerialization.propertyList(from: plistData, format: nil) as? [String: Any],
           let images = root["images"] as? [[String: Any]] {
            for img in images {
                guard let imagePath = img["image-path"] as? String else { continue }
                let writable = (img["writeable"] as? Bool) ?? ((img["writeable"] as? Int) == 1)
                let entities = (img["system-entities"] as? [[String: Any]]) ?? []
                let dev = entities.compactMap { $0["dev-entry"] as? String }.first ?? ""
                let vol = entities.compactMap { $0["mount-point"] as? String }.first
                if !dev.isEmpty {
                    attachedImages.append(
                        AttachedImage(imagePath: imagePath, writable: writable, device: dev, volumePath: vol)
                    )
                }
            }
        }

        return SystemMountSnapshot(
            nfsMountpoints: nfsMountpoints,
            nfsReadOnlyByPath: nfsReadOnlyByPath,
            attachedImages: attachedImages
        )
    }
}
