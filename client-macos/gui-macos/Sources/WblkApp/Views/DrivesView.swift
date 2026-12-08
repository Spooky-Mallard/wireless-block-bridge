import SwiftUI

struct DrivesView: View {
    @EnvironmentObject var controller: WblkController

    private let columns = [
        GridItem(.adaptive(minimum: 340, maximum: 520), spacing: 14)
    ]

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                connectionHeader

                if let err = controller.lastError, !err.isEmpty {
                    SurfaceCard(padding: 12) {
                        HStack(spacing: 10) {
                            Image(systemName: "exclamationmark.triangle.fill")
                                .foregroundStyle(WblkTheme.statusDanger)
                            Text(err)
                                .font(WblkTheme.mono(12))
                                .foregroundStyle(WblkTheme.textPrimary)
                                .textSelection(.enabled)
                            Spacer()
                            Button("Dismiss") {
                                controller.lastError = nil
                            }
                            .buttonStyle(SecondaryButtonStyle())
                        }
                    }
                }

                if controller.drives.isEmpty {
                    emptyStateCard
                } else {
                    HStack {
                        Text("Exported Remote Drives (\(controller.drives.count))")
                            .font(WblkTheme.sans(15, weight: .semibold))
                            .foregroundStyle(WblkTheme.textPrimary)
                        Spacer()
                        Text("Mount Base: \(controller.mountBaseDir)")
                            .font(WblkTheme.mono(11))
                            .foregroundStyle(WblkTheme.textSecondary)
                    }

                    LazyVGrid(columns: columns, spacing: 14) {
                        ForEach(controller.drives) { drive in
                            DriveCardView(drive: drive)
                        }
                    }
                }
            }
            .padding(22)
        }
        .background(WblkTheme.bgCanvas)
    }

    private var connectionHeader: some View {
        SurfaceCard(highlighted: controller.isConnected, padding: 14) {
            HStack(spacing: 12) {
                VStack(alignment: .leading, spacing: 4) {
                    Text("LINUX SERVER ENDPOINT")
                        .font(WblkTheme.sans(10.5, weight: .semibold))
                        .foregroundStyle(WblkTheme.textMuted)
                    HStack(spacing: 8) {
                        Image(systemName: "network")
                            .foregroundStyle(WblkTheme.accentPrimary)
                        TextField("192.168.100.118:9876", text: $controller.serverAddress)
                            .textFieldStyle(.plain)
                            .font(WblkTheme.mono(13, weight: .medium))
                            .foregroundStyle(WblkTheme.textPrimary)
                            .frame(width: 190)
                            .padding(.horizontal, 10)
                            .padding(.vertical, 6)
                            .background(WblkTheme.bgElevated)
                            .clipShape(RoundedRectangle(cornerRadius: 8, style: .continuous))
                            .overlay(
                                RoundedRectangle(cornerRadius: 8, style: .continuous)
                                    .stroke(WblkTheme.borderSubtle, lineWidth: 1)
                            )
                    }
                }

                if controller.isConnected {
                    let rttLabel = controller.lastHandshakeMs.map { String(format: "%.1f ms", $0) } ?? "Connected"
                    StatusPill(text: "AES-256-GCM • \(rttLabel)", color: WblkTheme.statusSuccess)
                } else {
                    StatusPill(text: "Disconnected", color: WblkTheme.textMuted)
                }

                Spacer()

                Button {
                    Task { await controller.scanDrives() }
                } label: {
                    HStack(spacing: 6) {
                        if controller.isScanning {
                            ProgressView().controlSize(.small)
                        } else {
                            Image(systemName: "arrow.clockwise")
                        }
                        Text(controller.isScanning ? "Scanning..." : "Scan Drives")
                    }
                }
                .buttonStyle(PrimaryButtonStyle())
                .disabled(controller.isScanning)

                if !controller.drives.isEmpty {
                    Button("Mount All") {
                        Task { await controller.mountAllDrives() }
                    }
                    .buttonStyle(SecondaryButtonStyle())

                    if controller.mountedCount > 0 {
                        Button("Eject All") {
                            Task { await controller.ejectAllDrives() }
                        }
                        .buttonStyle(DangerButtonStyle())
                    }
                }
            }
        }
    }

    private var emptyStateCard: some View {
        SurfaceCard(padding: 36) {
            VStack(spacing: 14) {
                Image(systemName: "externaldrive.badge.wifi")
                    .font(.system(size: 40, weight: .light))
                    .foregroundStyle(WblkTheme.accentPrimary)
                Text("Connect to Your Linux Block Server")
                    .font(WblkTheme.sans(18, weight: .semibold))
                    .foregroundStyle(WblkTheme.textPrimary)
                Text("Scan \(controller.serverAddress) to verify the server's Ed25519 identity key over 1-RTT X25519 and list exported drives.")
                    .font(WblkTheme.sans(13))
                    .foregroundStyle(WblkTheme.textSecondary)
                    .multilineTextAlignment(.center)
                    .frame(maxWidth: 480)
                Button {
                    Task { await controller.scanDrives() }
                } label: {
                    Label("Scan Remote Drives", systemImage: "antenna.radiowaves.left.and.right")
                }
                .buttonStyle(PrimaryButtonStyle())
                .padding(.top, 4)
            }
            .frame(maxWidth: .infinity)
        }
    }
}

private struct DriveCardView: View {
    @EnvironmentObject var controller: WblkController
    let drive: RemoteDrive

    var body: some View {
        SurfaceCard(highlighted: drive.status.isBusyOrMounted, padding: 16) {
            VStack(alignment: .leading, spacing: 14) {
                // Header
                HStack(alignment: .top, spacing: 12) {
                    ZStack {
                        RoundedRectangle(cornerRadius: 10, style: .continuous)
                            .fill(
                                drive.status.isBusyOrMounted
                                    ? WblkTheme.accentPrimary.opacity(0.16)
                                    : WblkTheme.bgElevated
                            )
                            .frame(width: 40, height: 40)
                        Image(systemName: "internaldrive.fill")
                            .font(.system(size: 18))
                            .foregroundStyle(
                                drive.status.isBusyOrMounted
                                    ? WblkTheme.accentPrimary
                                    : WblkTheme.textSecondary
                            )
                    }

                    VStack(alignment: .leading, spacing: 3) {
                        HStack(spacing: 8) {
                            Text(drive.label)
                                .font(WblkTheme.sans(15.5, weight: .semibold))
                                .foregroundStyle(WblkTheme.textPrimary)
                                .lineLimit(1)
                            TagBadge(text: "ID #\(drive.id)", color: WblkTheme.accentPrimary)
                        }
                        Text(String(format: "%.2f GiB • %llu × %d B blocks", drive.sizeGiB, drive.totalBlocks, drive.blockSize))
                            .font(WblkTheme.mono(11.5))
                            .foregroundStyle(WblkTheme.textSecondary)
                    }

                    Spacer()
                }

                // Badges & RW/RO Mode
                HStack(spacing: 8) {
                    if drive.fileMode {
                        TagBadge(text: "FILE-SHARE", color: WblkTheme.accentPrimary)
                    } else if drive.oDirect {
                        TagBadge(text: "O_DIRECT", color: WblkTheme.statusSuccess)
                    }
                    TagBadge(
                        text: drive.serverWritable ? "SERVER RW" : "SERVER RO",
                        color: drive.serverWritable ? WblkTheme.textSecondary : WblkTheme.statusWarning
                    )
                    Spacer()

                    Picker("Mode", selection: Binding(
                        get: { drive.mountReadOnly },
                        set: { controller.setReadOnly(driveId: drive.id, readOnly: $0) }
                    )) {
                        Text("RW").tag(false)
                        Text("RO").tag(true)
                    }
                    .pickerStyle(.segmented)
                    .frame(width: 96)
                    .disabled(drive.status.isBusyOrMounted || !drive.serverWritable)
                }

                Divider().overlay(WblkTheme.borderSubtle)

                // Status & Action Footer
                HStack(spacing: 10) {
                    statusView
                    Spacer()
                    actionButtons
                }
            }
        }
    }

    @ViewBuilder
    private var statusView: some View {
        switch drive.status {
        case .offline:
            StatusPill(text: "Offline", color: WblkTheme.textMuted)
        case .mounting:
            HStack(spacing: 6) {
                ProgressView().controlSize(.small)
                Text("Mounting...")
                    .font(WblkTheme.sans(11.5, weight: .medium))
                    .foregroundStyle(WblkTheme.accentPrimary)
            }
        case .loopbackOnly(let mp, _):
            VStack(alignment: .leading, spacing: 2) {
                StatusPill(text: "Loopback Ready", color: WblkTheme.statusWarning)
                Text(mp)
                    .font(WblkTheme.mono(10))
                    .foregroundStyle(WblkTheme.textMuted)
                    .lineLimit(1)
            }
        case .mountedVolume(let dev, let vol, _, let ro):
            VStack(alignment: .leading, spacing: 2) {
                StatusPill(
                    text: ro ? "Mounted (RO)" : "Mounted (RW)",
                    color: ro ? WblkTheme.statusWarning : WblkTheme.statusSuccess
                )
                Text("\(vol) (\(dev.replacingOccurrences(of: "/dev/", with: "")))")
                    .font(WblkTheme.mono(10.5))
                    .foregroundStyle(WblkTheme.textSecondary)
                    .lineLimit(1)
            }
        case .error(let msg):
            VStack(alignment: .leading, spacing: 2) {
                StatusPill(text: "Error", color: WblkTheme.statusDanger)
                Text(msg)
                    .font(WblkTheme.mono(10))
                    .foregroundStyle(WblkTheme.statusDanger)
                    .lineLimit(1)
            }
        }
    }

    @ViewBuilder
    private var actionButtons: some View {
        switch drive.status {
        case .offline, .error:
            Button("Mount") {
                Task { await controller.mountDrive(drive) }
            }
            .buttonStyle(PrimaryButtonStyle())
        case .mounting:
            Button("Mounting...") {}
                .buttonStyle(SecondaryButtonStyle())
                .disabled(true)
        case .loopbackOnly(let mp, _):
            Button("Attach") {
                Task { await controller.mountDrive(drive) }
            }
            .buttonStyle(PrimaryButtonStyle())
            Button("Open") { controller.openInFinder(path: mp) }
                .buttonStyle(SecondaryButtonStyle())
            Button("Eject") {
                Task { await controller.ejectDrive(drive) }
            }
            .buttonStyle(DangerButtonStyle())
        case .mountedVolume(_, let vol, _, _):
            Button("Open in Finder") { controller.openInFinder(path: vol) }
                .buttonStyle(SecondaryButtonStyle())
            Button("Eject") {
                Task { await controller.ejectDrive(drive) }
            }
            .buttonStyle(DangerButtonStyle())
        }
    }
}
