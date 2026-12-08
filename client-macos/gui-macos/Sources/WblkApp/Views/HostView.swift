import SwiftUI

struct HostView: View {
    @EnvironmentObject var controller: WblkController

    private var activeEndpoint: String {
        let ip = controller.hostLanIP.isEmpty ? "127.0.0.1" : controller.hostLanIP
        let port = controller.hostBindPort.trimmingCharacters(in: .whitespacesAndNewlines)
        return "\(ip):\(port.isEmpty ? "9876" : port)"
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                hostStatusHeader
                identityCard
                targetConfigCard
                telemetryCard
            }
            .padding(22)
        }
        .background(WblkTheme.bgCanvas)
    }

    private var hostStatusHeader: some View {
        SurfaceCard(highlighted: controller.isHosting, padding: 16) {
            HStack(spacing: 14) {
                VStack(alignment: .leading, spacing: 4) {
                    Text("MACOS HOST ENDPOINT")
                        .font(WblkTheme.sans(10.5, weight: .semibold))
                        .foregroundStyle(WblkTheme.textMuted)
                    Text(activeEndpoint)
                        .font(WblkTheme.mono(17, weight: .bold))
                        .foregroundStyle(controller.isHosting ? WblkTheme.accentPrimary : WblkTheme.textPrimary)
                        .textSelection(.enabled)
                }

                if controller.isHosting {
                    StatusPill(text: "HOSTING • AES-256-GCM", color: WblkTheme.statusSuccess)
                } else {
                    StatusPill(text: "STOPPED", color: WblkTheme.textMuted)
                }

                Spacer()

                if !controller.hostPubkey.isEmpty {
                    Button("Copy Client Command") {
                        let cmd = "./wblk-mount --server \(activeEndpoint) --server-pubkey '\(controller.hostPubkey)' --mountpoint ~/mnt/wblk"
                        controller.copyToClipboard(cmd)
                    }
                    .buttonStyle(SecondaryButtonStyle())
                }

                if controller.isHosting {
                    Button("Stop Server") {
                        controller.stopHostServer()
                    }
                    .buttonStyle(DangerButtonStyle())
                } else {
                    Button {
                        controller.startHostServer()
                    } label: {
                        Label("Start Server", systemImage: "play.fill")
                    }
                    .buttonStyle(PrimaryButtonStyle())
                }
            }
        }
    }

    private var identityCard: some View {
        SurfaceCard(padding: 16) {
            VStack(alignment: .leading, spacing: 10) {
                HStack {
                    Image(systemName: "key.fill")
                        .foregroundStyle(WblkTheme.accentPrimary)
                    Text("Host Ed25519 Identity Key (~/.config/wblk/server_ed25519.key)")
                        .font(WblkTheme.sans(14, weight: .semibold))
                        .foregroundStyle(WblkTheme.textPrimary)
                    Spacer()
                    Button("Refresh Key") {
                        controller.loadHostIdentity()
                    }
                    .buttonStyle(SecondaryButtonStyle())
                }

                HStack {
                    Text("Pin PubKey:")
                        .font(WblkTheme.sans(12.5))
                        .foregroundStyle(WblkTheme.textSecondary)
                    Text(controller.hostPubkey.isEmpty ? "Loading..." : controller.hostPubkey)
                        .font(WblkTheme.mono(12.5, weight: .semibold))
                        .foregroundStyle(WblkTheme.statusSuccess)
                        .textSelection(.enabled)
                    Spacer()
                    if !controller.hostPubkey.isEmpty {
                        Button("Copy PubKey") {
                            controller.copyToClipboard(controller.hostPubkey)
                        }
                        .buttonStyle(SecondaryButtonStyle())
                    }
                }
            }
        }
    }

    private var targetConfigCard: some View {
        SurfaceCard(padding: 16) {
            VStack(alignment: .leading, spacing: 14) {
                Text("Exported Storage Target")
                    .font(WblkTheme.sans(14.5, weight: .semibold))
                    .foregroundStyle(WblkTheme.textPrimary)

                HStack(spacing: 14) {
                    VStack(alignment: .leading, spacing: 4) {
                        Text("UDP PORT")
                            .font(WblkTheme.sans(10.5, weight: .semibold))
                            .foregroundStyle(WblkTheme.textMuted)
                        TextField("9876", text: $controller.hostBindPort)
                            .textFieldStyle(.plain)
                            .font(WblkTheme.mono(13))
                            .foregroundStyle(WblkTheme.textPrimary)
                            .frame(width: 90)
                            .padding(.horizontal, 10)
                            .padding(.vertical, 7)
                            .background(WblkTheme.bgElevated)
                            .clipShape(RoundedRectangle(cornerRadius: 8))
                            .disabled(controller.isHosting)
                    }

                    VStack(alignment: .leading, spacing: 4) {
                        Text("TARGET TYPE")
                            .font(WblkTheme.sans(10.5, weight: .semibold))
                            .foregroundStyle(WblkTheme.textMuted)
                        Picker("Type", selection: $controller.hostUseCustomDevice) {
                            Text("Sparse Raw Image").tag(false)
                            Text("External Unmounted Disk").tag(true)
                        }
                        .pickerStyle(.segmented)
                        .frame(width: 310)
                        .disabled(controller.isHosting)
                    }

                    Spacer()

                    Toggle("Read-Only", isOn: $controller.hostReadOnly)
                        .toggleStyle(.switch)
                        .font(WblkTheme.sans(12.5))
                        .foregroundStyle(WblkTheme.textPrimary)
                        .disabled(controller.isHosting)
                }

                if !controller.hostUseCustomDevice {
                    HStack(spacing: 10) {
                        TextField("Path to sparse .img", text: $controller.hostImagePath)
                            .textFieldStyle(.plain)
                            .font(WblkTheme.mono(12))
                            .foregroundStyle(WblkTheme.textPrimary)
                            .padding(.horizontal, 10)
                            .padding(.vertical, 7)
                            .background(WblkTheme.bgElevated)
                            .clipShape(RoundedRectangle(cornerRadius: 8))
                            .disabled(controller.isHosting)

                        Picker("Size", selection: $controller.hostImageSizeMB) {
                            Text("512 MB").tag(512)
                            Text("1 GB").tag(1024)
                            Text("4 GB").tag(4096)
                            Text("16 GB").tag(16384)
                        }
                        .frame(width: 110)
                        .disabled(controller.isHosting)
                    }
                } else {
                    HStack(spacing: 10) {
                        TextField("/dev/rdisk4 (internal OS disks disk0..disk3 are blocked)", text: $controller.hostCustomDevice)
                            .textFieldStyle(.plain)
                            .font(WblkTheme.mono(12))
                            .foregroundStyle(WblkTheme.textPrimary)
                            .padding(.horizontal, 10)
                            .padding(.vertical, 7)
                            .background(WblkTheme.bgElevated)
                            .clipShape(RoundedRectangle(cornerRadius: 8))
                            .disabled(controller.isHosting)

                        Button("List External Disks") {
                            Task { await controller.listExternalMacDisks() }
                        }
                        .buttonStyle(SecondaryButtonStyle())
                    }
                }
            }
        }
    }

    private var telemetryCard: some View {
        SurfaceCard(padding: 16) {
            VStack(alignment: .leading, spacing: 12) {
                Text("Live Host Telemetry")
                    .font(WblkTheme.sans(14.5, weight: .semibold))
                    .foregroundStyle(WblkTheme.textPrimary)

                LazyVGrid(columns: [GridItem(.adaptive(minimum: 155), spacing: 12)], spacing: 12) {
                    metricTile("Active Clients", "\(controller.hostMetrics.sessions)", WblkTheme.statusSuccess)
                    metricTile("TX Speed", String(format: "%.2f MB/s", controller.hostMetrics.txMBps), WblkTheme.accentPrimary)
                    metricTile("RX Speed", String(format: "%.2f MB/s", controller.hostMetrics.rxMBps), WblkTheme.statusWarning)
                    metricTile("Blocks Read", "\(controller.hostMetrics.readBlocks)", WblkTheme.textPrimary)
                    metricTile("Blocks Written", "\(controller.hostMetrics.writeBlocks)", WblkTheme.textPrimary)
                    metricTile("NACKs Handled", "\(controller.hostMetrics.nacks)", WblkTheme.textSecondary)
                }
            }
        }
    }

    private func metricTile(_ title: String, _ value: String, _ color: Color) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(title.uppercased())
                .font(WblkTheme.sans(10, weight: .semibold))
                .foregroundStyle(WblkTheme.textMuted)
            Text(value)
                .font(WblkTheme.mono(18, weight: .bold))
                .foregroundStyle(color)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(12)
        .background(WblkTheme.bgElevated)
        .clipShape(RoundedRectangle(cornerRadius: 8, style: .continuous))
    }
}
