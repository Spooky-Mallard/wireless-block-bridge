import SwiftUI

struct SetupWizardView: View {
    @EnvironmentObject var controller: WblkController
    @Environment(\.dismiss) private var dismiss

    @State private var role: SetupRole = .client
    @State private var clientEndpoint: String = ""
    @State private var useTofu: Bool = true
    @State private var explicitPubkey: String = ""
    @State private var isTesting: Bool = false
    @State private var testStatusMessage: String?
    @State private var testSucceeded: Bool = false

    @State private var hostPort: String = "9876"
    @State private var hostUseDevice: Bool = false
    @State private var hostImgPath: String = ""
    @State private var hostImgSizeMB: Int = 1024
    @State private var hostDevPath: String = ""
    @State private var hostRO: Bool = false

    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            // Header
            HStack {
                HStack(spacing: 10) {
                    ZStack {
                        RoundedRectangle(cornerRadius: 9, style: .continuous)
                            .fill(WblkTheme.accentPrimary.opacity(0.18))
                            .frame(width: 34, height: 34)
                        Image(systemName: "wand.and.stars")
                            .font(.system(size: 16, weight: .semibold))
                            .foregroundStyle(WblkTheme.accentPrimary)
                    }
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Initialize Wireless Block Bridge")
                            .font(WblkTheme.sans(17, weight: .bold))
                            .foregroundStyle(WblkTheme.textPrimary)
                        Text("Choose whether to connect to a remote server or publish this Mac's storage.")
                            .font(WblkTheme.sans(12))
                            .foregroundStyle(WblkTheme.textSecondary)
                    }
                }
                Spacer()
                Button("Close") {
                    dismiss()
                }
                .buttonStyle(SecondaryButtonStyle())
            }

            // Role Selector Cards
            HStack(spacing: 12) {
                roleCard(
                    target: .client,
                    icon: "externaldrive.badge.wifi",
                    title: "Connect as Client",
                    subtitle: "Discover, benchmark, and mount encrypted drives from a Linux or Mac server."
                )
                roleCard(
                    target: .host,
                    icon: "server.rack",
                    title: "Host This Mac",
                    subtitle: "Publish an encrypted raw image or unmounted external disk over LAN/Wi-Fi."
                )
            }

            Divider().overlay(WblkTheme.borderSubtle)

            if role == .client {
                clientStepBody
            } else {
                hostStepBody
            }

            Spacer(minLength: 0)
        }
        .padding(22)
        .frame(width: 660, height: 540)
        .background(WblkTheme.bgCanvas)
        .onAppear {
            clientEndpoint = controller.serverAddress
            explicitPubkey = controller.serverPubkeyInput
            useTofu = controller.tofuEnabled
            hostPort = controller.hostBindPort
            hostUseDevice = controller.hostUseCustomDevice
            hostImgPath = controller.hostImagePath
            hostImgSizeMB = controller.hostImageSizeMB
            hostDevPath = controller.hostCustomDevice
            hostRO = controller.hostReadOnly
        }
    }

    private func roleCard(target: SetupRole, icon: String, title: String, subtitle: String) -> some View {
        let selected = role == target
        return Button {
            role = target
        } label: {
            HStack(alignment: .top, spacing: 12) {
                Image(systemName: icon)
                    .font(.system(size: 20))
                    .foregroundStyle(selected ? WblkTheme.accentPrimary : WblkTheme.textSecondary)
                    .frame(width: 28)
                VStack(alignment: .leading, spacing: 4) {
                    Text(title)
                        .font(WblkTheme.sans(14, weight: .semibold))
                        .foregroundStyle(WblkTheme.textPrimary)
                    Text(subtitle)
                        .font(WblkTheme.sans(11.5))
                        .foregroundStyle(WblkTheme.textSecondary)
                        .multilineTextAlignment(.leading)
                }
                Spacer()
            }
            .padding(14)
            .background(selected ? WblkTheme.bgSurfaceHover : WblkTheme.bgSurface)
            .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .stroke(selected ? WblkTheme.accentPrimary : WblkTheme.borderSubtle, lineWidth: selected ? 1.5 : 1)
            )
        }
        .buttonStyle(.plain)
    }

    private var clientStepBody: some View {
        SurfaceCard(padding: 16) {
            VStack(alignment: .leading, spacing: 14) {
                VStack(alignment: .leading, spacing: 5) {
                    Text("REMOTE SERVER ADDRESS (IP:PORT)")
                        .font(WblkTheme.sans(10.5, weight: .semibold))
                        .foregroundStyle(WblkTheme.textMuted)
                    TextField("192.168.100.118:9876", text: $clientEndpoint)
                        .textFieldStyle(.plain)
                        .font(WblkTheme.mono(13))
                        .foregroundStyle(WblkTheme.textPrimary)
                        .padding(.horizontal, 10)
                        .padding(.vertical, 8)
                        .background(WblkTheme.bgElevated)
                        .clipShape(RoundedRectangle(cornerRadius: 8))
                        .overlay(RoundedRectangle(cornerRadius: 8).stroke(WblkTheme.borderSubtle, lineWidth: 1))
                }

                VStack(alignment: .leading, spacing: 8) {
                    Text("ED25519 SERVER IDENTITY TRUST")
                        .font(WblkTheme.sans(10.5, weight: .semibold))
                        .foregroundStyle(WblkTheme.textMuted)

                    Picker("Trust Mode", selection: $useTofu) {
                        Text("Trust on First Use (TOFU)").tag(true)
                        Text("Pin Explicit Public Key").tag(false)
                    }
                    .pickerStyle(.segmented)

                    if useTofu {
                        Text("First handshake verifies the server's Ed25519 signature and pins its key into ~/.config/wblk/known_servers automatically.")
                            .font(WblkTheme.sans(11.5))
                            .foregroundStyle(WblkTheme.textSecondary)
                    } else {
                        TextField("Paste Base64 Pin PubKey printed by server", text: $explicitPubkey)
                            .textFieldStyle(.plain)
                            .font(WblkTheme.mono(12))
                            .foregroundStyle(WblkTheme.textPrimary)
                            .padding(.horizontal, 10)
                            .padding(.vertical, 7)
                            .background(WblkTheme.bgElevated)
                            .clipShape(RoundedRectangle(cornerRadius: 8))
                            .overlay(RoundedRectangle(cornerRadius: 8).stroke(WblkTheme.borderSubtle, lineWidth: 1))
                    }
                }

                if let msg = testStatusMessage {
                    HStack(spacing: 8) {
                        Image(systemName: testSucceeded ? "checkmark.circle.fill" : "exclamationmark.triangle.fill")
                            .foregroundStyle(testSucceeded ? WblkTheme.statusSuccess : WblkTheme.statusDanger)
                        Text(msg)
                            .font(WblkTheme.mono(11.5))
                            .foregroundStyle(WblkTheme.textPrimary)
                            .lineLimit(3)
                    }
                    .padding(10)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(WblkTheme.bgElevated)
                    .clipShape(RoundedRectangle(cornerRadius: 8))
                }

                HStack {
                    Button {
                        Task {
                            isTesting = true
                            testStatusMessage = nil
                            let (ok, msg) = await controller.testAndInitializeClient(
                                endpoint: clientEndpoint,
                                explicitPubkey: useTofu ? "" : explicitPubkey,
                                useTofu: useTofu
                            )
                            isTesting = false
                            testSucceeded = ok
                            testStatusMessage = msg
                        }
                    } label: {
                        HStack(spacing: 6) {
                            if isTesting { ProgressView().controlSize(.small) }
                            Text(isTesting ? "Handshaking..." : "Test Handshake & Pin Key")
                        }
                    }
                    .buttonStyle(SecondaryButtonStyle())
                    .disabled(isTesting || clientEndpoint.trimmingCharacters(in: .whitespaces).isEmpty)

                    Spacer()

                    Button("Done & Open Drives") {
                        controller.selectedTab = .drives
                        dismiss()
                    }
                    .buttonStyle(PrimaryButtonStyle())
                    .disabled(isTesting)
                }
            }
        }
    }

    private var hostStepBody: some View {
        SurfaceCard(padding: 16) {
            VStack(alignment: .leading, spacing: 12) {
                HStack(spacing: 14) {
                    VStack(alignment: .leading, spacing: 4) {
                        Text("UDP PORT")
                            .font(WblkTheme.sans(10.5, weight: .semibold))
                            .foregroundStyle(WblkTheme.textMuted)
                        TextField("9876", text: $hostPort)
                            .textFieldStyle(.plain)
                            .font(WblkTheme.mono(13))
                            .foregroundStyle(WblkTheme.textPrimary)
                            .frame(width: 90)
                            .padding(.horizontal, 10)
                            .padding(.vertical, 7)
                            .background(WblkTheme.bgElevated)
                            .clipShape(RoundedRectangle(cornerRadius: 8))
                    }

                    VStack(alignment: .leading, spacing: 4) {
                        Text("THIS MAC'S LAN IPv4")
                            .font(WblkTheme.sans(10.5, weight: .semibold))
                            .foregroundStyle(WblkTheme.textMuted)
                        Text(controller.hostLanIP.isEmpty ? "127.0.0.1" : controller.hostLanIP)
                            .font(WblkTheme.mono(13, weight: .semibold))
                            .foregroundStyle(WblkTheme.accentPrimary)
                            .padding(.vertical, 7)
                    }
                    Spacer()
                }

                Picker("Share Target", selection: $hostUseDevice) {
                    Text("Sparse Raw Image (No Root)").tag(false)
                    Text("External Unmounted Disk").tag(true)
                }
                .pickerStyle(.segmented)

                if !hostUseDevice {
                    HStack(spacing: 10) {
                        TextField("Image Path", text: $hostImgPath)
                            .textFieldStyle(.plain)
                            .font(WblkTheme.mono(12))
                            .foregroundStyle(WblkTheme.textPrimary)
                            .padding(.horizontal, 10)
                            .padding(.vertical, 7)
                            .background(WblkTheme.bgElevated)
                            .clipShape(RoundedRectangle(cornerRadius: 8))

                        Picker("Size", selection: $hostImgSizeMB) {
                            Text("512 MB").tag(512)
                            Text("1 GB").tag(1024)
                            Text("4 GB").tag(4096)
                            Text("16 GB").tag(16384)
                        }
                        .frame(width: 110)
                    }
                } else {
                    TextField("/dev/rdisk4 (unmounted external disk only)", text: $hostDevPath)
                        .textFieldStyle(.plain)
                        .font(WblkTheme.mono(12))
                        .foregroundStyle(WblkTheme.textPrimary)
                        .padding(.horizontal, 10)
                        .padding(.vertical, 7)
                        .background(WblkTheme.bgElevated)
                        .clipShape(RoundedRectangle(cornerRadius: 8))
                }

                Toggle("Expose Read-Only", isOn: $hostRO)
                    .toggleStyle(.switch)
                    .font(WblkTheme.sans(12.5))
                    .foregroundStyle(WblkTheme.textPrimary)

                HStack {
                    if !controller.hostPubkey.isEmpty {
                        Text("Pin Key: \(controller.hostPubkey)")
                            .font(WblkTheme.mono(10.5))
                            .foregroundStyle(WblkTheme.textSecondary)
                            .lineLimit(1)
                    }
                    Spacer()
                    Button("Start Hosting Now") {
                        controller.hostBindPort = hostPort
                        controller.hostUseCustomDevice = hostUseDevice
                        controller.hostImagePath = hostImgPath
                        controller.hostImageSizeMB = hostImgSizeMB
                        controller.hostCustomDevice = hostDevPath
                        controller.hostReadOnly = hostRO
                        controller.selectedTab = .host
                        controller.startHostServer()
                        dismiss()
                    }
                    .buttonStyle(PrimaryButtonStyle())
                }
            }
        }
    }
}
