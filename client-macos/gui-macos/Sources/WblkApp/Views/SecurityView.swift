import SwiftUI

struct SecurityView: View {
    @EnvironmentObject var controller: WblkController
    @State private var newEndpoint: String = ""
    @State private var newPubkey: String = ""

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                cipherProfileCard
                activeSessionCard
                knownServersCard
            }
            .padding(22)
        }
        .background(WblkTheme.bgCanvas)
    }

    private var cipherProfileCard: some View {
        SurfaceCard(padding: 16) {
            VStack(alignment: .leading, spacing: 12) {
                HStack {
                    Image(systemName: "lock.shield.fill")
                        .foregroundStyle(WblkTheme.statusSuccess)
                    Text("WBLK v1 Hardware-Accelerated Cipher Suite")
                        .font(WblkTheme.sans(15, weight: .semibold))
                        .foregroundStyle(WblkTheme.textPrimary)
                    Spacer()
                    StatusPill(text: "ARMv8 Crypto", color: WblkTheme.statusSuccess)
                }

                LazyVGrid(columns: [GridItem(.adaptive(minimum: 220), spacing: 10)], spacing: 10) {
                    specTile("Key Agreement", "Ephemeral X25519 (1-RTT)")
                    specTile("Server Identity", "Ed25519 Signature Pinning")
                    specTile("Key Derivation", "HKDF-SHA256 Directional")
                    specTile("Data Plane AEAD", "AES-256-GCM (24B AAD + 16B Tag)")
                    specTile("Replay Defense", "256-Packet Sliding Bitmask")
                    specTile("Auto Re-Keying", "2^32 Counter / Restart Recovery")
                }
            }
        }
    }

    private func specTile(_ title: String, _ value: String) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(title.uppercased())
                .font(WblkTheme.sans(10, weight: .semibold))
                .foregroundStyle(WblkTheme.textMuted)
            Text(value)
                .font(WblkTheme.mono(12))
                .foregroundStyle(WblkTheme.textPrimary)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(10)
        .background(WblkTheme.bgElevated)
        .clipShape(RoundedRectangle(cornerRadius: 8, style: .continuous))
    }

    private var activeSessionCard: some View {
        SurfaceCard(padding: 16) {
            VStack(alignment: .leading, spacing: 12) {
                Text("Active Session & Key Pinning Options")
                    .font(WblkTheme.sans(15, weight: .semibold))
                    .foregroundStyle(WblkTheme.textPrimary)

                HStack {
                    Text("Active Server Key:")
                        .font(WblkTheme.sans(12.5))
                        .foregroundStyle(WblkTheme.textSecondary)
                    Text(controller.activeServerPubkey.isEmpty ? "Not connected" : controller.activeServerPubkey)
                        .font(WblkTheme.mono(12))
                        .foregroundStyle(WblkTheme.accentPrimary)
                        .textSelection(.enabled)
                    Spacer()
                    if !controller.activeServerPubkey.isEmpty {
                        Button("Copy") {
                            controller.copyToClipboard(controller.activeServerPubkey)
                        }
                        .buttonStyle(SecondaryButtonStyle())
                    }
                }

                HStack {
                    Text("Session Fingerprint:")
                        .font(WblkTheme.sans(12.5))
                        .foregroundStyle(WblkTheme.textSecondary)
                    Text(controller.sessionFingerprint.isEmpty ? "—" : controller.sessionFingerprint)
                        .font(WblkTheme.mono(12))
                        .foregroundStyle(WblkTheme.textPrimary)
                        .textSelection(.enabled)
                    Spacer()
                }

                Divider().overlay(WblkTheme.borderSubtle)

                HStack(spacing: 12) {
                    TextField("Optional explicit --server-pubkey (Base64)", text: $controller.serverPubkeyInput)
                        .textFieldStyle(.plain)
                        .font(WblkTheme.mono(12))
                        .foregroundStyle(WblkTheme.textPrimary)
                        .padding(.horizontal, 10)
                        .padding(.vertical, 7)
                        .background(WblkTheme.bgElevated)
                        .clipShape(RoundedRectangle(cornerRadius: 8, style: .continuous))
                        .overlay(RoundedRectangle(cornerRadius: 8).stroke(WblkTheme.borderSubtle, lineWidth: 1))

                    Toggle("Trust on First Use (TOFU)", isOn: $controller.tofuEnabled)
                        .toggleStyle(.switch)
                        .font(WblkTheme.sans(12.5))
                        .foregroundStyle(WblkTheme.textPrimary)
                }
            }
        }
    }

    private var knownServersCard: some View {
        SurfaceCard(padding: 16) {
            VStack(alignment: .leading, spacing: 12) {
                HStack {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Pinned Servers")
                            .font(WblkTheme.sans(15, weight: .semibold))
                            .foregroundStyle(WblkTheme.textPrimary)
                        Text(controller.knownServersPath)
                            .font(WblkTheme.mono(11))
                            .foregroundStyle(WblkTheme.textMuted)
                    }
                    Spacer()
                    Button("Reload") {
                        controller.loadKnownServers()
                    }
                    .buttonStyle(SecondaryButtonStyle())
                }

                if controller.knownServers.isEmpty {
                    Text("No pinned servers yet. Scan a server with TOFU or paste its Ed25519 Base64 public key below.")
                        .font(WblkTheme.sans(12.5))
                        .foregroundStyle(WblkTheme.textSecondary)
                        .padding(.vertical, 8)
                } else {
                    ForEach(controller.knownServers) { entry in
                        HStack(spacing: 10) {
                            Image(systemName: "checkmark.seal.fill")
                                .foregroundStyle(WblkTheme.statusSuccess)
                            Text(entry.endpoint)
                                .font(WblkTheme.mono(12, weight: .semibold))
                                .foregroundStyle(WblkTheme.textPrimary)
                                .frame(width: 185, alignment: .leading)
                            Text(entry.pubkey)
                                .font(WblkTheme.mono(11.5))
                                .foregroundStyle(WblkTheme.textSecondary)
                                .textSelection(.enabled)
                            Spacer()
                            Button("Copy") {
                                controller.copyToClipboard(entry.pubkey)
                            }
                            .buttonStyle(SecondaryButtonStyle())
                            Button("Remove") {
                                controller.removeKnownServer(endpoint: entry.endpoint)
                            }
                            .buttonStyle(DangerButtonStyle())
                        }
                        .padding(10)
                        .background(WblkTheme.bgElevated)
                        .clipShape(RoundedRectangle(cornerRadius: 8, style: .continuous))
                    }
                }

                Divider().overlay(WblkTheme.borderSubtle)

                HStack(spacing: 10) {
                    TextField("192.168.100.118:9876", text: $newEndpoint)
                        .textFieldStyle(.plain)
                        .font(WblkTheme.mono(12))
                        .foregroundStyle(WblkTheme.textPrimary)
                        .frame(width: 185)
                        .padding(.horizontal, 10)
                        .padding(.vertical, 7)
                        .background(WblkTheme.bgElevated)
                        .clipShape(RoundedRectangle(cornerRadius: 8))

                    TextField("Base64 Ed25519 Public Key", text: $newPubkey)
                        .textFieldStyle(.plain)
                        .font(WblkTheme.mono(12))
                        .foregroundStyle(WblkTheme.textPrimary)
                        .padding(.horizontal, 10)
                        .padding(.vertical, 7)
                        .background(WblkTheme.bgElevated)
                        .clipShape(RoundedRectangle(cornerRadius: 8))

                    Button("Pin Key") {
                        controller.saveKnownServer(endpoint: newEndpoint, pubkey: newPubkey)
                        newEndpoint = ""
                        newPubkey = ""
                    }
                    .buttonStyle(PrimaryButtonStyle())
                    .disabled(newEndpoint.trimmingCharacters(in: .whitespaces).isEmpty || newPubkey.trimmingCharacters(in: .whitespaces).isEmpty)
                }
            }
        }
    }
}
