import SwiftUI

struct BenchmarkView: View {
    @EnvironmentObject var controller: WblkController

    private var maxMBps: Double {
        max(20.0, controller.benchResults.map(\.mbPerSec).max() ?? 20.0)
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                configCard

                if controller.benchResults.isEmpty && !controller.isBenchmarking {
                    SurfaceCard(padding: 32) {
                        VStack(spacing: 10) {
                            Image(systemName: "speedometer")
                                .font(.system(size: 36, weight: .light))
                                .foregroundStyle(WblkTheme.accentPrimary)
                            Text("Encrypted Wireless UDP Benchmark")
                                .font(WblkTheme.sans(16, weight: .semibold))
                                .foregroundStyle(WblkTheme.textPrimary)
                            Text("Measures raw X25519 + AES-256-GCM block throughput (MB/s), IOPS, RTT percentiles, NACK retransmits, and packet loss directly against the Linux server.")
                                .font(WblkTheme.sans(13))
                                .foregroundStyle(WblkTheme.textSecondary)
                                .multilineTextAlignment(.center)
                                .frame(maxWidth: 500)
                        }
                        .frame(maxWidth: .infinity)
                    }
                } else {
                    VStack(alignment: .leading, spacing: 12) {
                        HStack {
                            Text("Live Phase Metrics")
                                .font(WblkTheme.sans(15, weight: .semibold))
                                .foregroundStyle(WblkTheme.textPrimary)
                            Spacer()
                            if controller.isBenchmarking {
                                HStack(spacing: 6) {
                                    ProgressView().controlSize(.small)
                                    Text("Benchmarking...")
                                        .font(WblkTheme.mono(11.5))
                                        .foregroundStyle(WblkTheme.accentPrimary)
                                }
                            }
                        }

                        ForEach(controller.benchResults) { row in
                            BenchPhaseCard(row: row, maxScale: maxMBps)
                        }
                    }
                }
            }
            .padding(22)
        }
        .background(WblkTheme.bgCanvas)
    }

    private var configCard: some View {
        SurfaceCard(highlighted: controller.isBenchmarking, padding: 16) {
            VStack(alignment: .leading, spacing: 14) {
                HStack(spacing: 16) {
                    VStack(alignment: .leading, spacing: 4) {
                        Text("TARGET DRIVE")
                            .font(WblkTheme.sans(10.5, weight: .semibold))
                            .foregroundStyle(WblkTheme.textMuted)
                        Picker("Drive", selection: $controller.benchDriveId) {
                            if controller.drives.isEmpty {
                                Text("Drive #0").tag(0)
                            } else {
                                ForEach(controller.drives) { d in
                                    Text("ID #\(d.id) — \(d.label)").tag(d.id)
                                }
                            }
                        }
                        .labelsHidden()
                        .frame(width: 220)
                    }

                    VStack(alignment: .leading, spacing: 4) {
                        Text("WINDOW (BLOCKS)")
                            .font(WblkTheme.sans(10.5, weight: .semibold))
                            .foregroundStyle(WblkTheme.textMuted)
                        Picker("Window", selection: $controller.benchWindow) {
                            Text("16").tag(16)
                            Text("32").tag(32)
                            Text("64").tag(64)
                            Text("128").tag(128)
                        }
                        .pickerStyle(.segmented)
                        .frame(width: 190)
                    }

                    VStack(alignment: .leading, spacing: 4) {
                        Text("SEQ SIZE")
                            .font(WblkTheme.sans(10.5, weight: .semibold))
                            .foregroundStyle(WblkTheme.textMuted)
                        Picker("Size", selection: $controller.benchSizeMB) {
                            Text("8 MiB").tag(8)
                            Text("16 MiB").tag(16)
                            Text("32 MiB").tag(32)
                            Text("64 MiB").tag(64)
                        }
                        .pickerStyle(.segmented)
                        .frame(width: 240)
                    }

                    Spacer()
                }

                Divider().overlay(WblkTheme.borderSubtle)

                HStack(spacing: 20) {
                    Toggle("Read-Only Safe Mode", isOn: $controller.benchReadOnly)
                        .toggleStyle(.switch)
                        .font(WblkTheme.sans(12.5))
                        .foregroundStyle(WblkTheme.textPrimary)

                    Toggle("32-Block Read-Ahead Prefetch", isOn: $controller.benchPrefetch)
                        .toggleStyle(.switch)
                        .font(WblkTheme.sans(12.5))
                        .foregroundStyle(WblkTheme.textPrimary)

                    Spacer()

                    if controller.isBenchmarking {
                        Button("Stop") {
                            controller.stopBenchmark()
                        }
                        .buttonStyle(DangerButtonStyle())
                    } else {
                        Button {
                            controller.runBenchmark()
                        } label: {
                            Label("Run Benchmark", systemImage: "play.fill")
                        }
                        .buttonStyle(PrimaryButtonStyle())
                    }
                }
            }
        }
    }
}

private struct BenchPhaseCard: View {
    let row: BenchPhaseResult
    let maxScale: Double

    private var barColor: Color {
        row.name.lowercased().contains("write") ? WblkTheme.statusWarning : WblkTheme.accentPrimary
    }

    var body: some View {
        SurfaceCard(padding: 14) {
            VStack(alignment: .leading, spacing: 10) {
                HStack(alignment: .firstTextBaseline) {
                    Text(row.name)
                        .font(WblkTheme.sans(14, weight: .semibold))
                        .foregroundStyle(WblkTheme.textPrimary)
                    Spacer()
                    Text(String(format: "%.2f MB/s", row.mbPerSec))
                        .font(WblkTheme.mono(18, weight: .bold))
                        .foregroundStyle(barColor)
                    TagBadge(text: String(format: "%.1f ops/s", row.opsPerSec), color: WblkTheme.textSecondary)
                }

                ThroughputBar(valueMBps: row.mbPerSec, maxScaleMBps: maxScale, tint: barColor)

                HStack(spacing: 16) {
                    Text(String(format: "RTT avg %.2f ms  |  p50 %.2f  |  p95 %.2f  |  p99 %.2f ms", row.avgMs, row.p50Ms, row.p95Ms, row.p99Ms))
                        .font(WblkTheme.mono(11.5))
                        .foregroundStyle(WblkTheme.textSecondary)
                    Spacer()
                    TagBadge(text: "NACKs \(row.nacks)", color: row.nacks > 0 ? WblkTheme.statusWarning : WblkTheme.textSecondary)
                    TagBadge(
                        text: String(format: "Loss %.2f%%", row.lossPct),
                        color: row.lossPct > 1.0 ? WblkTheme.statusWarning : WblkTheme.statusSuccess
                    )
                }
            }
        }
    }
}
