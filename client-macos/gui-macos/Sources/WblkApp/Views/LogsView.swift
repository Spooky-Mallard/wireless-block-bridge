import SwiftUI

struct LogsView: View {
    @EnvironmentObject var controller: WblkController
    @State private var filterText: String = ""

    private static let timeFmt: DateFormatter = {
        let df = DateFormatter()
        df.dateFormat = "HH:mm:ss"
        return df
    }()

    private var filteredLogs: [LogEntry] {
        let q = filterText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if q.isEmpty { return controller.logs }
        return controller.logs.filter {
            $0.message.lowercased().contains(q) || $0.source.lowercased().contains(q)
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 12) {
                HStack(spacing: 6) {
                    Image(systemName: "magnifyingglass")
                        .foregroundStyle(WblkTheme.textMuted)
                    TextField("Filter logs...", text: $filterText)
                        .textFieldStyle(.plain)
                        .font(WblkTheme.mono(12))
                        .foregroundStyle(WblkTheme.textPrimary)
                }
                .padding(.horizontal, 10)
                .padding(.vertical, 7)
                .background(WblkTheme.bgSurface)
                .clipShape(RoundedRectangle(cornerRadius: 8, style: .continuous))
                .overlay(RoundedRectangle(cornerRadius: 8).stroke(WblkTheme.borderSubtle, lineWidth: 1))
                .frame(maxWidth: 300)

                Spacer()

                Button("Copy All") {
                    let all = filteredLogs
                        .map { "[\(Self.timeFmt.string(from: $0.timestamp))] [\($0.level.rawValue)] [\($0.source)] \($0.message)" }
                        .joined(separator: "\n")
                    controller.copyToClipboard(all)
                }
                .buttonStyle(SecondaryButtonStyle())

                Button("Clear") {
                    controller.clearLogs()
                }
                .buttonStyle(DangerButtonStyle())
            }

            SurfaceCard(padding: 0) {
                ScrollViewReader { proxy in
                    ScrollView {
                        LazyVStack(alignment: .leading, spacing: 4) {
                            ForEach(filteredLogs) { entry in
                                HStack(alignment: .top, spacing: 8) {
                                    Text(Self.timeFmt.string(from: entry.timestamp))
                                        .font(WblkTheme.mono(11))
                                        .foregroundStyle(WblkTheme.textMuted)
                                    Text(entry.level.rawValue)
                                        .font(WblkTheme.mono(11, weight: .bold))
                                        .foregroundStyle(colorFor(entry.level))
                                        .frame(width: 36, alignment: .leading)
                                    Text("[\(entry.source)]")
                                        .font(WblkTheme.mono(11))
                                        .foregroundStyle(WblkTheme.accentPrimary)
                                    Text(entry.message)
                                        .font(WblkTheme.mono(11.5))
                                        .foregroundStyle(WblkTheme.textPrimary)
                                        .textSelection(.enabled)
                                    Spacer(minLength: 0)
                                }
                                .padding(.horizontal, 12)
                                .padding(.vertical, 3)
                                .id(entry.id)
                            }
                        }
                        .padding(.vertical, 10)
                    }
                    .onChange(of: controller.logs.count) { _, _ in
                        if let last = filteredLogs.last {
                            proxy.scrollTo(last.id, anchor: .bottom)
                        }
                    }
                }
            }
        }
        .padding(22)
        .background(WblkTheme.bgCanvas)
    }

    private func colorFor(_ level: LogLevel) -> Color {
        switch level {
        case .info: return WblkTheme.textSecondary
        case .ok: return WblkTheme.statusSuccess
        case .warn: return WblkTheme.statusWarning
        case .err: return WblkTheme.statusDanger
        }
    }
}
