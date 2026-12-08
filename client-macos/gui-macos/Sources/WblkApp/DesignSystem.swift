import SwiftUI

enum WblkTheme {
    // Colors synchronized with design-system/tokens.json
    static let bgCanvas = Color(hex: 0x0E1116)
    static let bgSidebar = Color(hex: 0x12161D)
    static let bgSurface = Color(hex: 0x161B22)
    static let bgSurfaceHover = Color(hex: 0x1D242E)
    static let bgElevated = Color(hex: 0x1F2630)

    static let borderSubtle = Color.white.opacity(0.08)
    static let borderAccent = Color(hex: 0x38BDF8).opacity(0.35)

    static let textPrimary = Color(hex: 0xF0F6FC)
    static let textSecondary = Color(hex: 0x8B949E)
    static let textMuted = Color(hex: 0x6E7681)

    static let accentPrimary = Color(hex: 0x38BDF8)
    static let accentCobalt = Color(hex: 0x2F81F7)

    static let statusSuccess = Color(hex: 0x3FB950)
    static let statusWarning = Color(hex: 0xF0B429)
    static let statusDanger = Color(hex: 0xF85149)

    static func mono(_ size: CGFloat, weight: Font.Weight = .regular) -> Font {
        .system(size: size, weight: weight, design: .monospaced)
    }

    static func sans(_ size: CGFloat, weight: Font.Weight = .regular) -> Font {
        .system(size: size, weight: weight, design: .default)
    }
}

extension Color {
    init(hex: UInt32, alpha: Double = 1.0) {
        let r = Double((hex >> 16) & 0xFF) / 255.0
        let g = Double((hex >> 8) & 0xFF) / 255.0
        let b = Double(hex & 0xFF) / 255.0
        self.init(.sRGB, red: r, green: g, blue: b, opacity: alpha)
    }
}

struct SurfaceCard<Content: View>: View {
    var highlighted: Bool = false
    var padding: CGFloat = 16
    @ViewBuilder let content: () -> Content

    var body: some View {
        content()
            .padding(padding)
            .background(WblkTheme.bgSurface)
            .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .stroke(highlighted ? WblkTheme.borderAccent : WblkTheme.borderSubtle, lineWidth: 1)
            )
    }
}

struct StatusPill: View {
    let text: String
    let color: Color
    var pulsing: Bool = false

    var body: some View {
        HStack(spacing: 6) {
            Circle()
                .fill(color)
                .frame(width: 7, height: 7)
            Text(text)
                .font(WblkTheme.sans(11.5, weight: .medium))
                .foregroundStyle(color)
                .lineLimit(1)
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 4)
        .background(color.opacity(0.14))
        .clipShape(Capsule())
        .overlay(
            Capsule().stroke(color.opacity(0.28), lineWidth: 1)
        )
    }
}

struct TagBadge: View {
    let text: String
    var color: Color = WblkTheme.textSecondary

    var body: some View {
        Text(text)
            .font(WblkTheme.mono(10.5, weight: .medium))
            .foregroundStyle(color)
            .padding(.horizontal, 7)
            .padding(.vertical, 3)
            .background(WblkTheme.bgElevated)
            .clipShape(RoundedRectangle(cornerRadius: 6, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: 6, style: .continuous)
                    .stroke(WblkTheme.borderSubtle, lineWidth: 1)
            )
    }
}

struct PrimaryButtonStyle: ButtonStyle {
    var tint: Color = WblkTheme.accentCobalt

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(WblkTheme.sans(12.5, weight: .semibold))
            .foregroundStyle(.white)
            .padding(.horizontal, 14)
            .padding(.vertical, 7)
            .background(configuration.isPressed ? tint.opacity(0.8) : tint)
            .clipShape(RoundedRectangle(cornerRadius: 8, style: .continuous))
    }
}

struct SecondaryButtonStyle: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(WblkTheme.sans(12.5, weight: .medium))
            .foregroundStyle(WblkTheme.textPrimary)
            .padding(.horizontal, 12)
            .padding(.vertical, 7)
            .background(configuration.isPressed ? WblkTheme.bgSurfaceHover : WblkTheme.bgElevated)
            .clipShape(RoundedRectangle(cornerRadius: 8, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: 8, style: .continuous)
                    .stroke(WblkTheme.borderSubtle, lineWidth: 1)
            )
    }
}

struct DangerButtonStyle: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(WblkTheme.sans(12.5, weight: .semibold))
            .foregroundStyle(WblkTheme.statusDanger)
            .padding(.horizontal, 12)
            .padding(.vertical, 7)
            .background(
                configuration.isPressed
                    ? WblkTheme.statusDanger.opacity(0.22)
                    : WblkTheme.statusDanger.opacity(0.12)
            )
            .clipShape(RoundedRectangle(cornerRadius: 8, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: 8, style: .continuous)
                    .stroke(WblkTheme.statusDanger.opacity(0.32), lineWidth: 1)
            )
    }
}

struct ThroughputBar: View {
    let valueMBps: Double
    let maxScaleMBps: Double
    var tint: Color = WblkTheme.accentPrimary

    var body: some View {
        GeometryReader { geo in
            let ratio = max(0.02, min(1.0, valueMBps / max(maxScaleMBps, 1.0)))
            ZStack(alignment: .leading) {
                RoundedRectangle(cornerRadius: 5, style: .continuous)
                    .fill(WblkTheme.bgElevated)
                RoundedRectangle(cornerRadius: 5, style: .continuous)
                    .fill(
                        LinearGradient(
                            colors: [tint.opacity(0.75), tint],
                            startPoint: .leading,
                            endPoint: .trailing
                        )
                    )
                    .frame(width: geo.size.width * ratio)
            }
        }
        .frame(height: 8)
    }
}
