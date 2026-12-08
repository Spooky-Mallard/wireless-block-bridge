import AppKit
import Foundation

guard CommandLine.arguments.count == 2 else {
    fputs("Usage: generate_icon.swift <output.icns>\n", stderr)
    exit(2)
}

let outputIcns = URL(fileURLWithPath: CommandLine.arguments[1])
let tmpDir = FileManager.default.temporaryDirectory.appendingPathComponent("WblkIcon-\(UUID().uuidString)")
let iconsetDir = tmpDir.appendingPathComponent("AppIcon.iconset")
try FileManager.default.createDirectory(at: iconsetDir, withIntermediateDirectories: true)

func renderIcon(size: Int) -> NSBitmapImageRep {
    let s = CGFloat(size)
    let rep = NSBitmapImageRep(
        bitmapDataPlanes: nil,
        pixelsWide: size,
        pixelsHigh: size,
        bitsPerSample: 8,
        samplesPerPixel: 4,
        hasAlpha: true,
        isPlanar: false,
        colorSpaceName: .deviceRGB,
        bytesPerRow: 0,
        bitsPerPixel: 0
    )!

    NSGraphicsContext.saveGraphicsState()
    NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)
    let ctx = NSGraphicsContext.current!.cgContext

    // Background squircle
    let inset = s * 0.06
    let rect = CGRect(x: inset, y: inset, width: s - inset * 2, height: s - inset * 2)
    let radius = s * 0.22
    let bgPath = CGPath(roundedRect: rect, cornerWidth: radius, cornerHeight: radius, transform: nil)

    ctx.saveGState()
    ctx.addPath(bgPath)
    ctx.clip()

    let colors = [
        CGColor(srgbRed: 0.08, green: 0.11, blue: 0.16, alpha: 1.0),
        CGColor(srgbRed: 0.04, green: 0.06, blue: 0.09, alpha: 1.0),
    ] as CFArray
    let grad = CGGradient(colorsSpace: CGColorSpaceCreateDeviceRGB(), colors: colors, locations: [0.0, 1.0])!
    ctx.drawLinearGradient(grad, start: CGPoint(x: 0, y: s), end: CGPoint(x: s, y: 0), options: [])

    // Subtle radial cyan glow
    let glowColors = [
        CGColor(srgbRed: 0.22, green: 0.74, blue: 0.97, alpha: 0.28),
        CGColor(srgbRed: 0.22, green: 0.74, blue: 0.97, alpha: 0.0),
    ] as CFArray
    let glow = CGGradient(colorsSpace: CGColorSpaceCreateDeviceRGB(), colors: glowColors, locations: [0.0, 1.0])!
    ctx.drawRadialGradient(
        glow,
        startCenter: CGPoint(x: s * 0.5, y: s * 0.65),
        startRadius: 0,
        endCenter: CGPoint(x: s * 0.5, y: s * 0.65),
        endRadius: s * 0.48,
        options: []
    )
    ctx.restoreGState()

    // Outer hairline border
    ctx.addPath(bgPath)
    ctx.setStrokeColor(CGColor(srgbRed: 0.22, green: 0.74, blue: 0.97, alpha: 0.45))
    ctx.setLineWidth(max(1.5, s * 0.012))
    ctx.strokePath()

    // Sleek SSD chassis near bottom
    let driveW = s * 0.54
    let driveH = s * 0.20
    let driveX = (s - driveW) * 0.5
    let driveY = s * 0.22
    let driveRect = CGRect(x: driveX, y: driveY, width: driveW, height: driveH)
    let drivePath = CGPath(roundedRect: driveRect, cornerWidth: s * 0.045, cornerHeight: s * 0.045, transform: nil)
    ctx.addPath(drivePath)
    ctx.setFillColor(CGColor(srgbRed: 0.14, green: 0.18, blue: 0.24, alpha: 1.0))
    ctx.fillPath()
    ctx.addPath(drivePath)
    ctx.setStrokeColor(CGColor(srgbRed: 0.94, green: 0.96, blue: 0.99, alpha: 0.82))
    ctx.setLineWidth(max(1.5, s * 0.018))
    ctx.strokePath()

    // Drive LED dot
    let ledR = s * 0.022
    let ledRect = CGRect(x: driveX + driveW * 0.14, y: driveY + driveH * 0.5 - ledR, width: ledR * 2, height: ledR * 2)
    ctx.setFillColor(CGColor(srgbRed: 0.25, green: 0.73, blue: 0.31, alpha: 1.0))
    ctx.fillEllipse(in: ledRect)

    // Wireless signal arcs above SSD
    let center = CGPoint(x: s * 0.5, y: driveY + driveH * 1.15)
    ctx.setLineCap(.round)
    for (idx, mult) in [0.14, 0.24, 0.34].enumerated() {
        let r = s * CGFloat(mult)
        ctx.beginPath()
        ctx.addArc(center: center, radius: r, startAngle: .pi * 0.22, endAngle: .pi * 0.78, clockwise: false)
        ctx.setStrokeColor(CGColor(srgbRed: 0.22, green: 0.74, blue: 0.97, alpha: 1.0 - CGFloat(idx) * 0.14))
        ctx.setLineWidth(max(2.0, s * 0.036))
        ctx.strokePath()
    }

    NSGraphicsContext.restoreGraphicsState()
    return rep
}

let specs: [(Int, String)] = [
    (16, "icon_16x16.png"),
    (32, "icon_16x16@2x.png"),
    (32, "icon_32x32.png"),
    (64, "icon_32x32@2x.png"),
    (128, "icon_128x128.png"),
    (256, "icon_128x128@2x.png"),
    (256, "icon_256x256.png"),
    (512, "icon_256x256@2x.png"),
    (512, "icon_512x512.png"),
    (1024, "icon_512x512@2x.png"),
]

for (px, filename) in specs {
    let rep = renderIcon(size: px)
    let data = rep.representation(using: .png, properties: [:])!
    try data.write(to: iconsetDir.appendingPathComponent(filename))
}

let proc = Process()
proc.executableURL = URL(fileURLWithPath: "/usr/bin/iconutil")
proc.arguments = ["-c", "icns", iconsetDir.path, "-o", outputIcns.path]
try proc.run()
proc.waitUntilExit()
try? FileManager.default.removeItem(at: tmpDir)
if proc.terminationStatus != 0 {
    fputs("iconutil failed\n", stderr)
    exit(1)
}
