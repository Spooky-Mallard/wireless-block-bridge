import AppKit
import SwiftUI

final class AppDelegate: NSObject, NSApplicationDelegate {
    weak var controller: WblkController?

    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.regular)
        NSApp.activate(ignoringOtherApps: true)
    }

    func applicationWillTerminate(_ notification: Notification) {
        MainActor.assumeIsolated {
            controller?.cleanupManagedMountsSync()
        }
    }
}

@main
struct WblkApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate
    @StateObject private var controller = WblkController()
    @Environment(\.openWindow) private var openWindow

    var body: some Scene {
        WindowGroup("Wireless Block Bridge", id: "main") {
            MainShellView()
                .environmentObject(controller)
                .preferredColorScheme(.dark)
                .frame(minWidth: 960, minHeight: 620)
                .onAppear {
                    appDelegate.controller = controller
                }
                .sheet(isPresented: $controller.showSetupWizard) {
                    SetupWizardView()
                        .environmentObject(controller)
                }
        }
        .defaultSize(width: 1120, height: 720)
        .windowStyle(.hiddenTitleBar)
        .commands {
            CommandGroup(after: .newItem) {
                Button("Setup Connection / Host...") {
                    controller.openSetupWizard()
                }
                .keyboardShortcut("n", modifiers: [.command, .shift])
                Divider()
                Button("Restart Finder") {
                    controller.restartFinder()
                }
            }
        }

        MenuBarExtra("Wireless Block Bridge", systemImage: "externaldrive.connected.to.line.below") {
            MenuBarContent(openWindow: openWindow)
                .environmentObject(controller)
        }
    }
}

private struct MainShellView: View {
    @EnvironmentObject var controller: WblkController

    var body: some View {
        NavigationSplitView {
            VStack(alignment: .leading, spacing: 6) {
                // Brand Header
                HStack(spacing: 10) {
                    ZStack {
                        RoundedRectangle(cornerRadius: 9, style: .continuous)
                            .fill(WblkTheme.accentPrimary.opacity(0.18))
                            .frame(width: 32, height: 32)
                        Image(systemName: "externaldrive.badge.wifi")
                            .font(.system(size: 15, weight: .semibold))
                            .foregroundStyle(WblkTheme.accentPrimary)
                    }
                    VStack(alignment: .leading, spacing: 1) {
                        Text("WBLK Bridge")
                            .font(WblkTheme.sans(14, weight: .bold))
                            .foregroundStyle(WblkTheme.textPrimary)
                        Text("v1 • AES-256-GCM")
                            .font(WblkTheme.mono(10.5))
                            .foregroundStyle(WblkTheme.accentPrimary)
                    }
                }
                .padding(.horizontal, 14)
                .padding(.top, 14)
                .padding(.bottom, 12)

                ForEach(AppTab.allCases) { tab in
                    Button {
                        controller.selectedTab = tab
                    } label: {
                        HStack(spacing: 10) {
                            Image(systemName: tab.symbol)
                                .frame(width: 18)
                                .foregroundStyle(
                                    controller.selectedTab == tab
                                        ? WblkTheme.accentPrimary
                                        : WblkTheme.textSecondary
                                )
                            Text(tab.rawValue)
                                .font(WblkTheme.sans(13, weight: controller.selectedTab == tab ? .semibold : .regular))
                                .foregroundStyle(
                                    controller.selectedTab == tab
                                        ? WblkTheme.textPrimary
                                        : WblkTheme.textSecondary
                                )
                            Spacer()
                            if tab == .drives && controller.mountedCount > 0 {
                                Text("\(controller.mountedCount)")
                                    .font(WblkTheme.mono(10.5, weight: .bold))
                                    .foregroundStyle(WblkTheme.statusSuccess)
                                    .padding(.horizontal, 6)
                                    .padding(.vertical, 2)
                                    .background(WblkTheme.statusSuccess.opacity(0.16))
                                    .clipShape(Capsule())
                            } else if tab == .host && controller.isHosting {
                                Circle()
                                    .fill(WblkTheme.statusSuccess)
                                    .frame(width: 7, height: 7)
                            }
                        }
                        .padding(.horizontal, 12)
                        .padding(.vertical, 8)
                        .background(
                            controller.selectedTab == tab
                                ? WblkTheme.bgElevated
                                : Color.clear
                        )
                        .clipShape(RoundedRectangle(cornerRadius: 8, style: .continuous))
                    }
                    .buttonStyle(.plain)
                    .padding(.horizontal, 10)
                }

                Spacer()

                VStack(alignment: .leading, spacing: 8) {
                    Button {
                        controller.openSetupWizard()
                    } label: {
                        Label("Setup Connection...", systemImage: "wand.and.stars")
                            .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(SecondaryButtonStyle())

                    VStack(alignment: .leading, spacing: 3) {
                        Text(controller.isHosting ? "HOSTING + CLIENT" : (controller.isConnected ? "CLIENT ONLINE" : "CLIENT OFFLINE"))
                            .font(WblkTheme.mono(10, weight: .bold))
                            .foregroundStyle((controller.isConnected || controller.isHosting) ? WblkTheme.statusSuccess : WblkTheme.textMuted)
                        Text(controller.serverAddress)
                            .font(WblkTheme.mono(11))
                            .foregroundStyle(WblkTheme.textSecondary)
                    }
                }
                .padding(12)
            }
            .frame(minWidth: 210, idealWidth: 224, maxWidth: 240)
            .background(WblkTheme.bgSidebar)
        } detail: {
            Group {
                switch controller.selectedTab {
                case .drives:
                    DrivesView()
                case .host:
                    HostView()
                case .benchmark:
                    BenchmarkView()
                case .security:
                    SecurityView()
                case .logs:
                    LogsView()
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .background(WblkTheme.bgCanvas)
        }
    }
}

private struct MenuBarContent: View {
    @EnvironmentObject var controller: WblkController
    let openWindow: OpenWindowAction

    var body: some View {
        Text(controller.isConnected ? "Connected: \(controller.serverAddress)" : "WBLK: \(controller.serverAddress)")
        Divider()

        ForEach(controller.drives) { drive in
            if let path = drive.status.primaryOpenPath {
                Button("Open \(drive.label)") {
                    controller.openInFinder(path: path)
                }
            } else {
                Button("Mount \(drive.label)") {
                    Task { await controller.mountDrive(drive) }
                }
            }
        }

        if !controller.drives.isEmpty {
            Divider()
        }

        Button("Setup Connection...") {
            controller.openSetupWizard()
            openWindow(id: "main")
            NSApp.activate(ignoringOtherApps: true)
        }
        Button("Scan Drives") {
            Task { await controller.scanDrives() }
        }
        Button("Eject All Drives") {
            Task { await controller.ejectAllDrives() }
        }
        .disabled(controller.mountedCount == 0)

        Button("Restart Finder") {
            controller.restartFinder()
        }

        Divider()
        Button("Open Wireless Block Bridge") {
            openWindow(id: "main")
            NSApp.activate(ignoringOtherApps: true)
        }
        Button("Quit") {
            NSApp.terminate(nil)
        }
    }
}
