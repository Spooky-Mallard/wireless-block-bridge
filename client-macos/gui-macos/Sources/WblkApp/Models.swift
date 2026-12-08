import Foundation

enum AppTab: String, CaseIterable, Identifiable {
    case drives = "Drives"
    case host = "Host Server"
    case benchmark = "Benchmark"
    case security = "Security & Trust"
    case logs = "Activity & Logs"

    var id: String { rawValue }

    var symbol: String {
        switch self {
        case .drives: return "externaldrive.connected.to.line.below"
        case .host: return "server.rack"
        case .benchmark: return "gauge.with.dots.needle.67percent"
        case .security: return "lock.shield"
        case .logs: return "terminal"
        }
    }
}

enum SetupRole: String, CaseIterable, Identifiable {
    case client = "Connect as Client"
    case host = "Host This Mac"
    var id: String { rawValue }
}

struct HostMetrics {
    var sessions: Int = 0
    var txMBps: Double = 0
    var rxMBps: Double = 0
    var readBlocks: UInt64 = 0
    var writeBlocks: UInt64 = 0
    var nacks: UInt64 = 0
    var authFailures: UInt64 = 0
}

enum DriveMountStatus: Equatable {
    case offline
    case mounting
    case loopbackOnly(mountpoint: String, imgPath: String)
    case mountedVolume(device: String, volumePath: String, loopbackPath: String, readOnly: Bool)
    case error(String)

    var isBusyOrMounted: Bool {
        switch self {
        case .offline, .error:
            return false
        case .mounting, .loopbackOnly, .mountedVolume:
            return true
        }
    }

    var primaryOpenPath: String? {
        switch self {
        case .mountedVolume(_, let volumePath, _, _):
            return volumePath
        case .loopbackOnly(let mountpoint, _):
            return mountpoint
        default:
            return nil
        }
    }
}

struct RemoteDrive: Identifiable {
    let id: Int
    let label: String
    let sizeGiB: Double
    let totalBlocks: UInt64
    let blockSize: Int
    let serverWritable: Bool
    let oDirect: Bool
    let fileMode: Bool
    var mountReadOnly: Bool
    var status: DriveMountStatus = .offline

    var sanitizedBaseName: String {
        let forbidden = CharacterSet(charactersIn: "/:\0").union(.controlCharacters)
        var cleaned = label.unicodeScalars.map { forbidden.contains($0) ? "_" : String($0) }.joined()
        cleaned = cleaned.trimmingCharacters(in: .whitespacesAndNewlines)
        while cleaned.hasPrefix(".") {
            cleaned.removeFirst()
        }
        return cleaned.isEmpty ? "drive-\(id)" : cleaned
    }

    var imageFileName: String {
        "\(sanitizedBaseName).img"
    }
}

struct BenchPhaseResult: Identifiable {
    let id = UUID()
    let name: String
    let mbPerSec: Double
    let opsPerSec: Double
    let avgMs: Double
    let p50Ms: Double
    let p95Ms: Double
    let p99Ms: Double
    let nacks: Int
    let retx: Int
    let lossPct: Double
}

struct KnownServerEntry: Identifiable, Equatable {
    var id: String { endpoint }
    let endpoint: String
    let pubkey: String
}

enum LogLevel: String {
    case info = "INFO"
    case ok = "OK"
    case warn = "WARN"
    case err = "ERR"
}

struct LogEntry: Identifiable {
    let id = UUID()
    let timestamp: Date
    let level: LogLevel
    let source: String
    let message: String
}
