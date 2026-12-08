// swift-tools-version: 5.10
import PackageDescription

let package = Package(
    name: "WblkApp",
    platforms: [
        .macOS(.v14)
    ],
    products: [
        .executable(name: "WblkApp", targets: ["WblkApp"])
    ],
    targets: [
        .executableTarget(
            name: "WblkApp",
            path: "Sources/WblkApp"
        )
    ]
)
