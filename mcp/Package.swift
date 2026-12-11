// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "hushporter-mcp",
    // The lowest macOS the code compiles for (MAINTENANCE.md, Compatibility); supported and tested: see there.
    platforms: [.macOS(.v15)],
    targets: [
        .target(name: "MCPCore", path: "Sources/MCPCore", swiftSettings: [.swiftLanguageMode(.v5)]),
        .executableTarget(name: "hushporter-mcp", dependencies: ["MCPCore"], path: "Sources/hushporter-mcp",
                          swiftSettings: [.swiftLanguageMode(.v5)]),
        .testTarget(name: "MCPCoreTests", dependencies: ["MCPCore"], path: "Tests/MCPCoreTests", swiftSettings: [.swiftLanguageMode(.v5)]),
    ]
)
