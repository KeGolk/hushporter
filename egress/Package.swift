// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "hushporter-gate",
    // The lowest macOS the code compiles for (MAINTENANCE.md, Compatibility); supported and tested: see there.
    platforms: [.macOS(.v15)],
    dependencies: [.package(path: "../native")],
    targets: [
        .target(name: "GateCore", dependencies: [.product(name: "VaultCore", package: "native")], path: "Sources/GateCore", swiftSettings: [.swiftLanguageMode(.v5)]),
        .executableTarget(
            name: "hushporter-gate",
            dependencies: ["GateCore"],
            path: "Sources/hushporter-gate",
            swiftSettings: [.swiftLanguageMode(.v5)]
        ),
        // The Stand-in conformance adapter (debug builds only; install.sh builds just hushporter-gate).
        .executableTarget(name: "standin-harness", dependencies: ["GateCore"], path: "Sources/standin-harness", swiftSettings: [.swiftLanguageMode(.v5)]),
        .testTarget(name: "GateCoreTests", dependencies: ["GateCore"], path: "Tests/GateCoreTests"),
    ]
)
