// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "hushporter",
    // The lowest macOS the code compiles for (MAINTENANCE.md, Compatibility); supported and tested: see there.
    platforms: [.macOS(.v15)],
    // VaultCore is a library so egress/ and mcp/ can use the scrubber and policy (`.package(path: "../native")`).
    products: [
        .executable(name: "hushporter", targets: ["hushporter"]),
        .executable(name: "hushporter-import-helper", targets: ["hushporter-import-helper"]),
        .library(name: "VaultCore", targets: ["VaultCore"]),
    ],
    targets: [
        // Upstream BLAKE3 portable C. Pages addresses each asset by this digest.
        .target(name: "CBLAKE3", path: "Sources/CBLAKE3", publicHeadersPath: "include",
                cSettings: [.define("BLAKE3_USE_NEON", to: "0"), .define("BLAKE3_NO_SSE2"),
                            .define("BLAKE3_NO_SSE41"), .define("BLAKE3_NO_AVX2"), .define("BLAKE3_NO_AVX512")]),
        .target(name: "VaultCore", dependencies: ["CBLAKE3"], path: "Sources/VaultCore"),
        .executableTarget(
            name: "hushporter",
            dependencies: ["VaultCore"],
            path: "Sources/hushporter",
            swiftSettings: [.swiftLanguageMode(.v5)]
        ),
        // P21: the sandboxed parser process (import spec section 6).
        .executableTarget(name: "hushporter-import-helper", dependencies: ["VaultCore"], path: "Sources/hushporter-import-helper"),
        .testTarget(name: "VaultCoreTests", dependencies: ["VaultCore"], path: "Tests/VaultCoreTests", exclude: ["Fixtures"]),
    ]
)
