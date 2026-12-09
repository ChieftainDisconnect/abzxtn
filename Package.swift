// swift-tools-version:5.9
// SPDX-License-Identifier: Apache-2.0
import PackageDescription

let package = Package(
    name: "QuorumPonyCore",
    platforms: [
        .iOS(.v15),
        .macOS(.v12),
        .watchOS(.v8),
        .tvOS(.v15)
    ],
    products: [
        .library(name: "QuorumPonyCore", targets: ["QuorumPonyCore"])
    ],
    targets: [
        .target(
            name: "QuorumPonyCore"
        ),
        .testTarget(
            name: "QuorumPonyCoreTests",
            dependencies: ["QuorumPonyCore"],
            resources: [.process("Resources/test_vectors.json")]
        )
    ]
)
