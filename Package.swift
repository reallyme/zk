// swift-tools-version: 6.4
// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import Foundation
import PackageDescription

let ffiArtifactChecksum = "4f54f547bb19034468e0860d0e0e24132b0579e02cfdc37a0b9a4ebb283a9f99"
let ffiArtifactVersion = "0.4.0"
let ffiArtifactLocalPathOverride = ""

let packageRoot = URL(fileURLWithPath: #filePath).deletingLastPathComponent().path
let defaultPlatformFFIRelativePath =
  "build/native/apple-platform-ffi/ReallyMeZKPlatformFFI.xcframework"
let platformFFIRelativePath =
  ffiArtifactLocalPathOverride.isEmpty
  ? defaultPlatformFFIRelativePath : ffiArtifactLocalPathOverride
let platformFFILocalPath = "\(packageRoot)/\(platformFFIRelativePath)"
let platformFFITarget: Target =
  if FileManager.default.fileExists(atPath: platformFFILocalPath) {
    .binaryTarget(
      name: "ReallyMeZKPlatformFFI",
      path: platformFFIRelativePath
    )
  } else {
    .binaryTarget(
      name: "ReallyMeZKPlatformFFI",
      url:
        "https://static.reallyme.net/zk/swift/\(ffiArtifactChecksum)/ReallyMeZKPlatformFFI.xcframework.zip",
      checksum: ffiArtifactChecksum
    )
  }

let package = Package(
  name: "ReallyMeZKKit",
  platforms: [
    .iOS(.v18),
    .macOS(.v27),
  ],
  products: [
    .library(
      name: "ReallyMeZKKit",
      targets: ["ReallyMeZKKit"]
    ),
    .library(
      name: "ReallyMeZKPlatformNative",
      targets: ["ReallyMeZKPlatformNative"]
    ),
    .library(
      name: "ReallyMeZKDemoSupport",
      targets: ["ReallyMeZKDemoSupport"]
    ),
    .library(
      name: "ReallyMeZKDemoBundle",
      type: .dynamic,
      targets: ["ReallyMeZKKit", "ReallyMeZKPlatformNative", "ReallyMeZKDemoSupport"]
    ),
  ],
  dependencies: [
    .package(
      url: "https://github.com/apple/swift-protobuf.git",
      exact: "1.41.0"
    )
  ],
  targets: [
    .target(
      name: "ReallyMeZkProtoGenerated",
      dependencies: [
        .product(name: "SwiftProtobuf", package: "swift-protobuf")
      ],
      path: "packages/swift/Sources/Generated/ReallyMeZkProtoGenerated"
    ),
    .target(
      name: "ReallyMeZkFixtureProtoGenerated",
      dependencies: [.product(name: "SwiftProtobuf", package: "swift-protobuf")],
      path: "packages/swift/Sources/Generated/ReallyMeZkFixtureProtoGenerated"
    ),
    .target(
      name: "ReallyMeZKProtoCodec",
      dependencies: ["ReallyMeZkProtoGenerated"],
      path: "packages/swift/Sources/ReallyMeZKProtoCodec",
      swiftSettings: [
        .enableUpcomingFeature("StrictConcurrency")
      ]
    ),
    .target(
      name: "ReallyMeZKKit",
      dependencies: ["ReallyMeZKProtoCodec", "ReallyMeZkProtoGenerated", "ReallyMeZKPlatformFFI"],
      path: "packages/swift/Sources/ReallyMeZK",
      swiftSettings: [
        .enableUpcomingFeature("StrictConcurrency")
      ],
      linkerSettings: [.linkedLibrary("c++"), .linkedLibrary("z")]
    ),
    .target(
      name: "ReallyMeZKPlatformNative",
      dependencies: ["ReallyMeZKKit", "ReallyMeZKPlatformFFI"],
      path: "packages/swift/Sources/ReallyMeZKPlatformNative",
      swiftSettings: [
        .enableUpcomingFeature("StrictConcurrency")
      ],
      linkerSettings: [
        .linkedLibrary("c++"),
        .linkedLibrary("z"),
      ]
    ),
    .target(
      name: "ReallyMeZKDemoSupport",
      dependencies: [
        "ReallyMeZKKit", "ReallyMeZkProtoGenerated", "ReallyMeZkFixtureProtoGenerated",
      ],
      path: "packages/swift/Sources/ReallyMeZKDemoSupport",
      swiftSettings: [
        .enableUpcomingFeature("StrictConcurrency")
      ]
    ),
    .testTarget(
      name: "ReallyMeZKTests",
      dependencies: [
        "ReallyMeZKKit",
        "ReallyMeZKDemoSupport",
        "ReallyMeZKPlatformNative",
        "ReallyMeZKProtoCodec",
        "ReallyMeZkProtoGenerated",
        "ReallyMeZkFixtureProtoGenerated",
      ],
      path: "packages/swift/Tests/ReallyMeZKTests",
      swiftSettings: [
        .enableUpcomingFeature("StrictConcurrency")
      ]
    ),
    platformFFITarget,
  ]
)
