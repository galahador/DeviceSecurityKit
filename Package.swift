// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "DeviceSecurityKit",
    platforms: [
        .iOS(.v16),
        .visionOS(.v1)
    ],
    products: [
        .library(
            name: "DeviceSecurityKit",
            targets: ["DeviceSecurityKit"]
        )
    ],
    targets: [
        .target(
            name: "DSKStaticAnalysis",
            dependencies: [],
            path: "Sources/DSKStaticAnalysis",
            swiftSettings: [.enableUpcomingFeature("ConciseMagicFile")]
        ),
        .target(
            name: "DeviceSecurityKit",
            dependencies: ["DSKStaticAnalysis"],
            path: "Sources/DeviceSecurityKit",
            resources: [
                .process("Resources")
            ],
            swiftSettings: [.enableUpcomingFeature("ConciseMagicFile")],
            linkerSettings: [
                .linkedFramework("NetworkExtension"),
                .linkedFramework("DeviceCheck"),
                .linkedFramework("BackgroundTasks")
            ]
        ),
        .executableTarget(
            name: "dsk-scan",
            dependencies: ["DSKStaticAnalysis"],
            path: "Sources/dsk-scan"
        ),
        .testTarget(
            name: "DeviceSecurityKitTests",
            dependencies: ["DeviceSecurityKit"],
            path: "Tests/DeviceSecurityKitTests"
        )
    ]
)
