// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "CommandsMenu",
    platforms: [.macOS(.v14)],
    products: [
        .library(name: "CommandsCore", targets: ["CommandsCore"]),
        .executable(name: "CommandsMenu", targets: ["CommandsMenu"])
    ],
    targets: [
        .target(name: "CommandsCore"),
        .executableTarget(name: "CommandsMenu", dependencies: ["CommandsCore"]),
        .testTarget(name: "CommandsCoreTests", dependencies: ["CommandsCore"])
    ]
)
