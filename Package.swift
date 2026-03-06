// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "KeychainPatterns",
    platforms: [
        .iOS(.v17),
        .macOS(.v14)
    ],
    products: [
        .library(
            name: "KeychainPatterns",
            targets: ["KeychainPatterns"]
        )
    ],
    targets: [
        .target(
            name: "KeychainPatterns",
            path: "Sources/KeychainPatterns"
        )
    ]
)
