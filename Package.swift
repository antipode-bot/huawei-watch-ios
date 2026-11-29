// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "Antipode",
    platforms: [
        .iOS(.v15),
        // CryptoKit needs macOS 10.15+; this entry lets `swift test` run on a
        // macOS host (see .github/workflows/test.yml). Not a shipping target.
        .macOS(.v12)
    ],
    products: [
        .library(name: "AntipodeProtocol", targets: ["AntipodeProtocol"])
    ],
    targets: [
        .target(
            name: "AntipodeProtocol",
            path: "Sources/AntipodeProtocol"
        ),
        .testTarget(
            name: "AntipodeProtocolTests",
            dependencies: ["AntipodeProtocol"],
            path: "Tests/AntipodeProtocolTests"
        )
    ]
)
