// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "Antipode",
    platforms: [
        .iOS(.v15)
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
