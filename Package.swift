// swift-tools-version: 6.0
import PackageDescription

// The Apple glue of the device core, so that an app depends on it instead of copying it. Take it at the same shunpike
// version as the Go side, so the glue and the core agree.
let package = Package(
    name: "shunpike",
    platforms: [.iOS(.v18), .tvOS("26.0"), .macOS("26.0")],
    products: [
        .library(name: "ShunpikeDevice", targets: ["ShunpikeDevice"]),
    ],
    targets: [
        .target(name: "ShunpikeDevice", path: "device/apple", exclude: ["README.md"]),
        .testTarget(name: "ShunpikeDeviceTests", dependencies: ["ShunpikeDevice"], path: "device/appletest"),
    ],
    // Swift 5 language mode: the glue confines its mutable state to one dispatch queue, which strict concurrency
    // cannot see.
    swiftLanguageModes: [.v5]
)
