// swift-tools-version: 6.2
import PackageDescription

// Apple's systems bring the cryptography along. Elsewhere it comes from Apple's open package with the same interface.
#if os(Linux)
let packages: [Package.Dependency] = [.package(url: "https://github.com/apple/swift-crypto.git", from: "4.0.0")]
let crypto: [Target.Dependency] = [.product(name: "Crypto", package: "swift-crypto")]
#else
let packages: [Package.Dependency] = []
let crypto: [Target.Dependency] = []
#endif

let package = Package(
    name: "ThreatLibrary",
    platforms: [.macOS(.v26)],
    dependencies: packages,
    targets: [
        .target(name: "LibraryBuilder", dependencies: crypto),
        .executableTarget(name: "threat-library", dependencies: ["LibraryBuilder"] + crypto),
        .testTarget(name: "LibraryBuilderTests", dependencies: ["LibraryBuilder"] + crypto),
    ]
)
