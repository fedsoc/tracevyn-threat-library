// swift-tools-version: 6.2
import PackageDescription

// Apple's systems bring the cryptography along. Elsewhere it comes from Apple's open package with the same interface.
#if os(Linux)
// Exactly these, because their code runs where the signing key is. A tag can be moved to other code, a commit can't.
let packages: [Package.Dependency] = [
    // 4.5.2
    .package(url: "https://github.com/apple/swift-crypto.git", revision: "da9d28d69ebe3894b18376c8f2395c2f37b8448f"),
    // 1.8.1, which swift-crypto uses
    .package(url: "https://github.com/apple/swift-asn1.git", revision: "298eca20ac3bff311aea140d21ee221f1cc04460"),
]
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
