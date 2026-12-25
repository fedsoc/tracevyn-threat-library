#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif
import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif
import LibraryBuilder

let usage = """
    usage: threat-library new-key <secret file>
           threat-library fetch <repository> <downloads>
           threat-library build <repository> <downloads> <last packs> <output> [--accept-change]

    build signs with the key in THREAT_LIBRARY_SIGNING_KEY, or in the file that THREAT_LIBRARY_KEY_FILE names.
    """

struct Stop: Error, CustomStringConvertible {
    let description: String
}

/// Files that are used while building and never published as entries.
let helpers = [
    ("suffixes", "https://publicsuffix.org/list/public_suffix_list.dat"), ("popular", "https://downloads.majestic.com/majestic_million.csv"),
]

func sources(in repository: URL) throws -> [Source] {
    let sources = try JSONDecoder().decode([Source].self, from: Data(contentsOf: repository.appending(path: "sources.json")))
    // The names go into paths.
    guard Set(sources.map(\.id)).count == sources.count, sources.allSatisfy({ !$0.id.isEmpty && $0.id.allSatisfy { $0.isLetter || $0.isNumber || $0 == "-" } }) else {
        throw Stop(description: "The names in sources.json must be plain and different")
    }
    return sources
}

// MARK: fetch

func download(_ address: String, to file: URL) async -> String? {
    guard let url = URL(string: address), url.scheme == "https" else { return "not an https address" }
    var request = URLRequest(url: url, timeoutInterval: 60)
    request.setValue("threat-library-builder", forHTTPHeaderField: "User-Agent")
    var problem = "no answer"
    for attempt in 0..<3 {
        if attempt > 0 { try? await Task.sleep(for: .seconds(5 * attempt)) }
        do {
            let (data, response) = try await URLSession.shared.data(for: request)
            let status = (response as? HTTPURLResponse)?.statusCode ?? 0
            guard status == 200 else { problem = "answer \(status)"; continue }
            guard data.count <= 150_000_000 else { return "larger than 150 MB" }
            try data.write(to: file)
            return nil
        } catch {
            problem = "no answer"
        }
    }
    return problem
}

/// A source that doesn't answer leaves no file behind, and `build` works out what that means.
func fetch(_ repository: URL, _ downloads: URL) async throws {
    let files = FileManager.default
    var jobs = helpers.map { ($1, downloads.appending(path: $0)) }
    for source in try sources(in: repository) {
        let folder = downloads.appending(path: source.id, directoryHint: .isDirectory)
        try? files.removeItem(at: folder)
        try files.createDirectory(at: folder, withIntermediateDirectories: true)
        jobs.append((source.licence.url, folder.appending(path: "licence")))
        for (index, file) in source.files.enumerated() { jobs.append((file.url, folder.appending(path: "\(index)"))) }
    }
    for (_, file) in jobs { try? files.removeItem(at: file) }
    await withTaskGroup(of: Void.self) { group in
        for (address, file) in jobs {
            group.addTask { if let problem = await download(address, to: file) { print("\(address): \(problem)") } }
        }
    }
}

// MARK: build

func read(_ source: Source, in downloads: URL, licences: URL) -> Download {
    let folder = downloads.appending(path: source.id, directoryHint: .isDirectory)
    guard let licence = try? Data(contentsOf: folder.appending(path: "licence")) else { return Download(parsed: Parsed(), problem: "Its licence can't be read") }
    guard source.licence.isUnchanged(licence, saved: try? Data(contentsOf: licences.appending(path: source.id + ".txt"))) else {
        return Download(parsed: Parsed(), problem: "Its licence changed. Read \(source.licence.url) before using it again")
    }
    var parsed = Parsed()
    for (index, file) in source.files.enumerated() {
        guard let data = try? Data(contentsOf: folder.appending(path: "\(index)")) else { return Download(parsed: Parsed(), problem: "\(file.url) can't be downloaded") }
        parsed.add(Parsed(data, as: file.format, campaign: file.campaign ?? ""))
    }
    return Download(parsed: parsed, problem: nil)
}

/// The names in the third column, most linked first.
func popularSites(_ data: Data) -> [String] {
    String(decoding: data, as: UTF8.self).split(whereSeparator: \.isNewline).dropFirst().prefix(250_000).compactMap { line in
        let columns = line.split(separator: ",", maxSplits: 3, omittingEmptySubsequences: false)
        return columns.count > 2 ? ThreatHash.normalized(String(columns[2])) : nil
    }
}

func signingKey() throws -> Curve25519.Signing.PrivateKey {
    let environment = ProcessInfo.processInfo.environment
    let text = try environment["THREAT_LIBRARY_SIGNING_KEY"] ?? environment["THREAT_LIBRARY_KEY_FILE"].map { try String(contentsOf: URL(filePath: $0), encoding: .utf8) }
    guard let data = text.flatMap({ Data(base64Encoded: $0.trimmingCharacters(in: .whitespacesAndNewlines)) }), let key = try? Curve25519.Signing.PrivateKey(rawRepresentation: data) else {
        throw Stop(description: "There is no usable signing key")
    }
    return key
}

func build(_ repository: URL, _ downloads: URL, _ lastPacks: URL, _ output: URL, acceptsChange: Bool) throws {
    let key = try signingKey()
    guard let suffixData = try? Data(contentsOf: downloads.appending(path: "suffixes")), let popularData = try? Data(contentsOf: downloads.appending(path: "popular")) else {
        throw Stop(description: "The lists of suffixes and popular sites are missing")
    }
    let suffixes = PublicSuffixes(String(decoding: suffixData, as: UTF8.self)), popular = popularSites(popularData)
    // Without them the screen would let everything through.
    guard suffixes.count > 5000, popular.count == 250_000 else { throw Stop(description: "The lists of suffixes and popular sites are incomplete") }

    let decoder = JSONDecoder()
    decoder.dateDecodingStrategy = .iso8601
    let statusFile = repository.appending(path: "status.json")
    // A status that is there but can't be read must stop the run, or the comparison with the last library is lost.
    let status = try (try? Data(contentsOf: statusFile)).map { try decoder.decode(LibraryStatus.self, from: $0) }
    let packs = ThreatPackFormat.packNames.compactMap { name in
        (try? Data(contentsOf: lastPacks.appending(path: name + ".pack"))).flatMap { try? ThreatPack(signed: $0, by: [key.publicKey]) }
    }
    let inputs = try sources(in: repository).map { ($0, read($0, in: downloads, licences: repository.appending(path: "licences"))) }
    // Whole seconds, because that is what the packs and the status store.
    let now = Date(timeIntervalSince1970: Date.now.timeIntervalSince1970.rounded(.down))
    let library = try Library(inputs: inputs, suffixes: suffixes, popular: popular, last: LastLibrary(packs: packs, status: status), now: now, acceptsChange: acceptsChange)

    let files = try library.files(signedWith: key)
    try FileManager.default.createDirectory(at: output, withIntermediateDirectories: true)
    for (pack, data) in files { try data.write(to: output.appending(path: pack.header.pack + ".pack"), options: .atomic) }
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
    encoder.dateEncodingStrategy = .iso8601
    try encoder.encode(library.status).write(to: output.appending(path: "status.json"), options: .atomic)

    print("Library \(library.status.sequence)")
    for (pack, data) in files {
        let counts = pack.header.counts
        print("  \(pack.header.pack): \(counts.domains) sites, \(counts.addresses) addresses, \(counts.hashes) programs, \(pack.header.logIndicators.count) signs in logs, \(pack.header.groups.count) groups, \(data.count) bytes")
    }
    for source in library.status.sources {
        print("  \(source.name): \(source.entries) used, \(source.neverBlocked) never blocked, \(source.popularCount) popular" + (source.problem.map { ". NOT REFRESHED: \($0)" } ?? ""))
    }
}

let arguments = Array(CommandLine.arguments.dropFirst())
func place(_ index: Int) -> URL { URL(filePath: arguments[index], directoryHint: .isDirectory) }
do {
    switch (arguments.first, arguments.count) {
    case ("new-key", 2):
        let key = Curve25519.Signing.PrivateKey(), file = URL(filePath: arguments[1]).path
        // Never over an existing key, and readable by its owner only from the start.
        guard !FileManager.default.fileExists(atPath: file),
              FileManager.default.createFile(atPath: file, contents: Data(key.rawRepresentation.base64EncodedString().utf8), attributes: [.posixPermissions: 0o600])
        else { throw Stop(description: "\(arguments[1]) exists already or can't be created") }
        print("The secret key is in \(arguments[1]). The public key, for ReleaseKeys.threatLibrary:\n\(key.publicKey.rawRepresentation.base64EncodedString())")
    case ("fetch", 3): try await fetch(place(1), place(2))
    case ("build", 5): try build(place(1), place(2), place(3), place(4), acceptsChange: false)
    case ("build", 6) where arguments[5] == "--accept-change": try build(place(1), place(2), place(3), place(4), acceptsChange: true)
    default:
        FileHandle.standardError.write(Data((usage + "\n").utf8))
        exit(2)
    }
} catch {
    FileHandle.standardError.write(Data("Stopped: \(error)\n".utf8))
    exit(1)
}
