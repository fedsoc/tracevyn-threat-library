// The threat library's file format. This file is the same, byte for byte, in the app's repository and in the public
// repository that builds the library, so it uses nothing but Foundation and Ed25519 with SHA-256.
//
// mark (8) | signature (64) | header length (4, little-endian) | header (JSON) | domains | addresses | hashes | popular | numbers
//
// The signature covers the mark and the SHA-256 of everything after the signature. Records have a fixed size and are
// sorted by key, so a file is used as it lies on disk and nothing is read into memory to look something up.

#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif
import Foundation

public enum ThreatCategory: UInt8, Codable, Sendable, CaseIterable {
    case phishing, malware, scam, spyware, stalkerware, remoteTool
}

public enum ThreatUse: String, Codable, Sendable {
    case block, warn
}

public struct ThreatSource: Codable, Sendable, Equatable {
    public let name: String
    public let licence: String

    public init(name: String, licence: String) {
        self.name = name
        self.licence = licence
    }
}

/// Entries with the same category, use and sources share one group, so an entry needs one byte to say all three.
public struct ThreatGroup: Codable, Sendable, Equatable {
    public let category: ThreatCategory
    public let use: ThreatUse
    /// Positions in the header's `sources`.
    public let sources: [Int]

    public init(category: ThreatCategory, use: ThreatUse, sources: [Int]) {
        self.category = category
        self.use = use
        self.sources = sources
    }
}

public enum ThreatSection: String, Codable, Sendable, CaseIterable {
    case domains, addresses, hashes, popular, numbers

    var keyLength: Int {
        switch self {
        case .domains, .popular, .numbers: 8
        case .addresses: 16
        case .hashes: 32
        }
    }

    /// Only these say which group an entry belongs to.
    var hasGroup: Bool { self == .domains || self == .addresses || self == .hashes }
    var recordLength: Int { keyLength + (hasGroup ? 1 : 0) }

    /// More than this is refused, whoever signed it.
    var most: Int {
        switch self {
        case .domains: 3_000_000
        case .addresses, .popular: 100_000
        case .hashes: 200_000
        case .numbers: 500_000
        }
    }
}

public struct ThreatCounts: Codable, Sendable, Equatable {
    public var domains, addresses, hashes, popular, numbers: Int

    public init(domains: Int = 0, addresses: Int = 0, hashes: Int = 0, popular: Int = 0, numbers: Int = 0) {
        self.domains = domains
        self.addresses = addresses
        self.hashes = hashes
        self.popular = popular
        self.numbers = numbers
    }

    public subscript(section: ThreatSection) -> Int {
        switch section {
        case .domains: domains
        case .addresses: addresses
        case .hashes: hashes
        case .popular: popular
        case .numbers: numbers
        }
    }
}

public enum ThreatPackError: Error, Equatable {
    case wrongSignature, damaged, needsNewerApp, tooLarge
}

/// A sign of spyware in an iPhone's logs. Never applied to a Mac's.
public struct LogIndicator: Codable, Sendable, Equatable {
    public enum Kind: String, Codable, Sendable {
        case process, filePath
    }

    public let kind: Kind
    public let value: String
    public let campaign: String

    public init(kind: Kind, value: String, campaign: String) {
        self.kind = kind
        self.value = value
        self.campaign = campaign
    }
}

public struct ThreatPackHeader: Codable, Sendable, Equatable {
    public static let format = 1

    public let format: Int
    public let pack: String
    /// Grows with every version of a pack, so an old one can't replace a newer one.
    public let sequence: Int
    public let createdAt: Date
    public let sources: [ThreatSource]
    public let groups: [ThreatGroup]
    public let counts: ThreatCounts
    public let logIndicators: [LogIndicator]

    public init(
        format: Int = Self.format, pack: String, sequence: Int, createdAt: Date, sources: [ThreatSource], groups: [ThreatGroup], counts: ThreatCounts,
        logIndicators: [LogIndicator]
    ) {
        self.format = format
        self.pack = pack
        self.sequence = sequence
        self.createdAt = createdAt
        self.sources = sources
        self.groups = groups
        self.counts = counts
        self.logIndicators = logIndicators
    }
}

// MARK: - Keys

/// Turns names into the keys that are stored. Every way of writing one name gives the same key.
public enum ThreatHash {
    public static func site(_ name: String) -> UInt64 { short(normalized(name)) }

    /// Digits only, with the country code.
    public static func number(_ text: String) -> UInt64 { short(String(text.unicodeScalars.filter { ("0"..."9").contains($0) })) }

    /// 16 bytes. An IPv4 address is stored the way IPv6 writes it, so both spellings are one key.
    public static func address(_ text: String) -> Data? {
        var four = in_addr()
        if inet_pton(AF_INET, text, &four) == 1 {
            return Data([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF]) + withUnsafeBytes(of: four) { Data($0) }
        }
        var six = in6_addr()
        guard inet_pton(AF_INET6, text, &six) == 1 else { return nil }
        return withUnsafeBytes(of: six) { Data($0) }
    }

    /// One way of writing an address, for showing it and for comparing what a person allowed.
    public static func text(ofAddress key: Data) -> String {
        let bytes = [UInt8](key)
        guard bytes.count == 16 else { return "" }
        let isFour = bytes.prefix(12).elementsEqual([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF])
        var text = [CChar](repeating: 0, count: 64)
        let written = bytes.withUnsafeBytes { inet_ntop(isFour ? AF_INET : AF_INET6, $0.baseAddress! + (isFour ? 12 : 0), &text, 64) }
        return written == nil ? "" : String(cString: text)
    }

    /// Lower case, no dot at the end, and the form of international names that goes over the network.
    public static func normalized(_ name: String) -> String {
        var labels = name.lowercased().split(separator: ".", omittingEmptySubsequences: false).map(String.init)
        if labels.last == "" { labels.removeLast() }
        return labels.map { label in
            // No real part of a name is longer than 63 signs. A longer one stays as it is, which matches no entry, because
            // converting it would take ever larger numbers.
            label.unicodeScalars.allSatisfy(\.isASCII) || label.unicodeScalars.count > 63 ? label : "xn--" + punycode(label)
        }.joined(separator: ".")
    }

    /// The last parts of a name, as many as a real name can have. Whoever writes a message can put any text into a link,
    /// and looking up each part of an endless one would take forever.
    static func withinLimit(_ name: String) -> Substring {
        guard name.utf8.count > 253 else { return Substring(name) }
        var start = name.endIndex, length = 0
        for part in name.split(separator: ".", omittingEmptySubsequences: false).reversed() {
            length += part.utf8.count + 1
            guard length <= 254 else { break }
            start = part.startIndex
        }
        return name[start...]
    }

    /// 32 bytes from 64 hexadecimal digits.
    public static func sha256(hex: String) -> Data? {
        let digits = hex.utf8.compactMap { Character(UnicodeScalar($0)).hexDigitValue }
        guard digits.count == 64, hex.utf8.count == 64 else { return nil }
        return Data(stride(from: 0, to: 64, by: 2).map { UInt8(digits[$0] << 4 | digits[$0 + 1]) })
    }

    private static func short(_ text: String) -> UInt64 {
        SHA256.hash(data: Data(text.utf8)).prefix(8).reduce(0) { $0 << 8 | UInt64($1) }
    }

    /// RFC 3492. Written out here because the builder runs where the system has no such function.
    private static func punycode(_ label: String) -> String {
        let scalars = label.unicodeScalars.map(\.value)
        var output = scalars.filter { $0 < 0x80 }.map { Character(UnicodeScalar($0)!) }
        let basic = output.count
        if basic > 0 { output.append("-") }
        var (n, delta, bias, handled): (UInt32, UInt32, UInt32, Int) = (0x80, 0, 72, basic)
        func digit(_ value: UInt32) -> Character { Character(UnicodeScalar(value < 26 ? value + 97 : value + 22)!) }
        while handled < scalars.count {
            guard let next = scalars.filter({ $0 >= n }).min() else { break }
            delta += (next - n) * UInt32(handled + 1)
            n = next
            for scalar in scalars {
                if scalar < n { delta += 1 }
                guard scalar == n else { continue }
                var (q, k): (UInt32, UInt32) = (delta, 36)
                while true {
                    let t: UInt32 = k <= bias ? 1 : (k >= bias + 26 ? 26 : k - bias)
                    if q < t { break }
                    output.append(digit(t + (q - t) % (36 - t)))
                    q = (q - t) / (36 - t)
                    k += 36
                }
                output.append(digit(q))
                // Adapts the bias, as the RFC describes.
                var d = handled == basic ? delta / 700 : delta / 2
                d += d / UInt32(handled + 1)
                var steps: UInt32 = 0
                while d > 455 {
                    d /= 35
                    steps += 36
                }
                bias = steps + 36 * d / (d + 38)
                delta = 0
                handled += 1
            }
            delta += 1
            n += 1
        }
        return String(output)
    }
}

// MARK: - Sealing

public enum ThreatPackFormat {
    static let mark = Data("TRCVTPK1".utf8)
    static let signatureLength = 64
    /// Room for the names of sources and a few thousand signs in logs.
    static let longestHeader = 4_000_000
    public static let packNames = ["core", "gpl", "amnesty"]

    /// Signs whatever it is given. `ThreatPackWriter` is what makes a pack that opens.
    public static func seal(header: ThreatPackHeader, body: Data, with key: Curve25519.Signing.PrivateKey) throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = .sortedKeys
        encoder.dateEncodingStrategy = .iso8601
        let json = try encoder.encode(header)
        let content = withUnsafeBytes(of: UInt32(json.count).littleEndian) { Data($0) } + json + body
        return try mark + key.signature(for: signedText(content)) + content
    }

    static func signedText(_ content: Data) -> Data { mark + Data(SHA256.hash(data: content)) }
}

/// Collects entries and writes them as a pack.
public struct ThreatPackWriter {
    public struct Entry<Key> {
        public let key: Key
        /// A position in `groups`.
        public let group: Int

        public init(key: Key, group: Int) {
            self.key = key
            self.group = group
        }
    }

    public let pack: String
    public let sequence: Int
    public let createdAt: Date
    public let sources: [ThreatSource]
    public let groups: [ThreatGroup]
    public var domains: [Entry<UInt64>] = []
    /// Keys from `ThreatHash.address`.
    public var addresses: [Entry<Data>] = []
    /// SHA-256 of a file, 32 bytes.
    public var hashes: [Entry<Data>] = []
    public var popular: [UInt64] = []
    public var numbers: [UInt64] = []
    public var logIndicators: [LogIndicator] = []

    public init(pack: String, sequence: Int, createdAt: Date, sources: [ThreatSource], groups: [ThreatGroup]) {
        self.pack = pack
        self.sequence = sequence
        self.createdAt = createdAt
        self.sources = sources
        self.groups = groups
    }

    /// Sorts, and keeps one entry for each key: one that blocks if there is one.
    public func signed(with key: Curve25519.Signing.PrivateKey) throws -> Data {
        let sections: [(ThreatSection, [Data: Int?])] = try [
            (.domains, merged(domains.map { (Self.bytes($0.key), $0.group) }, length: 8)),
            (.addresses, merged(addresses.map { ($0.key, $0.group) }, length: 16)),
            (.hashes, merged(hashes.map { ($0.key, $0.group) }, length: 32)),
            (.popular, Dictionary(popular.map { (Self.bytes($0), nil) }, uniquingKeysWith: { first, _ in first })),
            (.numbers, Dictionary(numbers.map { (Self.bytes($0), nil) }, uniquingKeysWith: { first, _ in first })),
        ]
        var body = Data(), counts = ThreatCounts()
        for (section, entries) in sections {
            for (key, group) in entries.sorted(by: { $0.key.lexicographicallyPrecedes($1.key) }) {
                body.append(key)
                if let group { body.append(UInt8(group)) }
            }
            switch section {
            case .domains: counts.domains = entries.count
            case .addresses: counts.addresses = entries.count
            case .hashes: counts.hashes = entries.count
            case .popular: counts.popular = entries.count
            case .numbers: counts.numbers = entries.count
            }
        }
        let header = ThreatPackHeader(
            pack: pack, sequence: sequence, createdAt: createdAt, sources: sources, groups: groups, counts: counts, logIndicators: logIndicators
        )
        return try ThreatPackFormat.seal(header: header, body: body, with: key)
    }

    private func merged(_ entries: [(Data, Int)], length: Int) throws(ThreatPackError) -> [Data: Int?] {
        var result: [Data: Int?] = [:]
        for (key, group) in entries {
            guard key.count == length, groups.indices.contains(group), group <= UInt8.max else { throw .damaged }
            if let known = result[key], let known, groups[known].use == .block || groups[group].use == .warn { continue }
            result[key] = group
        }
        return result
    }

    private static func bytes(_ value: UInt64) -> Data { withUnsafeBytes(of: value.bigEndian) { Data($0) } }
}

// MARK: - Opening

/// A pack whose signature and layout have been checked. It keeps the file as it is and looks things up in place.
public struct ThreatPack: Sendable, Equatable {
    public let header: ThreatPackHeader
    private let data: Data
    /// Where each section starts in `data`.
    private let starts: [Int]

    public static func == (first: ThreatPack, second: ThreatPack) -> Bool {
        first.header.pack == second.header.pack && first.header.sequence == second.header.sequence
    }

    /// Nothing is read from the content before the signature has been checked.
    public init(signed data: Data, by keys: [Curve25519.Signing.PublicKey]) throws(ThreatPackError) {
        let format = ThreatPackFormat.self
        let contentStart = format.mark.count + format.signatureLength
        guard data.count >= contentStart + 4, data.prefix(format.mark.count) == format.mark else { throw .damaged }
        let data = data.startIndex == 0 ? data : Data(data)
        let signature = data[format.mark.count..<contentStart]
        let signedText = format.signedText(data[contentStart...])
        guard keys.contains(where: { $0.isValidSignature(signature, for: signedText) }) else { throw .wrongSignature }

        let headerLength = data[contentStart..<contentStart + 4].reversed().reduce(0) { $0 << 8 | Int($1) }
        let bodyStart = contentStart + 4 + headerLength
        guard headerLength <= format.longestHeader, bodyStart <= data.count else { throw .damaged }
        let json = data[contentStart + 4..<bodyStart]
        // The version comes first, because the rest of a newer format may not decode.
        guard let version = try? JSONDecoder().decode(Version.self, from: json) else { throw .damaged }
        guard version.format == ThreatPackHeader.format else { throw .needsNewerApp }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        guard let header = try? decoder.decode(ThreatPackHeader.self, from: json) else { throw .damaged }

        guard ThreatSection.allCases.allSatisfy({ (0...$0.most).contains(header.counts[$0]) }) else { throw .tooLarge }
        guard format.packNames.contains(header.pack), header.groups.count <= 256,
              header.groups.allSatisfy({ $0.sources.allSatisfy(header.sources.indices.contains) })
        else { throw .damaged }
        var starts: [Int] = [], next = bodyStart
        for section in ThreatSection.allCases {
            starts.append(next)
            next += header.counts[section] * section.recordLength
        }
        guard next == data.count else { throw .damaged }

        self.header = header
        self.data = data
        self.starts = starts
        guard ThreatSection.allCases.allSatisfy(isInOrder) else { throw .damaged }
    }

    private struct Version: Decodable {
        let format: Int
    }

    /// Keys rise from one record to the next, and every group exists. A search would give wrong answers otherwise.
    private func isInOrder(_ section: ThreatSection) -> Bool {
        let count = header.counts[section], length = section.recordLength, keyLength = section.keyLength, groups = header.groups.count
        return data.withUnsafeBytes { bytes in
            let base = bytes.baseAddress! + starts[Self.index(of: section)]
            for record in 0..<count {
                let here = base + record * length
                if section.hasGroup, Int(here.load(fromByteOffset: keyLength, as: UInt8.self)) >= groups { return false }
                if record > 0, memcmp(here - length, here, keyLength) >= 0 { return false }
            }
            return true
        }
    }

    private static func index(of section: ThreatSection) -> Int {
        switch section {
        case .domains: 0
        case .addresses: 1
        case .hashes: 2
        case .popular: 3
        case .numbers: 4
        }
    }

    // MARK: Looking up

    /// The position of the record with this key, found by halving.
    private func record(_ key: Data, in section: ThreatSection) -> Int? {
        let length = section.recordLength, keyLength = section.keyLength
        guard key.count == keyLength else { return nil }
        return data.withUnsafeBytes { bytes in
            key.withUnsafeBytes { wanted in
                let base = bytes.baseAddress! + starts[Self.index(of: section)]
                var low = 0, high = header.counts[section]
                while low < high {
                    let middle = (low + high) / 2
                    let order = memcmp(base + middle * length, wanted.baseAddress!, keyLength)
                    if order == 0 { return middle }
                    if order < 0 { low = middle + 1 } else { high = middle }
                }
                return nil
            }
        }
    }

    func contains(_ key: Data, in section: ThreatSection) -> Bool { record(key, in: section) != nil }

    func group(of key: Data, in section: ThreatSection) -> ThreatGroup? {
        guard section.hasGroup, let record = record(key, in: section) else { return nil }
        let offset = starts[Self.index(of: section)] + record * section.recordLength + section.keyLength
        return header.groups[Int(data[data.startIndex + offset])]
    }

    /// Every entry of a section that has groups, with its key. For the builder, which carries entries over.
    public func entries(in section: ThreatSection) -> [(key: Data, group: ThreatGroup)] {
        guard section.hasGroup else { return [] }
        let start = data.startIndex + starts[Self.index(of: section)]
        return (0..<header.counts[section]).map { record in
            let place = start + record * section.recordLength
            return (Data(data[place..<place + section.keyLength]), header.groups[Int(data[place + section.keyLength])])
        }
    }

    static func key(_ hash: UInt64) -> Data { withUnsafeBytes(of: hash.bigEndian) { Data($0) } }

    /// What the pack says about exactly this name's key. `ThreatPack.site` is what also looks at the names above it.
    public func group(ofDomain hash: UInt64) -> ThreatGroup? { group(of: Self.key(hash), in: .domains) }
}
