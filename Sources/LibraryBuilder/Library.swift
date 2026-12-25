#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif
import Foundation

/// What a run did, kept in the repository as its public history.
public struct LibraryStatus: Codable, Sendable, Equatable {
    public struct SourceStatus: Codable, Sendable, Equatable {
        public let id: String
        public let name: String
        public var entries = 0
        /// Entries left out because they must never be blocked.
        public var neverBlocked = 0
        /// Entries left out because the site is one of the most linked ones. For a person to look at.
        public var popular: [String] = []
        public var popularCount = 0
        public var problem: String?
        public var lastGood: Date?
    }

    public struct PackEntry: Codable, Sendable, Equatable {
        public let pack: String
        public let counts: ThreatCounts
    }

    public let createdAt: Date
    public let sequence: Int
    public let sources: [SourceStatus]
    public let packs: [PackEntry]
}

public struct LastLibrary: Sendable {
    public let packs: [ThreatPack]
    public let status: LibraryStatus?

    public init(packs: [ThreatPack] = [], status: LibraryStatus? = nil) {
        self.packs = packs
        self.status = status
    }
}

public enum LibraryError: Error, Equatable {
    case changedTooMuch(pack: String, from: Int, to: Int)
    case unknownPack(String)
    case listsAPopularSite(String)
}

/// Merges the sources into packs. Whatever is doubtful is left out, and if the result looks wrong there is none.
public struct Library {
    private static let daysCarriedOver = 7.0
    private static let largestChange = 0.4
    private static let mostPopularShown = 50

    public let status: LibraryStatus
    private let writers: [ThreatPackWriter]
    private let mostPopular: [String]

    /// `popular` are the most linked sites, most linked first. `acceptsChange` is for a person who has looked at it.
    public init(
        inputs: [(Source, Download)], suffixes: PublicSuffixes, popular: [String], last: LastLibrary, now: Date, acceptsChange: Bool = false
    ) throws {
        if let stranger = inputs.first(where: { !ThreatPackFormat.packNames.contains($0.0.pack) }) { throw LibraryError.unknownPack(stranger.0.pack) }
        let screen = Screen(suffixes: suffixes, popular: Array(popular.prefix(10_000)), known: Array(popular.prefix(250_000)))
        let confirmed = Self.confirmed(inputs, screen)
        var statuses: [LibraryStatus.SourceStatus] = []
        var drafts = ThreatPackFormat.packNames.map { Draft(pack: $0) }

        for (source, download) in inputs {
            let index = ThreatPackFormat.packNames.firstIndex(of: source.pack)!
            var status = LibraryStatus.SourceStatus(id: source.id, name: source.name)
            let before = last.status?.sources.first { $0.id == source.id }
            var entries = Entries()
            status.problem = download.problem(for: source)
            if status.problem == nil {
                entries = Self.screened(download.parsed, from: source, screen, confirmed, &status)
                // A few such entries in a long list are mistakes. More means that someone is trying something.
                if source.use == .block, status.neverBlocked > 5, status.neverBlocked * 200 > download.parsed.count {
                    status.problem = "\(status.neverBlocked) of \(download.parsed.count) entries are sites that must never be blocked"
                }
            }
            if status.problem == nil {
                status.lastGood = now
            } else {
                status.lastGood = before?.lastGood
                entries = Entries()
                if let good = before?.lastGood, now.timeIntervalSince(good) <= Self.daysCarriedOver * 86_400 {
                    entries = Entries(of: source.name, in: last.packs.first { $0.header.pack == source.pack })
                }
            }
            status.entries = entries.count
            drafts[index].add(entries, from: source)
            statuses.append(status)
        }

        let sequence = max((last.status?.sequence ?? 0) + 1, Self.firstSequence(of: now))
        writers = drafts.map { $0.writer(sequence: sequence, createdAt: now, popular: $0.pack == "core" ? Array(popular.prefix(100_000)) : []) }
        mostPopular = Array(popular.prefix(1000))
        let counts = drafts.map(\.counts)
        status = LibraryStatus(
            createdAt: now, sequence: sequence, sources: statuses, packs: zip(ThreatPackFormat.packNames, counts).map { .init(pack: $0, counts: $1) }
        )
        guard !acceptsChange else { return }
        for (pack, count) in zip(ThreatPackFormat.packNames, counts.map(\.listed)) {
            guard let before = last.status?.packs.first(where: { $0.pack == pack })?.counts.listed, before > 0 else { continue }
            if Double(abs(count - before)) > Double(before) * Self.largestChange { throw LibraryError.changedTooMuch(pack: pack, from: before, to: count) }
        }
    }

    /// Signs the packs, opens each as an app would, and makes sure once more that no well-known site is in it.
    public func signed(with key: Curve25519.Signing.PrivateKey) throws -> [ThreatPack] { try files(signedWith: key).map(\.pack) }

    public func files(signedWith key: Curve25519.Signing.PrivateKey) throws -> [(pack: ThreatPack, data: Data)] {
        try writers.map { writer in
            let data = try writer.signed(with: key), pack = try ThreatPack(signed: data, by: [key.publicKey])
            for site in mostPopular where !NeverBlock.isShared(site) && pack.group(ofDomain: ThreatHash.site(site))?.use == .block {
                throw LibraryError.listsAPopularSite(site)
            }
            return (pack, data)
        }
    }

    /// 2026122501 for the first one on 25 December 2026, so that a lost history doesn't make apps ignore new packs.
    private static func firstSequence(of date: Date) -> Int {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = TimeZone(identifier: "UTC")!
        let day = calendar.dateComponents([.year, .month, .day], from: date)
        return (day.year! * 10_000 + day.month! * 100 + day.day!) * 100 + 1
    }

    /// Well-known sites that at least two sources want to block.
    private static func confirmed(_ inputs: [(Source, Download)], _ screen: Screen) -> Set<String> {
        var once: Set<String> = [], twice: Set<String> = []
        for (source, download) in inputs where source.use == .block && download.problem(for: source) == nil {
            // With and without `www` is one opinion, not two.
            for site in Set(download.parsed.sites.lazy.filter(screen.isWellKnown).map(Screen.withoutWWW)) {
                if !once.insert(site).inserted { twice.insert(site) }
            }
        }
        return twice
    }

    private static func screened(
        _ parsed: Parsed, from source: Source, _ screen: Screen, _ confirmed: Set<String>, _ status: inout LibraryStatus.SourceStatus
    ) -> Entries {
        var entries = Entries()
        for site in parsed.sites {
            var verdict = screen.verdict(on: site)
            if verdict == .keep, source.use == .block, screen.isWellKnown(site), !confirmed.contains(Screen.withoutWWW(site)) { verdict = .popular }
            // A warning blocks nothing, and the tools it is about are often made by well-known companies.
            if verdict == .popular, source.use == .warn { verdict = .keep }
            switch verdict {
            case .keep: entries.domains.insert(ThreatHash.site(site))
            case .protected, .shared: status.neverBlocked += 1
            case .popular:
                status.popularCount += 1
                status.popular.append(site)
            }
        }
        // The shortest names come first: a whole site matters more than one page of a platform.
        status.popular = Array(status.popular.sorted { ($0.count, $0) < ($1.count, $1) }.prefix(mostPopularShown))
        for address in parsed.addresses {
            if NeverBlock.isProtected(address: ThreatHash.text(ofAddress: address)) { status.neverBlocked += 1 } else { entries.addresses.insert(address) }
        }
        entries.hashes = parsed.hashes
        entries.logIndicators = parsed.logIndicators
        return entries
    }
}

extension ThreatCounts {
    /// Without the popular sites and the numbers, which aren't threats.
    var listed: Int { domains + addresses + hashes }
}

/// What one source contributes, as it is stored.
private struct Entries {
    var domains: Set<UInt64> = []
    var addresses: Set<Data> = []
    var hashes: Set<Data> = []
    var logIndicators: [LogIndicator] = []

    var count: Int { domains.count + addresses.count + hashes.count + logIndicators.count }

    init() {}

    /// What an earlier pack has from this source. Signs in logs don't say where they are from, so they are left out.
    init(of source: String, in pack: ThreatPack?) {
        guard let pack, let position = pack.header.sources.firstIndex(where: { $0.name == source }) else { return }
        func keys(_ section: ThreatSection) -> [Data] { pack.entries(in: section).filter { $0.group.sources.contains(position) }.map(\.key) }
        domains = Set(keys(.domains).map { $0.reduce(0) { $0 << 8 | UInt64($1) } })
        addresses = Set(keys(.addresses))
        hashes = Set(keys(.hashes))
    }
}

/// A pack while it is put together. For each key it remembers which sources have it, as one bit each.
private struct Draft {
    let pack: String
    private var sources: [Source] = []
    private var domains: [UInt64: UInt64] = [:]
    private var addresses: [Data: UInt64] = [:]
    private var hashes: [Data: UInt64] = [:]
    private var logIndicators: [LogIndicator] = []

    init(pack: String) { self.pack = pack }

    var counts: ThreatCounts { ThreatCounts(domains: domains.count, addresses: addresses.count, hashes: hashes.count) }

    mutating func add(_ entries: Entries, from source: Source) {
        precondition(sources.count < 64)
        let bit: UInt64 = 1 << UInt64(sources.count)
        sources.append(source)
        for key in entries.domains { domains[key, default: 0] |= bit }
        for key in entries.addresses { addresses[key, default: 0] |= bit }
        for key in entries.hashes { hashes[key, default: 0] |= bit }
        logIndicators += entries.logIndicators
    }

    func writer(sequence: Int, createdAt: Date, popular: [String]) -> ThreatPackWriter {
        // An entry has room for one of 256 groups. The most frequent combinations of sources get one. An entry with a
        // rarer combination names only its first source that blocks, which loses a name and nothing else.
        var uses: [UInt64: Int] = [:]
        for section in [Array(domains.values), Array(addresses.values), Array(hashes.values)] { for bits in section { uses[bits, default: 0] += 1 } }
        let singles = sources.indices.map { UInt64(1) << UInt64($0) }
        let combined = uses.keys.filter { $0.nonzeroBitCount > 1 }.sorted { (uses[$1]!, $0) < (uses[$0]!, $1) }.prefix(255 - singles.count)
        let kept = singles + combined
        let places = Dictionary(uniqueKeysWithValues: kept.enumerated().map { ($1, $0) })
        func place(_ bits: UInt64) -> Int { places[bits] ?? leading(bits) }

        var writer = ThreatPackWriter(
            pack: pack, sequence: sequence, createdAt: createdAt, sources: sources.map { ThreatSource(name: $0.name, licence: $0.licence.name) },
            groups: kept.map { bits in
                let first = sources[leading(bits)]
                return ThreatGroup(category: first.category, use: first.use, sources: sources.indices.filter { bits & (1 << UInt64($0)) != 0 })
            }
        )
        writer.domains = domains.map { .init(key: $0, group: place($1)) }
        writer.addresses = addresses.map { .init(key: $0, group: place($1)) }
        writer.hashes = hashes.map { .init(key: $0, group: place($1)) }
        writer.popular = popular.map(ThreatHash.site)
        writer.logIndicators = logIndicators
        return writer
    }

    /// The first source that blocks, or the first one if none does. It gives the entry its category and use.
    private func leading(_ bits: UInt64) -> Int {
        let present = sources.indices.filter { bits & (1 << UInt64($0)) != 0 }
        return present.first { sources[$0].use == .block } ?? present[0]
    }
}
