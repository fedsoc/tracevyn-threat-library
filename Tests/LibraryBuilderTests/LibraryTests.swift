#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif
import Foundation
import LibraryBuilder
import Testing

@Suite struct LibraryTests {
    private let key = Curve25519.Signing.PrivateKey()
    private let now = Date(timeIntervalSince1970: 1_798_200_000)

    private func source(_ id: String, pack: String = "core", category: ThreatCategory = .phishing, use: ThreatUse = .block, smallest: Int = 1, largest: Int = 1000) -> Source {
        Source(id: id, name: id.uppercased(), pack: pack, category: category, use: use, licence: Licence(name: "MIT", url: "https://l.example/\(id)", phrase: nil), files: [], smallest: smallest, largest: largest)
    }

    private func good(_ sites: [String], hashes: [Data] = []) -> Download {
        var parsed = Parsed()
        parsed.sites = Set(sites)
        parsed.hashes = Set(hashes)
        parsed.lines = sites.count + hashes.count
        return Download(parsed: parsed, problem: nil)
    }

    private func build(_ inputs: [(Source, Download)], last: LastLibrary = LastLibrary(), now: Date? = nil, popular: [String] = ["big.example"], acceptsChange: Bool = false) throws -> Library {
        try Library(inputs: inputs, suffixes: suffixes, popular: popular, last: last, now: now ?? self.now, acceptsChange: acceptsChange)
    }

    private func signed(_ library: Library) throws -> [ThreatPack] { try library.signed(with: key) }
    private func last(_ library: Library) throws -> LastLibrary { LastLibrary(packs: try signed(library), status: library.status) }

    @Test func mergesSourcesAndKeepsWhoListedIt() throws {
        let packs = try signed(try build([(source("a"), good(["one.example", "both.example"])), (source("b", category: .scam), good(["two.example", "both.example"]))]))
        let core = try #require(packs.first { $0.header.pack == "core" })
        #expect(core.header.counts.domains == 3)
        let both = try #require(core.group(ofDomain: ThreatHash.site("both.example")))
        #expect(both.sources.map { core.header.sources[$0].name } == ["A", "B"] && both.category == .phishing)
        #expect(packs.map(\.header.pack) == ["core", "gpl", "amnesty"], "Every pack is there, so a retired one empties")
    }

    @Test func keepsLicencesApart() throws {
        let packs = try signed(try build([(source("a"), good(["one.example"])), (source("g", pack: "gpl"), good(["one.example", "two.example"]))]))
        #expect(packs[0].header.counts.domains == 1 && packs[1].header.counts.domains == 2)
        #expect(packs[0].header.sources.map(\.name) == ["A"] && packs[1].header.sources.map(\.name) == ["G"])
    }

    @Test func blockWinsOverWarn() throws {
        let packs = try signed(try build([(source("w", category: .remoteTool, use: .warn), good(["x.example"])), (source("b"), good(["x.example"]))]))
        #expect(packs[0].group(ofDomain: ThreatHash.site("x.example"))?.use == .block)
    }

    @Test func dropsAndReportsPopularSites() throws {
        let library = try build([(source("a"), good(["www.big.example", "evil.example"]))])
        #expect(try signed(library)[0].header.counts.domains == 1)
        #expect(library.status.sources[0].popular == ["www.big.example"])
    }

    /// Lists contain honest mistakes about shops and banks that aren't among the very largest. Two rarely make the same one.
    @Test func aWellKnownSiteNeedsTwoSources() throws {
        // Ranks 1 to 10,000 are popular, and the next ones are well known.
        let ranked = (0..<10_000).map { "p\($0).example" } + ["bank.example", "shop.example"]
        let one = good(["bank.example", "www.shop.example", "login.bank.example", "evil.example"]), two = good(["shop.example", "www.shop.example"])
        let library = try build([(source("a"), one), (source("b", pack: "gpl"), two)], popular: ranked)
        let packs = try signed(library)
        #expect(packs[0].group(ofDomain: ThreatHash.site("bank.example")) == nil, "Only one source says so")
        #expect(packs[0].group(ofDomain: ThreatHash.site("login.bank.example")) != nil && packs[0].group(ofDomain: ThreatHash.site("evil.example")) != nil)
        #expect(packs[0].group(ofDomain: ThreatHash.site("www.shop.example")) != nil && packs[1].group(ofDomain: ThreatHash.site("shop.example")) != nil)
        #expect(library.status.sources[0].popular == ["bank.example"] && library.status.sources[0].popularCount == 1)
    }

    /// A list of remote-control tools names well-known companies. It only warns, so that is no reason to distrust it.
    @Test func aWarningMayNameAPopularSite() throws {
        let tools = good(["big.example", "tool.example", "apple.com", "icloud.com", "co.uk", "github.io", "a.gov", "b.gov"])
        let library = try build([(source("w", category: .remoteTool, use: .warn), tools)])
        let core = try signed(library)[0]
        #expect(library.status.sources[0].problem == nil && core.header.counts.domains == 2)
        #expect(core.group(ofDomain: ThreatHash.site("big.example"))?.use == .warn)
    }

    @Test func skipsAPoisonedSource() throws {
        let bad = (0..<100).map { "s\($0).example" } + ["apple.com", "co.uk", "login.icloud.com", "github.io", "a.gov", "b.gov"]
        let library = try build([(source("a"), good(["one.example"])), (source("p"), good(bad))])
        #expect(try signed(library)[0].header.counts.domains == 1)
        #expect(library.status.sources[1].problem == "6 of 106 entries are sites that must never be blocked")
        // A few in a big list are a mistake, not an attack. They are dropped.
        #expect(try signed(try build([(source("a"), good(Array(bad.prefix(102))))]))[0].header.counts.domains == 100)
    }

    @Test func skipsASourceOfTheWrongSize() throws {
        let library = try build([(source("a"), good(["one.example"])), (source("s", smallest: 5), good(["two.example"])), (source("l", largest: 1), good(["three.example", "four.example"]))])
        #expect(try signed(library)[0].header.counts.domains == 1)
        #expect(library.status.sources[1].problem == "1 entries, but at least 5 were expected")
        #expect(library.status.sources[2].problem == "2 entries, but at most 1 were expected")
    }

    @Test func skipsASourceWithTooManyUnreadableLines() throws {
        var download = good((0..<98).map { "s\($0).example" })
        download.parsed.unreadable = 2
        download.parsed.lines = 100
        #expect(try build([(source("a"), good(["one.example"])), (source("u"), download)]).status.sources[1].problem == "2 of 100 lines can't be read")
    }

    /// A source that is away for a day must not lift its blocks.
    @Test func carriesAFailedSourceOverForAWeek() throws {
        let a = source("a"), b = source("b"), hash = Data(repeating: 7, count: 32)
        let first = try last(try build([(a, good(["one.example", "both.example"])), (b, good(["two.example", "both.example"], hashes: [hash]))]))
        let failed = Download(parsed: Parsed(), problem: "no answer")
        let next = try build([(a, good(["one.example", "both.example"])), (b, failed)], last: first, now: now + 6 * 86_400)
        let core = try signed(next)[0]
        #expect(core.header.counts.domains == 3 && core.header.counts.hashes == 1)
        #expect(core.group(ofDomain: ThreatHash.site("both.example"))?.sources.count == 2)
        #expect(next.status.sources[1].problem == "no answer" && next.status.sources[1].lastGood == now)
        // After that its entries end. Here that is half the library, so a person has to agree.
        let inputs = [(a, good(["one.example", "both.example"])), (b, failed)]
        #expect(throws: LibraryError.changedTooMuch(pack: "core", from: 4, to: 2)) { try build(inputs, last: first, now: now + 8 * 86_400) }
        #expect(try signed(try build(inputs, last: first, now: now + 8 * 86_400, acceptsChange: true))[0].header.counts.domains == 2)
    }

    @Test func refusesABigChange() throws {
        let sites = (0..<100).map { "s\($0).example" }
        let first = try last(try build([(source("a"), good(sites))]))
        #expect(throws: LibraryError.changedTooMuch(pack: "core", from: 100, to: 59)) { try build([(source("a"), good(Array(sites.prefix(59))))], last: first) }
        #expect(throws: LibraryError.changedTooMuch(pack: "core", from: 100, to: 141)) { try build([(source("a"), good((0..<141).map { "s\($0).example" }))], last: first) }
        #expect(throws: Never.self) { try build([(source("a"), good(Array(sites.prefix(61))))], last: first) }
    }

    @Test func numbersGrowAndFollowTheDate() throws {
        let first = try build([(source("a"), good(["one.example"]))])
        #expect(first.status.sequence == 2_026_122_501)
        let second = try build([(source("a"), good(["one.example"]))], last: try last(first))
        #expect(second.status.sequence == 2_026_122_502)
        #expect(try build([(source("a"), good(["one.example"]))], last: try last(second), now: now + 86_400).status.sequence == 2_026_122_601)
    }

    @Test func leavesOutAddressesThatMustWork() throws {
        var download = good(["one.example"])
        download.parsed.addresses = [ThreatHash.address("203.0.113.9")!, ThreatHash.address("1.1.1.1")!, ThreatHash.address("192.168.1.1")!]
        #expect(try signed(try build([(source("a"), download)]))[0].header.counts.addresses == 1)
    }

    @Test func survivesMoreCombinationsThanGroups() throws {
        // Nine sources, and a site for each of their 511 combinations.
        let ids = (0..<9).map { "s\($0)" }
        let inputs = ids.indices.map { bit in (source(ids[bit]), good((1..<512).filter { $0 & (1 << bit) != 0 }.map { "c\($0).example" })) }
        let core = try signed(try build(inputs))[0]
        #expect(core.header.counts.domains == 511 && core.header.groups.count <= 256)
        for combination in 1..<512 { #expect(core.group(ofDomain: ThreatHash.site("c\(combination).example")) != nil) }
    }

    @Test func noticesAChangedLicence() {
        let mit = Data("MIT License\nPermission is hereby granted".utf8)
        let whole = Licence(name: "MIT", url: "https://l.example", phrase: nil), phrase = Licence(name: "Open", url: "https://l.example", phrase: "for any purpose, including commercial purposes")
        #expect(whole.isUnchanged(mit, saved: mit) && !whole.isUnchanged(mit + Data("x".utf8), saved: mit) && !whole.isUnchanged(mit, saved: nil))
        #expect(phrase.isUnchanged(Data("<p>used <b>for any\n purpose</b>, including&nbsp;commercial purposes</p>".utf8), saved: nil))
        #expect(!phrase.isUnchanged(Data("for non-commercial purposes only".utf8), saved: nil))
    }

    /// The last line of defense, should the screen ever let one through.
    @Test func refusesToSignAPackWithAWellKnownSite() throws {
        // Among the most linked ones under a longer name than its registered one, and two sources agree, so the screen keeps it.
        let library = try build([(source("a"), good(["docs.evil.example"])), (source("b"), good(["docs.evil.example"]))], popular: ["docs.evil.example"])
        #expect(throws: LibraryError.listsAPopularSite("docs.evil.example")) { try signed(library) }
    }
}
