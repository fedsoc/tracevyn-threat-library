import Foundation
import LibraryBuilder
import Testing

@Suite struct ParserTests {
    private func parse(_ text: String, _ format: SourceFormat) -> Parsed { Parsed(Data(text.utf8), as: format, campaign: "Test") }

    @Test func readsPlainLines() {
        let parsed = parse("# a comment\n\nEvil.example\r\nbad.example.\n203.0.113.9\n2001:db8::1\nnot a site\ntext\nname.example:448\n", .lines)
        #expect(parsed.sites == ["evil.example", "bad.example"])
        #expect(parsed.addresses == [ThreatHash.address("203.0.113.9")!, ThreatHash.address("2001:db8::1")!])
        #expect(parsed.unreadable == 3 && parsed.lines == 7)
    }

    @Test func readsInternationalNames() {
        #expect(parse("bücher.example\nxn--bcher-kva.example", .lines).sites == ["xn--bcher-kva.example"])
    }

    @Test(arguments: ["-a.example", "a-.example", "a..example", ".example", "exa mple.com", "a.example/path", "*.a.example", "a.e", "a.123", String(repeating: "a", count: 64) + ".example"])
    func refusesWhatIsNoSite(line: String) {
        #expect(parse(line, .lines).sites.isEmpty)
        #expect(parse(line, .lines).unreadable == 1)
    }

    @Test func readsHostsFiles() {
        let parsed = parse("# x\n0.0.0.0 evil.example # why\n127.0.0.1\tbad.example\n0.0.0.0 0.0.0.0\n127.0.0.1 localhost\n", .hosts)
        #expect(parsed.sites == ["evil.example", "bad.example"])
        #expect(parsed.addresses.isEmpty)
    }

    @Test func readsJSON() {
        #expect(parse(#"["a.example","b.example"]"#, .jsonList).sites == ["a.example", "b.example"])
        #expect(parse(#"{"allow":["ok.example"],"deny":["c.example"]}"#, .jsonDeny).sites == ["c.example"])
        #expect(parse("{", .jsonList).isBroken && parse("[]", .jsonDeny).isBroken)
    }

    /// Only rules that block a whole site. The rest of the syntax means something narrower.
    @Test func readsOnlyWholeSitesFromFilterLists() {
        let parsed = parse("! title\n||a.example^\n||b.example^$doc\n||c.example^$document\n||d.example^$all\n||e.example^$script\n||f.example/path^\n@@||g.example^\nh.example##.ad\n||i.example^$doc,to=com\n||j.*^\n", .adblock)
        #expect(parsed.sites == ["a.example", "b.example", "c.example", "d.example"])
        #expect(parsed.unreadable == 0)
    }

    @Test func readsHashes() {
        let hash = String(repeating: "Ab", count: 32)
        let parsed = parse("# x\n\(hash)\n\(hash.lowercased())  file.bin\nda39a3ee5e6b4b0d3255bfef95601890afd80709\n", .sha256)
        #expect(parsed.hashes == [Data(repeating: 0xAB, count: 32)] && parsed.unreadable == 1)
    }

    @Test func readsIndicatorTables() {
        let hash = String(repeating: "ab", count: 32)
        let parsed = parse("""
        # Report on https://report.example
        | Type | Indicator | Context |
        | :--- | :--- | :--- |
        | SHA-256 | `\(hash)` | payload |
        | Domain | `evil[.]example` | C2, see ok.example |
        | IP | `203.0.113[.]9` | C2 |
        | Domain | `*.pages.dev` | hosting |
        | Path | `~/Library/x` | dropped |
        """, .markdown)
        #expect(parsed.hashes == [Data(repeating: 0xAB, count: 32)])
        #expect(parsed.sites == ["evil.example"])
        #expect(parsed.addresses == [ThreatHash.address("203.0.113.9")!])
    }

    @Test func readsRemoteTools() {
        let parsed = parse("URI,RMM_Tool\n*.tool.example,\"Tool, the\"\napi.other.example,Other\n*.a.*.example,Odd\nuser_managed,Self\n", .remoteTools)
        #expect(parsed.sites == ["tool.example", "api.other.example"])
    }

    @Test func readsSignsInLogs() {
        #expect(parse("# x\nbh\nroleaccountd\n", .processes).logIndicators == [LogIndicator(kind: .process, value: "bh", campaign: "Test"), LogIndicator(kind: .process, value: "roleaccountd", campaign: "Test")])
        #expect(parse("/private/var/tmp/x\nnot a path\n", .filePaths).logIndicators == [LogIndicator(kind: .filePath, value: "/private/var/tmp/x", campaign: "Test")])
    }
}
