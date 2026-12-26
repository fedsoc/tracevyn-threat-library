import Foundation
import LibraryBuilder
import Testing

let suffixes = PublicSuffixes("""
// a comment
com
example
uk
co.uk
io
github.io
*.ck
!www.ck
dev
pages.dev
""")

@Suite struct ScreenTests {
    private let screen = Screen(suffixes: suffixes, popular: ["big.example", "shop.co.uk", "pages.dev", "x.pages.dev"])

    @Test func findsTheRegisteredName() {
        #expect(suffixes.registeredName(of: "a.b.evil.co.uk") == "evil.co.uk")
        #expect(suffixes.registeredName(of: "evil.github.io") == "evil.github.io")
        #expect(suffixes.registeredName(of: "a.b.c.ck") == "b.c.ck")
        #expect(suffixes.registeredName(of: "a.www.ck") == "www.ck")
        #expect(suffixes.registeredName(of: "co.uk") == nil)
        #expect(suffixes.registeredName(of: "a.unknown") == "a.unknown")
    }

    @Test func sortsEntries() {
        #expect(screen.verdict(on: "evil.example") == .keep)
        #expect(screen.verdict(on: "login.apple.com") == .protected)
        #expect(screen.verdict(on: "co.uk") == .shared)
        #expect(screen.verdict(on: "github.io") == .shared)
        #expect(screen.verdict(on: "evil.github.io") == .keep)
        #expect(screen.verdict(on: "ctrk.klclick.com") == .shared, "Links in the mails of thousands of senders")
        #expect(screen.verdict(on: "u123.ct.sendgrid.net") == .keep, "One sender's own name")
        #expect(screen.verdict(on: "big.example") == .popular)
        #expect(screen.verdict(on: "www.shop.co.uk") == .popular)
        #expect(screen.verdict(on: "evil.pages.dev") == .keep)
    }

    /// Only for a whole site. One page of a well-known site may well be bad.
    @Test func knowsLessPopularSites() {
        let screen = Screen(suffixes: suffixes, popular: ["big.example"], known: ["big.example", "bank.example", "img.cdn.example"])
        #expect(screen.isWellKnown("bank.example") && screen.isWellKnown("www.bank.example"))
        #expect(!screen.isWellKnown("login.bank.example") && !screen.isWellKnown("evil.example"))
        #expect(screen.verdict(on: "bank.example") == .keep)
        // Many sites load their pictures from a name like this, which is itself among the most linked ones.
        #expect(screen.isWellKnown("img.cdn.example") && !screen.isWellKnown("cdn.example"))
    }

    /// Anyone can put a page there, although the rest of the name belongs to Google.
    @Test func knowsHostingUnderAProtectedName() {
        #expect(screen.verdict(on: "storage.googleapis.com") == .shared)
        #expect(screen.verdict(on: "phish.storage.googleapis.com") == .keep)
        #expect(screen.verdict(on: "fonts.googleapis.com") == .protected)
    }
}
