/// Decides which listed sites may go into a pack. One wrong entry would block a site for everyone who uses the app.
public struct Screen: Sendable {
    public enum Verdict: Sendable, Equatable {
        case keep
        /// A site that must always work, or something under it.
        case `protected`
        /// A name under which strangers have their own, so blocking it would block all of them.
        case shared
        /// One of the most linked sites. More likely a mistake in the list than a threat.
        case popular
    }

    private let suffixes: PublicSuffixes
    private let popular: Set<String>
    private let known: Set<String>
    private let platforms = Set(NeverBlock.sharedNames)

    /// `popular` are registered names. Hosting platforms among them are recognized as shared before they count.
    /// `known` are many more of them, for which one list alone isn't enough.
    public init(suffixes: PublicSuffixes, popular: [String], known: [String] = []) {
        self.suffixes = suffixes
        self.popular = Set(popular)
        self.known = Set(known)
    }

    /// True if exactly this name, with or without `www`, is a well-known one. What is under it isn't meant.
    public func isWellKnown(_ site: String) -> Bool { known.contains(Self.withoutWWW(site)) }

    static func withoutWWW(_ site: String) -> String { site.hasPrefix("www.") ? String(site.dropFirst(4)) : site }

    /// `site` has to be normalized.
    public func verdict(on site: String) -> Verdict {
        if NeverBlock.isShared(site) { return .shared }
        if NeverBlock.isProtected(site) { return .protected }
        guard let registered = suffixes.registeredName(of: site) else { return .shared }
        guard popular.contains(registered) else { return .keep }
        // A popular platform that isn't on the suffix list still holds the pages of strangers.
        let parts = site.split(separator: ".")
        let isUnderShared = parts.indices.dropFirst().contains { platforms.contains(parts[$0...].joined(separator: ".")) }
        return isUnderShared ? .keep : .popular
    }
}
