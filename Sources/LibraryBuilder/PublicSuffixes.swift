/// The Public Suffix List: under which names strangers can register their own.
public struct PublicSuffixes: Sendable {
    private var names: Set<String> = []
    private var wildcards: Set<String> = []
    private var exceptions: Set<String> = []

    public init(_ text: String) {
        for line in text.split(whereSeparator: \.isNewline) {
            guard let rule = line.split(separator: " ").first, !rule.hasPrefix("//") else { continue }
            if rule.hasPrefix("*.") {
                wildcards.insert(ThreatHash.normalized(String(rule.dropFirst(2))))
            } else if rule.hasPrefix("!") {
                exceptions.insert(ThreatHash.normalized(String(rule.dropFirst())))
            } else {
                names.insert(ThreatHash.normalized(String(rule)))
            }
        }
    }

    public var count: Int { names.count + wildcards.count }

    /// The part someone registered, such as `evil.co.uk` for `a.evil.co.uk`. Nil for a name that is itself a suffix.
    public func registeredName(of host: String) -> String? {
        let parts = host.split(separator: ".")
        func name(from index: Int) -> String { parts[index...].joined(separator: ".") }
        for index in parts.indices {
            let candidate = name(from: index)
            if exceptions.contains(candidate) { return candidate }
            if names.contains(candidate) || (index + 1 < parts.count && wildcards.contains(name(from: index + 1))) {
                return index == 0 ? nil : name(from: index - 1)
            }
        }
        return parts.count < 2 ? nil : name(from: parts.count - 2)
    }
}
