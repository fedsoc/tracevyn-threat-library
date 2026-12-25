import Foundation

public enum SourceFormat: String, Codable, Sendable {
    /// One site or address per line. `#` starts a comment.
    case lines
    /// An address and a site per line.
    case hosts
    case jsonList
    /// An object whose `deny` holds the sites.
    case jsonDeny
    /// A filter list for browsers. Only rules for a whole site are read.
    case adblock
    /// A SHA-256 per line, perhaps with a file name behind it.
    case sha256
    /// Tables with a kind and an indicator, in which dots are written as `[.]`.
    case markdown
    /// `*.site,Name of the tool`
    case remoteTools
    /// Names of processes, and paths of files, that spyware leaves in an iPhone's logs.
    case processes, filePaths
}

/// What was found in one downloaded file, before anything is left out.
public struct Parsed: Sendable {
    public var sites: Set<String> = []
    /// Keys from `ThreatHash.address`.
    public var addresses: Set<Data> = []
    public var hashes: Set<Data> = []
    public var logIndicators: [LogIndicator] = []
    /// Lines with content, and how many of those made no sense.
    public var lines = 0
    public var unreadable = 0
    /// The file as a whole isn't what it should be.
    public var isBroken = false

    public init() {}

    public var count: Int { sites.count + addresses.count + hashes.count + logIndicators.count }

    public mutating func add(_ other: Parsed) {
        sites.formUnion(other.sites)
        addresses.formUnion(other.addresses)
        hashes.formUnion(other.hashes)
        logIndicators += other.logIndicators
        lines += other.lines
        unreadable += other.unreadable
        isBroken = isBroken || other.isBroken
    }

    public init(_ data: Data, as format: SourceFormat, campaign: String = "") {
        // Invalid bytes become signs that no site contains, so such a line counts as unreadable.
        let text = String(decoding: data, as: UTF8.self)
        let all = text.split(whereSeparator: \.isNewline).lazy.map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
        let plain = all.map { line in line.firstIndex(of: "#").map { line[..<$0].trimmingCharacters(in: .whitespaces) } ?? line }.filter { !$0.isEmpty }
        switch format {
        case .lines: for line in plain { take(line) }
        case .hosts:
            for line in plain {
                let parts = line.split(whereSeparator: \.isWhitespace)
                // The first entries of such a file name the computer itself.
                guard parts.count >= 2, ThreatHash.address(String(parts[0])) != nil else { miss(); continue }
                for name in parts.dropFirst() where name != "localhost" && ThreatHash.address(String(name)) == nil { take(String(name)) }
            }
        case .jsonList: take(try? JSONDecoder().decode([String].self, from: data))
        case .jsonDeny: take(try? JSONDecoder().decode(DenyList.self, from: data).deny)
        case .adblock:
            for line in all where line.hasPrefix("||") {
                let parts = line.dropFirst(2).split(separator: "^", maxSplits: 1, omittingEmptySubsequences: false)
                guard parts.count == 2, ["", "$doc", "$document", "$all"].contains(parts[1]), let site = Self.site(String(parts[0])) else { continue }
                lines += 1
                sites.insert(site)
            }
        case .sha256:
            for line in plain {
                guard let first = line.split(whereSeparator: \.isWhitespace).first, let hash = ThreatHash.sha256(hex: String(first)) else { miss(); continue }
                lines += 1
                hashes.insert(hash)
            }
        case .markdown:
            for line in all where line.hasPrefix("|") {
                let cells = line.split(separator: "|").map { $0.trimmingCharacters(in: .whitespaces) }
                guard cells.count >= 2 else { continue }
                let value = cells[1].trimmingCharacters(in: ["`"]).replacingOccurrences(of: "[.]", with: ".")
                switch cells[0].lowercased() {
                case "sha-256", "sha256":
                    if let hash = ThreatHash.sha256(hex: value) { hashes.insert(hash) } else { unreadable += 1 }
                    lines += 1
                // Names with a star stand for a whole hosting platform. They are left out, not misread.
                case "domain" where !value.contains("*"): take(value)
                case "ip", "ipv4", "ip address": take(value)
                default: continue
                }
            }
        case .remoteTools:
            for line in all.dropFirst() {
                var name = line.prefix { $0 != "," }
                if name.hasPrefix("*.") { name = name.dropFirst(2) }
                // Some rows hold a word or a pattern instead of a site.
                if let site = Self.site(String(name)) { sites.insert(site) }
                lines += 1
            }
        case .processes: signs(plain.map(\.self), .process, campaign) { !$0.contains("/") }
        case .filePaths: signs(plain.map(\.self), .filePath, campaign) { $0.hasPrefix("/") }
        }
    }

    private struct DenyList: Decodable {
        let deny: [String]
    }

    private mutating func miss() {
        lines += 1
        unreadable += 1
    }

    private mutating func take(_ entry: String) {
        lines += 1
        if let address = ThreatHash.address(entry) {
            addresses.insert(address)
        } else if let site = Self.site(entry) {
            sites.insert(site)
        } else {
            unreadable += 1
        }
    }

    private mutating func take(_ entries: [String]?) {
        guard let entries else { return isBroken = true }
        for entry in entries { take(entry.trimmingCharacters(in: .whitespaces)) }
    }

    private mutating func signs(_ values: [String], _ kind: LogIndicator.Kind, _ campaign: String, _ isRight: (String) -> Bool) {
        for value in values {
            lines += 1
            if isRight(value), value.count <= 300 { logIndicators.append(LogIndicator(kind: kind, value: value, campaign: campaign)) } else { unreadable += 1 }
        }
    }

    /// The name as it is stored, or nil if it can't be the name of a site.
    static func site(_ text: String) -> String? {
        let name = ThreatHash.normalized(text)
        let labels = name.utf8.split(separator: UInt8(ascii: "."), omittingEmptySubsequences: false)
        guard labels.count >= 2, name.utf8.count <= 253, let last = labels.last, last.count >= 2, !last.allSatisfy({ (48...57).contains($0) }) else { return nil }
        let isPlain = labels.allSatisfy { label in
            (1...63).contains(label.count) && label.first != UInt8(ascii: "-") && label.last != UInt8(ascii: "-")
                && label.allSatisfy { (97...122).contains($0) || (48...57).contains($0) || $0 == UInt8(ascii: "-") || $0 == UInt8(ascii: "_") }
        }
        return isPlain ? name : nil
    }
}
