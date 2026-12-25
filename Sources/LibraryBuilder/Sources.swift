import Foundation

public struct Licence: Codable, Sendable, Equatable {
    public let name: String
    public let url: String
    /// For terms on a web page or in a README, whose other text may change: the words that must still be there. Without
    /// it the whole file must be the same as the copy that was read when the source was added.
    public let phrase: String?

    public init(name: String, url: String, phrase: String?) {
        self.name = name
        self.url = url
        self.phrase = phrase
    }

    public func isUnchanged(_ current: Data, saved: Data?) -> Bool {
        guard let phrase else { return current == saved }
        let text = String(decoding: current, as: UTF8.self)
            .replacingOccurrences(of: "<[^>]*>", with: " ", options: .regularExpression)
            .replacingOccurrences(of: "&nbsp;", with: " ")
        return Self.words(text).contains(Self.words(phrase))
    }

    /// Spaces before a comma or a full stop come from the tags that were taken out.
    private static func words(_ text: String) -> String {
        text.split(whereSeparator: \.isWhitespace).joined(separator: " ").replacingOccurrences(of: " ,", with: ",").replacingOccurrences(of: " .", with: ".")
    }
}

public struct SourceFile: Codable, Sendable, Equatable {
    public let url: String
    public let format: SourceFormat
    /// For signs in logs: which spyware they belong to.
    public let campaign: String?
}

/// One entry of `sources.json`.
public struct Source: Codable, Sendable, Equatable {
    public let id: String
    /// As the app shows it.
    public let name: String
    public let pack: String
    public let category: ThreatCategory
    public let use: ThreatUse
    public let licence: Licence
    public let files: [SourceFile]
    /// How many entries it has ever been expected to have. Anything else means that something is wrong with it.
    public let smallest: Int
    public let largest: Int

    public init(id: String, name: String, pack: String, category: ThreatCategory, use: ThreatUse, licence: Licence, files: [SourceFile], smallest: Int, largest: Int) {
        self.id = id
        self.name = name
        self.pack = pack
        self.category = category
        self.use = use
        self.licence = licence
        self.files = files
        self.smallest = smallest
        self.largest = largest
    }

    private enum CodingKeys: String, CodingKey { case id, name, pack, category, use, licence, files, smallest, largest }

    /// The category is a word in the file, because people edit it.
    public init(from decoder: any Decoder) throws {
        let values = try decoder.container(keyedBy: CodingKeys.self)
        let word = try values.decode(String.self, forKey: .category)
        guard let category = ThreatCategory.allCases.first(where: { "\($0)" == word }) else {
            throw DecodingError.dataCorruptedError(forKey: .category, in: values, debugDescription: "Unknown category \(word)")
        }
        self.category = category
        id = try values.decode(String.self, forKey: .id)
        name = try values.decode(String.self, forKey: .name)
        pack = try values.decode(String.self, forKey: .pack)
        use = try values.decode(ThreatUse.self, forKey: .use)
        licence = try values.decode(Licence.self, forKey: .licence)
        files = try values.decode([SourceFile].self, forKey: .files)
        smallest = try values.decode(Int.self, forKey: .smallest)
        largest = try values.decode(Int.self, forKey: .largest)
    }
}

/// What came of downloading one source.
public struct Download: Sendable {
    public var parsed: Parsed
    /// Why it can't be used, if it can't.
    public var problem: String?

    public init(parsed: Parsed, problem: String?) {
        self.parsed = parsed
        self.problem = problem
    }

    /// The first thing that speaks against using it.
    func problem(for source: Source) -> String? {
        if let problem { return problem }
        if parsed.isBroken { return "A file isn't in the expected format" }
        if parsed.unreadable * 100 > parsed.lines { return "\(parsed.unreadable) of \(parsed.lines) lines can't be read" }
        if parsed.count < source.smallest { return "\(parsed.count) entries, but at least \(source.smallest) were expected" }
        if parsed.count > source.largest { return "\(parsed.count) entries, but at most \(source.largest) were expected" }
        return nil
    }
}
