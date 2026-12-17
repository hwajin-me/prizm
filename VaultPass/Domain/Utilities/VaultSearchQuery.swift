import Foundation

/// A parsed vault search. Parsing never fails: anything that is not a recognised operator is
/// searched as text, so a URL ("https://…") or "note:x" still finds what the user typed.
///
/// Grammar, informally:
/// - words separated by whitespace must all match (AND), each in any field;
/// - "quoted phrases" (also “…”, 「…」, 『…』) match as one unit, spaces included;
/// - `type:`, `folder:`, `url:`, `user:`, `tag:` take a text value (quotes allowed:
///   `folder:"Work 2"`); `tag:Work` also finds the nested tag "Work/Clients";
/// - `has:otp`, `has:passkey`, `has:attachment`, `is:favorite`, `is:shared` are flags; an
///   unknown flag value ("has:cake") is plain text;
/// - consecutive number words ("+82 10 1234 5678", "4242 4242") also match as one number with
///   separators and the calling-code form ignored.
nonisolated struct VaultSearchQuery: Equatable, Sendable {

    /// One folded search string, ready for a byte search.
    nonisolated struct Needle: Equatable, Sendable {
        let bytes: [UInt8]
        /// Projection to initial consonants when the needle contains one (ㄱ…ㅎ), else nil.
        let initials: [UInt8]?
        /// Syllables in `bytes` that a projection match must still match exactly.
        let syllables: [Range<Int>]
        /// As typed (trimmed), for matches that are not folded text searches (`tag:`).
        let text: String

        init?(_ text: String) {
            let folded = SearchFolding.fold(text).trimmingCharacters(in: .whitespaces)
            guard !folded.isEmpty else { return nil }
            self.text = text.trimmingCharacters(in: .whitespaces)
            bytes = Array(folded.utf8)
            if SearchFolding.containsInitialConsonant(folded) {
                initials = SearchFolding.initialConsonantProjection(bytes) ?? bytes
                syllables = SearchFolding.syllableRanges(bytes)
            } else {
                initials = nil
                syllables = []
            }
        }

        /// Needles are equal when they search for the same folded text, however it was typed.
        static func == (lhs: Needle, rhs: Needle) -> Bool {
            lhs.bytes == rhs.bytes && lhs.initials == rhs.initials && lhs.syllables == rhs.syllables
        }
    }

    /// A unit that must match somewhere in the item.
    nonisolated struct Term: Equatable, Sendable {
        /// The word or phrase; a run of number words joined by single spaces.
        let text: Needle
        /// For a run of several number words: each word, which may instead match separately
        /// (AND), so "2026 12" still finds an item that mentions both numbers apart.
        let parts: [Needle]
        /// Separator-free digit forms (the number itself, and its national forms when it was
        /// written with a calling code). Empty for ordinary words.
        let digits: [[UInt8]]
    }

    nonisolated enum Feature: Equatable, Sendable { case oneTimeCode, passkey, attachment }
    nonisolated enum Flag: Equatable, Sendable { case favorite, shared }

    nonisolated enum Filter: Equatable, Sendable {
        case type(Needle)
        case folder(Needle)
        case url(Needle)
        case user(Needle)
        /// A tag path ("Work/Clients"); matches the tag and tags nested under it.
        case tag(Needle)
        case has(Feature)
        case flag(Flag)
    }

    /// Bit width of the per-item term masks used for concealed matches. Words after the 64th
    /// are ignored, which only ever widens the result.
    static let maxTerms = 64

    let terms: [Term]
    let filters: [Filter]

    var isEmpty: Bool { terms.isEmpty && filters.isEmpty }

    init(_ text: String) {
        var filters: [Filter] = []
        var words: [Token] = []
        for token in Self.tokenize(text) {
            if let filter = Self.makeFilter(token) { filters.append(filter) } else { words.append(token) }
        }
        self.filters = filters
        self.terms = Array(Self.makeTerms(words).prefix(Self.maxTerms))
    }

    // MARK: - Tokens

    nonisolated private struct Token {
        var text: String
        /// Began with a quote: never an operator and never merged into a number run.
        var quoted: Bool
    }

    private static let quotePairs: [Character: Character] = ["\"": "\"", "“": "”", "「": "」", "『": "』"]

    private static func tokenize(_ text: String) -> [Token] {
        var tokens: [Token] = []
        var current = ""
        var quoted = false
        var closing: Character?
        func flush() {
            if !current.trimmingCharacters(in: .whitespaces).isEmpty { tokens.append(Token(text: current, quoted: quoted)) }
            current = ""
            quoted = false
        }
        for character in text {
            if let close = closing {
                // A straight quote also closes a curly one: keyboards mix them.
                if character == close || character == "\"" { closing = nil } else { current.append(character) }
            } else if let close = quotePairs[character] {
                if current.isEmpty { quoted = true }
                closing = close
            } else if character.isWhitespace {
                flush()
            } else {
                current.append(character)
            }
        }
        flush()
        return tokens
    }

    // MARK: - Operators

    private static let features: [String: Feature] = [
        "otp": .oneTimeCode, "totp": .oneTimeCode, "2fa": .oneTimeCode, "mfa": .oneTimeCode, "code": .oneTimeCode,
        "codes": .oneTimeCode, "one-time-code": .oneTimeCode, "onetimecode": .oneTimeCode,
        "passkey": .passkey, "passkeys": .passkey,
        "attachment": .attachment, "attachments": .attachment, "file": .attachment, "files": .attachment,
    ]
    private static let flags: [String: Flag] = [
        "favorite": .favorite, "favourite": .favorite, "favorites": .favorite, "fav": .favorite, "starred": .favorite,
        "shared": .shared, "org": .shared, "organization": .shared,
    ]

    private static func makeFilter(_ token: Token) -> Filter? {
        guard !token.quoted, let colon = token.text.firstIndex(of: ":") else { return nil }
        let key = token.text[..<colon].lowercased()
        let value = String(token.text[token.text.index(after: colon)...])
        let flag = SearchFolding.fold(value).trimmingCharacters(in: .whitespaces)
        switch key {
        case "type":   return Needle(value).map(Filter.type)
        case "folder": return Needle(value).map(Filter.folder)
        case "url":    return Needle(value).map(Filter.url)
        case "user":   return Needle(value).map(Filter.user)
        case "tag":    return ItemTags.normalized([value]).first.flatMap(Needle.init).map(Filter.tag)
        case "has":    return features[flag].map(Filter.has)
        case "is":     return flags[flag].map(Filter.flag)
        default:       return nil
        }
    }

    // MARK: - Terms

    private static func isNumberWord(_ token: Token) -> Bool {
        guard !token.quoted else { return false }
        var digits = 0
        for character in token.text {
            if character.isNumber, character.unicodeScalars.first?.properties.numericType == .decimal {
                digits += 1
            } else if !"+＋-./()".contains(character) {
                return false
            }
        }
        return digits > 0
    }

    private static func makeTerms(_ words: [Token]) -> [Term] {
        var terms: [Term] = []
        var run: [Token] = []
        func flushRun() {
            guard !run.isEmpty else { return }
            let joined = run.map(\.text).joined(separator: " ")
            if let text = Needle(joined) {
                // Capped like terms: each part gets one bit of a concealed-match mask.
                let parts = run.count > 1 ? Array(run.compactMap { Needle($0.text) }.prefix(maxTerms)) : []
                terms.append(Term(text: text, parts: parts, digits: numberForms(joined)))
            }
            run = []
        }
        for word in words {
            if isNumberWord(word) {
                run.append(word)
                continue
            }
            flushRun()
            if let text = Needle(word.text) { terms.append(Term(text: text, parts: [], digits: [])) }
        }
        flushRun()
        return terms
    }

    /// Digit forms of a number the user typed. Fewer than three digits match too much to be
    /// useful as a separator-free number; they still match as plain text.
    private static func numberForms(_ text: String) -> [[UInt8]] {
        let digits = SearchFolding.digitRuns(SearchFolding.foldedBytes(text))
        guard digits.count >= 3, !digits.contains(SearchFolding.fieldSeparator) else { return [] }
        var forms = [digits]
        let trimmed = text.trimmingCharacters(in: .whitespaces)
        if trimmed.hasPrefix("+") || trimmed.hasPrefix("＋") || trimmed.hasPrefix("00"),
           let phone = PhoneNumber(parsing: trimmed), phone.callingCode != nil {
            // "+82 10-1234-5678" also finds "010-1234-5678" and "10 1234 5678".
            for form in [phone.national, phone.nationalWithTrunk] {
                let bytes = Array(form.utf8)
                if !forms.contains(bytes) { forms.append(bytes) }
            }
        }
        return forms
    }
}
