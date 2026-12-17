import Foundation

/// Pure-Swift password and passphrase generator.
/// Receives randomness via `RandomnessProvider` injection — no Security.framework dependency.
struct PasswordGenerator {

    // MARK: - Character sets

    private static let uppercaseChars = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZ")
    private static let lowercaseChars = Array("abcdefghijklmnopqrstuvwxyz")
    private static let digitChars     = Array("0123456789")
    private static let symbolChars    = Array("!@#$%^&*()_+-=[]{}|;':\",.<>?/")
    private static let ambiguousChars: Set<Character> = ["0", "O", "I", "l", "1", "|"]

    // MARK: - EFF word list (loaded once, cached)

    static let effWordList: [String] = {
        guard let url = Bundle.main.url(forResource: "eff-large-wordlist", withExtension: "txt"),
              let contents = try? String(contentsOf: url, encoding: .utf8) else {
            return []
        }
        return contents.components(separatedBy: .newlines).filter { !$0.isEmpty }
    }()

    // MARK: - Password generation

    /// Generates a random character-based password.
    /// - Throws: If the randomness provider fails.
    func generatePassword(config: PasswordGeneratorConfig, provider: RandomnessProvider) throws -> String {
        let length = max(5, min(128, config.length))

        // Build enabled character sets.
        var sets: [[Character]] = []
        if config.includeUppercase { sets.append(Self.uppercaseChars) }
        if config.includeLowercase { sets.append(Self.lowercaseChars) }
        if config.includeDigits    { sets.append(Self.digitChars) }
        if config.includeSymbols   { sets.append(Self.symbolChars) }

        // Guard: at least one set must be enabled.
        if sets.isEmpty {
            sets.append(Self.lowercaseChars)
        }

        // Filter ambiguous characters if requested.
        if config.avoidAmbiguous {
            sets = sets.map { $0.filter { !Self.ambiguousChars.contains($0) } }
            // Remove any sets that became empty after filtering.
            sets = sets.filter { !$0.isEmpty }
            if sets.isEmpty {
                sets.append(Self.lowercaseChars.filter { !Self.ambiguousChars.contains($0) })
            }
        }

        let pool = sets.flatMap { $0 }

        // 1. Pick one random character from each enabled set (guarantee).
        var result: [Character] = []
        for set in sets {
            result.append(set[try Self.uniformIndex(below: set.count, provider: provider)])
        }

        // 2. Fill remaining slots from the full pool.
        let remaining = length - result.count
        for _ in 0..<max(0, remaining) {
            result.append(pool[try Self.uniformIndex(below: pool.count, provider: provider)])
        }

        // 3. Fisher-Yates shuffle using provider bytes.
        for i in stride(from: result.count - 1, through: 1, by: -1) {
            result.swapAt(i, try Self.uniformIndex(below: i + 1, provider: provider))
        }

        return String(result)
    }

    // MARK: - Passphrase generation

    /// Generates a word-based passphrase from the EFF Large Wordlist.
    /// - Throws: If the randomness provider fails.
    func generatePassphrase(config: PasswordGeneratorConfig, provider: RandomnessProvider) throws -> String {
        let wordCount = max(3, min(10, config.wordCount))
        let wordList = Self.effWordList
        guard !wordList.isEmpty else { return "" }

        var words: [String] = []
        for _ in 0..<wordCount {
            var word = wordList[try Self.uniformIndex(below: wordList.count, provider: provider)]
            if config.capitalize {
                word = word.prefix(1).uppercased() + word.dropFirst()
            }
            words.append(word)
        }

        // Append a random digit to one randomly chosen word if requested.
        if config.includeNumber {
            let wordIndex = try Self.uniformIndex(below: words.count, provider: provider)
            let digit = try Self.uniformIndex(below: 10, provider: provider)
            words[wordIndex] += String(digit)
        }

        return words.joined(separator: config.separator)
    }
}

// MARK: - Unbiased selection

/// The randomness source kept returning values in the rejected range.
enum PasswordGeneratorError: Error, Equatable {
    case randomnessExhausted
}

extension PasswordGenerator {

    /// Draws attempts before giving up on a source. Each draw is rejected with probability
    /// below 1/2 (in practice under 0.1% for these bounds), so a healthy CSPRNG never gets here;
    /// a stuck source fails loudly instead of hanging the generator.
    private static let maxDraws = 64

    /// Returns a uniformly distributed index in `0..<bound`.
    ///
    /// Security goal: every character and word is equally likely. `random % bound` over-weights
    /// the low values whenever `bound` doesn't divide the source range (e.g. 3,328 of the 7,776
    /// EFF words would get 9 of 65,536 values instead of 8), which leaks entropy.
    /// Algorithm: rejection sampling over 16-bit draws — values at or above the largest multiple
    /// of `bound` are discarded and redrawn, so the remaining range divides evenly.
    static func uniformIndex(below bound: Int, provider: RandomnessProvider) throws -> Int {
        precondition(bound > 0 && bound <= 1 << 16, "bound must fit a 16-bit draw")
        if bound == 1 { return 0 }
        let range = 1 << 16
        let limit = range - range % bound
        for _ in 0..<maxDraws {
            let bytes = try provider.randomBytes(count: 2)
            let value = Int(bytes[0]) << 8 | Int(bytes[1])
            if value < limit { return value % bound }
        }
        throw PasswordGeneratorError.randomnessExhausted
    }
}
