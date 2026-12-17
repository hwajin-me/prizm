import Foundation

/// A deliberately modest, fully offline estimate of how easy a password is to guess.
///
/// Security goal: point out passwords that are clearly guessable (short, common, keyboard
/// walks, "Word2024!"-style patterns) so the user can replace them. Nothing leaves the device
/// and nothing is stored or logged.
///
/// Method (a simplified, documented heuristic, *not* zxcvbn and not a dictionary attack model):
/// 1. Character-class model: each character adds log2(pool) bits, where the pool is the sum of
///    the classes present (26 lower, 26 upper, 10 digits, 33 ASCII symbols, 100 for anything
///    else). A character that repeats or continues a sequence or keyboard-row walk from the
///    previous character adds only 1 bit.
/// 2. Human-pattern model: letters followed by a short digit/symbol tail ("Summer2024!") are
///    scored at `wordLetterBits` per letter plus the tail. The lower of the two models wins.
/// 3. A short, hand-written list of the most notorious passwords (no third-party list is
///    bundled), checked after removing a digit/symbol tail and common letter substitutions.
///
/// What this intentionally does NOT claim: it has no word list, so passphrases or names that
/// are made of real words can be overrated. A password that is *not* flagged is therefore not
/// declared strong anywhere in the UI; only "weak" is reported.
nonisolated enum PasswordStrengthEstimator {

    nonisolated struct Estimate: Equatable, Sendable {
        /// Estimated guessing work in bits (log2 of guesses). An estimate, not a measurement.
        let bits: Double
        /// True when the password, minus a digit/symbol tail and letter substitutions, is on
        /// the built-in list of notorious passwords.
        let isCommon: Bool

        var isWeak: Bool { isCommon || bits < PasswordStrengthEstimator.weakBelowBits }
    }

    /// Below this many estimated bits a password is reported as weak. 50 bits is roughly a
    /// random 8-character password using every character class; anything less falls quickly to
    /// offline guessing against a fast hash.
    static let weakBelowBits: Double = 50

    /// Bits credited per letter when a password looks like a word with a tail. English text
    /// carries roughly 1–1.5 bits per letter (Shannon, 1951); 2.5 is deliberately generous so
    /// random letters that happen to fit the pattern are not flagged too eagerly.
    static let wordLetterBits: Double = 2.5

    /// Hand-written, intentionally short. These are the passwords that appear at the top of
    /// every public breach analysis; no external list is bundled or downloaded.
    static let notoriousPasswords: Set<String> = [
        "password", "passwort", "qwerty", "qwertz", "azerty", "letmein", "welcome", "admin",
        "administrator", "iloveyou", "monkey", "dragon", "football", "baseball", "soccer",
        "sunshine", "princess", "master", "shadow", "superman", "batman", "trustno", "abc",
        "login", "starwars", "whatever", "hello", "freedom", "secret", "test", "guest",
        "changeme", "default", "root", "user", "access", "computer", "internet", "summer",
        "winter", "spring", "autumn", "pokemon", "michael", "jordan", "charlie", "killer",
        "123456", "1234567", "12345678", "123456789", "1234567890", "111111", "000000",
        "654321", "123123", "121212", "666666", "112233", "qwertyuiop", "asdfgh", "zxcvbn",
    ]

    static func estimate(_ password: String) -> Estimate {
        let scalars = Array(password.unicodeScalars)
        guard !scalars.isEmpty else { return Estimate(bits: 0, isCommon: false) }
        let generic = characterModelBits(scalars)
        let pattern = humanPatternBits(scalars) ?? .infinity
        return Estimate(bits: min(generic, pattern), isCommon: isNotorious(password))
    }

    static func isWeak(_ password: String) -> Bool { estimate(password).isWeak }

    // MARK: - Character-class model

    private static let keyboardRows: [[Unicode.Scalar]] = ["1234567890", "qwertyuiop", "asdfghjkl", "zxcvbnm"]
        .map { Array($0.unicodeScalars) }

    private static func characterModelBits(_ scalars: [Unicode.Scalar]) -> Double {
        var lower = false, upper = false, digit = false, symbol = false, other = false
        for scalar in scalars {
            switch scalar.value {
            case 0x61...0x7A: lower = true
            case 0x41...0x5A: upper = true
            case 0x30...0x39: digit = true
            case 0x20...0x7E: symbol = true
            default: other = true
            }
        }
        let pool = (lower ? 26 : 0) + (upper ? 26 : 0) + (digit ? 10 : 0) + (symbol ? 33 : 0) + (other ? 100 : 0)
        let perCharacter = log2(Double(max(pool, 2)))
        var bits = 0.0
        for index in scalars.indices {
            if index > 0, isPredictable(after: scalars[index - 1], scalars[index]) {
                bits += 1
            } else {
                bits += perCharacter
            }
        }
        return bits
    }

    /// Repeats ("aaa"), alphabetic or numeric runs ("abc", "321") and keyboard-row walks
    /// ("qwe", "asd") add almost nothing for an attacker who tries them first.
    private static func isPredictable(after previous: Unicode.Scalar, _ current: Unicode.Scalar) -> Bool {
        if previous == current { return true }
        let a = lowered(previous), b = lowered(current)
        if isASCIIAlphanumeric(a), isASCIIAlphanumeric(b), abs(Int(a.value) - Int(b.value)) == 1,
           isASCIIDigit(a) == isASCIIDigit(b) {
            return true
        }
        for row in keyboardRows {
            if let i = row.firstIndex(of: a), let j = row.firstIndex(of: b), abs(i - j) == 1 { return true }
        }
        return false
    }

    // MARK: - Human-pattern model

    /// Scores "letters + short digit/symbol tail" (e.g. "Summer2024!", "monkey1"). Returns nil
    /// when the password does not have that shape.
    private static func humanPatternBits(_ scalars: [Unicode.Scalar]) -> Double? {
        let letterCount = scalars.prefix { isASCIILetter($0) }.count
        let letters = scalars[..<letterCount]
        let tail = scalars[letterCount...]
        guard letterCount >= 3, !tail.isEmpty, tail.count <= 6,
              tail.allSatisfy({ isASCIIDigit($0) || isASCIISymbol($0) }) else { return nil }

        let restIsLower = letters.dropFirst().allSatisfy { $0.properties.isLowercase }
        let allUpper = letters.allSatisfy { $0.properties.isUppercase }
        guard restIsLower || allUpper else { return nil }
        let capitalised = letters.first.map { $0.properties.isUppercase } ?? false

        var bits = Double(letterCount) * wordLetterBits + (capitalised ? 1 : 0)
        let digits = tail.filter(isASCIIDigit)
        let symbolCount = tail.count - digits.count
        let digitString = String(String.UnicodeScalarView(digits))
        if digits.count == 4, digitString.hasPrefix("19") || digitString.hasPrefix("20") {
            bits += 7 // a plausible year: about 128 likely values
        } else {
            bits += Double(digits.count) * log2(10)
        }
        bits += Double(symbolCount) * log2(33)
        if digits.count > 0, symbolCount > 0 { bits += 1 } // order of digits and symbols
        return bits
    }

    // MARK: - Notorious list

    private static let substitutions: [Character: Character] = [
        "0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s", "!": "i",
    ]

    private static func isNotorious(_ password: String) -> Bool {
        let lowered = password.lowercased()
        if notoriousPasswords.contains(lowered) { return true }
        // "password123!" -> "password"; "p@ssw0rd" -> "password".
        let core = String(lowered.reversed().drop { $0.isASCII && ($0.isNumber || $0.isPunctuation || $0.isSymbol) }.reversed())
        guard !core.isEmpty else { return false }
        let plain = String(core.map { substitutions[$0] ?? $0 })
        return notoriousPasswords.contains(core) || notoriousPasswords.contains(plain)
    }

    // MARK: - Character helpers

    private static func lowered(_ scalar: Unicode.Scalar) -> Unicode.Scalar {
        (0x41...0x5A).contains(scalar.value) ? Unicode.Scalar(scalar.value + 0x20)! : scalar
    }
    private static func isASCIILetter(_ s: Unicode.Scalar) -> Bool {
        (0x41...0x5A).contains(s.value) || (0x61...0x7A).contains(s.value)
    }
    private static func isASCIIDigit(_ s: Unicode.Scalar) -> Bool { (0x30...0x39).contains(s.value) }
    private static func isASCIIAlphanumeric(_ s: Unicode.Scalar) -> Bool { isASCIILetter(s) || isASCIIDigit(s) }
    private static func isASCIISymbol(_ s: Unicode.Scalar) -> Bool {
        (0x20...0x7E).contains(s.value) && !isASCIIAlphanumeric(s)
    }
}
