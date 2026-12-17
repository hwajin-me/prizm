import Foundation

// MARK: - TOTPHashAlgorithm

/// HMAC hash used to derive a time-based one-time password.
///
/// RFC 6238 §1.2 allows HMAC-SHA-1, HMAC-SHA-256 and HMAC-SHA-512. SHA-1 is the default
/// because nearly every service issues SHA-1 seeds. The Domain layer only *names* the
/// algorithm; the Data layer maps it to CryptoKit (Constitution §II, §III).
nonisolated enum TOTPHashAlgorithm: Equatable, Hashable {
    case sha1
    case sha256
    case sha512
}

// MARK: - TOTPError

/// Reasons a stored seed cannot produce a code.
///
/// Security: no case carries an associated value, so a seed can never leak into a log
/// line or error description through this type (Constitution §III, §V).
nonisolated enum TOTPError: Error, Equatable {
    /// The seed is empty or only whitespace.
    case emptySeed
    /// The secret is not valid base32, is missing, or decodes to zero bytes.
    case invalidSecret
    /// A seed form we do not support, e.g. `otpauth://hotp` or an unknown `xyz://` scheme.
    case unsupportedScheme
    /// An unknown algorithm, digits outside 6...8, or a non-positive period.
    case unsupportedParameter
}

// MARK: - TOTPCodeEncoding

/// How the dynamically truncated HMAC value (RFC 4226 §5.3) is shown.
nonisolated enum TOTPCodeEncoding: Equatable, Hashable {
    /// RFC 4226 §5.3: the value modulo 10^digits, zero-padded.
    case decimal
    /// Steam Guard: five characters from a 26-letter alphabet without look-alikes. Not an
    /// RFC; it is Valve's encoding of the same RFC 6238 TOTP (HMAC-SHA1, 30 s), as
    /// implemented by Bitwarden's clients for `steam://` seeds.
    case steam

    /// Steam Guard's alphabet: digits and consonants without 0/O, 1/I/L, A/E/U, S/Z.
    static let steamAlphabet: [Character] = Array("23456789BCDFGHJKMNPQRTVWXY")
    static let steamDigits = 5

    /// Formats the 31-bit dynamic-truncation value. Pure: the HMAC stays in the Data layer.
    func format(_ truncated: UInt32, digits: Int) -> String {
        switch self {
        case .decimal:
            var modulus: UInt64 = 1
            for _ in 0..<digits { modulus *= 10 }
            let value = String(UInt64(truncated) % modulus)
            return String(repeating: "0", count: max(0, digits - value.count)) + value
        case .steam:
            // Least significant "digit" first, as Steam does: alphabet[v % 26], v /= 26.
            var value = truncated
            var code = ""
            for _ in 0..<digits {
                code.append(Self.steamAlphabet[Int(value % UInt32(Self.steamAlphabet.count))])
                value /= UInt32(Self.steamAlphabet.count)
            }
            return code
        }
    }
}

// MARK: - TOTPConfiguration

/// The parsed form of a stored TOTP seed.
///
/// Built only by `TOTPSeedParser.parse(_:)`. It is parsed per refresh pass and dropped, so no
/// extra copy of the secret outlives the pass (see data-model.md).
nonisolated struct TOTPConfiguration: Equatable {
    /// Decoded base32 bytes. Must be non-empty.
    let secret: Data
    let algorithm: TOTPHashAlgorithm
    /// 6 to 8 (RFC 4226 §5.3 requires at least 6). Default 6. Steam Guard codes have 5.
    let digits: Int
    /// Validity period in seconds, greater than 0. Default 30 (RFC 6238 §4.1).
    let period: Int
    /// Decimal for RFC 6238 seeds; `.steam` for Steam Guard seeds.
    var encoding: TOTPCodeEncoding = .decimal
}
