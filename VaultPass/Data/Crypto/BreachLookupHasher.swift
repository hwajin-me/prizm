import CryptoKit
import Foundation

/// Produces the lookup key the Pwned Passwords range API expects for a password.
nonisolated protocol BreachLookupHashing: Sendable {
    /// 40 uppercase hexadecimal characters.
    func lookupKey(for password: String) -> String
}

/// SHA-1 of the password's UTF-8 bytes, as uppercase hex.
///
/// Security goal: let the breach check work without revealing a password. Only the first five
/// characters of this key are sent (k-anonymity: each prefix matches hundreds of unrelated
/// hashes); the remaining 35 are compared locally.
///
/// Algorithm: SHA-1 (FIPS 180-4) via CryptoKit `Insecure.SHA1`, never hand-rolled.
///
/// Why SHA-1 is acceptable here: it is not used for integrity, signatures or password storage.
/// It is the lookup key the Have I Been Pwned range API is indexed by
/// (https://haveibeenpwned.com/API/v3#SearchingPwnedPasswordsByRange); no other hash would match
/// its corpus. Collision weakness is irrelevant to a lookup. The full hash never leaves this
/// process and is dropped as soon as the check ends.
///
/// Intentionally NOT done: no salting or key stretching (the corpus is unsalted SHA-1, so either
/// would make every lookup miss), and no caching of keys across checks.
nonisolated struct SHA1BreachLookupHasher: BreachLookupHashing {
    func lookupKey(for password: String) -> String {
        Insecure.SHA1.hash(data: Data(password.utf8))
            .map { String(format: "%02X", $0) }
            .joined()
    }
}
