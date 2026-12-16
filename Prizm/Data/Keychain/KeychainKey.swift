import Foundation

// MARK: - Keychain key namespacing

/// Centralised Keychain key factory.
///
/// Key format:
///   - Global:    `bw.macos:<name>`
///   - Per-user:  `bw.macos:<userId>:<name>`

nonisolated enum KeychainKey {
    static let activeUserId    = "bw.macos:activeUserId"
    static let deviceIdentifier = "bw.macos:deviceIdentifier"
    /// JSON array of the user IDs signed in on this Mac (see `AccountRegistry`).
    static let accounts        = "bw.macos:accounts"

    static func user(_ userId: String, _ name: String) -> String {
        "bw.macos:\(userId):\(name)"
    }

    /// Per-user biometric vault key — stored via `BiometricKeychainServiceImpl`
    /// behind `.biometryCurrentSet` access control (design Decision 1).
    static func biometricVaultKey(_ userId: String) -> String {
        "bw.macos:\(userId):biometricVaultKey"
    }
}
