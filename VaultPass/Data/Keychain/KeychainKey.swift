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

    /// The server's user ID inside a local account ID.
    ///
    /// A local account ID is the server's user UUID, or `<uuid>@<server digest>` when another
    /// signed-in account on a different server already has that UUID (a restored or cloned
    /// server keeps its users' IDs; see `AccountRegistry.localID`). Sync responses carry the
    /// server's UUID, so they are compared with this part. UUIDs contain no "@".
    static func serverUserID(ofLocalID localID: String) -> String {
        guard let separator = localID.firstIndex(of: "@") else { return localID }
        return String(localID[..<separator])
    }

    static func user(_ userId: String, _ name: String) -> String {
        "bw.macos:\(userId):\(name)"
    }

    /// Per-user biometric vault key — stored via `BiometricKeychainServiceImpl`
    /// behind `.biometryCurrentSet` access control (design Decision 1).
    static func biometricVaultKey(_ userId: String) -> String {
        "bw.macos:\(userId):biometricVaultKey"
    }
}
