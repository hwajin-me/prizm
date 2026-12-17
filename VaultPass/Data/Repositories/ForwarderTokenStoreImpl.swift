import Foundation

/// Email forwarder API tokens in the Keychain, one item per service.
///
/// Security goal: a forwarder token can create (and with some services delete) aliases in the
/// user's mail account, so it is kept like a password: in the data protection keychain through
/// `KeychainService`, never in preferences, never logged. Shared by every account on this Mac:
/// the token belongs to the person's mail service, not to a vault.
/// What is intentionally NOT done: the token is not synced to the vault or iCloud.
///
/// `@unchecked Sendable`: no mutable state of its own; `KeychainService` serialises access.
nonisolated final class ForwarderTokenStoreImpl: ForwarderTokenStore, @unchecked Sendable {
    private let keychain: any KeychainService

    init(keychain: any KeychainService) {
        self.keychain = keychain
    }

    static func key(for service: EmailForwarderService) -> String {
        "vaultpass.forwarder:\(service.rawValue)"
    }

    func token(for service: EmailForwarderService) throws -> String? {
        do {
            return String(data: try keychain.read(key: Self.key(for: service)), encoding: .utf8)
        } catch KeychainError.itemNotFound {
            return nil
        }
    }

    func setToken(_ token: String, for service: EmailForwarderService) throws {
        let trimmed = token.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.isEmpty {
            try keychain.delete(key: Self.key(for: service))
        } else {
            try keychain.write(data: Data(trimmed.utf8), key: Self.key(for: service))
        }
    }
}
