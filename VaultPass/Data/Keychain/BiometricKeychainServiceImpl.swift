import Foundation
import Security
import LocalAuthentication
import os.log

/// Concrete Keychain implementation for biometric-gated secrets.
///
/// Items are stored as generic passwords (`kSecClassGenericPassword`) protected by
/// `SecAccessControl` with `.biometryCurrentSet`. This means:
/// - Reading requires a successful biometric evaluation (Touch ID / Face ID).
/// - The item is invalidated if the user adds or removes a fingerprint.
///
/// Uses `kSecUseDataProtectionKeychain: true` so the access group is inferred from
/// the `keychain-access-groups` entitlement (`$(AppIdentifierPrefix)us.myong.vaultpass`),
/// ensuring the item is not accessible to other apps or processes
/// (Constitution Security Requirement property 3).
///
/// `kSecAttrSynchronizable` is never set — the item is device-only, never backed up
/// or synced to iCloud (Constitution Security Requirement property 1).
///
/// Standards: design Decision 2 (`.biometryCurrentSet`), Decision 3 (separate service).
final class BiometricKeychainServiceImpl: BiometricKeychainService {

    private let service = "com.vaultpass.biometric"
    private let logger = Logger(subsystem: "com.vaultpass", category: "BiometricKeychain")
    private let useDataProtectionKeychain: Bool

    private let client: any SecItemClient

    init(useDataProtectionKeychain: Bool = true, client: any SecItemClient = SystemSecItemClient()) {
        self.client = client
        self.useDataProtectionKeychain = useDataProtectionKeychain
    }

    // MARK: - Base query

    private func baseQuery(for key: String) -> [CFString: Any] {
        var query: [CFString: Any] = [
            kSecClass:       kSecClassGenericPassword,
            kSecAttrService: service,
            kSecAttrAccount: key,
        ]
        if useDataProtectionKeychain {
            query[kSecUseDataProtectionKeychain] = true
        }
        return query
    }

    /// Creates the `SecAccessControl` for `.biometryCurrentSet`.
    ///
    /// `.biometryCurrentSet` invalidates the item when biometric enrollment changes,
    /// preventing a newly added fingerprint from silently accessing the vault key
    /// (design Decision 2).
    private func makeBiometricAccessControl() throws -> SecAccessControl {
        var error: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(
            nil,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            .biometryCurrentSet,
            &error
        ) else {
            _ = error?.takeRetainedValue()
            logger.error("SecAccessControl creation failed: status \(errSecParam)")
            throw KeychainError.unexpectedStatus(errSecParam)
        }
        return access
    }

    // MARK: - Write

    func writeBiometric(data: Data, key: String) throws {
        var query = baseQuery(for: key)
        if useDataProtectionKeychain {
            query[kSecAttrAccessControl] = try makeBiometricAccessControl()
        }
        query[kSecValueData] = data

        let addStatus = client.add(query)

        if addStatus == errSecSuccess {
            logger.debug("Biometric keychain write: status \(errSecSuccess)")
            return
        }

        if addStatus == errSecDuplicateItem {
            // Delete + re-add because SecItemUpdate cannot change access control flags.
            try deleteBiometric(key: key)
            let retryStatus = client.add(query)
            guard retryStatus == errSecSuccess else {
                logger.error("Biometric keychain retry write failed: status \(retryStatus)")
                throw KeychainError.unexpectedStatus(retryStatus)
            }
            logger.debug("Biometric keychain write (replaced): status \(errSecSuccess)")
            return
        }

        logger.error("Biometric keychain write failed: status \(addStatus)")
        throw KeychainError.unexpectedStatus(addStatus)
    }

    // MARK: - Read

    func readBiometric(key: String) async throws -> Data {
        var query = baseQuery(for: key)
        query[kSecMatchLimit] = kSecMatchLimitOne
        query[kSecReturnData] = true

        if useDataProtectionKeychain {
            // Evaluate biometric policy in-process before reading the Keychain item.
            // Without this, SecItemCopyMatching delegates auth to the security-agent
            // subprocess which shows a modal dialog. Calling evaluatePolicy() here
            // triggers the inline Touch ID prompt (badge on sensor, no modal) — the
            // same behaviour as Passwords.app. The evaluated context is then passed to
            // SecItemCopyMatching so it does not re-authenticate.
            let context = LAContext()
            try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
                context.evaluatePolicy(
                    .deviceOwnerAuthenticationWithBiometrics,
                    localizedReason: "unlock your VaultPass vault"
                ) { _, error in
                    if let error = error { cont.resume(throwing: error) }
                    else { cont.resume() }
                }
            }
            query[kSecUseAuthenticationContext] = context
        }

        return try readStored(query: query)
    }

    func readBiometric(key: String, context: LAContext) async throws -> Data {
        // Evaluate biometric policy on the provided context. If LAAuthenticationView
        // was paired with this context before the call, the UI appears inline in the
        // app window — no system modal dialog (see EmbeddedTouchIDView).
        if useDataProtectionKeychain {
            try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
                context.evaluatePolicy(
                    .deviceOwnerAuthenticationWithBiometrics,
                    localizedReason: "unlock your VaultPass vault"
                ) { _, error in
                    if let error = error { cont.resume(throwing: error) }
                    else { cont.resume() }
                }
            }
        }

        var query = baseQuery(for: key)
        query[kSecMatchLimit] = kSecMatchLimitOne
        query[kSecReturnData] = true
        query[kSecUseAuthenticationContext] = context

        return try readStored(query: query)
    }

    /// Migrates only after biometric evaluation; the destination retains biometryCurrentSet.
    /// Apple's SecAccessControl is used instead of a plain accessibility attribute, so
    /// migration cannot turn a gated vault key into an ambient-authority secret.
    private func readStored(query: [CFString: Any]) throws -> Data {
        do {
            return try KeychainMigration.read(client: client, query: query) {
                [kSecAttrAccessControl: try makeBiometricAccessControl()]
            }
        } catch {
            if case KeychainError.unexpectedStatus(let status) = error {
                logger.error("Biometric keychain read/migration failed: status \(status)")
            } else if case KeychainError.invalidData = error {
                logger.error("Biometric keychain read/migration failed: status \(errSecDecode)")
            }
            throw error
        }
    }

    // MARK: - Delete

    func deleteBiometric(key: String) throws {
        let status = client.delete(baseQuery(for: key))
        switch status {
        case errSecSuccess, errSecItemNotFound:
            logger.debug("Biometric keychain delete: status \(errSecSuccess)")
            return
        default:
            logger.error("Biometric keychain delete failed: status \(status)")
            throw KeychainError.unexpectedStatus(status)
        }
    }
}
