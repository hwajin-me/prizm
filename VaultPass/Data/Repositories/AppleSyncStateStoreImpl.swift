import CryptoKit
import Foundation
import os

/// The Apple Passwords sync state, one file per server account on this Mac, and the key of its
/// digests in the Keychain.
///
/// Security goal: someone who copies the file learns which VaultPass item IDs were synced and when,
/// and nothing about the items. Every field value and every Passwords identity is stored as an
/// HMAC-SHA256 (RFC 2104) digest, never in plain text and never as a plain hash, which would let
/// a short password or one-time-code seed be confirmed by guessing. The 256-bit key is random,
/// lives in the Keychain (this device only, not synced) and is deleted on sign-out together with
/// the files, so old digests can never be matched again. Each account gets its own key derived
/// with HKDF-SHA256 (RFC 5869), so digests cannot be compared across accounts.
///
/// The file names are digests of the server and account; the directory is owner-only, each file
/// is written atomically with 0600 permissions and excluded from backups, and nothing here is
/// synced to iCloud. A damaged file is reported, never silently replaced, so a sync is never
/// planned on links that vanished without the user knowing.
///
/// `@unchecked Sendable`: the only mutable state is on disk and in the Keychain, and every
/// access goes through `lock`; `KeychainService` implementations serialise their own access.
nonisolated final class AppleSyncStateStoreImpl: AppleSyncStateStore, @unchecked Sendable {
    static let keychainKey = "vaultpass.appleSync:digestKey"
    private static let maximumFileSize = 32 * 1_024 * 1_024

    private let keychain: any KeychainService
    private let directory: URL
    private let lock = NSLock()
    private let logger = Logger(subsystem: "com.vaultpass", category: "AppleSync")

    /// `directory` defaults to Application Support inside the sandbox container; tests pass a
    /// temporary directory.
    init(keychain: any KeychainService, directory: URL? = nil) {
        self.keychain = keychain
        self.directory = directory ?? FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("VaultPass", isDirectory: true)
            .appendingPathComponent("apple-sync", isDirectory: true)
    }

    func exists(scope: String) async -> Bool {
        lock.withLock { FileManager.default.fileExists(atPath: fileURL(scope).path) }
    }

    // Encoding and file I/O for thousands of links run off the caller's actor (the main actor
    // under approachable concurrency).
    func load(scope: String) async throws -> AppleSyncState {
        try await Task.detached(priority: .utility) { [self] in try readState(scope: scope) }.value
    }

    func save(_ state: AppleSyncState, scope: String) async throws {
        try await Task.detached(priority: .utility) { [self] in try writeState(state, scope: scope) }.value
    }

    private func readState(scope: String) throws -> AppleSyncState {
        try lock.withLock {
            let url = fileURL(scope)
            guard FileManager.default.fileExists(atPath: url.path) else { return AppleSyncState() }
            do {
                let data = try Data(contentsOf: url)
                guard data.count <= Self.maximumFileSize else { throw AppleSyncStoreError.damaged }
                let state = try JSONDecoder().decode(AppleSyncState.self, from: data)
                guard state.version == 1 else { throw AppleSyncStoreError.damaged }
                return state
            } catch {
                logger.error("Apple Passwords sync state could not be read")
                throw AppleSyncStoreError.damaged
            }
        }
    }

    private func writeState(_ state: AppleSyncState, scope: String) throws {
        try lock.withLock {
            do {
                try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true,
                                                        attributes: [.posixPermissions: 0o700])
                var url = fileURL(scope)
                let encoder = JSONEncoder()
                encoder.outputFormatting = [.sortedKeys]
                try encoder.encode(state).write(to: url, options: [.atomic])
                try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
                var values = URLResourceValues()
                values.isExcludedFromBackup = true
                try url.setResourceValues(values)
            } catch {
                logger.error("Apple Passwords sync state could not be saved")
                throw error
            }
        }
    }

    func hasher(scope: String) async throws -> any AppleSyncKeyedHasher {
        try lock.withLock {
            let master: SymmetricKey
            do {
                master = SymmetricKey(data: try keychain.read(key: Self.keychainKey))
            } catch KeychainError.itemNotFound {
                // A record without its key (restored or migrated Mac, Keychain reset) is never
                // given a new key silently: every link would read as new and items would be
                // duplicated. The user chooses Start Over, which clears the record first.
                guard try !hasRecords() else {
                    logger.error("Apple Passwords sync key missing while records exist")
                    throw AppleSyncStoreError.keyMissing
                }
                // First sync on this Mac, or the first after sign-out or Start Over.
                let key = SymmetricKey(size: .bits256)
                try keychain.write(data: key.withUnsafeBytes { Data($0) }, key: Self.keychainKey)
                master = key
            }
            let accountKey = HKDF<SHA256>.deriveKey(inputKeyMaterial: master, salt: Data(Self.scopeDigest(scope).utf8),
                                                    info: Data("vaultpass-apple-sync-digest-v1".utf8), outputByteCount: 32)
            return AppleSyncHMACHasher(key: accountKey)
        }
    }

    func clearAll() async throws {
        try lock.withLock {
            if FileManager.default.fileExists(atPath: directory.path) {
                try FileManager.default.removeItem(at: directory)
            }
            try keychain.delete(key: Self.keychainKey)
        }
    }

    func clear(scope: String) async throws {
        try lock.withLock {
            let url = fileURL(scope)
            if FileManager.default.fileExists(atPath: url.path) {
                try FileManager.default.removeItem(at: url)
            }
        }
    }

    private func hasRecords() throws -> Bool {
        guard FileManager.default.fileExists(atPath: directory.path) else { return false }
        return try FileManager.default.contentsOfDirectory(atPath: directory.path).contains { $0.hasSuffix(".json") }
    }

    private func fileURL(_ scope: String) -> URL {
        directory.appendingPathComponent(Self.scopeDigest(scope) + ".json")
    }

    /// Names a server account without revealing it; not secret, only stable.
    private static func scopeDigest(_ scope: String) -> String {
        SHA256.hash(data: Data(("vaultpass-apple-sync-scope-v1\n" + scope).utf8)).map { String(format: "%02x", $0) }.joined()
    }
}

/// HMAC-SHA256 (RFC 2104) truncated to 128 bits. The domain separates field groups, so equal
/// text in two fields gives two digests. 128 bits is ample for telling values apart, which is
/// all a digest here is used for.
nonisolated struct AppleSyncHMACHasher: AppleSyncKeyedHasher {
    let key: SymmetricKey

    func digest(_ value: String, domain: String) -> String {
        var message = Data(domain.utf8)
        message.append(0)
        message.append(Data(value.utf8))
        let code = HMAC<SHA256>.authenticationCode(for: message, using: key)
        return Data(code.prefix(16)).base64EncodedString()
    }
}
