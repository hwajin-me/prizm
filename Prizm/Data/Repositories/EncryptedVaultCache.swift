import Foundation
import Darwin
import CryptoKit
import os

/// Ciphertext-only storage shared with the offline credential provider.
nonisolated protocol EncryptedVaultCacheLocation: Sendable {
    var directory: URL { get throws }
}

nonisolated struct AppContainerVaultCacheLocation: EncryptedVaultCacheLocation {
    var directory: URL {
        get throws {
            try FileManager.default.url(for: .applicationSupportDirectory, in: .userDomainMask,
                                        appropriateFor: nil, create: true)
                .appendingPathComponent("Prizm/EncryptedVault", isDirectory: true)
        }
    }
}

/// Contains the exact encrypted API response, never mapped/decrypted vault entities.
nonisolated struct EncryptedVaultSnapshot: Codable, Sendable {
    var authenticatedEnvelope: String? = nil
    let accountID: String
    let revisionDate: Date
    let payload: Data
    /// Set by `EncryptedVaultCache.write`; a snapshot without it is never read back.
    var integrity: SnapshotIntegrity? = nil
}

/// Authenticates every byte of a snapshot file, including the plaintext metadata the server
/// sends next to the ciphertext (ids, re-prompt and deleted flags, URI match rules,
/// organization permissions), and orders snapshots against rollback.
nonisolated struct SnapshotIntegrity: Codable, Sendable, Equatable {
    let version: Int
    /// Monotonic per account; the latest value is also kept in the Keychain.
    let generation: UInt64
    /// HMAC-SHA256 over the domain label, account, server binding, generation, revision
    /// date, envelope and payload (see `EncryptedVaultCache.message`).
    let tag: Data
}

/// Persists only server ciphertext. Password verification remains the authenticated
/// EncString user-key unwrap in AuthRepository (Bitwarden Security Whitepaper §4).
/// This is not a password verifier and contains no password hash or unwrapped keys.
///
/// Integrity (red-team finding: a process able to write the App Group file could remove the
/// re-prompt flag or bring back a deleted login):
/// - Security goal: the app and its extensions accept only a snapshot this app wrote, for this
///   account and server, and never an older one than the last written.
/// - Algorithm: HMAC-SHA256 (CryptoKit, RFC 2104) with a random 256-bit key kept in the shared
///   Keychain access group (data-protection keychain, this device only, no per-item ACL, so no
///   new prompts). Inputs are length-prefixed after a domain label, so no field can be shifted
///   into another. The server binding is the account's stored server configuration.
/// - Rollback: a per-account generation is written to the file first and then to the Keychain.
///   A reader accepts `file >= keychain`. A crash between the two leaves file N+1 and Keychain N,
///   which is still accepted; writing the Keychain first would instead reject the newest file
///   (fail closed, the app writes again). An older copy (file < Keychain) is always refused.
/// - Anything not verifiable (no tag, unknown version, no key, wrong account) reads as "no
///   snapshot": the extension asks the user to open Prizm, and the app syncs and writes again.
/// - `wipe()` deletes the key, so every snapshot from before a sign-out stops verifying.
/// - Intentionally NOT done: the key is not derived from the user key, because the app must
///   verify the file before it is unlocked (offline unlock) and extensions before decrypting.
actor EncryptedVaultCache {
    private let location: any EncryptedVaultCacheLocation
    private let keychain: any KeychainService
    private let logger = Logger(subsystem: "com.prizm", category: "OfflineCache")
    private(set) var generation: UInt64 = 0

    nonisolated enum IntegrityKey {
        static let macKey = "prizm:offlineSnapshot:macKey"
        static func generation(_ accountID: String) -> String { KeychainKey.user(accountID, "offlineSnapshotGeneration") }
        static func server(_ accountID: String) -> String { KeychainKey.user(accountID, "serverEnvironment") }
        static let domain = "prizm.offline-snapshot.v1"
    }

    init(location: any EncryptedVaultCacheLocation = AppGroupVaultCacheLocation(),
         keychain: (any KeychainService)? = nil) {
        self.location = location
        #if DEBUG
        // Tests share the app's bundle identifier; they must never reach the real Keychain.
        self.keychain = keychain ?? (AppDefaults.isTesting ? EphemeralKeychain(defaultServerBinding: true) : KeychainServiceImpl())
        #else
        self.keychain = keychain ?? KeychainServiceImpl()
        #endif
    }

    /// A logout invalidates outstanding sync writes, so an in-flight fetch cannot
    /// recreate the cache after its account session has been cleared.
    func write(_ snapshot: EncryptedVaultSnapshot, expectedGeneration: UInt64? = nil) async throws {
        if let expectedGeneration, expectedGeneration != generation { throw SyncError.sessionChanged }
        let directory = try location.directory
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true,
                                               attributes: [.posixPermissions: 0o700])
        // One writer at a time across instances and processes: key creation, generation
        // allocation, file write and counter update form one transaction.
        let lock = try await acquireWriteLock(in: directory)
        defer { close(lock) }
        if let expectedGeneration, expectedGeneration != generation { throw SyncError.sessionChanged }
        let url = directory.appendingPathComponent("vault.json")
        var options: Data.WritingOptions = [.atomic]
        #if os(iOS) || os(tvOS) || os(watchOS) || os(visionOS)
        options.insert(.completeFileProtectionUntilFirstUserAuthentication)
        #endif
        // macOS has no iOS Data Protection class; sandbox + owner-only permissions apply.
        // Everything that can fail runs before the file is touched, so a failure keeps the old file.
        guard let key = try macKey(create: true) else { throw OfflineCacheIntegrityError.invalidKey }
        let next = (try storedGeneration(snapshot.accountID) ?? 0) &+ 1
        var sealed = snapshot
        sealed.integrity = SnapshotIntegrity(version: 1, generation: next,
                                             tag: Data(HMAC<SHA256>.authenticationCode(for: try message(snapshot, generation: next), using: key)))
        try JSONEncoder().encode(sealed).write(to: url, options: options)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
        // File first, then the counter (see the type comment for the crash analysis).
        var bigEndian = next.bigEndian
        try keychain.write(data: Data(bytes: &bigEndian, count: 8), key: IntegrityKey.generation(snapshot.accountID))
    }

    func read(accountID: String) throws -> EncryptedVaultSnapshot? {
        let url = try location.directory.appendingPathComponent("vault.json")
        guard FileManager.default.fileExists(atPath: url.path) else { return nil }
        let snapshot = try JSONDecoder().decode(EncryptedVaultSnapshot.self, from: Data(contentsOf: url))
        guard snapshot.accountID == accountID else { return nil }
        guard try isAuthentic(snapshot) else {
            logger.error("Offline snapshot rejected: not verifiable or older than the last write")
            return nil
        }
        return snapshot
    }

    // MARK: - Integrity

    /// False for anything unverifiable; Keychain errors other than "not found" are thrown,
    /// never read as "no key" or "generation 0".
    private func isAuthentic(_ snapshot: EncryptedVaultSnapshot) throws -> Bool {
        guard let integrity = snapshot.integrity, integrity.version == 1, let key = try macKey(create: false) else { return false }
        guard HMAC<SHA256>.isValidAuthenticationCode(integrity.tag, authenticating: try message(snapshot, generation: integrity.generation),
                                                     using: key) else { return false }
        return integrity.generation >= (try storedGeneration(snapshot.accountID) ?? 0)
    }

    /// `flock` on a file in the cache directory. The kernel releases it when the descriptor
    /// closes, including on a crash. Waits up to two seconds without blocking the actor's thread.
    private func acquireWriteLock(in directory: URL) async throws -> Int32 {
        let path = directory.appendingPathComponent("snapshot.lock").path
        let fd = open(path, O_CREAT | O_RDWR | O_CLOEXEC, 0o600)
        guard fd >= 0 else { throw OfflineCacheIntegrityError.lockUnavailable }
        let deadline = Date().addingTimeInterval(2)
        while flock(fd, LOCK_EX | LOCK_NB) != 0 {
            let busy = errno == EWOULDBLOCK
            guard busy, Date() < deadline else {
                close(fd)
                throw OfflineCacheIntegrityError.lockUnavailable
            }
            do { try await Task.sleep(nanoseconds: 20_000_000) }
            catch {
                close(fd)
                throw error
            }
        }
        return fd
    }

    /// Domain label, then each field as an 8-byte big-endian length and its bytes.
    private func message(_ snapshot: EncryptedVaultSnapshot, generation: UInt64) throws -> Data {
        var data = Data()
        func append(_ field: Data) {
            var length = UInt64(field.count).bigEndian
            data.append(Data(bytes: &length, count: 8))
            data.append(field)
        }
        var number = generation.bigEndian
        var date = snapshot.revisionDate.timeIntervalSince1970.bitPattern.bigEndian
        append(Data(IntegrityKey.domain.utf8))
        append(Data(snapshot.accountID.utf8))
        // Required: without the account's server configuration there is nothing to bind to.
        append(try keychain.read(key: IntegrityKey.server(snapshot.accountID)))
        append(Data(bytes: &number, count: 8))
        append(Data(bytes: &date, count: 8))
        append(Data((snapshot.authenticatedEnvelope ?? "").utf8))
        append(snapshot.payload)
        return data
    }

    /// Nil only when no key exists and `create` is false.
    private func macKey(create: Bool) throws -> SymmetricKey? {
        do {
            let stored = try keychain.read(key: IntegrityKey.macKey)
            guard stored.count == 32 else { throw OfflineCacheIntegrityError.invalidKey }
            return SymmetricKey(data: stored)
        } catch KeychainError.itemNotFound {
            guard create else { return nil }
        }
        let key = SymmetricKey(size: .bits256)
        try keychain.write(data: key.withUnsafeBytes { Data($0) }, key: IntegrityKey.macKey)
        return key
    }

    /// Nil only when the item does not exist; any other Keychain error is thrown.
    private func storedGeneration(_ accountID: String) throws -> UInt64? {
        let data: Data
        do { data = try keychain.read(key: IntegrityKey.generation(accountID)) }
        catch KeychainError.itemNotFound { return nil }
        guard data.count == 8 else { throw OfflineCacheIntegrityError.invalidGeneration }
        return data.reduce(UInt64(0)) { ($0 << 8) | UInt64($1) }
    }

    func pendingPasskeyQueue() -> PendingPasskeyChangeQueue { PendingPasskeyChangeQueue(location: location) }

    func revocationGeneration() throws -> Data {
        let url = try location.directory.appendingPathComponent("credential-generation")
        guard FileManager.default.fileExists(atPath: url.path) else { return Data() }
        return try Data(contentsOf: url)
    }

    func revokeCredentials() async throws {
        let directory = try location.directory
        let queue = pendingPasskeyQueue()
        let fd = try await queue.acquireLock(.store)
        defer { close(fd) }
        let pending = directory.appendingPathComponent("PendingPasskeys")
        try Data(UUID().uuidString.utf8).write(to: directory.appendingPathComponent("credential-generation"), options: .atomic)
        for file in try FileManager.default.contentsOfDirectory(at: pending, includingPropertiesForKeys: nil)
            where ["counter", "attempt", "receipt"].contains(file.pathExtension) {
            try FileManager.default.removeItem(at: file)
        }
    }

    func wipe() async throws {
        var revocationError: Error?
        do { try await revokeCredentials() } catch { revocationError = error }
        generation &+= 1
        let url = try location.directory.appendingPathComponent("vault.json")
        if FileManager.default.fileExists(atPath: url.path) {
            try FileManager.default.removeItem(at: url)
        }
        // A new key next time: no copy of an earlier snapshot verifies after sign-out.
        do { try keychain.delete(key: IntegrityKey.macKey) }
        catch { logger.info("Offline snapshot key already absent") }
        if let revocationError { throw revocationError }
    }
}

/// Uses the entitled group only when available. Migration never overwrites a newer
/// group snapshot, and removes the legacy copy only after a successful atomic write.
nonisolated struct AppGroupVaultCacheLocation: EncryptedVaultCacheLocation {
    let groupContainer: @Sendable () -> URL?
    let legacyDirectory: @Sendable () throws -> URL

    init(groupContainer: @escaping @Sendable () -> URL? = {
        FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: "group.us.myong.prizm")
    }, legacyDirectory: @escaping @Sendable () throws -> URL = {
        try AppContainerVaultCacheLocation().directory
    }) {
        self.groupContainer = groupContainer
        self.legacyDirectory = legacyDirectory
    }

    var directory: URL {
        get throws {
            guard let container = groupContainer() else { return try legacyDirectory() }
            let directory = container.appendingPathComponent("EncryptedVault", isDirectory: true)
            let legacy = try legacyDirectory().appendingPathComponent("vault.json")
            let destination = directory.appendingPathComponent("vault.json")
            if FileManager.default.fileExists(atPath: legacy.path) {
                try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true,
                                                       attributes: [.posixPermissions: 0o700])
                if !FileManager.default.fileExists(atPath: destination.path) {
                    try Data(contentsOf: legacy).write(to: destination, options: .atomic)
                    try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: destination.path)
                }
                try FileManager.default.removeItem(at: legacy)
            }
            return directory
        }
    }
}

nonisolated enum OfflineCacheIntegrityError: Error { case invalidKey, invalidGeneration, lockUnavailable }

#if DEBUG
/// In-memory Keychain for the unit-test host only (see `EncryptedVaultCache.init`).
/// The default instance answers any account's server configuration with a fixed value,
/// because those tests keep account data in a separate mock Keychain.
nonisolated final class EphemeralKeychain: KeychainService, @unchecked Sendable {
    private let lock = NSLock()
    private var items: [String: Data] = [:]
    private let defaultServerBinding: Bool
    init(defaultServerBinding: Bool = false) { self.defaultServerBinding = defaultServerBinding }
    func read(key: String) throws -> Data {
        if let value = lock.withLock({ items[key] }) { return value }
        if defaultServerBinding, key.hasSuffix(":serverEnvironment") { return Data("test-server".utf8) }
        throw KeychainError.itemNotFound
    }
    func write(data: Data, key: String) throws { lock.withLock { items[key] = data } }
    func delete(key: String) throws { _ = lock.withLock { items.removeValue(forKey: key) } }
}
#endif
