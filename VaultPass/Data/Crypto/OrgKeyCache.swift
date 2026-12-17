import CryptoKit
import Foundation
import Security
import os.log

// MARK: - OrgKeyCache

/// In-memory cache mapping organization IDs to their unwrapped symmetric keys.
///
/// - Security goal: keeps org key material in the Data layer behind a protocol boundary,
///   preventing exposure to the Presentation layer. Org keys are zeroed before removal
///   (Constitution §III) to reduce the heap-residency window after lock.
///
/// - Populated at sync time by `SyncRepositoryImpl` after unwrapping each org's RSA-encrypted
///   symmetric key. Cleared alongside `VaultKeyCache` on vault lock and sign-out.
///   Reference: Bitwarden Security Whitepaper §4 — "Organization Key Wrapping".
///
/// - Thread safety: declared as `actor` because it is written from the sync path
///   (background `actor SyncRepositoryImpl`) and read from `CipherMapper` via a
///   synchronous snapshot. An `actor` prevents data races under Swift 6 strict
///   concurrency checking (Constitution §II — "actor for shared mutable state in
///   Data layer").
actor OrgKeyCache {

    private let logger = Logger(subsystem: "com.vaultpass", category: "OrgKeyCache")

    /// Maps organization ID → unwrapped 64-byte symmetric key (encKey ‖ macKey).
    private var cache: [String: CryptoKeys] = [:]

    private(set) var generation: UInt64 = 0

    /// Check and replacement execute on this actor without suspension, so lock wins
    /// over a sync that was suspended before publication.
    func publish(keys: [String: CryptoKeys], expectedGeneration: UInt64) throws {
        guard generation == expectedGeneration else { throw SyncError.sessionChanged }
        clear()
        cache = keys
    }

    // MARK: - Public API

    /// Stores the org's symmetric key in the cache.
    ///
    /// - Parameters:
    ///   - key:   The unwrapped 64-byte `CryptoKeys` for the organization.
    ///   - orgId: The organization's ID string.
    func store(key: CryptoKeys, for orgId: String) {
        cache[orgId] = key
        logger.info("OrgKeyCache: stored key for org \(orgId.prefix(8), privacy: .public)…")
    }

    /// Returns a value-type snapshot of the cache for synchronous use in `CipherMapper`.
    ///
    /// Why a snapshot instead of passing the actor reference: `CipherMapper.map()` is
    /// synchronous. Passing a `[String: CryptoKeys]` value copy avoids actor-isolation
    /// crossings inside the tight per-cipher decryption loop, keeping it synchronous and
    /// non-throwing from an async perspective.
    func snapshot() -> [String: CryptoKeys] {
        cache
    }

    /// Zeros all org key material and clears the cache.
    ///
    /// Called on vault lock and sign-out alongside `VaultKeyCache.clear()`.
    /// Zeroing before clearing reduces the window during which key bytes remain on the
    /// heap after the cache is discarded (Constitution §III).
    func clear() {
        generation &+= 1
        // CoW means outstanding snapshots retain their own buffers (see SECURITY.md).
        for key in cache.keys {
            cache[key]?.encryptionKey.wipe()
            cache[key]?.macKey.wipe()
        }
        cache.removeAll()
        logger.info("OrgKeyCache cleared — key material zeroed")
    }
}

// MARK: - Organization key pinning

/// Trust-on-first-use pins of organization keys.
///
/// - Security goal: organization keys reach this Mac RSA-wrapped to the user's public key,
///   and the server chooses what it wraps. A malicious server could substitute its own key
///   and read everything later saved into the organization. The protocol cannot prevent
///   this; VaultPass detects it: each organization key's fingerprint is pinned per account, and
///   a changed key blocks writes into that organization until the user confirms a key
///   rotation.
/// - Fingerprint: HMAC-SHA256 (RFC 2104) over the 64-byte key, keyed with a random per-account
///   secret, so the stored pins do not allow offline guessing of keys.
/// - Intentionally NOT covered: the first key seen is trusted, and reading items that were
///   encrypted with a substituted key cannot be prevented (they would come from the server
///   anyway). See SECURITY.md.
nonisolated final class OrganizationKeyPins: @unchecked Sendable {
    typealias Read = @Sendable (String) throws -> Data
    typealias Write = @Sendable (Data, String) throws -> Void

    private struct Record: Codable {
        var secret: Data
        var pins: [String: Data]
    }

    private let read: Read
    private let write: Write
    private let lock = NSLock()

    /// `read` throws `KeychainError.itemNotFound` when nothing is stored yet.
    init(read: @escaping Read, write: @escaping Write) {
        self.read = read
        self.write = write
    }

    static func keychainKey(account: String) -> String { KeychainKey.user(account, "orgKeyPins") }

    static func fingerprint(_ key: CryptoKeys, secret: Data) -> Data {
        Data(HMAC<SHA256>.authenticationCode(for: key.encryptionKey + key.macKey, using: SymmetricKey(data: secret)))
    }

    /// Organizations whose key differs from its pin. Organizations seen for the first time
    /// are pinned now; changed ones keep their old pin until `trust`.
    func changedOrganizations(_ keys: [String: CryptoKeys], account: String) throws -> Set<String> {
        try lock.withLock {
            var record = try load(account: account)
            var changed = Set<String>()
            var added = false
            for (id, key) in keys {
                let fingerprint = Self.fingerprint(key, secret: record.secret)
                if let pinned = record.pins[id] {
                    if pinned != fingerprint { changed.insert(id) }
                } else {
                    record.pins[id] = fingerprint
                    added = true
                }
            }
            if added { try save(record, account: account) }
            return changed
        }
    }

    /// Accepts the current keys of `keys` as rotated (the user confirmed).
    func trust(_ keys: [String: CryptoKeys], account: String) throws {
        try lock.withLock {
            var record = try load(account: account)
            for (id, key) in keys { record.pins[id] = Self.fingerprint(key, secret: record.secret) }
            try save(record, account: account)
        }
    }

    private func load(account: String) throws -> Record {
        do {
            return try JSONDecoder().decode(Record.self, from: read(Self.keychainKey(account: account)))
        } catch KeychainError.itemNotFound {
            var secret = Data(count: 32)
            let status = secret.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, 32, $0.baseAddress!) }
            guard status == errSecSuccess else { throw KeychainError.unexpectedStatus(status) }
            return Record(secret: secret, pins: [:])
        }
    }

    private func save(_ record: Record, account: String) throws {
        try write(JSONEncoder().encode(record), Self.keychainKey(account: account))
    }
}
