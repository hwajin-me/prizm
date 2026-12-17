import Foundation
import os.log

// MARK: - VaultKeyCache

/// In-memory cache mapping cipher IDs to their effective 64-byte symmetric keys
/// (encryptionKey ‖ macKey).
///
/// - Security goal: keeps per-cipher key material close to where it is used
///   (attachment operations) without storing it on `VaultItem` domain entities,
///   which would expose key material to the Presentation layer.
///
/// - Populated at sync time by `SyncRepositoryImpl` via `populate(keys:)`, using the
///   effective cipher keys returned by `CipherMapper`. Cleared alongside the vault
///   store on lock/sign-out.
///
/// - Thread safety: declared as `actor` because it is written from the sync path
///   (background `actor SyncRepositoryImpl`) and read from attachment operation paths
///   (`VaultKeyServiceImpl`). An `actor` prevents data races under Swift 6 strict
///   concurrency checking (Constitution §II — "actor for shared mutable state in
///   Data layer").
actor VaultKeyCache {

    private let logger = Logger(subsystem: "com.vaultpass", category: "VaultKeyCache")

    /// Maps cipher ID → 64-byte effective key (encryptionKey ‖ macKey).
    private var cache: [String: Data] = [:]

    private(set) var generation: UInt64 = 0

    /// Check and replacement execute on this actor without suspension, so lock wins
    /// over a sync that was suspended before publication.
    func publish(keys: [String: Data], expectedGeneration: UInt64) throws {
        guard generation == expectedGeneration else { throw SyncError.sessionChanged }
        clear()
        cache = keys
    }

    // MARK: - Public API

    /// Replaces the entire key cache with the provided mapping.
    ///
    /// Called by `SyncRepositoryImpl` after sync completes. This is a wholesale
    /// replace (not a merge) so stale entries from a previous sync are evicted.
    ///
    /// - Parameter keys: Dictionary of cipher ID → 64-byte effective key.
    func populate(keys: [String: Data]) {
        cache = keys
        logger.info("VaultKeyCache populated: \(keys.count, privacy: .public) entry/entries")
    }

    /// Returns the 64-byte effective key for the given cipher ID, or `nil` if no
    /// per-item key is stored (cipher has vault-level key, or was created after
    /// the last sync and not yet in the cache).
    ///
    /// - Parameter cipherId: The vault item's ID.
    func key(for cipherId: String) -> Data? {
        cache[cipherId]
    }

    /// Rekeying a shared legacy cipher changes the key used by attachment operations.
    /// Compare the session generation to prevent a late share from restoring locked keys.
    func replaceKey(_ key: Data, for cipherId: String, expectedGeneration: UInt64) throws {
        guard generation == expectedGeneration else { throw VaultError.vaultLocked }
        cache[cipherId]?.wipe()
        cache[cipherId] = key
    }

    /// Evicts a stale cipher only from the session that accepted its share.
    func removeKey(for cipherId: String, expectedGeneration: UInt64) {
        guard generation == expectedGeneration else { return }
        cache[cipherId]?.wipe()
        cache.removeValue(forKey: cipherId)
    }

    /// Zeros all key material and clears the cache.
    ///
    /// Called on vault lock and sign-out — mirrors the lifecycle of `VaultRepositoryImpl`.
    /// Zeroing before clearing reduces the window during which key bytes remain on the
    /// heap after the cache is discarded (Constitution §III).
    func clear() {
        generation &+= 1
        for key in cache.keys { cache[key]?.wipe() }
        cache.removeAll()
        logger.info("VaultKeyCache cleared — key material zeroed")
    }
}
