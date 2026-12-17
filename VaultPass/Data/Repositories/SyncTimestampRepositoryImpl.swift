import Foundation
import os.log

// MARK: - SyncTimestampRepositoryImpl

/// Persists the last successful vault sync timestamp to `UserDefaults`.
///
/// - Storage: `UserDefaults`, keyed per account email. Not a secret — no Keychain needed.
/// - Thread safety: implemented as an `actor` (CLAUDE.md: actor for shared mutable state in
///   the Data layer) to guard against concurrent reads/writes from the sync completion path
///   and the ViewModel load path.
/// - Key format: `com.vaultpass.lastSyncDate.<email>` — scoped per account so that
///   switching accounts never shows a timestamp from a previous session.
/// - Format: ISO-8601 string via `ISO8601DateFormatter` — human-readable in developer tools.
actor SyncTimestampRepositoryImpl: SyncTimestampRepository {

    /// `key` is a plain `let`: `String` is `Sendable`, so Swift 6 allows nonisolated access
    /// to immutable actor properties of Sendable type without annotation.
    /// `defaults` is `nonisolated(unsafe)`: `UserDefaults` is not `Sendable`, but it is set
    /// once in `init` and never mutated, making concurrent reads safe in practice.
    private let key: String
    nonisolated(unsafe) private let defaults: UserDefaults

    /// Shared formatter for both reads and writes.
    ///
    /// `ISO8601DateFormatter` is thread-safe for concurrent use after construction (Apple docs).
    /// `nonisolated(unsafe)` is correct here: the formatter is a static constant, never mutated
    /// after initialisation, so there is no data race risk.
    ///
    /// `CipherMapper` owns an identical static formatter for decoding cipher dates. The two are
    /// intentionally separate: sharing across Data-layer types would require a new shared module
    /// or a public utility, adding coupling between unrelated subsystems for negligible gain.
    /// Each type owns exactly one formatter instance, so duplication cost is one allocation total.
    nonisolated(unsafe) private static let formatter: ISO8601DateFormatter = {
        let f = ISO8601DateFormatter()
        f.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return f
    }()

    nonisolated private static let keyPrefix = "com.vaultpass.lastSyncDate."

    /// Removes the timestamps of every account. The keys contain the account email, which must
    /// not stay on this Mac after signing out.
    nonisolated static func clearAll(in defaults: UserDefaults = AppDefaults.store) {
        for key in defaults.dictionaryRepresentation().keys where key.hasPrefix(keyPrefix) {
            defaults.removeObject(forKey: key)
        }
    }

    /// Removes one account's timestamp (its sign-out); other signed-in accounts keep theirs.
    nonisolated static func clear(email: String, in defaults: UserDefaults = AppDefaults.store) {
        defaults.removeObject(forKey: keyPrefix + email.lowercased())
    }

    /// Removes one account's timestamp by its local account ID, and the email-keyed entry an
    /// earlier version wrote for it.
    nonisolated static func clear(accountID: String, email: String?, in defaults: UserDefaults = AppDefaults.store) {
        defaults.removeObject(forKey: accountKey(accountID))
        if let email { clear(email: email, in: defaults) }
    }

    /// `com.vaultpass.lastSyncDate.account.<local account ID>`. Emails contain "@" before a
    /// domain and local IDs never start with "account.", so the two key forms cannot collide.
    nonisolated private static func accountKey(_ accountID: String) -> String {
        keyPrefix + "account." + accountID
    }

    /// Scoped to one local account (`AccountRegistry.localID`), so two accounts with the same
    /// email on different servers keep separate timestamps.
    ///
    /// Migration: a timestamp an earlier version stored under the email moves to the account
    /// key the first time the account is opened. It moves rather than copies, so a second
    /// account with that email shows "Not synced yet" until its own first sync instead of
    /// another account's time.
    init(accountID: String, legacyEmail: String?, defaults: UserDefaults = AppDefaults.store) {
        let key = Self.accountKey(accountID)
        if defaults.object(forKey: key) == nil, let legacyEmail {
            let legacyKey = Self.keyPrefix + legacyEmail.lowercased()
            if let legacy = defaults.string(forKey: legacyKey) {
                defaults.set(legacy, forKey: key)
                defaults.removeObject(forKey: legacyKey)
            }
        }
        self.key      = key
        self.defaults = defaults
    }

    /// - Parameters:
    ///   - email: The account email used to scope the UserDefaults key. Lowercased before use
    ///     to match the Bitwarden server's email normalisation convention, so different
    ///     casings of the same address map to a single key.
    ///   - defaults: The `UserDefaults` suite to write to. Defaults to `.standard`.
    ///     Pass a test-suite instance in unit tests to avoid polluting real defaults.
    init(email: String, defaults: UserDefaults = AppDefaults.store) {
        self.key      = Self.keyPrefix + email.lowercased()
        self.defaults = defaults
    }

    // MARK: - SyncTimestampRepository

    /// Returns the stored timestamp synchronously.
    ///
    /// `nonisolated` so callers on any actor (including `@MainActor` ViewModels) can
    /// read without `await`. `UserDefaults` reads are documented as thread-safe by Apple.
    nonisolated var lastSyncDate: Date? {
        guard let raw = defaults.string(forKey: key) else { return nil }
        return Self.formatter.date(from: raw)
    }

    /// Persists the current date as the last successful sync timestamp.
    ///
    /// `nonisolated` so callers on any actor (including `@MainActor` ViewModels) can invoke
    /// this synchronously without `await`, satisfying the non-isolated protocol requirement.
    /// `defaults` and `key` are `nonisolated(unsafe)` immutable lets, safe to access here.
    /// `UserDefaults.set` is thread-safe per Apple's documentation.
    ///
    /// Call only on the sync success path. Error paths MUST NOT call this — the stored
    /// value must always reflect the last *successful* sync.
    nonisolated func recordSuccessfulSync() {
        let iso = Self.formatter.string(from: Date())
        defaults.set(iso, forKey: key)
        // §V Observability: log that a sync timestamp was recorded. Timestamp is non-sensitive.
        // Local Logger allocation required because the actor-isolated `logger` property is not
        // accessible from a nonisolated context. os.Logger is a lightweight struct — no cost.
        Logger(subsystem: "com.vaultpass", category: "SyncTimestampRepository")
            .info("Sync timestamp recorded: \(iso, privacy: .public)")
    }
}
