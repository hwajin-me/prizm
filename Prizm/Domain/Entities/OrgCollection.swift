import Foundation

/// A Bitwarden collection belonging to an organization.
/// Produced by `SyncRepositoryImpl` from `RawCollection` (name decrypted with the org key).
/// Value type — safe to pass across layers without defensive copying.
///
/// Named `OrgCollection` to avoid shadowing the `Swift.Collection` protocol in files
/// that import this module.
nonisolated struct OrgCollection: Identifiable, Equatable, Hashable {
    let id: String
    let organizationId: String
    let name: String
    /// The user may read but not change items reached through this collection.
    var readOnly: Bool = false
    /// Passwords of items reached only through this collection are not shown to the user.
    var hidePasswords: Bool = false
}
