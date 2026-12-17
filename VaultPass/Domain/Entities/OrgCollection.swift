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
    /// The user may rename and delete this collection and change its access (Bitwarden
    /// `CollectionDetailsResponseModel.Manage`), subject to `Organization.canEdit(_:)` and
    /// `canDelete(_:)`. Absent on older servers: false.
    var manage: Bool = false
}

/// Collections by ID, for permission checks that resolve every collection of every item
/// (list rows, bulk actions). Build it once when the collections change; a linear search per
/// collection ID was repeated for each item and each permission.
nonisolated struct CollectionIndex: Sendable {
    private let byID: [String: OrgCollection]

    init(_ collections: [OrgCollection]) {
        // The first of duplicate IDs wins, as the linear `first(where:)` search did.
        byID = Dictionary(collections.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
    }

    subscript(id: String) -> OrgCollection? { byID[id] }
}
