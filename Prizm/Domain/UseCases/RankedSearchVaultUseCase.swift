import Foundation

/// Store side of ranked search. The vault store owns the `VaultSearchIndex` because it owns the
/// decrypted items: the index is rebuilt with every change and emptied with every lock, and
/// the search runs on the store's actor, never on the main actor.
nonisolated protocol VaultSearchRepository: AnyObject, Sendable {
    /// Ranked items of `selection` matching `query`. With `includeConcealed`, terms may also
    /// match concealed values (see `VaultConcealedSearch`); such matches report only that a
    /// hidden field matched. An empty query returns the selection unchanged.
    func search(_ query: VaultSearchQuery, in selection: SidebarSelection,
                includeConcealed: Bool) async throws -> VaultSearchResults
}

/// Search with ranking and "Matched in …" details. `execute(query:in:)` stays available for
/// callers that only need the items (menu bar quick access).
protocol RankedSearchVaultUseCase: SearchVaultUseCase {
    func search(_ text: String, in selection: SidebarSelection,
                includeConcealed: Bool) async throws -> VaultSearchResults
}
