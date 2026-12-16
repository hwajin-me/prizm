import Foundation

/// Parses the query on the caller and delegates matching to the vault store's index.
final class RankedSearchVaultUseCaseImpl: RankedSearchVaultUseCase {

    private let repository: any VaultSearchRepository

    init(repository: any VaultSearchRepository) {
        self.repository = repository
    }

    func execute(query: String, in selection: SidebarSelection) async throws -> [VaultItem] {
        try await search(query, in: selection, includeConcealed: false).items
    }

    func search(_ text: String, in selection: SidebarSelection,
                includeConcealed: Bool) async throws -> VaultSearchResults {
        try await repository.search(VaultSearchQuery(text), in: selection, includeConcealed: includeConcealed)
    }
}
