import Foundation
@testable import VaultPass

/// Search over a `VaultRepository` test double, for view model tests that need a working
/// `SearchVaultUseCase` but not the app's ranked search index (`RankedSearchVaultUseCaseImpl`
/// needs a `VaultSearchRepository`, which `MockVaultRepository` is not).
@MainActor
final class RepositorySearchVaultUseCase: SearchVaultUseCase {
    private let vault: any VaultRepository

    init(vault: any VaultRepository) {
        self.vault = vault
    }

    func execute(query: String, in selection: SidebarSelection) async throws -> [VaultItem] {
        if query.isEmpty { return try await vault.items(for: selection) }
        return try await vault.searchItems(query: query, in: selection)
    }
}
