import Foundation

/// Delegates to `VaultRepository.setArchived(_:id:)`.
final class ArchiveVaultItemUseCaseImpl: ArchiveVaultItemUseCase {

    private let repository: any VaultRepository

    init(repository: any VaultRepository) {
        self.repository = repository
    }

    func execute(id: String, archived: Bool) async throws {
        try await repository.setArchived(archived, id: id)
    }
}
