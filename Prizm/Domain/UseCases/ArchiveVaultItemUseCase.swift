import Foundation

/// Moves a vault item into or out of Archive (Bitwarden `archivedDate`), distinct from Trash:
/// archived items are kept and editable but leave All Items, search, Watchtower, Quick Access
/// and AutoFill. Implemented by `ArchiveVaultItemUseCaseImpl` in the Data layer.
protocol ArchiveVaultItemUseCase: AnyObject {
    /// - Throws: `VaultError.archiveUnsupported` when the server has no Archive.
    func execute(id: String, archived: Bool) async throws
}
