import Foundation

/// Concrete implementation of `DownloadAttachmentUseCase`.
///
/// Resolves the cipher key internally via `VaultKeyService` so that raw key material
/// never surfaces to the Presentation layer (Constitution §II/§III). Forwards to
/// `AttachmentRepository.download` which fetches, decrypts, and returns the file bytes.
final class DownloadAttachmentUseCaseImpl: DownloadAttachmentUseCase {

    private let repository:      any AttachmentTransferRepository
    private let vaultKeyService: any VaultKeyService

    init(repository: any AttachmentTransferRepository, vaultKeyService: any VaultKeyService) {
        self.repository      = repository
        self.vaultKeyService = vaultKeyService
    }

    func execute(cipherId: String, attachment: Attachment) async throws -> Data {
        try await execute(cipherId: cipherId, attachment: attachment, progress: nil)
    }

    /// Streams to a private plaintext file; see `AttachmentRepositoryImpl.downloadToFile`.
    func executeToFile(cipherId: String, attachment: Attachment,
                       progress: TransferProgress?) async throws -> DecryptedFile {
        var cipherKey = try await vaultKeyService.cipherKey(for: cipherId)
        defer { cipherKey.wipe() }
        return try await repository.downloadToFile(cipherId: cipherId, attachment: attachment,
                                                   cipherKey: cipherKey, progress: progress)
    }

    func execute(cipherId: String, attachment: Attachment, progress: TransferProgress?) async throws -> Data {
        var cipherKey = try await vaultKeyService.cipherKey(for: cipherId)
        defer { cipherKey.wipe() }
        return try await repository.download(cipherId: cipherId, attachment: attachment,
                                             cipherKey: cipherKey, progress: progress)
    }
}
