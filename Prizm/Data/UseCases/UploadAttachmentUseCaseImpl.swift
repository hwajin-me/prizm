import Foundation

/// Concrete implementation of `UploadAttachmentUseCase`.
///
/// Resolves the cipher key internally via `VaultKeyService` so that raw key material
/// never surfaces to the Presentation layer (Constitution §II/§III). Forwards to
/// `AttachmentRepository.upload` which performs all encryption and network I/O.
final class UploadAttachmentUseCaseImpl: UploadAttachmentUseCase {

    private let repository:      any AttachmentTransferRepository
    private let vaultKeyService: any VaultKeyService

    init(repository: any AttachmentTransferRepository, vaultKeyService: any VaultKeyService) {
        self.repository      = repository
        self.vaultKeyService = vaultKeyService
    }

    func execute(cipherId: String, fileName: String, data: Data) async throws -> Attachment {
        var cipherKey = try await vaultKeyService.cipherKey(for: cipherId)
        defer { cipherKey.wipe() }
        return try await repository.upload(cipherId: cipherId, fileName: fileName, data: data, cipherKey: cipherKey)
    }

    func execute(cipherId: String, fileName: String, fileURL: URL,
                 progress: TransferProgress?) async throws -> Attachment {
        var cipherKey = try await vaultKeyService.cipherKey(for: cipherId)
        defer { cipherKey.wipe() }
        return try await repository.upload(cipherId: cipherId, fileName: fileName, fileURL: fileURL,
                                           cipherKey: cipherKey, progress: progress)
    }
}
