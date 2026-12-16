import Foundation

// MARK: - VerifyMasterPasswordUseCaseImpl

/// Delegates to `AuthRepository.verifyMasterPassword(_:)`, which owns the key comparison
/// and the throttling of failed attempts.
final class VerifyMasterPasswordUseCaseImpl: VerifyMasterPasswordUseCase {

    private let auth: any AuthRepository

    init(auth: any AuthRepository) {
        self.auth = auth
    }

    func execute(_ password: Data) async throws {
        try await auth.verifyMasterPassword(password)
    }
}
