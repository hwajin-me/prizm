import Foundation

/// Confirms the master password of the unlocked session before a protected item is revealed
/// (master password re-prompt). Local only: no network request, and the session is never
/// unlocked, locked or otherwise changed.
protocol VerifyMasterPasswordUseCase {
    /// - Security goal: `password` is `Data` so the caller can zero the bytes afterwards
    ///   (Constitution §III).
    /// - Throws: `AuthError.invalidCredentials`, `.verificationRateLimited` or
    ///   `.verificationUnavailable`; see `AuthRepository.verifyMasterPassword(_:)`.
    func execute(_ password: Data) async throws
}
