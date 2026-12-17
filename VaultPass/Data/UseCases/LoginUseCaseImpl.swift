import Foundation
import os.log

// MARK: - LoginUseCaseImpl

/// Orchestrates the full account login flow:
///   1. Validate + set server URL.
///   2. Call `AuthRepository.loginWithPassword`.
///   3. If `.success`: call `SyncRepository.sync` to populate the vault.
///   4. If `.requiresTwoFactor`: return immediately — sync is deferred to after TOTP.
///
/// `SyncRepository.sync` is called here (not inside `AuthRepository`) to keep the
/// Domain layer orchestration visible and testable at the use-case level.
final class LoginUseCaseImpl: LoginUseCase {

    private(set) var latestSyncResult: SyncResult?
    private let auth: any AuthRepository
    private let sync: any SyncRepository

    private let logger = Logger(subsystem: "com.vaultpass", category: "LoginUseCase")

    init(auth: any AuthRepository, sync: any SyncRepository) {
        self.auth = auth
        self.sync = sync
    }

    func execute(serverURL: String, email: String, masterPassword: Data) async throws -> LoginResult {
        latestSyncResult = nil
        // Step 1: Validate URL (throws AuthError.invalidURL on failure).
        try auth.validateServerURL(serverURL)

        // Step 2: Configure server environment.
        let trimmed = serverURL.hasSuffix("/") ? String(serverURL.dropLast()) : serverURL
        guard let url = URL(string: trimmed) else { throw AuthError.invalidURL }
        let overrides = auth.serverEnvironment.flatMap { $0.base == url ? $0.overrides : nil }
        let environment = ServerEnvironment(base: url, overrides: overrides)
        try await auth.setServerEnvironment(environment)

        // Step 3: Attempt password login.
        logger.info("Attempting login for \(email, privacy: .private)")
        let result = try await auth.loginWithPassword(email: email, masterPassword: masterPassword)

        switch result {
        case .success:
            // Step 4: Sync vault immediately after successful login.
            // Sync is best-effort: if the server is temporarily unreachable the user
            // still lands in the vault browser showing items from the last sync.
            // Failing the entire login on a sync error would lock users out even when
            // the server is degraded — unacceptable for a password manager.
            logger.info("Login succeeded — starting vault sync")
            do {
                latestSyncResult = try await sync.sync(progress: { _ in })
            } catch SyncError.unauthorized {
                // The new session was revoked at once: drop the keys loaded by the login.
                await auth.lockVault()
                throw SyncError.unauthorized
            } catch is CancellationError {
                // Sign-in abandoned (lock or sign-out); the caller locks the loaded keys.
                throw CancellationError()
            } catch {
                logger.error("Post-login sync failed (non-fatal): \(error.localizedDescription, privacy: .public)")
            }
            return result

        case .requiresTwoFactor:
            // Sync is deferred until TOTP is accepted. At this point we have derived the
            // master key but do not yet have an access token, so a sync request would be
            // rejected with 401. The vault populates after completeTOTP succeeds below.
            logger.info("Login requires 2FA")
            return result
        }
    }

    func completeTOTP(code: String, rememberDevice: Bool) async throws -> Account {
        latestSyncResult = nil
        logger.info("Completing TOTP")
        let account = try await auth.loginWithTOTP(code: code, rememberDevice: rememberDevice)
        // Sync failure is non-fatal — show vault with whatever was synced (FR-049).
        do {
            latestSyncResult = try await sync.sync(progress: { _ in })
        } catch SyncError.unauthorized {
            await auth.lockVault()
            throw SyncError.unauthorized
        } catch is CancellationError {
            throw CancellationError()
        } catch {
            logger.error("Post-TOTP sync failed (non-fatal): \(error.localizedDescription, privacy: .public)")
        }
        return account
    }

    func cancelTOTP() {
        auth.cancelTwoFactor()
    }
}
