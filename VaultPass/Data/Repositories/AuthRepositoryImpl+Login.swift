import CryptoKit
import Foundation
import LocalAuthentication
import os.log

// Password sign-in and KDF downgrade protection.
// Split out of AuthRepositoryImpl.swift; stored state and shared helpers stay there.
extension AuthRepositoryImpl {
    // MARK: - Login

    func loginWithPassword(email: String, masterPassword: Data) async throws -> LoginResult {
        logger.info("Login attempt for \(email, privacy: .private)")
        guard let env = serverEnvironment else {
            throw AuthError.serverUnreachable
        }

        // Step 1: Fetch KDF params.
        logger.info("Step 1: fetching KDF params for \(email, privacy: .private)")
        let preLogin   = try await apiClient.preLogin(email: email)
        let kdfParams  = preLogin.kdfParams
        if DebugConfig.isEnabled {
            logger.debug("[debug] KDF params → type=\(String(describing: kdfParams.type), privacy: .public) iterations=\(kdfParams.iterations, privacy: .public) memory=\(kdfParams.memory.map(String.init) ?? "nil", privacy: .public) parallelism=\(kdfParams.parallelism.map(String.init) ?? "nil", privacy: .public)")
        }
        // Before anything is derived from the password (and sent as the login hash).
        try await acceptKdf(kdfParams, email: email, environment: env)

        // Step 2: Derive master key locally — never sent to server.
        // `masterPassword` is `Data` so we can zero it after the KDF call (Constitution §III).
        logger.info("Step 2: deriving master key (KDF)")
        let masterKey  = try await crypto.makeMasterKey(
            password: masterPassword,
            email:    email.lowercased(),
            kdf:      kdfParams
        )
        if DebugConfig.isEnabled {
            logger.debug("[debug] master key derived (\(masterKey.count, privacy: .public) bytes)")
        }

        // Step 3: Stretch master key into separate enc + mac keys (HKDF).
        logger.info("Step 3: stretching master key (HKDF)")
        let stretched  = try await crypto.stretchKey(masterKey: masterKey)
        if DebugConfig.isEnabled {
            logger.debug("[debug] stretched key: encKey=\(stretched.encryptionKey.count, privacy: .public) bytes, macKey=\(stretched.macKey.count, privacy: .public) bytes")
        }

        // Step 4: Compute server authentication hash.
        // Per Bitwarden Security Whitepaper §4 + RFC 8018 §5.2 (PBKDF2):
        // A second PBKDF2 round is applied over the masterKey using the plaintext
        // password as input, producing a value the server can verify without storing —
        // or ever receiving — the raw master key. The master key never leaves the device.
        logger.info("Step 4: computing server authentication hash")
        let serverHash = try await crypto.makeServerHash(
            masterKey: masterKey,
            password:  masterPassword
        )
        if DebugConfig.isEnabled {
            logger.debug("[debug] server hash computed (\(serverHash.count, privacy: .public) chars)")
        }

        // Step 5: Request identity token.
        logger.info("Step 5: requesting identity token")
        let deviceId   = try deviceIdentifier()
        let tokenResp: TokenResponse
        do {
            tokenResp = try await apiClient.identityToken(
                email:             email,
                passwordHash:      serverHash,
                deviceIdentifier:  deviceId,
                twoFactorToken:    nil,
                twoFactorProvider: nil,
                twoFactorRemember: false
            )
        } catch let err as IdentityTokenError {
            switch err {
            case .twoFactorRequired(let providers):
                pendingTwoFactor = PendingTwoFactor(
                    email:         email,
                    passwordHash:  serverHash,
                    kdfParams:     kdfParams,
                    stretchedKeys: stretched,
                    deviceId:      deviceId
                )
                logger.info("2FA required")
                return .requiresTwoFactor(twoFactorMethod(from: providers))
            case .twoFactorCodeInvalid:
                logger.error("Login failed: \(AuthError.invalidTwoFactorCode.localizedDescription, privacy: .public)")
                throw AuthError.invalidTwoFactorCode
            case .invalidCredentials:
                logger.error("Login failed: \(AuthError.invalidCredentials.localizedDescription, privacy: .public)")
                throw AuthError.invalidCredentials
            }
        }

        if let providers = tokenResp.twoFactorProviders, !providers.isEmpty {
            // Server returned a 2FA challenge inside a 200 response (test-mock path).
            pendingTwoFactor = PendingTwoFactor(
                email:         email,
                passwordHash:  serverHash,
                kdfParams:     kdfParams,
                stretchedKeys: stretched,
                deviceId:      deviceId
            )
            logger.info("2FA required")
            return .requiresTwoFactor(twoFactorMethod(from: providers))
        }

        // Step 6: Finalize the session with the token response.
        logger.info("Step 6: finalizing session")
        if DebugConfig.isEnabled {
            logger.debug("[debug] token response fields present → key=\(tokenResp.key != nil, privacy: .public) kdf=\(tokenResp.kdf != nil, privacy: .public) userId=\(tokenResp.userId != nil, privacy: .public) email=\(tokenResp.email != nil, privacy: .public) refreshToken=\(tokenResp.refreshToken != nil, privacy: .public)")
        }
        let account = try await finalizeSession(
            tokenResp:    tokenResp,
            stretched:    stretched,
            kdfParams:    kdfParams,
            environment:  env
        )
        rememberKdf(kdfParams, email: email, environment: env)
        logger.info("Login succeeded")
        return .success(account)
    }

    func loginWithTOTP(code: String, rememberDevice: Bool) async throws -> Account {
        logger.info("Submitting TOTP code")
        guard let pending = pendingTwoFactor,
              let env     = serverEnvironment else {
            throw AuthError.invalidCredentials
        }

        let tokenResp: TokenResponse
        do {
            tokenResp = try await apiClient.identityToken(
                email:             pending.email,
                passwordHash:      pending.passwordHash,
                deviceIdentifier:  pending.deviceId,
                twoFactorToken:    code,
                twoFactorProvider: 0,   // authenticatorApp
                twoFactorRemember: rememberDevice
            )
        } catch let err as IdentityTokenError {
            switch err {
            case .twoFactorCodeInvalid:
                logger.error("Login failed: \(AuthError.invalidTwoFactorCode.localizedDescription, privacy: .public)")
                throw AuthError.invalidTwoFactorCode
            case .invalidCredentials:
                logger.error("Login failed: \(AuthError.invalidTwoFactorCode.localizedDescription, privacy: .public)")
                throw AuthError.invalidTwoFactorCode   // TOTP wrong code maps to same user-visible error
            case .twoFactorRequired:
                logger.error("Login failed: \(AuthError.invalidTwoFactorCode.localizedDescription, privacy: .public)")
                throw AuthError.invalidTwoFactorCode
            }
        }

        pendingTwoFactor = nil
        logger.info("TOTP accepted")
        let account = try await finalizeSession(
            tokenResp:   tokenResp,
            stretched:   pending.stretchedKeys,
            kdfParams:   pending.kdfParams,
            environment: env
        )
        rememberKdf(pending.kdfParams, email: pending.email, environment: env)
        return account
    }

    // MARK: - KDF downgrade protection

    /// Keychain name of the last accepted KDF parameters for one account on one server.
    /// Hashed so the item name carries neither the email nor the server address.
    static func kdfPinKey(email: String, environment: ServerEnvironment) -> String {
        let identity = environment.base.absoluteString.lowercased() + "\n"
            + email.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let digest = SHA256.hash(data: Data(identity.utf8)).map { String(format: "%02x", $0) }.joined()
        return "bw.macos:kdfAccepted:" + digest
    }

    /// - Security goal: the prelogin KDF parameters are unauthenticated. Below Bitwarden's
    ///   minimums nothing is derived (`KdfPolicy`); weaker than what this Mac last accepted
    ///   for the account needs the user's explicit confirmation (an attacker-run server
    ///   would otherwise get a cheaper hash to brute-force). Below the recommended PBKDF2
    ///   cost the user is warned but not blocked. First use is trusted.
    private func acceptKdf(_ kdf: KdfParams, email: String, environment: ServerEnvironment) async throws {
        guard KdfPolicy.meetsMinimum(kdf) else {
            logger.error("Prelogin KDF below the client minimum; login stopped before hashing")
            throw VaultPassCryptoServiceError.kdfTooWeak
        }
        let key = Self.kdfPinKey(email: email, environment: environment)
        let accepted: KdfParams?
        do {
            accepted = try JSONDecoder().decode(KdfParams.self, from: keychain.read(key: key))
        } catch KeychainError.itemNotFound {
            accepted = nil
        } catch {
            // Fail closed: without the pin a downgrade could not be noticed.
            logger.error("Reading the accepted KDF parameters failed: \(error.localizedDescription, privacy: .public)")
            throw error
        }
        if let accepted, KdfPolicy.isWeaker(kdf, than: accepted) {
            logger.notice("Prelogin KDF is weaker than the accepted parameters; asking the user")
            let request = SecurityConfirmation(
                title: "Weaker Password Protection",
                message: "The server now asks for weaker master password protection for this account "
                    + "(\(KdfPolicy.describe(accepted)) before, \(KdfPolicy.describe(kdf)) now). "
                    + "Continue only if you changed this yourself in the Bitwarden web vault; "
                    + "otherwise the server may be trying to make your password easier to guess.",
                confirmTitle: "Continue")
            guard let confirm = confirmSecurityChange, await confirm(request) else {
                throw CoreSecurityError.kdfDowngradeRejected
            }
        }
        if KdfPolicy.isBelowRecommended(kdf) {
            showSecurityWarning?("This account protects its master password with \(KdfPolicy.describe(kdf)), "
                + "fewer than Bitwarden's recommended \(KdfPolicy.pbkdf2RecommendedIterations.formatted()). "
                + "Increase the KDF iterations in the Bitwarden web vault (Account security > Keys).")
        }
    }

    /// Records the parameters a successful sign-in used. A failure only weakens the next
    /// downgrade check, so it is logged rather than failing a completed sign-in.
    private func rememberKdf(_ kdf: KdfParams, email: String, environment: ServerEnvironment) {
        do {
            try keychain.write(data: JSONEncoder().encode(kdf), key: Self.kdfPinKey(email: email, environment: environment))
        } catch {
            logger.error("Saving the accepted KDF parameters failed: \(error.localizedDescription, privacy: .public)")
        }
    }
}
