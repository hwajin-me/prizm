import CryptoKit
import Foundation
import LocalAuthentication
import os.log

// MARK: - AuthRepositoryImpl

/// Concrete implementation of `AuthRepository`.
///
/// Orchestrates the full Bitwarden login flow:
///   1. POST `/accounts/prelogin` → KDF params
///   2. Derive master key (PBKDF2 or Argon2id) locally
///   3. POST `/connect/token` → access + refresh tokens
///   4. Decrypt encUserKey → vault symmetric keys
///   5. Unlock `PrizmCryptoServiceImpl` with vault keys
///   6. Persist tokens + metadata in Keychain
///
/// Two-factor flow: `loginWithPassword` returns `.requiresTwoFactor` and stores
/// pending state in-memory; `loginWithTOTP` completes the challenge.
///
/// Thread safety: all mutable state is read/written on the calling actor.
/// `@MainActor` annotation ensures single-threaded access during tests and UI.
@MainActor
final class AuthRepositoryImpl: AuthRepository, EmbeddedBiometricUnlock {

    // MARK: - Dependencies

    private let apiClient:  any PrizmAPIClientProtocol
    private let crypto:     any PrizmCryptoService
    private let keychain:   any KeychainService
    private let biometricKeychain: any BiometricKeychainService
    private let offlineCache: EncryptedVaultCache?
    private let itemHistory: (any ItemHistoryRepository)?
    private let credentialIdentities: CredentialIdentitySync?

    private let logger = Logger(subsystem: "com.prizm", category: "AuthRepository")

    // MARK: - Server configuration

    /// Purges decrypted stores and both key caches before any AutoFill I/O.
    var onVaultLocked: (@MainActor () async -> Void)?
    var onAccountChanged: (@MainActor @Sendable () -> Void)?
    /// Asks the user to accept a weaker security parameter (set by AppContainer; nil = refuse).
    var confirmSecurityChange: (@MainActor (SecurityConfirmation) async -> Bool)?
    /// Shows a non-blocking security warning (set by AppContainer).
    var showSecurityWarning: (@MainActor (String) -> Void)?
    private(set) var serverEnvironment: ServerEnvironment?

    // MARK: - Pending 2FA state
    // Set by loginWithPassword when the server requests 2FA; consumed by loginWithTOTP.

    private struct PendingTwoFactor {
        let email:         String
        let passwordHash:  String
        let kdfParams:     KdfParams
        // `var` so cancelTwoFactor() can zero the key buffers before releasing the struct
        // (Constitution §III). Swift ARC does not guarantee immediate deallocation on nil.
        var stretchedKeys: CryptoKeys
        let deviceId:      String
    }
    private var pendingTwoFactor: PendingTwoFactor?
    private var loadedUserId: String?
    private var unlockGeneration: UInt64 = 0

    // MARK: - Accounts

    /// User IDs signed in on this Mac (see `AccountRegistry`).
    let accountRegistry: AccountRegistry
    /// The account to return to when "Add Account" is cancelled.
    private var addingFromAccountID: String?
    private(set) var isAddingAccount = false
    /// Whether the active account enrolled Touch ID; nil for an account from before
    /// several accounts were supported, where the app-wide preference decides alone.
    /// Cached so `biometricUnlockAvailable` stays a keychain-free check.
    private var activeBiometricEnrolled: Bool?
    /// The account list as last loaded (launch, sign-in, switch). Sign-out uses it instead of
    /// reading the keychain, like `loadedUserId`.
    private var loadedAccountIDs: [String]?

    // MARK: - Init

    init(
        apiClient: any PrizmAPIClientProtocol,
        crypto:    any PrizmCryptoService,
        keychain:  any KeychainService,
        biometricKeychain: any BiometricKeychainService,
        offlineCache: EncryptedVaultCache? = nil,
        itemHistory: (any ItemHistoryRepository)? = nil,
        credentialIdentities: CredentialIdentitySync? = nil
    ) {
        self.apiClient = apiClient
        self.crypto    = crypto
        self.keychain  = keychain
        self.biometricKeychain = biometricKeychain
        self.offlineCache = offlineCache
        self.itemHistory = itemHistory
        self.credentialIdentities = credentialIdentities
        self.accountRegistry = AccountRegistry(keychain: keychain)
    }

    // MARK: - Server configuration

    func validateServerURL(_ urlString: String) throws {
        // Strip trailing slash for normalisation.
        let trimmed = urlString.hasSuffix("/") ? String(urlString.dropLast()) : urlString
        // Only HTTPS is permitted — Constitution §III requires all vault communication
        // to use TLS. Allowing http:// would expose the master password hash and tokens
        // to network interception even on "trusted" local networks.
        guard let url = URL(string: trimmed),
              url.scheme == "https",
              url.host != nil else {
            throw AuthError.invalidURL
        }
    }

    func setServerEnvironment(_ environment: ServerEnvironment) async throws {
        // While another account is being added, the signed-in accounts keep their local data.
        if !isAddingAccount, let stored = storedAccount(), stored.serverEnvironment != environment {
            LoginUsage.clear()
            SyncTimestampRepositoryImpl.clearAll()
            try await offlineCache?.wipe()
            try await itemHistory?.clearAll()
        }
        serverEnvironment = environment
        await apiClient.setBaseURL(environment.base)
    }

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
            throw PrizmCryptoServiceError.kdfTooWeak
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

    // MARK: - Two-factor

    func cancelTwoFactor() {
        // Explicitly zero the stretched key buffers before releasing the struct.
        // Setting pendingTwoFactor = nil alone does not guarantee immediate deallocation —
        // ARC may defer it. Zeroing the Data buffers in-place reduces the window during
        // which derived key material lives in the heap (Constitution §III).
        // Note: passwordHash (String) cannot be zeroed — String storage is immutable.
        // `pendingTwoFactor!` is used for the mutations rather than the local `pending`
        // copy produced by `if let` — zeroing `pending` would only zero the copy's CoW
        // buffer, not the stored struct's. In-place mutation through `pendingTwoFactor!`
        // is safe here because we verified non-nil one line above.
        pendingTwoFactor?.stretchedKeys.encryptionKey.wipe()
        pendingTwoFactor?.stretchedKeys.macKey.wipe()
        pendingTwoFactor = nil
        logger.info("Pending 2FA state cleared — stretched keys zeroed")
    }

    // MARK: - Master password re-prompt

    private var verificationInProgress = false
    private var nextVerification = Date.distantPast
    private var verificationFailures = 0

    /// Confirms that `password` is the master password of the unlocked session.
    ///
    /// - Security goal: someone at an unlocked Mac cannot reveal a re-prompt item without
    ///   the master password; guesses are throttled (2 s per consecutive failure, at most 30 s).
    /// - Algorithm: the same derivation as unlock — KDF (PBKDF2-SHA256 or Argon2id per
    ///   RFC 9106), HKDF stretch, then AES-256-CBC + HMAC-SHA256 unwrap of the stored user key
    ///   (Bitwarden Security Whitepaper §4). The unwrapped key is compared with the loaded
    ///   vault key in constant time. A wrong password fails the HMAC check of the unwrap.
    /// - Intentionally NOT done: no password hash or verifier is stored, and the session is
    ///   never unlocked or locked by this call. Failures that say nothing about the password
    ///   (vault locked, Keychain unreadable, legacy unauthenticated type-0 key) are reported
    ///   as `verificationUnavailable` and do not count towards throttling.
    func verifyMasterPassword(_ password: Data) async throws {
        guard !verificationInProgress, Date() >= nextVerification else { throw AuthError.verificationRateLimited }
        verificationInProgress = true
        defer { verificationInProgress = false }
        let generation = unlockGeneration
        var bytes = password
        defer { bytes.wipe() }

        // Session data and the loaded key; none of these failures judges the password.
        let email: String
        let kdf: KdfParams
        let encrypted: String
        var current: CryptoKeys
        do {
            let userID = try readString(key: KeychainKey.activeUserId)
            email = try account(for: userID).email
            let kdfJSON = try readString(key: KeychainKey.user(userID, "kdfParams"))
            kdf = try JSONDecoder().decode(KdfParams.self, from: Data(kdfJSON.utf8))
            encrypted = try readString(key: KeychainKey.user(userID, "encUserKey"))
            current = try await crypto.currentKeys()
        } catch {
            logger.error("Master password check unavailable: \(error.localizedDescription, privacy: .public)")
            throw AuthError.verificationUnavailable
        }
        defer {
            current.encryptionKey.wipe()
            current.macKey.wipe()
        }
        // Type-0 keys carry no MAC, so a wrong password cannot be told from a right one.
        guard encrypted.hasPrefix("2.") else { throw AuthError.verificationUnavailable }

        var master: Data
        var stretched: CryptoKeys
        do {
            master = try await crypto.makeMasterKey(password: bytes, email: email.lowercased(), kdf: kdf)
            stretched = try await crypto.stretchKey(masterKey: master)
        } catch {
            logger.error("Master password check could not derive a key: \(error.localizedDescription, privacy: .public)")
            throw AuthError.verificationUnavailable
        }
        defer {
            master.wipe()
            stretched.encryptionKey.wipe()
            stretched.macKey.wipe()
        }

        var matches = false
        do {
            var derived = try await crypto.decryptSymmetricKey(encUserKey: encrypted, stretchedKeys: stretched)
            defer {
                derived.encryptionKey.wipe()
                derived.macKey.wipe()
            }
            // Fixed key lengths; visit every byte regardless of the first mismatch.
            if derived.encryptionKey.count == current.encryptionKey.count,
               derived.macKey.count == current.macKey.count {
                var difference: UInt8 = 0
                for (a, b) in zip(derived.encryptionKey, current.encryptionKey) { difference |= a ^ b }
                for (a, b) in zip(derived.macKey, current.macKey) { difference |= a ^ b }
                matches = difference == 0
            }
        } catch {
            // The HMAC check of the unwrap failed: wrong password.
            matches = false
        }
        // Locked or re-unlocked meanwhile: the comparison no longer describes this session.
        guard generation == unlockGeneration, !Task.isCancelled else { throw AuthError.verificationUnavailable }
        guard matches else {
            verificationFailures += 1
            nextVerification = Date().addingTimeInterval(min(30, Double(verificationFailures * 2)))
            throw AuthError.invalidCredentials
        }
        verificationFailures = 0
        nextVerification = .distantPast
    }

    // MARK: - Unlock

    /// Unlocks offline: verifies the password by AES-256-CBC/HMAC-SHA256 user-key unwrap
    /// (Bitwarden Whitepaper §4). Unauthenticated legacy type-0 keys cannot verify passwords.
    /// No password verifier/hash is persisted or compared during offline unlock.
    func unlockWithPassword(_ masterPassword: Data) async throws -> Account {
        let generation = unlockGeneration
        logger.info("Unlock attempt")
        let userId: String
        do {
            userId = try readString(key: KeychainKey.activeUserId)
        } catch {
            logger.error("No active user ID in Keychain: \(error.localizedDescription, privacy: .public)")
            throw AuthError.invalidCredentials
        }

        // Read account data (email, name, serverEnvironment) once via account(for:).
        // Previously email was also read directly below for use in makeMasterKey, producing
        // a duplicate read. Now account(for:) is called first and email is reused from it.
        let restoredAccount: Account
        do {
            restoredAccount = try account(for: userId)
        } catch {
            logger.error("Missing session data in Keychain: \(error.localizedDescription, privacy: .public)")
            throw AuthError.invalidCredentials
        }

        let kdfKey    = KeychainKey.user(userId, "kdfParams")
        let encKeyKey = KeychainKey.user(userId, "encUserKey")

        let kdfJSON: String
        let encUserKey: String
        do {
            kdfJSON    = try readString(key: kdfKey)
            encUserKey = try readString(key: encKeyKey)
        } catch {
            logger.error("Missing session data in Keychain: \(error.localizedDescription, privacy: .public)")
            throw AuthError.invalidCredentials
        }

        guard let kdfData = kdfJSON.data(using: .utf8) else {
            logger.error("KDF params not valid UTF-8")
            throw AuthError.invalidCredentials
        }
        let kdfParams: KdfParams
        do {
            kdfParams = try JSONDecoder().decode(KdfParams.self, from: kdfData)
        } catch {
            logger.error("KDF params decode failed: \(error.localizedDescription, privacy: .public)")
            throw AuthError.invalidCredentials
        }

        if DebugConfig.isEnabled {
            logger.debug("[debug] unlock: KDF type=\(String(describing: kdfParams.type), privacy: .public) iterations=\(kdfParams.iterations, privacy: .public) encUserKey prefix=\(String(encUserKey.prefix(2)), privacy: .public)")
        }
        // `masterPassword` is already `Data`; pass directly to KDF (Constitution §III).
        guard encUserKey.hasPrefix("2.") else { throw AuthError.invalidCredentials }
        var masterKey  = try await crypto.makeMasterKey(
            password: masterPassword,
            email:    restoredAccount.email.lowercased(),
            kdf:      kdfParams
        )
        defer { masterKey.wipe() }
        var stretched = try await crypto.stretchKey(masterKey: masterKey)
        defer {
            stretched.encryptionKey.wipe()
            stretched.macKey.wipe()
        }
        var vaultKeys: CryptoKeys
        do {
            vaultKeys = try await crypto.decryptSymmetricKey(encUserKey: encUserKey, stretchedKeys: stretched)
        } catch {
            throw AuthError.invalidCredentials
        }
        defer {
            vaultKeys.encryptionKey.wipe()
            vaultKeys.macKey.wipe()
        }
        guard generation == unlockGeneration, !Task.isCancelled else { throw SyncError.sessionChanged }
        await crypto.unlockWith(keys: vaultKeys)
        guard generation == unlockGeneration, !Task.isCancelled else {
            await crypto.lockVault()
            throw SyncError.sessionChanged
        }

        // Restore API client state so the post-unlock sync can make authenticated requests.
        // Both baseURL and accessToken are nil on a fresh app launch until restored here.
        serverEnvironment = restoredAccount.serverEnvironment
        await apiClient.setBaseURL(restoredAccount.serverEnvironment.base)

        if let accessToken = try? readString(key: KeychainKey.user(userId, "accessToken")) {
            await apiClient.setAccessToken(accessToken)
            if DebugConfig.isEnabled {
                logger.debug("[debug] unlock: baseURL and access token restored to API client")
            }

        } else {
            logger.error("Unlock: access token not found in Keychain — sync will fail with 401")
        }

        logger.info("Unlock succeeded")
        await MainActor.run {
            NotificationCenter.default.post(name: .vaultDidUnlock, object: nil)
        }
        return restoredAccount
    }

    private var tokenRefreshTask: Task<Void, Error>?
    private var tokenRefreshID: UUID?
    /// The account whose refresh `tokenRefreshTask` runs; it may no longer be active.
    private var tokenRefreshAccount: String?
    /// Rotated refresh tokens that the keychain refused to store, per account. The server has
    /// already invalidated the stored one, so using that again would sign the account out.
    private var unsavedRefreshTokens: [String: String] = [:]

    /// The refresh behind every authenticated request (see `PrizmAPIClientImpl`). Runs only for
    /// the unlocked session that sent the rejected request.
    func refreshUnlockedSessionToken(rejected: String) async throws {
        let lockGeneration = unlockGeneration
        guard await crypto.isUnlocked, lockGeneration == unlockGeneration else { throw SyncError.sessionChanged }
        try await refreshSessionToken(replacing: rejected)
        guard lockGeneration == unlockGeneration else { throw SyncError.sessionChanged }
    }

    /// One refresh shared by concurrent callers; only invalid_grant revokes a session.
    ///
    /// The refresh runs to completion even when every caller stops waiting (lock, cancelled
    /// sync): a server that rotates refresh tokens invalidates the old one as soon as it
    /// answers, so abandoning the response would make the next refresh fail with
    /// invalid_grant and sign the user out. A caller that is cancelled stops waiting at once,
    /// so a hung request cannot hold the lock screen. Only sign-out cancels the request.
    ///
    /// - Parameter rejected: The token the server refused. When the Keychain already holds a
    ///   newer one, another caller finished the refresh and no request is sent.
    func refreshSessionToken(replacing rejected: String? = nil) async throws {
        let generation = await crypto.sessionGeneration
        // No suspension from here until the task is stored: a second refresh must neither start
        // in parallel nor use a refresh token that the first one already rotated.
        // A refresh still running for an account that is no longer active (an account switch
        // does not cancel it) finishes first; one for the active account is shared.
        while let running = tokenRefreshTask {
            if tokenRefreshAccount == (try? readString(key: KeychainKey.activeUserId)) {
                return try await Self.awaitShared(running)
            }
            _ = try? await Self.awaitShared(running)
            try Task.checkCancellation()
        }
        guard let userId = try? readString(key: KeychainKey.activeUserId),
              let refreshToken = unsavedRefreshTokens[userId]
                ?? (try? readString(key: KeychainKey.user(userId, "refreshToken"))) else {
            throw SyncError.networkUnavailable
        }
        if unsavedRefreshTokens[userId] == nil, let rejected, let current = try? readString(key: KeychainKey.user(userId, "accessToken")), current != rejected {
            return await restoreAPIAccessToken()
        }
        let lockGeneration = unlockGeneration
        let id = UUID()
        let task = Task { [self] in
            defer {
                if tokenRefreshID == id { tokenRefreshTask = nil; tokenRefreshID = nil; tokenRefreshAccount = nil }
            }
            do {
                let tokens = try await apiClient.refreshAccessToken(refreshToken: refreshToken)
                // The server may already have rotated the refresh token: keep it for this
                // account even after a switch, or returning to it would need a new sign-in.
                // A signed-out account is gone from the list; its tokens are dropped.
                guard accountRegistry.accountIDs().contains(userId) else {
                    await restoreAPIAccessToken()
                    throw SyncError.sessionChanged
                }
                // Persist the rotated refresh token first, even after a lock: the session
                // (and its Keychain tokens) survives lock/unlock.
                let rotated = tokens.refreshToken ?? refreshToken
                unsavedRefreshTokens[userId] = rotated
                do {
                    try writeString(rotated, key: KeychainKey.user(userId, "refreshToken"))
                    try writeString(tokens.accessToken, key: KeychainKey.user(userId, "accessToken"))
                    unsavedRefreshTokens[userId] = nil
                } catch {
                    // The API client already uses the new access token, so the request goes on.
                    // The next refresh uses the token kept in memory and stores its successor.
                    logger.error("Rotated session tokens could not be stored; kept in memory")
                }
                guard (try? readString(key: KeychainKey.activeUserId)) == userId else {
                    // Switched account meanwhile: the API client received this account's new
                    // token; put back the active session's token (none while it is locked).
                    await restoreAPIAccessToken()
                    throw SyncError.sessionChanged
                }
                // The vault locked while the request was in flight. Still locked: hold no token.
                // Unlocked again: replace the old token that the unlock restored.
                if lockGeneration != unlockGeneration { await restoreAPIAccessToken() }
            } catch APIError.httpError(let status, let body) {
                guard await crypto.sessionGeneration == generation else { throw SyncError.sessionChanged }
                if (status == 400 || status == 401),
                   let data = body.data(using: .utf8),
                   let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                   object["error"] as? String == "invalid_grant" {
                    throw SyncError.unauthorized
                }
                throw SyncError.networkUnavailable
            }
        }
        tokenRefreshTask = task
        tokenRefreshID = id
        tokenRefreshAccount = userId
        try await Self.awaitShared(task)
    }

    /// Sets the API client's bearer token to the one of the current unlocked session,
    /// or clears it when no session is unlocked.
    private func restoreAPIAccessToken() async {
        if await crypto.isUnlocked,
           let userId = try? readString(key: KeychainKey.activeUserId),
           let token = try? readString(key: KeychainKey.user(userId, "accessToken")) {
            let lockGeneration = unlockGeneration
            await apiClient.setAccessToken(token)
            // A lock during the call above may have cleared the token before it was set.
            if lockGeneration != unlockGeneration, !(await crypto.isUnlocked) { await apiClient.clearAccessToken() }
        } else {
            await apiClient.clearAccessToken()
        }
    }

    /// Waits for `task` without cancelling it; a cancelled caller stops waiting immediately
    /// and receives `CancellationError`. `Task.value` alone would keep waiting.
    nonisolated private static func awaitShared(_ task: Task<Void, Error>) async throws {
        let gate = ResumeOnce()
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
                gate.install(continuation)
                Task { gate.resolve(await task.result) }
            }
        } onCancel: {
            gate.resolve(.failure(CancellationError()))
        }
    }

    // MARK: - Session

    func storedAccount() -> Account? {
        guard let userId = try? readString(key: KeychainKey.activeUserId) else {
            logger.debug("No stored account — activeUserId not found")
            return nil
        }
        activeBiometricEnrolled = biometricEnrollment(for: userId)
        // Also adopts an account signed in before several accounts were supported.
        loadedAccountIDs = accountRegistry.accountIDs()
        do {
            return try account(for: userId)
        } catch {
            logger.error("Failed to reconstruct account for stored userId: \(error.localizedDescription, privacy: .public)")
            return nil
        }
    }

    /// Signs out the active account. Other signed-in accounts stay: the next one becomes
    /// active (locked), and only the signed-out account's tokens and keys are removed.
    func signOut() async throws {
        unlockGeneration &+= 1
        await crypto.lockVault()
        await onVaultLocked?()
        // Only this account's refresh is cancelled; another account's may still be saving
        // that account's rotated token.
        // An unreadable keychain throws `AccountError.storageUnavailable` here, before anything
        // is removed: a guess at the signing-out account could wipe every other account.
        let activeID = try loadedUserId ?? accountRegistry.activeID()
        let refreshing = tokenRefreshAccount
        if refreshing == nil || refreshing == activeID {
            tokenRefreshTask?.cancel()
            _ = await tokenRefreshTask?.result
        }
        logger.info("Signing out — clearing session data")
        if let id = activeID { unsavedRefreshTokens[id] = nil }
        isAddingAccount = false
        addingFromAccountID = nil
        // Prefer the loaded identity: sign-out should not need a credential read. Launch
        // loads the account outside this repository, so fall back to the account list then;
        // guessing "last account" would delete every other account's sign-in.
        let signingOut = activeID
        let remaining = signingOut.map { id in (loadedAccountIDs ?? accountRegistry.accountIDs()).filter { $0 != id } } ?? []
        var deletionError: Error?
        do {
            if remaining.isEmpty {
                LoginUsage.clear()
                SyncTimestampRepositoryImpl.clearAll()
            } else if let signingOut {
                // The email only names a timestamp an earlier version wrote; an unreadable
                // email leaves at most that display-only date behind.
                SyncTimestampRepositoryImpl.clear(accountID: signingOut,
                                                  email: try? readString(key: KeychainKey.user(signingOut, "email")))
            }
            // One snapshot slot, written by the active account: it is this account's.
            try await offlineCache?.wipe()
        } catch {
            // Continue credential removal even when offline storage cannot be wiped.
            deletionError = error
        }
        do {
            // Each account has its own history; the others keep theirs.
            if remaining.isEmpty { try await itemHistory?.clearAll() }
            else if let signingOut { try await itemHistory?.clear(accountID: signingOut) }
        } catch {
            deletionError = deletionError ?? error
        }
        if let userId = signingOut {
            do {
                try biometricKeychain.deleteBiometric(key: KeychainKey.biometricVaultKey(userId))
                if !remaining.contains(where: { biometricEnrollment(for: $0) == true }) {
                    AppDefaults.store.set(false, forKey: "biometricUnlockEnabled")
                }
            } catch { deletionError = deletionError ?? error }
        }

        if let userId = signingOut, let next = remaining.first {
            // Point at the next account first: an interrupted sign-out never leaves the
            // signed-out account active. Deleting `activeUserId` would remove every account.
            do { try writeString(next, key: KeychainKey.activeUserId) }
            catch { deletionError = error }
            deletionError = removeAccountEntries(userId) ?? deletionError
        } else {
            // Last account: delete the consolidated session before any reads or per-key
            // mutations. A failure must reach the caller rather than reporting a completed sign-out.
            do { try keychain.delete(key: KeychainKey.activeUserId) }
            catch { deletionError = error }
            // The list went with the consolidated item; rewriting it would recreate that item.
            if let userId = signingOut {
                deletionError = removeAccountEntries(userId, updatingList: false) ?? deletionError
            }
            loadedUserId = nil
        }

        // Use self.lockVault() rather than crypto.lockVault() directly so that the
        // .vaultDidLock notification is posted — ItemEditViewModel observes it to
        // dismiss any open edit sheet and clear the plaintext DraftVaultItem (§III).
        await lockVault()

        // Clear the bearer token from the API client's memory so it cannot be read
        // from a heap dump after sign-out (Constitution §III).
        await apiClient.clearAccessToken()

        loadedAccountIDs = remaining.isEmpty ? nil : remaining
        if let next = remaining.first, let account = try? account(for: next) {
            serverEnvironment = account.serverEnvironment
            await apiClient.setBaseURL(account.serverEnvironment.base)
            activeBiometricEnrolled = biometricEnrollment(for: next)
        } else {
            serverEnvironment = nil
            activeBiometricEnrolled = nil
        }
        await onAccountChanged?()
        pendingTwoFactor  = nil
        if let deletionError { throw deletionError }
    }

    /// Per-account entries removed at sign-out. The accepted-KDF and organization-key pins
    /// stay on purpose: they protect the next sign-in to the same account.
    private static let accountEntrySuffixes = ["accessToken", "refreshToken", "encUserKey", "kdfParams",
                                               "email", "name", "serverEnvironment", "biometricUnlock", "avatarColor"]

    /// Deletes one account's entries and its place in the account list; returns the first failure.
    private func removeAccountEntries(_ userId: String, updatingList: Bool = true) -> Error? {
        var failure: Error?
        for suffix in Self.accountEntrySuffixes {
            do { try keychain.delete(key: KeychainKey.user(userId, suffix)) }
            catch KeychainError.itemNotFound { continue }
            catch { failure = failure ?? error }
        }
        if updatingList {
            do { try accountRegistry.remove(userId) }
            catch { failure = failure ?? error }
        }
        return failure
    }

    /// The Touch ID enrollment recorded for an account; nil when none was recorded
    /// (an account from the single-account version).
    private func biometricEnrollment(for userId: String) -> Bool? {
        guard let data = try? keychain.read(key: KeychainKey.user(userId, "biometricUnlock")) else { return nil }
        return String(decoding: data, as: UTF8.self) == "1"
    }

    // MARK: - Lock

    func lockVault() async {
        unlockGeneration &+= 1
        await crypto.lockVault()
        await onVaultLocked?()
        // A token refresh in flight is not awaited: it may hang until the request times
        // out, and it clears the bearer token itself if it finishes while locked.
        await apiClient.clearAccessToken()
        do { try await offlineCache?.revokeCredentials() }
        catch { logger.error("AutoFill revocation could not be persisted") }
        await credentialIdentities?.clear()
        // Notify any open edit sheets to dismiss immediately (no confirmation prompt).
        // Posted on the main queue because subscribers are @MainActor UI components.
        await MainActor.run {
            NotificationCenter.default.post(name: .vaultDidLock, object: nil)
        }
    }

    // MARK: - Biometric unlock

    var deviceBiometricCapable: Bool {
        var error: NSError?
        let capable = LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error)
        logBiometricAvailabilityFailure(error)
        return capable
    }

    var biometricUnlockAvailable: Bool {
        // Fast synchronous check for UI binding (design Decision 5).
        // Actual Keychain item existence is verified only inside unlockWithBiometrics().
        guard AppDefaults.store.bool(forKey: "biometricUnlockEnabled"), activeBiometricEnrolled != false else { return false }
        var error: NSError?
        let available = LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error)
        logBiometricAvailabilityFailure(error)
        return available
    }

    /// Logs the `NSError` discarded by `canEvaluatePolicy` so the reason biometrics are
    /// considered unavailable is diagnosable (#67), instead of collapsing it to a bare
    /// `Bool`. Skips the routine device states (no hardware, no enrollment, no passcode
    /// set) — those are normal, not failures, and would otherwise log on every render.
    private func logBiometricAvailabilityFailure(_ error: NSError?) {
        guard let error else { return }
        if let laError = error as? LAError {
            switch laError.code {
            case .biometryNotAvailable, .biometryNotEnrolled, .passcodeNotSet:
                return
            default:
                break
            }
        }
        logger.error("Biometric availability check failed: \(error.localizedDescription, privacy: .public)")
    }

    func enableBiometricUnlock() async throws {
        // Guard: vault must be unlocked — keys must be in memory (spec requirement).
        guard await crypto.isUnlocked else {
            throw AuthError.biometricUnavailable
        }
        let keys = try await crypto.currentKeys()
        let data = keys.toData()
        guard let userId = try? readString(key: KeychainKey.activeUserId) else {
            throw AuthError.biometricUnavailable
        }
        try biometricKeychain.writeBiometric(
            data: data,
            key: KeychainKey.biometricVaultKey(userId)
        )
        try writeString("1", key: KeychainKey.user(userId, "biometricUnlock"))
        activeBiometricEnrolled = true
        AppDefaults.store.set(true, forKey: "biometricUnlockEnabled")
        logger.info("Biometric unlock enabled")
    }

    func disableBiometricUnlock() async throws {
        let userId = try readString(key: KeychainKey.activeUserId)
        try biometricKeychain.deleteBiometric(key: KeychainKey.biometricVaultKey(userId))
        activeBiometricEnrolled = false
        if accountRegistry.accountIDs().count > 1 {
            try writeString("0", key: KeychainKey.user(userId, "biometricUnlock"))
        }
        // The app-wide preference stays on while another account still uses Touch ID.
        let othersEnrolled = accountRegistry.accountIDs().contains { $0 != userId && biometricEnrollment(for: $0) == true }
        if !othersEnrolled { AppDefaults.store.set(false, forKey: "biometricUnlockEnabled") }
        logger.info("Biometric unlock disabled")
    }

    func unlockWithBiometrics() async throws -> Account {
        let generation = unlockGeneration
        logger.info("Biometric unlock attempt")
        guard let userId = try? readString(key: KeychainKey.activeUserId) else {
            throw AuthError.biometricUnavailable
        }

        let restoredAccount: Account
        do {
            restoredAccount = try account(for: userId)
        } catch {
            logger.error("Missing session data for biometric unlock: \(error.localizedDescription, privacy: .public)")
            throw AuthError.biometricUnavailable
        }

        // Read the biometric Keychain item — evaluatePolicy runs inside readBiometric,
        // producing the inline Touch ID prompt (no security-agent modal).
        var keyData: Data
        do {
            keyData = try await biometricKeychain.readBiometric(
                key: KeychainKey.biometricVaultKey(userId)
            )
        } catch let error as KeychainError where error == .itemNotFound {
            // Keychain item deleted externally (Keychain Access, reinstall, etc.) —
            // NOT a fingerprint-change. Degrade silently: clear the flag and reset
            // the enrollment gate so re-enrollment is offered after next password unlock.
            // UnlockViewModel must NOT show an error for this case (spec §degradation).
            AppDefaults.store.set(false, forKey: "biometricUnlockEnabled")
            AppDefaults.store.set(false, forKey: "biometricEnrollmentPromptShown")
            throw AuthError.biometricItemNotFound
        } catch let laError as LAError {
            switch laError.code {
            case .userCancel, .systemCancel, .appCancel:
                // User cancelled — rethrow as errSecUserCanceled so UnlockViewModel re-arms.
                throw NSError(domain: NSOSStatusErrorDomain, code: Int(errSecUserCanceled))
            default:
                // Lockout or other LAError — surface error without clearing stored key.
                throw laError
            }
        } catch {
            // Legacy OSStatus errors from SecItemCopyMatching (e.g. .biometryCurrentSet
            // invalidation that surfaces as errSecAuthFailed on some OS versions).
            let nsError = error as NSError
            if nsError.domain == NSOSStatusErrorDomain {
                let status = OSStatus(nsError.code)
                if status == errSecUserCanceled || status == errSecAuthFailed {
                    throw error
                }
            }
            AppDefaults.store.set(false, forKey: "biometricUnlockEnabled")
            AppDefaults.store.set(false, forKey: "biometricEnrollmentPromptShown")
            throw AuthError.biometricInvalidated
        }

        // Deserialize CryptoKeys from the 64-byte blob (design Decision 1).
        defer { keyData.wipe() }
        guard var vaultKeys = CryptoKeys(data: keyData) else {
            logger.error("Biometric Keychain item has invalid format")
            throw AuthError.biometricUnavailable
        }

        defer {
            vaultKeys.encryptionKey.wipe()
            vaultKeys.macKey.wipe()
        }
        guard generation == unlockGeneration, !Task.isCancelled else { throw SyncError.sessionChanged }
        await crypto.unlockWith(keys: vaultKeys)
        guard generation == unlockGeneration, !Task.isCancelled else {
            await crypto.lockVault()
            throw SyncError.sessionChanged
        }

        // Restore API client state — same as unlockWithPassword().
        serverEnvironment = restoredAccount.serverEnvironment
        await apiClient.setBaseURL(restoredAccount.serverEnvironment.base)

        if let accessToken = try? readString(key: KeychainKey.user(userId, "accessToken")) {
            await apiClient.setAccessToken(accessToken)


        }

        logger.info("Biometric unlock succeeded")
        await MainActor.run {
            NotificationCenter.default.post(name: .vaultDidUnlock, object: nil)
        }
        return restoredAccount
    }

    // MARK: - EmbeddedBiometricUnlock

    /// Evaluates biometric policy on `context` then reads the vault key and unlocks.
    /// If `LAAuthenticationView` was paired with `context` before this call (via
    /// `EmbeddedTouchIDView`), `evaluatePolicy` routes inline — no modal appears.
    func unlockWithBiometrics(context: LAContext) async throws -> Account {
        let generation = unlockGeneration
        logger.info("Embedded biometric unlock attempt")
        guard let userId = try? readString(key: KeychainKey.activeUserId) else {
            throw AuthError.biometricUnavailable
        }

        let restoredAccount: Account
        do {
            restoredAccount = try account(for: userId)
        } catch {
            logger.error("Missing session data for embedded biometric unlock: \(error.localizedDescription, privacy: .public)")
            throw AuthError.biometricUnavailable
        }

        // readBiometric(key:context:) calls evaluatePolicy on the provided context.
        // Because LAAuthenticationView is paired with it, no modal appears.
        var keyData: Data
        do {
            keyData = try await biometricKeychain.readBiometric(
                key: KeychainKey.biometricVaultKey(userId),
                context: context
            )
        } catch let error as KeychainError where error == .itemNotFound {
            // Same silent-degradation path as the non-embedded overload above.
            AppDefaults.store.set(false, forKey: "biometricUnlockEnabled")
            AppDefaults.store.set(false, forKey: "biometricEnrollmentPromptShown")
            throw AuthError.biometricItemNotFound
        } catch {
            // Let LAError (cancel, lockout) propagate — caller handles re-arming.
            throw error
        }

        defer { keyData.wipe() }
        guard var vaultKeys = CryptoKeys(data: keyData) else {
            logger.error("Embedded biometric Keychain item has invalid format")
            throw AuthError.biometricUnavailable
        }

        defer {
            vaultKeys.encryptionKey.wipe()
            vaultKeys.macKey.wipe()
        }
        guard generation == unlockGeneration, !Task.isCancelled else { throw SyncError.sessionChanged }
        await crypto.unlockWith(keys: vaultKeys)
        guard generation == unlockGeneration, !Task.isCancelled else {
            await crypto.lockVault()
            throw SyncError.sessionChanged
        }
        serverEnvironment = restoredAccount.serverEnvironment
        await apiClient.setBaseURL(restoredAccount.serverEnvironment.base)

        if let accessToken = try? readString(key: KeychainKey.user(userId, "accessToken")) {
            await apiClient.setAccessToken(accessToken)

        }

        logger.info("Embedded biometric unlock succeeded")
        await MainActor.run {
            NotificationCenter.default.post(name: .vaultDidUnlock, object: nil)
        }
        return restoredAccount
    }

    // MARK: - Private helpers

    /// Completes a successful token exchange: decrypts vault key, stores credentials, returns Account.
    private func finalizeSession(
        tokenResp:   TokenResponse,
        stretched:   CryptoKeys,
        kdfParams:   KdfParams,
        environment: ServerEnvironment
    ) async throws -> Account {
        // Vaultwarden omits UserId/Email from the token response body (unlike the official
        // Bitwarden server, which includes them as PascalCase fields). Extract identity from
        // JWT claims instead: sub → userId, email → email, name → display name.
        // Trust model: the JWT was just issued by the user's own configured server over HTTPS
        // and is only used to read their own identity — not to make authorization decisions.
        // A malicious server could falsify these claims, but trusting the chosen server is
        // an explicit prerequisite of self-hosting. Signature verification is skipped for
        // this reason — see decodeJWTClaims for the full rationale.
        let jwtClaims = decodeJWTClaims(tokenResp.accessToken)
        let reportedUserID = tokenResp.userId ?? jwtClaims["sub"] as? String
        let email  = tokenResp.email  ?? jwtClaims["email"] as? String
        let name   = tokenResp.name   ?? jwtClaims["name"] as? String

        if DebugConfig.isEnabled {
            let jwtKeys = jwtClaims.keys.sorted().joined(separator: ", ")
            logger.debug("[debug] finalizeSession: body userId=\(tokenResp.userId != nil, privacy: .public) email=\(tokenResp.email != nil, privacy: .public) | JWT claims: [\(jwtKeys, privacy: .public)] | resolved userId=\(reportedUserID != nil, privacy: .public) email=\(email != nil, privacy: .public)")
        }

        guard let reportedUserID,
              let email,
              let encKey       = tokenResp.key,
              let accessToken  = tokenResp.accessToken.isEmpty ? nil : tokenResp.accessToken,
              let refreshToken = tokenResp.refreshToken else {
            logger.error("finalizeSession: missing required fields — userId=\(reportedUserID != nil, privacy: .public) email=\(email != nil, privacy: .public) key=\(tokenResp.key != nil, privacy: .public) accessTokenNonEmpty=\(!tokenResp.accessToken.isEmpty, privacy: .public) refreshToken=\(tokenResp.refreshToken != nil, privacy: .public)")
            throw AuthError.invalidCredentials
        }
        // The local ID tells apart accounts that two servers report with the same user UUID.
        let userId = accountRegistry.localID(serverUserID: reportedUserID,
                                             origin: AccountRegistry.origin(of: environment.base))
        logger.info("Session finalized for user \(userId, privacy: .private)")
        unsavedRefreshTokens[userId] = nil

        let previousID = try? readString(key: KeychainKey.activeUserId)
        let knownAccounts = accountRegistry.accountIDs()
        if let previousID, previousID != userId {
            if knownAccounts.contains(previousID) {
                // Another account signs in beside the previous one, which stays signed in.
                // Its vault must not stay decrypted next to this one (normally already locked
                // by `beginAddingAccount`); its local data stays for when it is used again.
                await onVaultLocked?()
                await credentialIdentities?.clear()
            } else {
                LoginUsage.clear()
                SyncTimestampRepositoryImpl.clearAll()
                try await offlineCache?.wipe()
                try await itemHistory?.clearAll()
                try await disableBiometricUnlock()
            }
        }

        // Decrypt the encrypted user key using the stretched master keys.
        if DebugConfig.isEnabled {
            logger.debug("[debug] decrypting encUserKey (type prefix: \(String(encKey.prefix(2)), privacy: .public))")
        }
        let vaultKeys = try await crypto.decryptSymmetricKey(
            encUserKey:    encKey,
            stretchedKeys: stretched
        )
        if DebugConfig.isEnabled {
            logger.debug("[debug] vault keys decrypted — encKey=\(vaultKeys.encryptionKey.count, privacy: .public) bytes, macKey=\(vaultKeys.macKey.count, privacy: .public) bytes")
        }
        await crypto.unlockWith(keys: vaultKeys)

        // Persist session data in Keychain.
        try writeString(userId,       key: KeychainKey.activeUserId)
        try writeString(accessToken,  key: KeychainKey.user(userId, "accessToken"))
        try writeString(refreshToken, key: KeychainKey.user(userId, "refreshToken"))
        try writeString(encKey,       key: KeychainKey.user(userId, "encUserKey"))
        try writeString(email,        key: KeychainKey.user(userId, "email"))
        if let name {
            try writeString(name,     key: KeychainKey.user(userId, "name"))
        }

        // Persist KDF params for offline unlock.
        let kdfJSON = try JSONEncoder().encode(kdfParams)
        try keychain.write(data: kdfJSON, key: KeychainKey.user(userId, "kdfParams"))

        // Persist server environment for unlock.
        let envJSON = try JSONEncoder().encode(environment)
        try keychain.write(data: envJSON, key: KeychainKey.user(userId, "serverEnvironment"))

        await apiClient.setAccessToken(accessToken)

        if !knownAccounts.contains(userId) {
            do {
                // An account added beside others has not enrolled Touch ID yet.
                if !knownAccounts.isEmpty { try writeString("0", key: KeychainKey.user(userId, "biometricUnlock")) }
                try accountRegistry.add(userId)
            } catch {
                // The account works as the active one (the registry always lists it); it is
                // only missing from the switcher while another account is active.
                logger.error("Recording the new account failed: \(error.localizedDescription, privacy: .public)")
            }
        }
        activeBiometricEnrolled = biometricEnrollment(for: userId)
        loadedAccountIDs = accountRegistry.accountIDs()
        isAddingAccount = false
        addingFromAccountID = nil

        await onAccountChanged?()
        return Account(
            userId:            userId,
            email:             email,
            name:              name,
            serverEnvironment: environment
        )
    }

    /// Reconstructs an `Account` from Keychain data for a known `userId`.
    private func account(for userId: String) throws -> Account {
        let email = try readString(key: KeychainKey.user(userId, "email"))
        let name  = try? readString(key: KeychainKey.user(userId, "name"))
        let envData = try keychain.read(key: KeychainKey.user(userId, "serverEnvironment"))

        let env: ServerEnvironment
        do {
            env = try JSONDecoder().decode(ServerEnvironment.self, from: envData)
        } catch {
            logger.error("Server environment decode failed: \(error.localizedDescription, privacy: .public)")
            throw AuthError.invalidCredentials
        }
        return Account(userId: userId, email: email, name: name, serverEnvironment: env)
    }

    /// Returns the persisted device identifier UUID, generating and storing one on first use.
    ///
    /// Per Bitwarden device registration requirements, each installation should present a
    /// stable UUID. Stored under `bw.macos:deviceIdentifier` (not per-user; shared across accounts).
    private func deviceIdentifier() throws -> String {
        do {
            return try readString(key: KeychainKey.deviceIdentifier)
        } catch {
            logger.debug("No device identifier — generating new UUID")
        }
        let newId = UUID().uuidString
        try writeString(newId, key: KeychainKey.deviceIdentifier)
        return newId
    }

    /// Reads a UTF-8 string from the Keychain.
    private func readString(key: String) throws -> String {
        let data = try keychain.read(key: key)
        guard let string = String(data: data, encoding: .utf8) else {
            throw AuthError.invalidCredentials
        }
        if key == KeychainKey.activeUserId { loadedUserId = string }
        return string
    }

    /// Writes a UTF-8 string to the Keychain.
    private func writeString(_ value: String, key: String) throws {
        guard let data = value.data(using: .utf8) else {
            throw AuthError.invalidCredentials
        }
        try keychain.write(data: data, key: key)
        if key == KeychainKey.activeUserId { loadedUserId = value }
    }

    /// Decodes the payload of a JWT access token without verifying the signature.
    ///
    /// Vaultwarden does not return `UserId` or `Email` in the token response body —
    /// they are present as standard JWT claims (`sub` = userId, `email` = email, `name` = name).
    ///
    /// - Security goal: extract the user's own identity fields from a freshly-issued token.
    /// - Why signature skip is safe: the token arrived over HTTPS from our configured server
    ///   moments ago and is only used to read `sub`/`email`/`name` for local Keychain storage.
    ///   It is never used for access-control or authorization decisions.
    /// - What this does NOT protect against: a compromised or malicious self-hosted server.
    ///   If the server issues a JWT with a falsified `sub`, we would store the wrong userId.
    ///   Defending against a malicious server is out of scope — the user chose to trust it.
    /// - Base64url decoding per RFC 7519 §3 (JWT compact serialization: header.payload.signature).
    ///
    /// - Parameter jwt: A dot-separated JWT string (`header.payload.signature`).
    /// - Returns: Decoded payload as a `[String: Any]` dictionary, or empty on failure.
    private func decodeJWTClaims(_ jwt: String) -> [String: Any] {
        let parts = jwt.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 3 else { return [:] }
        var base64 = String(parts[1])
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        // Add padding if needed (JWT uses unpadded base64url).
        let remainder = base64.count % 4
        if remainder != 0 { base64 += String(repeating: "=", count: 4 - remainder) }
        guard let data = Data(base64Encoded: base64),
              let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            logger.error("Failed to decode JWT payload")
            return [:]
        }
        return json
    }

    /// Maps a list of Bitwarden 2FA provider type numbers to a `TwoFactorMethod`.
    ///
    /// Only TOTP (provider 0) is supported in v1.  Any other combination returns `.unsupported`.
    private func twoFactorMethod(from providers: [Int]) -> TwoFactorMethod {
        if providers.contains(0) { return .authenticatorApp }
        let names = providers.map { String($0) }.joined(separator: ", ")
        return .unsupported(name: names)
    }
}

// MARK: - TokenResponse helpers

private extension TokenResponse {
    /// Extracts `KdfParams` from the token response fields.
    func kdfParams(environment _: ServerEnvironment) -> KdfParams {
        let type: KdfType = (kdf == 1) ? .argon2id : .pbkdf2
        return KdfParams(
            type:        type,
            iterations:  kdfIterations ?? 600_000,
            memory:      kdfMemory,
            parallelism: kdfParallelism
        )
    }
}

// MARK: - ResumeOnce

/// Resumes a continuation exactly once, from whichever comes first: the awaited result or
/// cancellation. A result that arrives before the continuation is installed is kept.
nonisolated private final class ResumeOnce: @unchecked Sendable {
    // @unchecked: all state is guarded by `lock`.
    private let lock = NSLock()
    private var continuation: CheckedContinuation<Void, Error>?
    private var outcome: Result<Void, Error>?

    func install(_ continuation: CheckedContinuation<Void, Error>) {
        lock.lock()
        if let outcome {
            lock.unlock()
            continuation.resume(with: outcome)
            return
        }
        self.continuation = continuation
        lock.unlock()
    }

    func resolve(_ result: Result<Void, Error>) {
        lock.lock()
        guard outcome == nil else { lock.unlock(); return }
        outcome = result
        let waiting = continuation
        continuation = nil
        lock.unlock()
        waiting?.resume(with: result)
    }
}

// MARK: - Security confirmations

/// A question the user must answer before a security-relevant change is accepted.
nonisolated struct SecurityConfirmation: Identifiable, Sendable, Equatable {
    let id = UUID()
    let title: String
    let message: String
    let confirmTitle: String
}

nonisolated enum CoreSecurityError: LocalizedError, Equatable {
    case kdfDowngradeRejected

    var errorDescription: String? {
        switch self {
        case .kdfDowngradeRejected:
            "Sign-in stopped: the server asked for weaker master password protection than before. Nothing derived from your password was sent."
        }
    }
}

// MARK: - Several accounts

extension AuthRepositoryImpl: AccountDirectory {

    func accounts() -> [AccountSummary] { accountRegistry.summaries() }

    /// Nil when the keychain cannot be read (logged by the registry); the switcher then
    /// marks no account active until the next refresh, and actions re-read and throw.
    var activeAccountID: String? {
        do { return try accountRegistry.activeID() } catch { return loadedUserId }
    }

    /// - Security goal: one decrypted vault at a time. The active vault is locked first
    ///   (keys zeroed, decrypted items, key caches and the AutoFill index cleared, bearer
    ///   token dropped); the chosen account then needs its own unlock.
    func switchAccount(to id: String) async throws {
        guard accountRegistry.accountIDs().contains(id), let target = try? account(for: id) else {
            throw AccountError.unknownAccount
        }
        if pendingTwoFactor != nil { cancelTwoFactor() }
        isAddingAccount = false
        addingFromAccountID = nil
        guard try id != accountRegistry.activeID() else { return }
        // A refresh in flight for the previous account is not cancelled: it saves that
        // account's rotated token and does not touch the new session (see refreshSessionToken).
        await lockVault()
        try writeString(id, key: KeychainKey.activeUserId)
        serverEnvironment = target.serverEnvironment
        await apiClient.setBaseURL(target.serverEnvironment.base)
        activeBiometricEnrolled = biometricEnrollment(for: id)
        loadedAccountIDs = accountRegistry.accountIDs()
        logger.info("Switched the active account")
        await onAccountChanged?()
    }

    func beginAddingAccount() async {
        if pendingTwoFactor != nil { cancelTwoFactor() }
        if !isAddingAccount {
            do {
                addingFromAccountID = try accountRegistry.activeID()
            } catch {
                // Logged by the registry. Cancel then cannot restore the previous server; the
                // previous account still unlocks from its own stored server.
                addingFromAccountID = loadedUserId
            }
        }
        isAddingAccount = true
        await lockVault()
        logger.info("Adding an account")
    }

    func cancelAddingAccount() async {
        guard isAddingAccount else { return }
        if pendingTwoFactor != nil { cancelTwoFactor() }
        isAddingAccount = false
        let previous = addingFromAccountID
        addingFromAccountID = nil
        // The sign-form may have pointed the API client at another server.
        if let previous, let account = try? account(for: previous) {
            serverEnvironment = account.serverEnvironment
            await apiClient.setBaseURL(account.serverEnvironment.base)
        }
        logger.info("Adding an account was cancelled")
    }

    /// Stores the avatar color from the synced profile for the switcher; writes only on change.
    func recordAvatarColor(_ color: String?, for accountID: String) {
        guard accountRegistry.accountIDs().contains(accountID) else { return }
        let key = KeychainKey.user(accountID, "avatarColor")
        let stored = (try? keychain.read(key: key)).map { String(decoding: $0, as: UTF8.self) }
        guard stored != color else { return }
        do {
            if let color, AccountRegistry.isHexColor(color) { try writeString(color, key: key) }
            else { try keychain.delete(key: key) }
        } catch {
            // Cosmetic only: the switcher falls back to a color derived from the account.
            logger.error("Saving the avatar color failed: \(error.localizedDescription, privacy: .public)")
        }
    }

    func signOut(accountID: String) async throws {
        guard try accountID != accountRegistry.activeID() else {
            try await signOut()
            return
        }
        guard accountRegistry.accountIDs().contains(accountID) else { throw AccountError.unknownAccount }
        var failure: Error?
        SyncTimestampRepositoryImpl.clear(accountID: accountID,
                                          email: try? readString(key: KeychainKey.user(accountID, "email")))
        do { try await itemHistory?.clear(accountID: accountID) }
        catch { failure = error }
        do { try biometricKeychain.deleteBiometric(key: KeychainKey.biometricVaultKey(accountID)) }
        catch { failure = failure ?? error }
        failure = removeAccountEntries(accountID) ?? failure
        unsavedRefreshTokens[accountID] = nil
        loadedAccountIDs = accountRegistry.accountIDs()
        logger.info("Signed out an inactive account")
        await onAccountChanged?()
        if let failure { throw failure }
    }
}
