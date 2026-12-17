import XCTest
@testable import VaultPass

/// Several accounts signed in at once: the account list, its migration from the
/// single-account version, switching (one decrypted vault at a time) and per-account sign-out.
/// Uses in-memory keychains only.
@MainActor
final class MultipleAccountsTests: XCTestCase {

    private static let serverA = ServerEnvironment(base: URL(string: "https://vault.example.com")!, overrides: nil)
    private static let serverB = ServerEnvironment(base: URL(string: "https://other.example.net")!, overrides: nil)

    private func seed(_ keychain: MockKeychainService, id: String, email: String, server: ServerEnvironment,
                      name: String? = nil) throws {
        keychain.seed(key: KeychainKey.user(id, "email"), value: email)
        if let name { keychain.seed(key: KeychainKey.user(id, "name"), value: name) }
        keychain.seed(key: KeychainKey.user(id, "accessToken"), value: "token-\(id)")
        keychain.seed(key: KeychainKey.user(id, "refreshToken"), value: "refresh-\(id)")
        keychain.seed(key: KeychainKey.user(id, "encUserKey"), value: "2.key-\(id)")
        keychain.seed(key: KeychainKey.user(id, "serverEnvironment"),
                      value: String(decoding: try JSONEncoder().encode(server), as: UTF8.self))
    }

    private func listed(_ keychain: MockKeychainService) throws -> [String] {
        try JSONDecoder().decode([String].self, from: keychain.read(key: KeychainKey.accounts))
    }

    // MARK: - Account list and migration

    func testMigration_adoptsTheSignedInAccountWithoutChangingIt() throws {
        let keychain = MockKeychainService()
        try seed(keychain, id: "user-a", email: "a@example.com", server: Self.serverA)
        keychain.seed(key: KeychainKey.activeUserId, value: "user-a")

        let registry = AccountRegistry(keychain: keychain)
        XCTAssertEqual(registry.accountIDs(), ["user-a"])
        XCTAssertEqual(try listed(keychain), ["user-a"])
        XCTAssertEqual(String(decoding: try keychain.read(key: KeychainKey.user("user-a", "accessToken")), as: UTF8.self), "token-user-a")
        XCTAssertTrue(keychain.deletedKeys.isEmpty)
    }

    func testFailedMigration_keepsTheOldEntryAndStillListsIt() throws {
        let keychain = RefusingListKeychain()
        keychain.values[KeychainKey.activeUserId] = Data("user-a".utf8)
        let registry = AccountRegistry(keychain: keychain)
        XCTAssertEqual(registry.accountIDs(), ["user-a"])
        XCTAssertEqual(keychain.values[KeychainKey.activeUserId], Data("user-a".utf8))
        XCTAssertNil(keychain.values[KeychainKey.accounts])
    }

    func testUnreadableList_isNotOverwritten() throws {
        let keychain = MockKeychainService()
        keychain.seed(key: KeychainKey.activeUserId, value: "user-a")
        keychain.seed(key: KeychainKey.accounts, data: Data("not json".utf8))
        let registry = AccountRegistry(keychain: keychain)
        XCTAssertEqual(registry.accountIDs(), ["user-a"])
        XCTAssertEqual(try keychain.read(key: KeychainKey.accounts), Data("not json".utf8))
    }

    func testAccountList_persistsInOrderWithoutDuplicates() throws {
        let keychain = MockKeychainService()
        let registry = AccountRegistry(keychain: keychain)
        try registry.add("user-a")
        try registry.add("user-b")
        try registry.add("user-a")
        XCTAssertEqual(AccountRegistry(keychain: keychain).accountIDs(), ["user-a", "user-b"])
        try registry.remove("user-a")
        XCTAssertEqual(AccountRegistry(keychain: keychain).accountIDs(), ["user-b"])
    }

    func testSummaries_showServerHostAndOnlyValidAvatarColors() throws {
        let keychain = MockKeychainService()
        try seed(keychain, id: "user-a", email: "a@example.com", server: Self.serverA, name: "Ada Lovelace")
        try seed(keychain, id: "user-b", email: "b@example.net", server: Self.serverB)
        keychain.seed(key: KeychainKey.user("user-a", "avatarColor"), value: "#1a2b3c")
        keychain.seed(key: KeychainKey.user("user-b", "avatarColor"), value: "red; drop")
        keychain.seed(key: KeychainKey.activeUserId, value: "user-a")
        let registry = AccountRegistry(keychain: keychain)
        try registry.add("user-b")
        let summaries = registry.summaries()
        XCTAssertEqual(summaries.map(\.serverHost), ["vault.example.com", "other.example.net"])
        XCTAssertEqual(summaries.map(\.avatarColor), ["#1a2b3c", nil])
        XCTAssertEqual(summaries.map(\.initials), ["AL", "B"])
        XCTAssertEqual(summaries.map(\.displayName), ["Ada Lovelace", "b@example.net"])
    }

    func testProfileDecodesOnlyHexAvatarColors() throws {
        func decode(_ json: String) throws -> RawProfile {
            try JSONDecoder().decode(RawProfile.self, from: Data(json.utf8))
        }
        XCTAssertEqual(try decode(##"{"id":"u","email":"e","key":"2.k","avatarColor":"#AABBCC"}"##).avatarColor, "#aabbcc")
        XCTAssertEqual(try decode(##"{"Id":"u","Email":"e","Key":"2.k","AvatarColor":"#123456"}"##).avatarColor, "#123456")
        XCTAssertNil(try decode(#"{"id":"u","email":"e","key":"2.k","avatarColor":"url(x)"}"#).avatarColor)
        XCTAssertNil(try decode(#"{"id":"u","email":"e","key":"2.k"}"#).avatarColor)
    }

    func testSyncedAvatarColorReachesTheSwitcher() async throws {
        let fixture = try await makeTwoAccounts()
        fixture.auth.recordAvatarColor("#0a0b0c", for: "user-b")
        XCTAssertEqual(fixture.auth.accounts().first { $0.id == "user-b" }?.avatarColor, "#0a0b0c")
        fixture.auth.recordAvatarColor(nil, for: "user-b")
        XCTAssertNil(fixture.auth.accounts().first { $0.id == "user-b" }?.avatarColor)
        fixture.auth.recordAvatarColor("#0a0b0c", for: "user-z")
        XCTAssertThrowsError(try fixture.keychain.read(key: KeychainKey.user("user-z", "avatarColor")))
    }

    // MARK: - Regression: the added account must be saved

    private func signIn(_ auth: AuthRepositoryImpl, api: MockVaultPassAPIClient, id: String, email: String,
                        server: ServerEnvironment) async throws {
        try await auth.setServerEnvironment(server)
        api.preLoginResponse = PreLoginResponse(kdf: 0, kdfIterations: 600_000, kdfMemory: nil, kdfParallelism: nil)
        api.tokenResponse = TokenResponse(
            accessToken: "access-\(id)", refreshToken: "refresh-\(id)", tokenType: "Bearer", expiresIn: 3600,
            key: "2.key-\(id)", privateKey: nil, kdf: 0, kdfIterations: 600_000, kdfMemory: nil,
            kdfParallelism: nil, twoFactorToken: nil, twoFactorProviders: nil,
            userId: id, email: email, name: nil)
        let result = try await auth.loginWithPassword(email: email, masterPassword: Data("password".utf8))
        guard case .success = result else { return XCTFail("Sign-in of \(email) did not succeed") }
    }

    /// Codex finding: `add` checked `accountIDs()`, which already lists the active account
    /// that sign-in had just set, so the new account was never saved and vanished at the
    /// next switch.
    func testAddedAccount_staysListedAfterSwitchingBack() async throws {
        let keychain = MockKeychainService()
        let crypto = MockVaultPassCryptoService()
        crypto.stubbedServerHash = "hash=="
        let api = MockVaultPassAPIClient()
        let auth = AuthRepositoryImpl(apiClient: api, crypto: crypto, keychain: keychain,
                                      biometricKeychain: MockBiometricKeychainService())

        try await signIn(auth, api: api, id: "user-a", email: "a@example.com", server: Self.serverA)
        XCTAssertEqual(try listed(keychain), ["user-a"])

        await auth.beginAddingAccount()
        try await signIn(auth, api: api, id: "user-b", email: "b@example.net", server: Self.serverB)
        XCTAssertEqual(auth.activeAccountID, "user-b")
        XCTAssertEqual(try listed(keychain), ["user-a", "user-b"], "the added account must be saved")

        try await auth.switchAccount(to: "user-a")
        XCTAssertEqual(auth.activeAccountID, "user-a")
        XCTAssertEqual(auth.accounts().map(\.id), ["user-a", "user-b"], "account B must survive the switch")
        XCTAssertEqual(try listed(keychain), ["user-a", "user-b"])
    }

    func testAdd_withUnreadableList_throwsAndLeavesItUntouched() throws {
        let keychain = MockKeychainService()
        keychain.seed(key: KeychainKey.activeUserId, value: "user-a")
        keychain.seed(key: KeychainKey.accounts, data: Data("not json".utf8))
        let registry = AccountRegistry(keychain: keychain)
        XCTAssertThrowsError(try registry.add("user-b"))
        XCTAssertEqual(try keychain.read(key: KeychainKey.accounts), Data("not json".utf8))
    }

    // MARK: - Switching and sign-out

    private struct Fixture {
        let auth: AuthRepositoryImpl
        let keychain: MockKeychainService
        let crypto: MockVaultPassCryptoService
        let api: MockVaultPassAPIClient
    }

    private func makeTwoAccounts() async throws -> Fixture {
        let keychain = MockKeychainService()
        try seed(keychain, id: "user-a", email: "a@example.com", server: Self.serverA)
        try seed(keychain, id: "user-b", email: "b@example.net", server: Self.serverB)
        keychain.seed(key: KeychainKey.activeUserId, value: "user-a")
        keychain.seed(key: KeychainKey.accounts, data: try JSONEncoder().encode(["user-a", "user-b"]))
        let crypto = MockVaultPassCryptoService()
        await crypto.unlockWith(keys: CryptoKeys(encryptionKey: Data(repeating: 1, count: 32), macKey: Data(repeating: 2, count: 32)))
        let api = MockVaultPassAPIClient()
        let auth = AuthRepositoryImpl(apiClient: api, crypto: crypto, keychain: keychain,
                                      biometricKeychain: MockBiometricKeychainService())
        XCTAssertNotNil(auth.storedAccount())
        return Fixture(auth: auth, keychain: keychain, crypto: crypto, api: api)
    }

    func testSwitching_clearsDecryptedStateAndActivatesTheOtherAccount() async throws {
        let fixture = try await makeTwoAccounts()
        var vaultCleared = false
        fixture.auth.onVaultLocked = { vaultCleared = true }
        await fixture.api.setAccessToken("token-user-a")

        try await fixture.auth.switchAccount(to: "user-b")

        let unlocked = await fixture.crypto.isUnlocked
        XCTAssertFalse(unlocked, "the previous vault's keys must be gone")
        XCTAssertTrue(vaultCleared, "decrypted items must be cleared")
        XCTAssertNil(fixture.api.storedAccessToken)
        XCTAssertEqual(fixture.auth.activeAccountID, "user-b")
        XCTAssertEqual(fixture.auth.storedAccount()?.email, "b@example.net")
        XCTAssertEqual(fixture.auth.serverEnvironment, Self.serverB)
        XCTAssertEqual(fixture.api.baseURL, Self.serverB.base)
        // Nothing of the previous account was removed.
        XCTAssertEqual(String(decoding: try fixture.keychain.read(key: KeychainKey.user("user-a", "refreshToken")), as: UTF8.self), "refresh-user-a")
    }

    /// Codex finding: switching cancelled A's token refresh, so a refresh token the server had
    /// already rotated was lost and A needed a new sign-in. The refresh now completes, saves
    /// A's tokens under A, and leaves B's session alone.
    func testRefreshFinishingAfterASwitch_savesTheRotatedTokenForItsAccount() async throws {
        let fixture = try await makeTwoAccounts()
        let (gate, release) = AsyncStream<Void>.makeStream()
        fixture.api.refreshHook = { for await _ in gate { break } }
        fixture.api.refreshResponse = "new-access-a"
        fixture.api.rotatedRefreshToken = "rotated-refresh-a"

        let refresh = Task { try await fixture.auth.refreshSessionToken() }
        var spins = 0
        while await fixture.api.refreshCallCount == 0, spins < 500 { spins += 1; await Task.yield() }
        let started = await fixture.api.refreshCallCount
        XCTAssertEqual(started, 1, "the refresh request must be in flight before switching")

        try await fixture.auth.switchAccount(to: "user-b")
        release.yield(())
        release.finish()
        let outcome = await refresh.result
        if case .success = outcome { XCTFail("the refresh belongs to an account that is no longer active") }

        func stored(_ id: String, _ name: String) throws -> String {
            String(decoding: try fixture.keychain.read(key: KeychainKey.user(id, name)), as: UTF8.self)
        }
        XCTAssertEqual(try stored("user-a", "refreshToken"), "rotated-refresh-a", "A's rotated token must be kept")
        XCTAssertEqual(try stored("user-a", "accessToken"), "new-access-a")
        XCTAssertEqual(try stored("user-b", "refreshToken"), "refresh-user-b", "B's session is untouched")
        XCTAssertEqual(try stored("user-b", "accessToken"), "token-user-b")
        XCTAssertEqual(fixture.auth.activeAccountID, "user-b")
        XCTAssertNil(fixture.api.storedAccessToken, "B is locked: A's new token must not be installed")
    }

    func testRefreshFinishingAfterSignOut_dropsTheTokens() async throws {
        let fixture = try await makeTwoAccounts()
        try await fixture.auth.switchAccount(to: "user-b")
        await fixture.crypto.unlockWith(keys: CryptoKeys(encryptionKey: Data(repeating: 1, count: 32), macKey: Data(repeating: 2, count: 32)))
        let (gate, release) = AsyncStream<Void>.makeStream()
        fixture.api.refreshHook = { for await _ in gate { break } }
        fixture.api.rotatedRefreshToken = "rotated-refresh-b"

        let refresh = Task { try await fixture.auth.refreshSessionToken() }
        var spins = 0
        while await fixture.api.refreshCallCount == 0, spins < 500 { spins += 1; await Task.yield() }
        try await fixture.auth.switchAccount(to: "user-a")
        try await fixture.auth.signOut(accountID: "user-b")
        release.yield(())
        release.finish()
        _ = await refresh.result
        XCTAssertThrowsError(try fixture.keychain.read(key: KeychainKey.user("user-b", "refreshToken")),
                             "a signed-out account's rotated token is not written back")
    }

    func testSwitching_toAnUnknownAccountFails() async throws {
        let fixture = try await makeTwoAccounts()
        do {
            try await fixture.auth.switchAccount(to: "user-z")
            XCTFail("Expected unknownAccount")
        } catch {
            XCTAssertEqual(error as? AccountError, .unknownAccount)
        }
        XCTAssertEqual(fixture.auth.activeAccountID, "user-a")
    }

    func testSigningOutAnInactiveAccount_removesOnlyThatAccount() async throws {
        let fixture = try await makeTwoAccounts()
        try await fixture.auth.signOut(accountID: "user-b")

        XCTAssertEqual(try listed(fixture.keychain), ["user-a"])
        XCTAssertThrowsError(try fixture.keychain.read(key: KeychainKey.user("user-b", "refreshToken")))
        XCTAssertThrowsError(try fixture.keychain.read(key: KeychainKey.user("user-b", "accessToken")))
        XCTAssertEqual(String(decoding: try fixture.keychain.read(key: KeychainKey.user("user-a", "refreshToken")), as: UTF8.self), "refresh-user-a")
        XCTAssertEqual(fixture.auth.activeAccountID, "user-a")
        let unlocked = await fixture.crypto.isUnlocked
        XCTAssertTrue(unlocked, "signing out another account leaves the open vault alone")
    }

    func testSigningOutTheActiveAccount_keepsTheOthersAndActivatesTheNext() async throws {
        let fixture = try await makeTwoAccounts()
        try await fixture.auth.signOut()

        XCTAssertFalse(fixture.keychain.deletedKeys.contains(KeychainKey.activeUserId),
                       "deleting activeUserId removes every account from the consolidated keychain item")
        XCTAssertEqual(fixture.auth.activeAccountID, "user-b")
        XCTAssertEqual(try listed(fixture.keychain), ["user-b"])
        XCTAssertThrowsError(try fixture.keychain.read(key: KeychainKey.user("user-a", "refreshToken")))
        XCTAssertEqual(String(decoding: try fixture.keychain.read(key: KeychainKey.user("user-b", "refreshToken")), as: UTF8.self), "refresh-user-b")
        XCTAssertEqual(fixture.auth.storedAccount()?.email, "b@example.net")
        let unlocked = await fixture.crypto.isUnlocked
        XCTAssertFalse(unlocked)
    }

    func testSigningOutTheLastAccount_removesTheSession() async throws {
        let fixture = try await makeTwoAccounts()
        try await fixture.auth.signOut(accountID: "user-b")
        try await fixture.auth.signOut()
        XCTAssertTrue(fixture.keychain.deletedKeys.contains(KeychainKey.activeUserId))
        XCTAssertNil(fixture.auth.storedAccount())
    }

    func testCancellingAddAccount_restoresThePreviousServer() async throws {
        let fixture = try await makeTwoAccounts()
        await fixture.auth.beginAddingAccount()
        XCTAssertTrue(fixture.auth.isAddingAccount)
        let unlocked = await fixture.crypto.isUnlocked
        XCTAssertFalse(unlocked, "adding an account locks the open vault first")
        try await fixture.auth.setServerEnvironment(ServerEnvironment(base: URL(string: "https://third.example.org")!, overrides: nil))
        await fixture.auth.cancelAddingAccount()
        XCTAssertFalse(fixture.auth.isAddingAccount)
        XCTAssertEqual(fixture.auth.serverEnvironment, Self.serverA)
        XCTAssertEqual(fixture.auth.activeAccountID, "user-a")
        XCTAssertEqual(try listed(fixture.keychain), ["user-a", "user-b"])
    }

    // MARK: - Review: one user UUID on two servers

    private func makeAuth(_ keychain: MockKeychainService, api: MockVaultPassAPIClient) -> AuthRepositoryImpl {
        let crypto = MockVaultPassCryptoService()
        crypto.stubbedServerHash = "hash=="
        return AuthRepositoryImpl(apiClient: api, crypto: crypto, keychain: keychain,
                                  biometricKeychain: MockBiometricKeychainService())
    }

    /// A server restored from another's backup reports the same user UUID. The second
    /// account must not overwrite the first's tokens, keys or server.
    func testSameUserIDOnTwoServers_keepsBothAccounts() async throws {
        let keychain = MockKeychainService()
        let api = MockVaultPassAPIClient()
        let auth = makeAuth(keychain, api: api)

        try await signIn(auth, api: api, id: "same-uuid", email: "a@example.com", server: Self.serverA)
        await auth.beginAddingAccount()
        try await signIn(auth, api: api, id: "same-uuid", email: "b@example.net", server: Self.serverB)

        let qualified = AccountRegistry.qualifiedID(serverUserID: "same-uuid",
                                                    origin: AccountRegistry.origin(of: Self.serverB.base))
        XCTAssertEqual(try listed(keychain), ["same-uuid", qualified])
        XCTAssertEqual(auth.activeAccountID, qualified)
        XCTAssertEqual(try keychain.read(key: KeychainKey.user("same-uuid", "email")), Data("a@example.com".utf8),
                       "the first account keeps its own entries")
        XCTAssertEqual(try keychain.read(key: KeychainKey.user(qualified, "email")), Data("b@example.net".utf8))
        XCTAssertEqual(KeychainKey.serverUserID(ofLocalID: qualified), "same-uuid",
                       "sync still matches the server's profile ID")

        try await auth.switchAccount(to: "same-uuid")
        XCTAssertEqual(auth.accounts().map(\.serverHost), ["vault.example.com", "other.example.net"])
    }

    /// Signing in again to the same server keeps the existing (plain) ID: no migration, no
    /// duplicate, no second entry.
    func testSameAccountSigningInAgain_keepsItsID() async throws {
        let keychain = MockKeychainService()
        let api = MockVaultPassAPIClient()
        let auth = makeAuth(keychain, api: api)
        try await signIn(auth, api: api, id: "user-a", email: "a@example.com", server: Self.serverA)
        await auth.beginAddingAccount()
        let sameServer = ServerEnvironment(base: URL(string: "HTTPS://Vault.Example.com:443/")!, overrides: nil)
        try await signIn(auth, api: api, id: "user-a", email: "a@example.com", server: sameServer)
        XCTAssertEqual(try listed(keychain), ["user-a"])
        XCTAssertEqual(auth.activeAccountID, "user-a")
    }

    func testOrigin_normalizesCaseDefaultPortAndTrailingSlash() {
        func origin(_ string: String) -> String { AccountRegistry.origin(of: URL(string: string)!) }
        XCTAssertEqual(origin("HTTPS://Vault.Example.com:443/"), "https://vault.example.com")
        XCTAssertEqual(origin("https://vault.example.com:8443/bw/"), "https://vault.example.com:8443/bw")
        XCTAssertNotEqual(origin("https://example.com/a"), origin("https://example.com/b"))
        XCTAssertEqual(KeychainKey.serverUserID(ofLocalID: "plain-uuid"), "plain-uuid")
    }

    // MARK: - Review: an unreadable active account is not "signed out"

    func testUnreadableActiveAccount_throwsATypedErrorAndSignOutRemovesNothing() async throws {
        let keychain = DenyingActiveKeychain()
        keychain.values[KeychainKey.user("user-a", "email")] = Data("a@example.com".utf8)
        keychain.values[KeychainKey.accounts] = try JSONEncoder().encode(["user-a"])
        let registry = AccountRegistry(keychain: keychain)
        XCTAssertThrowsError(try registry.activeID()) { error in
            XCTAssertEqual(error as? AccountError, .storageUnavailable)
        }

        let auth = AuthRepositoryImpl(apiClient: MockVaultPassAPIClient(), crypto: MockVaultPassCryptoService(),
                                      keychain: keychain, biometricKeychain: MockBiometricKeychainService())
        do {
            try await auth.signOut()
            XCTFail("Sign-out must not guess which account to remove")
        } catch {
            XCTAssertEqual(error as? AccountError, .storageUnavailable)
        }
        XCTAssertEqual(keychain.values[KeychainKey.user("user-a", "email")], Data("a@example.com".utf8))
    }

    func testMissingActiveAccount_isNilNotAnError() throws {
        XCTAssertNil(try AccountRegistry(keychain: MockKeychainService()).activeID())
    }
}

/// Reads like a keychain but refuses to save the account list, as a locked or denied
/// keychain would.
private nonisolated final class RefusingListKeychain: KeychainService, @unchecked Sendable {
    var values: [String: Data] = [:]
    func write(data: Data, key: String) throws {
        if key == KeychainKey.accounts { throw KeychainError.unexpectedStatus(-25308) }
        values[key] = data
    }
    func read(key: String) throws -> Data {
        guard let value = values[key] else { throw KeychainError.itemNotFound }
        return value
    }
    func delete(key: String) throws { values[key] = nil }
}

/// Refuses to read the active account as a locked or denied keychain would; everything else
/// is an in-memory store.
private nonisolated final class DenyingActiveKeychain: KeychainService, @unchecked Sendable {
    var values: [String: Data] = [:]
    func write(data: Data, key: String) throws { values[key] = data }
    func read(key: String) throws -> Data {
        if key == KeychainKey.activeUserId { throw KeychainError.unexpectedStatus(-25308) }
        guard let value = values[key] else { throw KeychainError.itemNotFound }
        return value
    }
    func delete(key: String) throws { values[key] = nil }
}
