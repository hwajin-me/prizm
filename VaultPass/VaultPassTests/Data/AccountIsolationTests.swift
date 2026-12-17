import XCTest
@testable import VaultPass

private nonisolated struct IsolationCacheLocation: EncryptedVaultCacheLocation { let directory: URL }

/// Codex audit: what one account does to its local data must not reach the other accounts.
/// Temporary directories and in-memory keychains only.
@MainActor
final class AccountIsolationTests: XCTestCase {
    private var directory: URL!

    override func setUp() async throws {
        directory = FileManager.default.temporaryDirectory.appendingPathComponent("Isolation-" + UUID().uuidString)
    }

    override func tearDown() async throws {
        try? FileManager.default.removeItem(at: directory)
    }

    private func signIn(_ auth: AuthRepositoryImpl, _ api: MockVaultPassAPIClient, id: String, email: String,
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

    private func snapshot(_ account: String) -> EncryptedVaultSnapshot {
        EncryptedVaultSnapshot(accountID: account, revisionDate: Date(), payload: Data("{}".utf8))
    }

    /// Two accounts, each with an offline snapshot; B is active.
    private func twoAccounts() async throws -> (AuthRepositoryImpl, EncryptedVaultCache) {
        let cache = EncryptedVaultCache(location: IsolationCacheLocation(directory: directory),
                                        keychain: EphemeralKeychain(defaultServerBinding: true))
        let api = MockVaultPassAPIClient()
        let crypto = MockVaultPassCryptoService()
        crypto.stubbedServerHash = "hash=="
        let auth = AuthRepositoryImpl(apiClient: api, crypto: crypto, keychain: MockKeychainService(),
                                      biometricKeychain: MockBiometricKeychainService(), offlineCache: cache)
        try await signIn(auth, api, id: "user-a", email: "a@example.com",
                         server: ServerEnvironment(base: URL(string: "https://vault.example.com")!, overrides: nil))
        await auth.beginAddingAccount()
        try await signIn(auth, api, id: "user-b", email: "b@example.net",
                         server: ServerEnvironment(base: URL(string: "https://other.example.net")!, overrides: nil))
        try await cache.write(snapshot("user-a"))
        try await cache.write(snapshot("user-b"))
        return (auth, cache)
    }

    func testSigningOutTheActiveAccountKeepsTheOtherAccountsSnapshot() async throws {
        let (auth, cache) = try await twoAccounts()
        try await auth.signOut()
        let b = try await cache.read(accountID: "user-b")
        let a = try await cache.read(accountID: "user-a")
        XCTAssertNil(b)
        XCTAssertNotNil(a)
    }

    func testSigningOutAnInactiveAccountRemovesItsSnapshot() async throws {
        let (auth, cache) = try await twoAccounts()
        try await auth.signOut(accountID: "user-a")
        let a = try await cache.read(accountID: "user-a")
        let b = try await cache.read(accountID: "user-b")
        XCTAssertNil(a)
        XCTAssertNotNil(b)
    }

    /// Changing the active account's server in Settings used to wipe every account's data.
    func testChangingTheActiveServerKeepsTheOtherAccountsData() async throws {
        let (auth, cache) = try await twoAccounts()
        try await auth.setServerEnvironment(ServerEnvironment(base: URL(string: "https://moved.example.net")!,
                                                              overrides: nil))
        let a = try await cache.read(accountID: "user-a")
        let b = try await cache.read(accountID: "user-b")
        XCTAssertNotNil(a, "account A is on another server and keeps its snapshot")
        XCTAssertNil(b)
    }

    func testAppleSyncScopesDifferPerAccountAndClearSeparately() async throws {
        let store = AppleSyncStateStoreImpl(keychain: MockKeychainService(), directory: directory)
        let a = Account(userId: "same", email: "x@example.com", name: nil,
                        serverEnvironment: ServerEnvironment(base: URL(string: "https://vault.example.com")!))
        let b = Account(userId: "same@0123456789abcdef", email: "x@example.com", name: nil,
                        serverEnvironment: ServerEnvironment(base: URL(string: "https://other.example.net")!))
        XCTAssertNotEqual(AppleSyncScope.of(a), AppleSyncScope.of(b))
        try await store.save(AppleSyncState(), scope: AppleSyncScope.of(a))
        try await store.save(AppleSyncState(), scope: AppleSyncScope.of(b))
        try await store.clear(scope: AppleSyncScope.of(b))
        let aExists = await store.exists(scope: AppleSyncScope.of(a))
        let bExists = await store.exists(scope: AppleSyncScope.of(b))
        XCTAssertTrue(aExists, "the other account keeps its links")
        XCTAssertFalse(bExists)
    }
}
