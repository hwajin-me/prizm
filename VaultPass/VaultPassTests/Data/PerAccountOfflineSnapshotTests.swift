import XCTest
@testable import VaultPass

private nonisolated struct SnapshotTestLocation: EncryptedVaultCacheLocation { let directory: URL }

/// Codex audit: every account keeps its own offline snapshot. Temporary directories and an
/// in-memory Keychain only.
final class PerAccountOfflineSnapshotTests: XCTestCase {
    private var directory: URL!
    private var cache: EncryptedVaultCache!

    override func setUp() {
        super.setUp()
        directory = FileManager.default.temporaryDirectory.appendingPathComponent("PerAccount-" + UUID().uuidString)
        cache = EncryptedVaultCache(location: SnapshotTestLocation(directory: directory),
                                    keychain: EphemeralKeychain(defaultServerBinding: true))
    }

    override func tearDown() {
        try? FileManager.default.removeItem(at: directory)
        super.tearDown()
    }

    private func snapshot(_ account: String) -> EncryptedVaultSnapshot {
        EncryptedVaultSnapshot(accountID: account, revisionDate: Date(timeIntervalSince1970: 1_000),
                               payload: Data(#"{"profile":{"id":"\#(account)"},"ciphers":[]}"#.utf8))
    }

    /// The bug: syncing B replaced A's snapshot, so A could not be opened offline.
    func testSyncingAnotherAccountKeepsTheFirstAccountsSnapshot() async throws {
        try await cache.write(snapshot("account-a"))
        try await cache.write(snapshot("account-b"))
        let a = try await cache.read(accountID: "account-a")
        let b = try await cache.read(accountID: "account-b")
        XCTAssertEqual(a?.payload, snapshot("account-a").payload)
        XCTAssertEqual(b?.payload, snapshot("account-b").payload)
    }

    func testSigningOutOneAccountRemovesOnlyItsSnapshot() async throws {
        try await cache.write(snapshot("account-a"))
        try await cache.write(snapshot("account-b"))
        try await cache.wipe(accountID: "account-b")
        let b = try await cache.read(accountID: "account-b")
        let a = try await cache.read(accountID: "account-a")
        XCTAssertNil(b)
        XCTAssertNotNil(a, "the other account stays usable offline")
    }

    func testWipeRemovesEveryAccountsSnapshot() async throws {
        try await cache.write(snapshot("account-a"))
        try await cache.write(snapshot("account-b"))
        try await cache.wipe()
        let a = try await cache.read(accountID: "account-a")
        let b = try await cache.read(accountID: "account-b")
        XCTAssertNil(a)
        XCTAssertNil(b)
        let left = try FileManager.default.contentsOfDirectory(atPath: directory.path)
        XCTAssertFalse(left.contains { $0.hasPrefix("vault") }, "\(left)")
    }

    /// An earlier version's single `vault.json` moves to its account's file and still verifies
    /// (the integrity tag binds the account, not the file name).
    func testLegacySingleFileMigratesToItsAccount() async throws {
        try await cache.write(snapshot("account-a"))
        let perAccount = directory.appendingPathComponent(EncryptedVaultCache.fileName(for: "account-a"))
        let legacy = directory.appendingPathComponent(EncryptedVaultCache.legacyFileName)
        try FileManager.default.moveItem(at: perAccount, to: legacy)

        let other = try await cache.read(accountID: "account-b")
        XCTAssertNil(other, "the legacy file belongs to A only")
        let migrated = try await cache.read(accountID: "account-a")
        XCTAssertEqual(migrated?.payload, snapshot("account-a").payload)
        XCTAssertFalse(FileManager.default.fileExists(atPath: legacy.path))
        XCTAssertTrue(FileManager.default.fileExists(atPath: perAccount.path))
    }

    func testFileNamesDoNotContainTheAccountID() {
        let name = EncryptedVaultCache.fileName(for: "uuid@0123456789abcdef")
        XCTAssertTrue(name.hasPrefix("vault-") && name.hasSuffix(".json"))
        XCTAssertFalse(name.contains("uuid"))
        XCTAssertNotEqual(name, EncryptedVaultCache.fileName(for: "uuid"))
    }
}

/// Codex audit: an account with separate API / identity hosts keeps them across switch and unlock.
@MainActor
final class ServerOverridesTests: XCTestCase {
    private static let split = ServerEnvironment(
        base: URL(string: "https://vault.example.com")!,
        overrides: ServerURLOverrides(api: URL(string: "https://api.example.com")!,
                                      identity: URL(string: "https://id.example.com")!))

    func testClientRoutesApiAndIdentityPathsToTheOverrides() async {
        let client = VaultPassAPIClientImpl()
        await client.setServerEnvironment(Self.split)
        let api = await client.apiRoot(Self.split.base).appendingPathComponent("sync")
        let identity = await client.identityRoot(Self.split.base).appendingPathComponent("connect/token")
        XCTAssertEqual(api.absoluteString, "https://api.example.com/sync")
        XCTAssertEqual(identity.absoluteString, "https://id.example.com/connect/token")
    }

    func testBaseURLAloneUsesTheDefaultPathsAndDropsOldOverrides() async {
        let client = VaultPassAPIClientImpl()
        await client.setServerEnvironment(Self.split)
        let base = URL(string: "https://other.example.net")!
        await client.setBaseURL(base)
        let api = await client.apiRoot(base).appendingPathComponent("sync")
        XCTAssertEqual(api.absoluteString, "https://other.example.net/api/sync")
    }

    func testSwitchingRestoresTheWholeServerEnvironment() async throws {
        let keychain = MockKeychainService()
        let api = MockVaultPassAPIClient()
        let crypto = MockVaultPassCryptoService()
        crypto.stubbedServerHash = "hash=="
        let auth = AuthRepositoryImpl(apiClient: api, crypto: crypto, keychain: keychain,
                                      biometricKeychain: MockBiometricKeychainService())
        func signIn(_ id: String, _ email: String, _ server: ServerEnvironment) async throws {
            try await auth.setServerEnvironment(server)
            api.preLoginResponse = PreLoginResponse(kdf: 0, kdfIterations: 600_000, kdfMemory: nil, kdfParallelism: nil)
            api.tokenResponse = TokenResponse(
                accessToken: "access-\(id)", refreshToken: "refresh-\(id)", tokenType: "Bearer", expiresIn: 3600,
                key: "2.key-\(id)", privateKey: nil, kdf: 0, kdfIterations: 600_000, kdfMemory: nil,
                kdfParallelism: nil, twoFactorToken: nil, twoFactorProviders: nil,
                userId: id, email: email, name: nil)
            _ = try await auth.loginWithPassword(email: email, masterPassword: Data("password".utf8))
        }
        try await signIn("user-a", "a@example.com", Self.split)
        await auth.beginAddingAccount()
        try await signIn("user-b", "b@example.net",
                         ServerEnvironment(base: URL(string: "https://other.example.net")!, overrides: nil))

        try await auth.switchAccount(to: "user-a")
        XCTAssertEqual(api.configuredEnvironment, Self.split, "overrides survive the switch")
        XCTAssertEqual(auth.serverEnvironment, Self.split)
    }
}
