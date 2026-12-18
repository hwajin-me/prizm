import XCTest
@testable import VaultPass

@MainActor
final class OfflineVaultTests: XCTestCase {
    func testEncryptedCacheRoundTripAndWipe() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: directory) }
        let cache = EncryptedVaultCache(location: TestCacheLocation(directory: directory))
        let payload = Data(#"{"profile":{"id":"account","key":"2.iv|ciphertext|mac"},"ciphers":[]}"#.utf8)
        let snapshot = EncryptedVaultSnapshot(accountID: "account", revisionDate: Date(), payload: payload)
        try await cache.write(snapshot)
        let restored = try await cache.read(accountID: "account")
        XCTAssertEqual(restored?.payload, payload)
        let bytes = try Data(contentsOf: directory.appendingPathComponent(EncryptedVaultCache.fileName(for: "account")))
        XCTAssertNil(String(data: bytes, encoding: .utf8)?.range(of: "my-secret-password"))
        let other = try await cache.read(accountID: "other")
        XCTAssertNil(other)
        try await cache.wipe()
        let wiped = try await cache.read(accountID: "account")
        XCTAssertNil(wiped)
    }

    func testOfflineRejectsWrites() async throws {
        let access = VaultAccessState()
        await access.setMode(.offlineReadOnly)
        do {
            try await access.requireWritable()
            XCTFail("Offline vault must reject mutations")
        } catch {
            XCTAssertEqual(error as? VaultAccessError, .readOnly)
        }
        await access.setMode(.online)
        try await access.requireWritable()
    }
    func testWipeInvalidatesOutstandingSyncWrite() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: directory) }
        let cache = EncryptedVaultCache(location: TestCacheLocation(directory: directory))
        let generation = await cache.generation
        try await cache.wipe()
        do {
            try await cache.write(EncryptedVaultSnapshot(accountID: "account", revisionDate: Date(), payload: Data()),
                                  expectedGeneration: generation)
            XCTFail("Logout must invalidate in-flight sync writes")
        } catch { XCTAssertNotEqual(error as? SyncError, .unauthorized) }
    }

    func testConcurrentRefreshSharesOneRequest() async throws {
        let fixture = try await makeFixture()
        defer { try? FileManager.default.removeItem(at: fixture.directory) }
        // The mock otherwise replies synchronously and can finish before the second
        // child is scheduled. Exercise overlapping requests, not sequential refreshes.
        fixture.api.refreshHook = { try? await Task.sleep(for: .milliseconds(100)) }
        async let first: Void = fixture.auth.refreshSessionToken()
        async let second: Void = fixture.auth.refreshSessionToken()
        _ = try await (first, second)
        let count = await fixture.api.refreshCallCount
        XCTAssertEqual(count, 1)
    }

    func testRefreshTimeoutDoesNotRevokeSession() async throws {
        let fixture = try await makeFixture()
        defer { try? FileManager.default.removeItem(at: fixture.directory) }
        fixture.api.refreshShouldThrow = URLError(.timedOut)
        do { try await fixture.auth.refreshSessionToken(); XCTFail("Expected timeout") }
        catch { XCTAssertNotEqual(error as? SyncError, .unauthorized) }
        XCTAssertNotNil(fixture.auth.storedAccount())
        let cache = try await fixture.cache.read(accountID: "account")
        XCTAssertNotNil(cache)
    }

    func testOnlyInvalidGrantRevokesRefresh() async throws {
        let fixture = try await makeFixture()
        defer { try? FileManager.default.removeItem(at: fixture.directory) }
        for status in [400, 401, 500] {
            fixture.api.refreshShouldThrow = APIError.httpError(statusCode: status, body: "{\"error\":\"invalid_grant\"}")
            do { try await fixture.auth.refreshSessionToken(); XCTFail("Expected rejection") }
            catch { XCTAssertEqual(error as? SyncError, status == 500 ? .networkUnavailable : .unauthorized) }
        }
    }

    func testUnlockDoesNotRefreshTokenBeforeShowingCache() async throws {
        let fixture = try await makeFixture()
        defer { try? FileManager.default.removeItem(at: fixture.directory) }
        fixture.api.refreshShouldThrow = URLError(.timedOut)
        _ = try await fixture.auth.unlockWithPassword(Data("correct-password".utf8))
        let refreshCount = await fixture.api.refreshCallCount
        XCTAssertEqual(refreshCount, 0)
    }

    func testRefreshingRepositoryReportsReadOnly() async throws {
        let fixture = try await makeFixture()
        defer { try? FileManager.default.removeItem(at: fixture.directory) }
        await fixture.access.setMode(.refreshing)
        let readOnly = await fixture.vault.isReadOnly()
        XCTAssertTrue(readOnly)
    }

    func testOfflineUnlockUsesAuthenticatedUserKey() async throws {
        let fixture = try await makeFixture()
        defer { try? FileManager.default.removeItem(at: fixture.directory) }
        let account = try await UnlockUseCaseImpl(auth: fixture.auth, sync: fixture.sync)
            .execute(masterPassword: Data("correct-password".utf8))
        XCTAssertEqual(account.userId, "account")
        let mode = await fixture.access.mode
        XCTAssertEqual(mode, .offlineReadOnly)
        let folders = try await fixture.vault.folders()
        XCTAssertEqual(folders.first?.name, "my-secret-password")
    }

    func testWrongOfflinePasswordDoesNotUnlock() async throws {
        let fixture = try await makeFixture()
        defer { try? FileManager.default.removeItem(at: fixture.directory) }
        do {
            _ = try await UnlockUseCaseImpl(auth: fixture.auth, sync: fixture.sync)
                .execute(masterPassword: Data("wrong-password".utf8))
            XCTFail("Wrong password must fail the user-key MAC check")
        } catch {
            XCTAssertEqual(error as? AuthError, .invalidCredentials)
        }
        let unlocked = await fixture.crypto.isUnlocked
        XCTAssertFalse(unlocked)
    }

    func testLogoutWipesSnapshot() async throws {
        let fixture = try await makeFixture()
        defer { try? FileManager.default.removeItem(at: fixture.directory) }
        try await fixture.auth.signOut()
        let cached = try await fixture.cache.read(accountID: "account")
        XCTAssertNil(cached)
    }

    func testAccountServerSwitchWipesSnapshot() async throws {
        let fixture = try await makeFixture()
        defer { try? FileManager.default.removeItem(at: fixture.directory) }
        try await fixture.auth.setServerEnvironment(ServerEnvironment(
            base: URL(string: "https://different.example.com")!, overrides: nil))
        let cached = try await fixture.cache.read(accountID: "account")
        XCTAssertNil(cached)
    }

    func testOfflineRepositoryRejectsMutationsBeforeNetworkOrLookup() async throws {
        let fixture = try await makeFixture()
        defer { try? FileManager.default.removeItem(at: fixture.directory) }
        await fixture.access.setMode(.offlineReadOnly)
        let draft = DraftVaultItem.blank(type: .login)
        for operation in [
            { _ = try await fixture.vault.create(draft) },
            { _ = try await fixture.vault.update(draft) },
            { try await fixture.vault.deleteItem(id: "missing") },
            { try await fixture.vault.restoreItem(id: "missing") },
            { try await fixture.vault.permanentDeleteItem(id: "missing") },
            { _ = try await fixture.vault.createFolder(name: "secret") }
        ] {
            do { try await operation(); XCTFail("Mutation must be rejected") }
            catch { XCTAssertEqual(error as? VaultAccessError, .readOnly) }
        }
    }

    func testUnrefreshed401DoesNotRevokeSession() async throws {
        let fixture = try await makeFixture()
        defer { try? FileManager.default.removeItem(at: fixture.directory) }
        fixture.api.syncShouldThrow = APIError.httpError(statusCode: 401, body: "")
        do { _ = try await fixture.sync.sync(progress: { _ in }); XCTFail("401 without refresh verification must fail safely") }
        catch { XCTAssertEqual(error as? SyncError, .networkUnavailable) }
        XCTAssertNotNil(fixture.auth.storedAccount())
    }

    func testSuccessfulSyncPersistsOriginalCiphertextBytes() async throws {
        let fixture = try await makeFixture()
        defer { try? FileManager.default.removeItem(at: fixture.directory) }
        _ = try await fixture.auth.unlockWithPassword(Data("correct-password".utf8))
        fixture.api.syncShouldThrow = nil
        var response = try JSONDecoder().decode(SyncResponse.self, from: fixture.payload)
        response.encryptedPayload = fixture.payload
        fixture.api.syncResponse = response
        _ = try await fixture.sync.sync(progress: { _ in })
        let cached = try await fixture.cache.read(accountID: "account")
        XCTAssertEqual(cached?.payload, fixture.payload)
        XCTAssertFalse(String(decoding: cached!.payload, as: UTF8.self).contains("my-secret-password"))
        let bytes = try Data(contentsOf: fixture.directory.appendingPathComponent(EncryptedVaultCache.fileName(for: "account")))
        XCTAssertFalse(String(decoding: bytes, as: UTF8.self).contains("my-secret-password"))
        let mode = await fixture.access.mode
        XCTAssertEqual(mode, .online)
    }

    private struct Fixture {
        let directory: URL
        let cache: EncryptedVaultCache
        let crypto: VaultPassCryptoServiceImpl
        let auth: AuthRepositoryImpl
        let sync: SyncRepositoryImpl
        let vault: VaultRepositoryImpl
        let access: VaultAccessState
        let api: MockVaultPassAPIClient
        let payload: Data
    }

    private func makeFixture() async throws -> Fixture {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        let cache = EncryptedVaultCache(location: TestCacheLocation(directory: directory))
        let crypto = VaultPassCryptoServiceImpl()
        let kdf = KdfParams(type: .pbkdf2, iterations: KdfPolicy.pbkdf2MinimumIterations, memory: nil, parallelism: nil)
        let master = try await crypto.makeMasterKey(password: Data("correct-password".utf8),
                                                   email: "test@example.com", kdf: kdf)
        let stretched = try await crypto.stretchKey(masterKey: master)
        let keys = CryptoKeys(encryptionKey: Data(repeating: 7, count: 32), macKey: Data(repeating: 9, count: 32))
        let protectedKey = try EncString.encrypt(data: keys.toData(), keys: stretched).toString()
        let name = try EncString.encrypt(data: Data("my-secret-password".utf8), keys: keys).toString()
        let payload = try JSONSerialization.data(withJSONObject: [
            "profile": ["id": "account", "email": "test@example.com", "key": protectedKey],
            "ciphers": [], "folders": [["id": "folder", "name": name]]
        ])
        struct Binding: Encodable { let accountID: String; let server: String; let payload: Data }
        let envelope = try EncString.encrypt(data: JSONEncoder().encode(Binding(
            accountID: "account", server: "https://vault.example.com", payload: payload)), keys: keys).toString()
        try await cache.write(EncryptedVaultSnapshot(authenticatedEnvelope: envelope,
            accountID: "account", revisionDate: Date(), payload: payload))
        let keychain = MockKeychainService()
        let environment = ServerEnvironment(base: URL(string: "https://vault.example.com")!, overrides: nil)
        keychain.seed(key: KeychainKey.activeUserId, value: "account")
        keychain.seed(key: KeychainKey.user("account", "accessToken"), value: "cached-token")
        keychain.seed(key: KeychainKey.user("account", "refreshToken"), value: "cached-refresh")
        keychain.seed(key: KeychainKey.user("account", "email"), value: "test@example.com")
        keychain.seed(key: KeychainKey.user("account", "encUserKey"), value: protectedKey)
        keychain.seed(key: KeychainKey.user("account", "kdfParams"),
                      value: String(decoding: try JSONEncoder().encode(kdf), as: UTF8.self))
        keychain.seed(key: KeychainKey.user("account", "serverEnvironment"),
                      value: String(decoding: try JSONEncoder().encode(environment), as: UTF8.self))
        let api = MockVaultPassAPIClient()
        api.syncShouldThrow = URLError(.notConnectedToInternet)
        let access = VaultAccessState()
        let vault = VaultRepositoryImpl(apiClient: api, crypto: crypto, accessState: access)
        let auth = AuthRepositoryImpl(apiClient: api, crypto: crypto, keychain: keychain,
                                      biometricKeychain: MockBiometricKeychainService(), offlineCache: cache)
        let sync = SyncRepositoryImpl(apiClient: api, crypto: crypto, vaultRepository: vault,
                                      vaultKeyCache: VaultKeyCache(), offlineCache: cache,
                                      accountIDProvider: { "account" }, accessState: access,
                                      serverURLProvider: { environment.base })
        return Fixture(directory: directory, cache: cache, crypto: crypto, auth: auth,
                       sync: sync, vault: vault, access: access, api: api, payload: payload)
    }

}

private struct TestCacheLocation: EncryptedVaultCacheLocation {
    let directory: URL
}
