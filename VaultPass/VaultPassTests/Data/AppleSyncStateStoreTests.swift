import XCTest
@testable import VaultPass

final class AppleSyncStateStoreTests: XCTestCase {
    private var directory: URL!
    private let scope = "https://vault.example.com\nuser-1"

    override func setUpWithError() throws {
        directory = FileManager.default.temporaryDirectory.appendingPathComponent("apple-sync-\(UUID().uuidString)")
    }

    override func tearDownWithError() throws {
        try? FileManager.default.removeItem(at: directory)
    }

    private func sample() -> AppleSyncState {
        var state = AppleSyncState(links: [AppleSyncLink(itemID: "item-1", exchangeKey: "e", appleKeys: ["a"],
                                                         base: ["password": "digest"], vaultpassRevision: Date(timeIntervalSince1970: 1),
                                                         syncedAt: Date(timeIntervalSince1970: 2))])
        state.lastSync = Date(timeIntervalSince1970: 3)
        state.reminder = .weekly
        return state
    }

    func testStateIsKeptPerAccountInAPrivateFileWithoutTheServerName() async throws {
        let store = AppleSyncStateStoreImpl(keychain: MockKeychainService(), directory: directory)
        try await store.save(sample(), scope: scope)
        let loaded = try await store.load(scope: scope)
        XCTAssertEqual(loaded, sample())
        let other = try await store.load(scope: "https://other.example\nuser-2")
        XCTAssertEqual(other, AppleSyncState())
        let files = try FileManager.default.contentsOfDirectory(at: directory, includingPropertiesForKeys: nil)
        XCTAssertEqual(files.count, 1)
        let attributes = try FileManager.default.attributesOfItem(atPath: files[0].path)
        XCTAssertEqual((attributes[.posixPermissions] as? NSNumber)?.intValue, 0o600)
        let text = String(decoding: try Data(contentsOf: files[0]), as: UTF8.self)
        XCTAssertFalse(text.contains("vault.example.com"))
        XCTAssertFalse(files[0].lastPathComponent.contains("vault"))
    }

    func testDigestsAreKeyedPerAccountAndTheKeyLivesInTheKeychain() async throws {
        let keychain = MockKeychainService()
        let store = AppleSyncStateStoreImpl(keychain: keychain, directory: directory)
        let first = try await store.hasher(scope: scope)
        let again = try await AppleSyncStateStoreImpl(keychain: keychain, directory: directory).hasher(scope: scope)
        let otherAccount = try await store.hasher(scope: "https://vault.example.com\nuser-2")
        XCTAssertEqual(first.digest("secret", domain: "password"), again.digest("secret", domain: "password"))
        XCTAssertNotEqual(first.digest("secret", domain: "password"), otherAccount.digest("secret", domain: "password"))
        XCTAssertNotEqual(first.digest("secret", domain: "password"), first.digest("secret", domain: "notes"))
        XCTAssertFalse(first.digest("secret", domain: "password").contains("secret"))
        XCTAssertEqual(try keychain.read(key: AppleSyncStateStoreImpl.keychainKey).count, 32)
    }

    func testSignOutRemovesTheStateAndTheKey() async throws {
        let keychain = MockKeychainService()
        let store = AppleSyncStateStoreImpl(keychain: keychain, directory: directory)
        let before = try await store.hasher(scope: scope).digest("secret", domain: "password")
        try await store.save(sample(), scope: scope)
        try await store.clearAll()
        let loaded = try await store.load(scope: scope)
        XCTAssertEqual(loaded, AppleSyncState())
        XCTAssertThrowsError(try keychain.read(key: AppleSyncStateStoreImpl.keychainKey))
        let after = try await store.hasher(scope: scope).digest("secret", domain: "password")
        XCTAssertNotEqual(before, after, "Old digests cannot be matched after sign-out")
    }

    func testAMissingKeyWithExistingRecordsIsReportedNotRegenerated() async throws {
        let keychain = MockKeychainService()
        let store = AppleSyncStateStoreImpl(keychain: keychain, directory: directory)
        _ = try await store.hasher(scope: scope)
        try await store.save(sample(), scope: scope)
        try keychain.delete(key: AppleSyncStateStoreImpl.keychainKey)
        do {
            _ = try await store.hasher(scope: scope)
            XCTFail("Expected the missing key to be reported")
        } catch {
            XCTAssertEqual(error as? AppleSyncStoreError, .keyMissing)
        }
        XCTAssertThrowsError(try keychain.read(key: AppleSyncStateStoreImpl.keychainKey), "No key is made silently")
        // Start Over is the explicit way out.
        try await store.clearAll()
        _ = try await store.hasher(scope: scope)
        let exists = await store.exists(scope: scope)
        XCTAssertFalse(exists)
    }

    func testDamagedStateIsReportedNotReplaced() async throws {
        let store = AppleSyncStateStoreImpl(keychain: MockKeychainService(), directory: directory)
        try await store.save(sample(), scope: scope)
        let file = try FileManager.default.contentsOfDirectory(at: directory, includingPropertiesForKeys: nil)[0]
        try Data("not json".utf8).write(to: file)
        do {
            _ = try await store.load(scope: scope)
            XCTFail("Expected a damaged state to be reported")
        } catch {
            XCTAssertEqual(error as? AppleSyncStoreError, .damaged)
        }
        // Saving a fresh state is the way out.
        try await store.save(AppleSyncState(), scope: scope)
        let loaded = try await store.load(scope: scope)
        XCTAssertEqual(loaded, AppleSyncState())
    }
}
