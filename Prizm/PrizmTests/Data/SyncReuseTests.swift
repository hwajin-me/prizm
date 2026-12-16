import XCTest
@testable import Prizm

/// Sync performance paths: decrypted items are reused only while everything they depend on
/// is unchanged, and an unchanged offline snapshot is not rewritten.
@MainActor
final class SyncReuseTests: XCTestCase {

    private var directories: [URL] = []

    override func tearDown() async throws {
        for directory in directories where FileManager.default.fileExists(atPath: directory.path) {
            try FileManager.default.removeItem(at: directory)
        }
        directories = []
        try await super.tearDown()
    }

    private static let baseFields: [String: Any] = [
        "id": "c1", "type": 2, "name": "2.name==", "favorite": false,
        "revisionDate": "2026-01-01T00:00:00Z", "secureNote": ["type": 0], "collectionIds": [],
        "edit": true, "viewPassword": true
    ]

    private static func cipher(_ changes: [String: Any] = [:]) throws -> RawCipher {
        let fields = baseFields.merging(changes) { _, new in new }
        return try JSONDecoder().decode(RawCipher.self, from: JSONSerialization.data(withJSONObject: fields))
    }

    /// Every input that changes what decryption produces or what the user may do.
    private static let changes: [(String, [String: Any])] = [
        ("key", ["key": "2.itemKey=="]),
        ("folder", ["folderId": "folder-2"]),
        ("collections", ["collectionIds": ["collection-1"]]),
        ("edit permission", ["edit": false]),
        ("view password permission", ["viewPassword": false]),
        ("permissions", ["permissions": ["delete": false, "restore": true]]),
        ("attachments", ["attachments": [["id": "a1", "fileName": "2.f==", "key": "2.k==", "size": "10", "sizeName": "10 B"]]]),
        ("revision", ["revisionDate": "2026-02-01T00:00:00Z"]),
        ("ciphertext", ["name": "2.other=="]),
    ]

    func testDigest_changesWithEveryDependency() throws {
        let base = SyncRepositoryImpl.digests(of: [try Self.cipher()])["c1"]
        XCTAssertNotNil(base)
        XCTAssertEqual(SyncRepositoryImpl.digests(of: [try Self.cipher()])["c1"], base)
        for (name, change) in Self.changes {
            XCTAssertNotEqual(SyncRepositoryImpl.digests(of: [try Self.cipher(change)])["c1"], base, name)
        }
    }

    func testDigest_duplicateIDsAreNeverReused() throws {
        XCTAssertNil(SyncRepositoryImpl.digests(of: [try Self.cipher(), try Self.cipher()])["c1"])
    }

    // MARK: - Reuse through a real sync

    private struct Fixture {
        let sync: SyncRepositoryImpl
        let vault: VaultRepositoryImpl
        let api: MockPrizmAPIClient
        let crypto: MockPrizmCryptoService
        let snapshotFile: URL
    }

    private func makeFixture(offline: Bool = false) async -> Fixture {
        let api = MockPrizmAPIClient()
        let crypto = MockPrizmCryptoService()
        await crypto.unlockWith(keys: CryptoKeys(encryptionKey: Data(repeating: 1, count: 32), macKey: Data(repeating: 2, count: 32)))
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        directories.append(directory)
        let vault = VaultRepositoryImpl(apiClient: api, crypto: crypto, accessState: VaultAccessState())
        let cache: EncryptedVaultCache? = offline ? EncryptedVaultCache(location: ReuseTestCacheLocation(directory: directory)) : nil
        var account: (@MainActor @Sendable () throws -> String?)?
        if offline { account = { "profile-id" } }
        var server: (@MainActor @Sendable () -> URL?)?
        if offline { server = { URL(string: "https://vault.example.com") } }
        let sync = SyncRepositoryImpl(
            apiClient: api, crypto: crypto, vaultRepository: vault, vaultKeyCache: VaultKeyCache(),
            offlineCache: cache, accountIDProvider: account, serverURLProvider: server)
        return Fixture(sync: sync, vault: vault, api: api, crypto: crypto,
                       snapshotFile: directory.appendingPathComponent("vault.json"))
    }

    private static func item(revision: String = "2026-01-01T00:00:00Z") -> VaultItem {
        VaultItem(id: "c1", name: "Note", isFavorite: false, isDeleted: false,
                  creationDate: Date(timeIntervalSince1970: 0),
                  revisionDate: ISO8601DateFormatter().date(from: revision)!,
                  content: .secureNote(SecureNoteContent(notes: nil, customFields: [])))
    }

    /// The mock decrypts whatever `decrypted` holds, whatever it is given: an item that
    /// appears although `decrypted` is empty was reused.
    @discardableResult
    private func sync(_ fixture: Fixture, ciphers: [RawCipher], decrypted: [VaultItem], payload: String = "{}") async throws -> [String] {
        var response = SyncResponse(
            profile: RawProfile(id: "profile-id", email: "user@example.com", name: nil, key: "2.k==", privateKey: nil),
            ciphers: ciphers)
        response.encryptedPayload = Data(payload.utf8)
        fixture.api.syncResponse = response
        fixture.crypto.stubbedDecryptList = decrypted
        _ = try await fixture.sync.sync(progress: { _ in })
        return try await fixture.vault.allItems().map(\.id)
    }

    func testUnchangedItem_isReused() async throws {
        let fixture = await makeFixture()
        try await sync(fixture, ciphers: [try Self.cipher()], decrypted: [Self.item()])
        let second = try await sync(fixture, ciphers: [try Self.cipher()], decrypted: [])
        XCTAssertEqual(second, ["c1"])
    }

    func testChangedItem_isDecryptedAgain() async throws {
        for (name, change) in Self.changes {
            let fixture = await makeFixture()
            try await sync(fixture, ciphers: [try Self.cipher()], decrypted: [Self.item()])
            let second = try await sync(fixture, ciphers: [try Self.cipher(change)], decrypted: [])
            XCTAssertEqual(second, [], "\(name) change reused a stale item")
        }
    }

    func testDeletedItem_isDropped() async throws {
        let fixture = await makeFixture()
        try await sync(fixture, ciphers: [try Self.cipher()], decrypted: [Self.item()])
        let second = try await sync(fixture, ciphers: [], decrypted: [])
        XCTAssertEqual(second, [])
    }

    func testLockAndUnlock_invalidatesReuse() async throws {
        let fixture = await makeFixture()
        try await sync(fixture, ciphers: [try Self.cipher()], decrypted: [Self.item()])
        await fixture.crypto.lockVault()
        await fixture.crypto.unlockWith(keys: CryptoKeys(encryptionKey: Data(repeating: 3, count: 32), macKey: Data(repeating: 4, count: 32)))
        let second = try await sync(fixture, ciphers: [try Self.cipher()], decrypted: [])
        XCTAssertEqual(second, [])
    }

    // MARK: - Offline snapshot

    func testUnchangedSnapshot_isNotRewritten() async throws {
        let fixture = await makeFixture(offline: true)
        try await sync(fixture, ciphers: [], decrypted: [], payload: #"{"v":1}"#)
        let first = try Data(contentsOf: fixture.snapshotFile)
        // The envelope uses a random IV, so a rewrite always changes the file.
        try await sync(fixture, ciphers: [], decrypted: [], payload: #"{"v":1}"#)
        XCTAssertEqual(try Data(contentsOf: fixture.snapshotFile), first)
        try await sync(fixture, ciphers: [], decrypted: [], payload: #"{"v":2}"#)
        XCTAssertNotEqual(try Data(contentsOf: fixture.snapshotFile), first)
    }
}

private struct ReuseTestCacheLocation: EncryptedVaultCacheLocation {
    let directory: URL
}
