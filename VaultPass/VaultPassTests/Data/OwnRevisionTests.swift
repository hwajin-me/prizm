import XCTest
@testable import VaultPass

@MainActor
final class OwnRevisionTests: XCTestCase {
    private let keys = CryptoKeys(encryptionKey: Data(repeating: 1, count: 32), macKey: Data(repeating: 2, count: 32))

    private func raw(revision: String?, name: String = "Item", favorite: Bool = false) throws -> RawCipher {
        var object: [String: Any] = ["id": "item", "type": 2, "favorite": favorite,
            "name": try EncString.encrypt(data: Data(name.utf8), keys: keys).toString(), "secureNote": ["type": 0]]
        if let revision { object["revisionDate"] = revision }
        return try JSONDecoder().decode(RawCipher.self, from: JSONSerialization.data(withJSONObject: object))
    }

    func testRepeatedSaveUsesConfirmedRevisionAndMissingRevisionWorks() async throws {
        for revision in ["2026-12-16T01:00:00Z", nil] as [String?] {
            let api = MockVaultPassAPIClient()
            let crypto = MockVaultPassCryptoService()
            crypto.stubbedVaultKeys = keys
            await crypto.unlockWith(keys: keys)
            let repository = VaultRepositoryImpl(apiClient: api, crypto: crypto)
            let original = try raw(revision: revision)
            let item = try CipherMapper().map(raw: original, vaultKeys: keys, orgKeys: [:]).item
            await repository.populate(items: [item], folders: [], organizations: [], collections: [], syncedAt: Date())
            let draft = DraftVaultItem(item)
            api.updateCipherResponse = try raw(revision: "2026-12-16T01:01:00Z")
            _ = try await repository.update(draft)
            _ = try await repository.update(draft)
            XCTAssertEqual(api.lastUpdateBody?.revisionDate, "2026-12-16T01:01:00Z")
        }
    }

    func testAttachmentRefreshAdvancesOnlyMetadataChanges() async throws {
        for remoteChange in [false, true] {
            let api = MockVaultPassAPIClient()
            let crypto = MockVaultPassCryptoService()
            crypto.stubbedVaultKeys = keys
            await crypto.unlockWith(keys: keys)
            let repository = VaultRepositoryImpl(apiClient: api, crypto: crypto)
            let original = try raw(revision: "2026-12-16T01:00:00Z")
            let item = try CipherMapper().map(raw: original, vaultKeys: keys, orgKeys: [:]).item
            await repository.populate(items: [item], folders: [], organizations: [], collections: [], syncedAt: Date())
            var object = try XCTUnwrap(JSONSerialization.jsonObject(with: JSONEncoder().encode(original)) as? [String: Any])
            object["revisionDate"] = "2026-12-16T01:01:00Z"
            if remoteChange { object["name"] = try EncString.encrypt(data: Data("Remote".utf8), keys: keys).toString() }
            api.fetchCipherResponse = try JSONDecoder().decode(RawCipher.self, from: JSONSerialization.data(withJSONObject: object))
            await repository.updateAttachments([], for: item.id)
            _ = try await repository.update(DraftVaultItem(item))
            XCTAssertEqual(api.lastUpdateBody?.revisionDate, remoteChange ? original.revisionDate : "2026-12-16T01:01:00Z")
        }
    }
    func testFailedRefreshRetriesAndPreservesFavoriteAndFolder() async throws {
        let api = MockVaultPassAPIClient()
        let crypto = MockVaultPassCryptoService()
        crypto.stubbedVaultKeys = keys
        await crypto.unlockWith(keys: keys)
        let repository = VaultRepositoryImpl(apiClient: api, crypto: crypto)
        let original = try raw(revision: "2026-12-16T01:00:00Z")
        let item = try CipherMapper().map(raw: original, vaultKeys: keys, orgKeys: [:]).item
        await repository.populate(items: [item], folders: [], organizations: [], collections: [], syncedAt: Date())
        await repository.updateAttachments([], for: item.id) // first metadata fetch fails
        var object = try XCTUnwrap(JSONSerialization.jsonObject(with: JSONEncoder().encode(original)) as? [String: Any])
        object["revisionDate"] = "2026-12-16T01:01:00Z"
        object["favorite"] = true
        object["folderId"] = "moved"
        api.fetchCipherResponse = try JSONDecoder().decode(RawCipher.self, from: JSONSerialization.data(withJSONObject: object))
        _ = try await repository.update(DraftVaultItem(item))
        XCTAssertEqual(api.lastUpdateBody?.revisionDate, "2026-12-16T01:01:00Z")
        XCTAssertEqual(api.lastUpdateBody?.favorite, true)
        XCTAssertEqual(api.lastUpdateBody?.folderId, "moved")
    }

    func testConfirmedWriteNotifiesIdentityOwner() async throws {
        let api = MockVaultPassAPIClient()
        let crypto = MockVaultPassCryptoService()
        crypto.stubbedVaultKeys = keys
        await crypto.unlockWith(keys: keys)
        let repository = VaultRepositoryImpl(apiClient: api, crypto: crypto)
        let notification = expectation(description: "Identity index invalidated")
        await repository.setOnItemsChanged { notification.fulfill() }
        let original = try raw(revision: nil)
        let item = try CipherMapper().map(raw: original, vaultKeys: keys, orgKeys: [:]).item
        await repository.populate(items: [item], folders: [], organizations: [], collections: [], syncedAt: Date())
        _ = try await repository.update(DraftVaultItem(item))
        await fulfillment(of: [notification], timeout: 1)
    }

}
