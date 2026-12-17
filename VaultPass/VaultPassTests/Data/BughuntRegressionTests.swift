import XCTest
@testable import VaultPass

@MainActor
final class BughuntRegressionTests: XCTestCase {
    private func response(orgCipher: Bool = true, privateKey: String? = "stub", validName: Bool = true) throws -> SyncResponse {
        let keys = CryptoKeys(encryptionKey: Data(count: 32), macKey: Data(count: 32))
        let name = try EncString.encrypt(data: Data("Org item".utf8), keys: keys).toString()
        let json: [String: Any] = [
            "profile": ["id": "account", "email": "test@example.com", "key": "stub",
                        "privateKey": privateKey as Any? ?? NSNull(),
                        "organizations": [["id": "org", "name": "Org", "key": "stub", "type": 3]]],
            "ciphers": orgCipher ? [["id": "cipher", "organizationId": "org", "type": 2,
                                     "name": validName ? name : "invalid", "favorite": false]] : [],
            "folders": [],
            "collections": []
        ]
        return try JSONDecoder().decode(SyncResponse.self, from: JSONSerialization.data(withJSONObject: json))
    }

    func testMissingOrgKeyRejectsCreateAndUpdateBeforeNetwork() async throws {
        let api = MockVaultPassAPIClient()
        let crypto = MockVaultPassCryptoService()
        await crypto.unlockWith(keys: crypto.stubbedVaultKeys)
        let vault = VaultRepositoryImpl(apiClient: api, crypto: crypto)
        var draft = DraftVaultItem(id: "cipher", name: "Item", isFavorite: false, isDeleted: false,
                                   creationDate: Date(), revisionDate: Date(), content: .secureNote(DraftSecureNoteContent(SecureNoteContent(notes: nil, customFields: []))), reprompt: 0)
        draft.organizationId = "missing"
        for create in [true, false] {
            do {
                _ = try await (create ? vault.create(draft) : vault.update(draft))
                XCTFail("Missing org key must reject writes")
            } catch {
                guard case VaultError.organizationKeyUnavailable("missing") = error else {
                    return XCTFail("Expected missing organization key, got \(error)")
                }
            }
        }
        XCTAssertEqual(api.createOrgCipherCallCount, 0)
        XCTAssertEqual(api.createCipherCallCount, 0)
        XCTAssertEqual(api.updateCipherCallCount, 0)
    }

    func testCorruptOrgCipherIsCounted() async throws {
        let api = MockVaultPassAPIClient()
        api.syncResponse = try response(validName: false)
        let crypto = MockVaultPassCryptoService()
        await crypto.unlockWith(keys: crypto.stubbedVaultKeys)
        let sync = SyncRepositoryImpl(apiClient: api, crypto: crypto,
                                      vaultRepository: MockVaultRepository(), vaultKeyCache: VaultKeyCache())
        let result = try await sync.sync(progress: { _ in })
        XCTAssertEqual(result.failedDecryptionCount, 1)
    }

    func testSyncCachesEffectiveOrgKeyWithoutPerItemKey() async throws {
        let api = MockVaultPassAPIClient()
        api.syncResponse = try response()
        let crypto = MockVaultPassCryptoService()
        await crypto.unlockWith(keys: crypto.stubbedVaultKeys)
        crypto.stubbedVaultKeys = CryptoKeys(encryptionKey: Data(repeating: 0x55, count: 32),
                                            macKey: Data(repeating: 0x55, count: 32))
        let cache = VaultKeyCache()
        let sync = SyncRepositoryImpl(apiClient: api, crypto: crypto,
                                      vaultRepository: MockVaultRepository(), vaultKeyCache: cache)
        let result = try await sync.sync(progress: { _ in })
        XCTAssertEqual(result.failedDecryptionCount, 0)
        let key = await cache.key(for: "cipher")
        XCTAssertEqual(key, Data(count: 64))
        let attachmentKey = try await VaultKeyServiceImpl(cache: cache, crypto: crypto).cipherKey(for: "cipher")
        XCTAssertEqual(attachmentKey, Data(count: 64))
    }

    func testLockAndUnlockWithSameKeysStillInvalidatesSync() async throws {
        let api = MockVaultPassAPIClient()
        api.syncResponse = try response()
        let crypto = MockVaultPassCryptoService()
        await crypto.unlockWith(keys: crypto.stubbedVaultKeys)
        crypto.beforeDecryptFolders = {
            await crypto.lockVault()
            await crypto.unlockWith(keys: crypto.stubbedVaultKeys)
        }
        let vault = MockVaultRepository()
        let sync = SyncRepositoryImpl(apiClient: api, crypto: crypto,
                                      vaultRepository: vault, vaultKeyCache: VaultKeyCache())
        do {
            _ = try await sync.sync(progress: { _ in })
            XCTFail("Re-unlocking must not revive an old sync")
        } catch { XCTAssertEqual(error as? SyncError, .sessionChanged) }
        XCTAssertTrue(vault.populatedItems.isEmpty)
    }

    func testOrgCipherFailuresAreCounted() async throws {
        let api = MockVaultPassAPIClient()
        api.syncResponse = try response(privateKey: nil)
        let sync = SyncRepositoryImpl(apiClient: api, crypto: MockVaultPassCryptoService(),
                                      vaultRepository: MockVaultRepository(), vaultKeyCache: VaultKeyCache())
        let result = try await sync.sync(progress: { _ in })
        XCTAssertEqual(result.failedDecryptionCount, 1)
    }

    func testOrgSetupFailureIsSurfaced() async throws {
        let api = MockVaultPassAPIClient()
        api.syncResponse = try response()
        let crypto = MockVaultPassCryptoService()
        await crypto.unlockWith(keys: crypto.stubbedVaultKeys)
        crypto.rsaFailure = true
        let sync = SyncRepositoryImpl(apiClient: api, crypto: crypto,
                                      vaultRepository: MockVaultRepository(), vaultKeyCache: VaultKeyCache())
        do {
            _ = try await sync.sync(progress: { _ in })
            XCTFail("Org setup failure must surface")
        } catch { XCTAssertTrue(error is SyncError) }
    }

    func testClearingVaultAlsoClearsOrganizationKeys() async throws {
        let orgs = OrgKeyCache()
        await orgs.store(key: CryptoKeys(encryptionKey: Data(count: 32), macKey: Data(count: 32)), for: "org")
        let vault = VaultRepositoryImpl(apiClient: MockVaultPassAPIClient(), crypto: MockVaultPassCryptoService(),
                                        orgKeyCache: orgs)
        await vault.clearVault()
        let remainingKeys = await orgs.snapshot()
        XCTAssertTrue(remainingKeys.isEmpty, "Sign-out must not depend on a separate UI org-cache clear")
    }

    func testLockDuringDecryptionCannotRepublishVaultOrKeys() async throws {
        let api = MockVaultPassAPIClient()
        api.syncResponse = try response()
        let crypto = MockVaultPassCryptoService()
        await crypto.unlockWith(keys: crypto.stubbedVaultKeys)
        let vault = VaultRepositoryImpl(apiClient: api, crypto: crypto)
        let keys = VaultKeyCache()
        let orgs = OrgKeyCache()
        crypto.beforeDecryptFolders = {
            await vault.clearVault()
            await keys.clear()
            await orgs.clear()
        }
        let sync = SyncRepositoryImpl(apiClient: api, crypto: crypto, vaultRepository: vault,
                                      vaultKeyCache: keys, orgKeyCache: orgs)
        do {
            _ = try await sync.sync(progress: { _ in })
            XCTFail("Stale sync must be dropped")
        } catch { XCTAssertTrue(error is SyncError) }
        let items = try await vault.allItems()
        let orgKeys = await orgs.snapshot()
        let cipherKey = await keys.key(for: "cipher")
        XCTAssertTrue(items.isEmpty)
        XCTAssertTrue(orgKeys.isEmpty)
        XCTAssertNil(cipherKey)
    }

    func testArgonRejectsInvalidServerCosts() async throws {
        let crypto = VaultPassCryptoServiceImpl()
        for (iterations, memory, parallelism) in [(-1, 16, 1), (2, -1, 1), (2, 16, -1),
            (Int.max, 16, 1), (2, Int.max, 1), (2, 16, Int.max), (0, 16, 1), (2, 0, 1), (2, 16, 0)] {
            do {
                _ = try await crypto.makeMasterKey(password: Data("test".utf8), email: "a@b.c",
                    kdf: KdfParams(type: .argon2id, iterations: iterations, memory: memory, parallelism: parallelism))
                XCTFail("Invalid Argon2 costs accepted")
            } catch { XCTAssertTrue(error is VaultPassCryptoServiceError) }
        }
    }

    func testPBKDFRejectsOutOfRangeIterations() async throws {
        let crypto = VaultPassCryptoServiceImpl()
        for iterations in [0, -1, 10_000_001, Int(UInt32.max) + 1, Int.max] {
            do {
                _ = try await crypto.makeMasterKey(password: Data("test".utf8), email: "a@b.c",
                    kdf: KdfParams(type: .pbkdf2, iterations: iterations, memory: nil, parallelism: nil))
                XCTFail("Invalid iterations accepted")
            } catch { XCTAssertTrue(error is VaultPassCryptoServiceError) }
        }
    }
}
