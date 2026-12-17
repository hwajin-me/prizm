import XCTest
@testable import VaultPass

@MainActor
final class SharingTests: XCTestCase {
    private let personal = CryptoKeys(encryptionKey: Data(repeating: 1, count: 32), macKey: Data(repeating: 2, count: 32))
    private let org = CryptoKeys(encryptionKey: Data(repeating: 3, count: 32), macKey: Data(repeating: 4, count: 32))

    func testLegacyAttachmentsRequireReupload() throws {
        let name = try EncString.encrypt(data: Data("Name".utf8), keys: personal).toString()
        let raw = try JSONDecoder().decode(RawCipher.self, from: JSONSerialization.data(withJSONObject: [
            "id": "cipher", "type": 2, "favorite": false, "name": name,
            "attachments": [["id": "a", "fileName": name, "size": "10", "sizeName": "10 B"]]
        ]))
        XCTAssertThrowsError(try CipherMapper().share(raw: raw, personalKeys: personal,
            organizationKeys: org, organizationId: "org", collectionIds: ["c"])) { error in
            XCTAssertEqual(error as? SharingError, .legacyAttachmentsRequireReupload(1))
            XCTAssertTrue(error.localizedDescription.contains("Save each file to disk"), "The message names a way forward")
        }
    }

    func testCollectionFailureCachesAcceptedUpdateAndInvalidatesSync() async throws {
        let api = MockVaultPassAPIClient()
        let crypto = MockVaultPassCryptoService()
        await crypto.unlockWith(keys: personal)
        let cache = OrgKeyCache()
        await cache.store(key: org, for: "org")
        let repository = VaultRepositoryImpl(apiClient: api, crypto: crypto, orgKeyCache: cache)
        let name = try EncString.encrypt(data: Data("Original".utf8), keys: org).toString()
        let raw = try JSONDecoder().decode(RawCipher.self, from: JSONSerialization.data(withJSONObject: [
            "id": "cipher", "type": 2, "favorite": false, "name": name,
            "organizationId": "org", "collectionIds": ["old"], "secureNote": ["type": 0]
        ]))
        let item = try CipherMapper().map(raw: raw, vaultKeys: personal, orgKeys: ["org": org]).item
        await repository.populate(items: [item], folders: [], organizations: [], collections: [], syncedAt: Date())
        var draft = DraftVaultItem(item)
        draft.name = "Updated"
        draft.collectionIds = ["new"]
        api.collectionsUpdateError = .httpError(statusCode: 500, body: "Failure")
        do {
            _ = try await repository.update(draft)
            XCTFail("Expected partial success")
        } catch {
            XCTAssertTrue(error is SharingError)
        }
        let cached = try await repository.allItems().first
        XCTAssertEqual(cached?.name, "Updated")
        let syncedAt = await repository.lastSyncedAt
        XCTAssertNil(syncedAt)
    }

    func testSharingReencryptsEveryEncryptedFieldAndPreservesPasskeys() throws {
        let mapper = CipherMapper()
        func encrypted(_ text: String) throws -> String {
            try EncString.encrypt(data: Data(text.utf8), keys: personal).toString()
        }
        var credential: [String: Any] = ["creationDate": "2026-01-01T00:00:00Z"]
        let passkeyFields = ["credentialId", "keyType", "keyAlgorithm", "keyCurve", "keyValue", "rpId", "userHandle", "userName", "counter", "rpName", "userDisplayName", "discoverable"]
        for field in passkeyFields { credential[field] = try encrypted(field) }
        let json: [String: Any] = [
            "id": "cipher", "type": 1, "name": try encrypted("Name"), "favorite": true,
            "notes": try encrypted("Note"), "reprompt": 1,
            "login": ["username": try encrypted("alice"), "fido2Credentials": [credential],
                      "uris": [["uri": try encrypted("https://example.com"), "uriChecksum": try encrypted("checksum")]]],
            "attachments": [["id": "attachment", "fileName": try encrypted("file.txt"), "key": try encrypted("attachment-key"), "size": "10", "sizeName": "10 B"]],
            "passwordHistory": [["password": try encrypted("old"), "lastUsedDate": "2026-01-01T00:00:00Z"]]
        ]
        let raw = try JSONDecoder().decode(RawCipher.self, from: JSONSerialization.data(withJSONObject: json))
        let result = try mapper.share(raw: raw, personalKeys: personal, organizationKeys: org, organizationId: "org", collectionIds: ["collection"])
        let mapped = try mapper.map(raw: result, vaultKeys: personal, orgKeys: ["org": org]).item
        XCTAssertEqual(mapped.name, "Name")
        XCTAssertEqual(mapped.organizationId, "org")
        XCTAssertEqual(result.collectionIds, ["collection"])
        for field in passkeyFields {
            let data = try XCTUnwrap(JSONSerialization.jsonObject(with: JSONEncoder().encode(result.login!.fido2Credentials![0])) as? [String: Any])
            let enc = try XCTUnwrap(data[field] as? String)
            XCTAssertEqual(try EncString(string: enc).decrypt(keys: org), Data(field.utf8))
        }
        XCTAssertEqual(try EncString(string: result.attachments![0].key).decrypt(keys: org), Data("attachment-key".utf8))
        XCTAssertEqual(try EncString(string: result.passwordHistory![0].password!).decrypt(keys: org), Data("old".utf8))
        XCTAssertThrowsError(try EncString(string: result.name).decrypt(keys: personal))
    }

    func testSharingWithItemKeyOnlyRewrapsKey() throws {
        let wrapped = try EncString.encrypt(data: org.toData(), keys: personal).toString()
        let name = try EncString.encrypt(data: Data("Name".utf8), keys: org).toString()
        let json: [String: Any] = ["id": "cipher", "type": 2, "favorite": false, "name": name, "key": wrapped, "secureNote": ["type": 0]]
        let raw = try JSONDecoder().decode(RawCipher.self, from: JSONSerialization.data(withJSONObject: json))
        let result = try CipherMapper().share(raw: raw, personalKeys: personal, organizationKeys: org, organizationId: "org", collectionIds: ["collection"])
        XCTAssertEqual(result.name, name)
        XCTAssertEqual(try EncString(string: result.key!).decrypt(keys: org), org.toData())
    }

    func testNoCollectionIsRejected() throws {
        let json: [String: Any] = ["id": "cipher", "type": 2, "favorite": false, "name": "unused"]
        let raw = try JSONDecoder().decode(RawCipher.self, from: JSONSerialization.data(withJSONObject: json))
        XCTAssertThrowsError(try CipherMapper().share(raw: raw, personalKeys: personal, organizationKeys: org, organizationId: "org", collectionIds: [])) { error in
            XCTAssertEqual(error as? SharingError, .collectionRequired)
        }
    }

    func testCollectionRoleGatingAtRepositoryBoundary() async throws {
        for role in [OrgRole.user, .custom] {
            let api = MockVaultPassAPIClient()
            let repository = VaultRepositoryImpl(apiClient: api, crypto: MockVaultPassCryptoService())
            await repository.populate(items: [], folders: [],
                organizations: [Organization(id: "org", name: "Work", role: role)],
                collections: [], syncedAt: Date())
            do {
                _ = try await repository.createCollection(name: "Name", organizationId: "org")
                XCTFail("Non-manager created a collection")
            } catch { XCTAssertEqual(error as? SharingError, .collectionPermissionDenied) }
            do {
                _ = try await repository.renameCollection(id: "c", organizationId: "org", name: "Name")
                XCTFail("Non-manager renamed a collection")
            } catch { XCTAssertEqual(error as? SharingError, .collectionPermissionDenied) }
            do {
                try await repository.deleteCollection(id: "c", organizationId: "org")
                XCTFail("Non-manager deleted a collection")
            } catch { XCTAssertEqual(error as? SharingError, .collectionPermissionDenied) }
            XCTAssertNil(api.lastCreateCollectionEncryptedName)
        }
        for role in [OrgRole.owner, .admin] {
            XCTAssertTrue(Organization(id: "org", name: "Work", role: role).canEditAnyCollection)
        }
        // A manager is limited to collections assigned with Manage (`CollectionPermissionTests`).
        XCTAssertFalse(Organization(id: "org", name: "Work", role: .manager).canEditAnyCollection)
    }

    func testMissingOrganizationKeyIsTyped() async throws {
        let api = MockVaultPassAPIClient()
        let crypto = MockVaultPassCryptoService()
        crypto.stubbedVaultKeys = personal
        await crypto.unlockWith(keys: personal)
        let repository = VaultRepositoryImpl(apiClient: api, crypto: crypto)
        let raw = try JSONDecoder().decode(RawCipher.self, from: JSONSerialization.data(withJSONObject: [
            "id": "cipher", "type": 2, "favorite": false,
            "name": try EncString.encrypt(data: Data("Name".utf8), keys: personal).toString()
        ]))
        let item = try CipherMapper().map(raw: raw, keys: personal).item
        await repository.populate(items: [item], folders: [],
            organizations: [Organization(id: "org", name: "Work", role: .owner)],
            collections: [OrgCollection(id: "c", organizationId: "org", name: "Collection")], syncedAt: Date())
        do {
            _ = try await repository.shareItem(id: "cipher", organizationId: "org", collectionIds: ["c"])
            XCTFail("Missing key accepted")
        } catch VaultError.organizationKeyUnavailable(let id) { XCTAssertEqual(id, "org") }
        XCTAssertNil(api.lastSharedCipher)
    }

    func testSendRoundTripAndOfflineProtection() async throws {
        let api = MockVaultPassAPIClient()
        await api.setBaseURL(URL(string: "https://vault.example")!)
        let crypto = MockVaultPassCryptoService()
        crypto.stubbedVaultKeys = personal
        await crypto.unlockWith(keys: personal)
        let access = VaultAccessState()
        await access.setMode(.online)
        let useCase = TextSendUseCaseImpl(api: api, crypto: crypto, accessState: access,
            webVaultURL: { URL(string: "https://vault.example")! })
        let draft = TextSendDraft(name: "Shared note", text: "secret text",
            expirationDate: Date().addingTimeInterval(3600),
            maxAccessCount: 2, password: "password")
        let created = try await useCase.create(draft)
        let wire = try XCTUnwrap(api.sends.first)
        let seed = try EncString(string: wire.key).decrypt(keys: personal)
        XCTAssertEqual(seed.count, 16)
        let sendKeys = try SendCrypto.deriveKey(seed)
        XCTAssertEqual(try EncString(string: wire.name).decrypt(keys: sendKeys), Data(draft.name.utf8))
        XCTAssertEqual(try EncString(string: wire.text!.text).decrypt(keys: sendKeys), Data(draft.text.utf8))
        XCTAssertEqual(wire.password, try SendCrypto.passwordHash("password", seed: seed))
        XCTAssertEqual(wire.maxAccessCount, 2)
        let listed = try await useCase.list()
        XCTAssertEqual(listed.first?.link, created.link)
        await access.setMode(.offlineReadOnly)
        do {
            _ = try await useCase.create(draft)
            XCTFail("Offline create accepted")
        } catch {
            guard case VaultAccessError.readOnly = error else { return XCTFail("Wrong offline error") }
        }
        do {
            try await useCase.delete(id: created.id)
            XCTFail("Offline delete accepted")
        } catch {
            guard case VaultAccessError.readOnly = error else { return XCTFail("Wrong offline error") }
        }
        await access.setMode(.online)
        try await useCase.delete(id: created.id)
        XCTAssertTrue(api.sends.isEmpty)
    }

    func testSharingUpdatesEffectiveAttachmentKeyAndRejectsWrongCollection() async throws {
        let api = MockVaultPassAPIClient()
        let crypto = MockVaultPassCryptoService()
        crypto.stubbedVaultKeys = personal
        await crypto.unlockWith(keys: personal)
        let orgCache = OrgKeyCache()
        await orgCache.store(key: org, for: "org")
        let keyCache = VaultKeyCache()
        let repository = VaultRepositoryImpl(apiClient: api, crypto: crypto,
            orgKeyCache: orgCache, vaultKeyCache: keyCache)
        let name = try EncString.encrypt(data: Data("Name".utf8), keys: personal).toString()
        let raw = try JSONDecoder().decode(RawCipher.self, from: JSONSerialization.data(withJSONObject: [
            "id": "cipher", "type": 2, "favorite": false, "name": name, "secureNote": ["type": 0]
        ]))
        let item = try CipherMapper().map(raw: raw, keys: personal).item
        await repository.populate(items: [item], folders: [], organizations: [],
            collections: [OrgCollection(id: "c", organizationId: "org", name: "Collection")], syncedAt: Date())
        do {
            _ = try await repository.shareItem(id: item.id, organizationId: "org", collectionIds: ["wrong"])
            XCTFail("Collection outside the organization accepted")
        } catch { XCTAssertEqual(error as? SharingError, .collectionRequired) }
        let shared = try await repository.shareItem(id: item.id, organizationId: "org", collectionIds: ["c"])
        XCTAssertEqual(shared.name, item.name)
        XCTAssertEqual(shared.organizationId, "org")
        let cachedKey = await keyCache.key(for: item.id)
        XCTAssertEqual(cachedKey, org.toData())
        let cached = try await repository.itemDetail(id: item.id)
        XCTAssertEqual(cached.organizationId, "org")
    }

    private func sharingFixture() async throws -> (VaultRepositoryImpl, MockVaultPassAPIClient, MockVaultPassCryptoService, VaultKeyCache, VaultItem) {
        let api = MockVaultPassAPIClient()
        let crypto = MockVaultPassCryptoService()
        crypto.stubbedVaultKeys = personal
        await crypto.unlockWith(keys: personal)
        let orgCache = OrgKeyCache()
        await orgCache.store(key: org, for: "org")
        let cache = VaultKeyCache()
        let repository = VaultRepositoryImpl(apiClient: api, crypto: crypto, orgKeyCache: orgCache, vaultKeyCache: cache)
        let name = try EncString.encrypt(data: Data("Name".utf8), keys: personal).toString()
        let raw = try JSONDecoder().decode(RawCipher.self, from: JSONSerialization.data(withJSONObject: [
            "id": "cipher", "type": 2, "favorite": false, "name": name, "secureNote": ["type": 0]
        ]))
        let item = try CipherMapper().map(raw: raw, keys: personal).item
        await repository.populate(items: [item], folders: [], organizations: [],
            collections: [OrgCollection(id: "c", organizationId: "org", name: "Collection")], syncedAt: Date())
        await cache.populate(keys: [item.id: personal.toData()])
        return (repository, api, crypto, cache, item)
    }

    func testShareRejectsLockDuringCurrentKeysAwaitWithoutRestoringKeys() async throws {
        let (repository, api, crypto, cache, item) = try await sharingFixture()
        // Lock clears this independent actor before repository teardown completes.
        crypto.beforeReturningCurrentKeys = { await cache.clear() }
        do {
            _ = try await repository.shareItem(id: item.id, organizationId: "org", collectionIds: ["c"])
            XCTFail("Share continued after lock")
        } catch {
            guard case VaultError.vaultLocked = error else { return XCTFail("Unexpected error: \(error)") }
        }
        XCTAssertNil(api.lastSharedCipher)
        let key = await cache.key(for: item.id)
        XCTAssertNil(key)
    }

    func testShareRejectsCryptoLockBeforeRepositoryTeardown() async throws {
        let (repository, api, crypto, _, item) = try await sharingFixture()
        crypto.beforeReturningCurrentKeys = { await crypto.lockVault() }
        do {
            _ = try await repository.shareItem(id: item.id, organizationId: "org", collectionIds: ["c"])
            XCTFail("Share continued after crypto lock")
        } catch {
            guard case VaultError.vaultLocked = error else { return XCTFail("Unexpected error: \(error)") }
        }
        XCTAssertNil(api.lastSharedCipher)
    }

    func testShareRejectsRepositoryLockDuringCurrentKeysAwait() async throws {
        let (repository, api, crypto, cache, item) = try await sharingFixture()
        crypto.beforeReturningCurrentKeys = { await repository.clearVault() }
        do {
            _ = try await repository.shareItem(id: item.id, organizationId: "org", collectionIds: ["c"])
            XCTFail("Share continued after lock")
        } catch {
            guard case VaultError.vaultLocked = error else { return XCTFail("Unexpected error: \(error)") }
        }
        XCTAssertNil(api.lastSharedCipher)
        let key = await cache.key(for: item.id)
        XCTAssertNil(key)
    }

    func testAcceptedShareWithChangedKeyCacheRequiresRefresh() async throws {
        let (repository, api, _, cache, item) = try await sharingFixture()
        api.afterShareAccepted = { await cache.clear() }
        do {
            _ = try await repository.shareItem(id: item.id, organizationId: "org", collectionIds: ["c"])
            XCTFail("Share silently succeeded after cache changed")
        } catch { XCTAssertEqual(error as? SharingError, .sharedButRefreshNeeded(item.id)) }
        XCTAssertNotNil(api.lastSharedCipher)
        let key = await cache.key(for: item.id)
        let items = try await repository.items(for: .allItems)
        XCTAssertNil(key)
        XCTAssertFalse(items.contains { $0.id == item.id })
    }

    func testAcceptedShareWithInvalidResponseEvictsPersonalCipherAndRequiresRefresh() async throws {
        let (repository, api, _, cache, item) = try await sharingFixture()
        api.sharedCipherResponse = try JSONDecoder().decode(RawCipher.self,
            from: JSONSerialization.data(withJSONObject: ["id": item.id, "type": 2, "favorite": false,
                "name": "invalid", "organizationId": "org", "secureNote": ["type": 0]]))
        do {
            _ = try await repository.shareItem(id: item.id, organizationId: "org", collectionIds: ["c"])
            XCTFail("Invalid response accepted")
        } catch {
            XCTAssertEqual(error as? SharingError, .sharedButRefreshNeeded(item.id))
        }
        let key = await cache.key(for: item.id)
        let items = try await repository.items(for: .allItems)
        let syncedAt = await repository.lastSyncedAt
        XCTAssertNil(key)
        XCTAssertFalse(items.contains { $0.id == item.id })
        XCTAssertNil(syncedAt)
    }

    func testSendLinksUseWebVaultForCloudAndSelfHosted() async throws {
        for (base, expected) in [
            ("https://api.bitwarden.com", "https://vault.bitwarden.com"),
            ("https://api.bitwarden.eu", "https://vault.bitwarden.eu"),
            ("https://vault.example/sub", "https://vault.example/sub")
        ] {
            let api = MockVaultPassAPIClient()
            api.baseURL = URL(string: "https://separate-api.example/api")!
            let environment = ServerEnvironment(base: URL(string: base)!,
                overrides: ServerURLOverrides(api: api.baseURL))
            let crypto = MockVaultPassCryptoService()
            crypto.stubbedVaultKeys = personal
            await crypto.unlockWith(keys: personal)
            let useCase = TextSendUseCaseImpl(api: api, crypto: crypto, accessState: VaultAccessState(),
                webVaultURL: { environment.webVaultURL })
            let created = try await useCase.create(TextSendDraft(name: "n", text: "t"))
            XCTAssertTrue(created.link.absoluteString.hasPrefix(expected + "/#/send/"))
            let listed = try await useCase.list()
            XCTAssertEqual(listed.first?.link, created.link)
        }
    }

    func testInvalidSendOptionsDoNotCreateSend() async throws {
        let api = MockVaultPassAPIClient()
        let crypto = MockVaultPassCryptoService()
        crypto.stubbedVaultKeys = personal
        await crypto.unlockWith(keys: personal)
        let useCase = TextSendUseCaseImpl(api: api, crypto: crypto, accessState: VaultAccessState(),
                webVaultURL: { URL(string: "https://vault.example")! })
        let cases = [
            TextSendDraft(name: "n", text: "t", deletionDate: Date().addingTimeInterval(-60)),
            TextSendDraft(name: "n", text: "t", deletionDate: Date().addingTimeInterval(32 * 86400)),
            TextSendDraft(name: "n", text: "t", maxAccessCount: 0),
            TextSendDraft(name: "n", text: "t", expirationDate: Date().addingTimeInterval(-60))
        ]
        for draft in cases {
            do {
                _ = try await useCase.create(draft)
                XCTFail("Invalid Send options accepted")
            } catch { XCTAssertEqual(error as? SharingError, .invalidSendOptions) }
        }
        XCTAssertTrue(api.sends.isEmpty)
    }

    func testSendHKDFKnownAnswerAndLink() throws {
        let seed = Data(0..<16)
        let derived = try SendCrypto.deriveKey(seed)
        XCTAssertEqual(try SendCrypto.passwordHash("password", seed: seed), "op/qD+2FxbhhDC5Wl+pBtVhxOeWKOI4Me3ztMNTm2N8=")
        XCTAssertEqual(derived.toData().map { String(format: "%02x", $0) }.joined(), "063a955a1c01b4e1aacb7cd359c919b2cb61041c0c05c94c0eb76fb9a9e144b3fbeca074de1437a1a2330ad2833138abf3be2561a3a30ae1f33e15e1a2f7ca04")
        XCTAssertEqual(try SendCrypto.link(webVaultURL: URL(string: "https://vault.example/sub")!, accessId: "access", key: seed).absoluteString,
                       "https://vault.example/sub/#/send/access/AAECAwQFBgcICQoLDA0ODw")
        XCTAssertThrowsError(try SendCrypto.deriveKey(Data(count: 15)))
    }
}
