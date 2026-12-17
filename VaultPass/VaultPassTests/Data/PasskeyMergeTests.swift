import XCTest
import CryptoKit
@testable import VaultPass

/// `VaultRepositoryImpl.mergeImportedPasskeys`: passkeys received through Credential Exchange
/// added to an existing login. Fixed test keys and a mock server only.
@MainActor
final class PasskeyMergeTests: XCTestCase {
    private let keys = CryptoKeys(encryptionKey: Data(repeating: 1, count: 32), macKey: Data(repeating: 2, count: 32))

    private final class Counter: @unchecked Sendable {
        private let lock = NSLock()
        private var value = 0
        func increment() { lock.withLock { value += 1 } }
        var count: Int { lock.withLock { value } }
    }

    /// Holds a writer inside its item lease (its change notification waits here).
    private final class Gate: @unchecked Sendable {
        private let lock = NSLock()
        private var waiting: CheckedContinuation<Void, Never>?
        private var opened = false
        var isHolding: Bool { lock.withLock { waiting != nil } }
        func wait() async {
            await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
                let resumeNow = lock.withLock { () -> Bool in
                    if opened { return true }
                    waiting = continuation
                    return false
                }
                if resumeNow { continuation.resume() }
            }
        }
        func open() {
            let continuation = lock.withLock { () -> CheckedContinuation<Void, Never>? in
                opened = true
                defer { waiting = nil }
                return waiting
            }
            continuation?.resume()
        }
    }

    private func repository(_ api: MockVaultPassAPIClient) async -> VaultRepositoryImpl {
        let crypto = MockVaultPassCryptoService()
        crypto.stubbedVaultKeys = keys
        await crypto.unlockWith(keys: keys)
        return VaultRepositoryImpl(apiClient: api, crypto: crypto)
    }

    private func loginObject(name: String = "Site", revision: String = "2026-12-16T01:00:00Z") throws -> [String: Any] {
        ["id": "item", "type": 1, "favorite": false, "revisionDate": revision,
         "name": try EncString.encrypt(data: Data(name.utf8), keys: keys).toString(),
         "futureRootField": ["kept": true],
         "login": ["username": try EncString.encrypt(data: Data("me".utf8), keys: keys).toString(),
                   "futureLoginField": "kept"]]
    }

    private func raw(_ object: [String: Any]) throws -> RawCipher {
        try JSONDecoder().decode(RawCipher.self, from: JSONSerialization.data(withJSONObject: object))
    }

    private func storedLogin(_ repository: VaultRepositoryImpl, organization: String? = nil,
                             collections: [OrgCollection] = []) async throws -> VaultItem {
        let mapped = try CipherMapper().map(raw: raw(loginObject()), vaultKeys: keys).item
        let item = VaultItem(id: mapped.id, name: mapped.name, isFavorite: false, isDeleted: false,
                             creationDate: mapped.creationDate, revisionDate: mapped.revisionDate, content: mapped.content,
                             organizationId: organization, collectionIds: collections.map(\.id))
        await repository.populate(items: [item], folders: [], organizations: [], collections: collections, syncedAt: Date())
        return item
    }

    private func received(_ id: UInt8) -> DraftVaultItem {
        let credential = CryptoKitPasskeyCredential(id: Data([id]), rpId: "example.com", userHandle: Data([9]),
                                                    userName: "me", userDisplayName: "Me", key: P256.Signing.PrivateKey())
        var content = ItemContent.login(LoginContent(username: "me", password: nil, uris: [], totp: nil, notes: nil,
                                                     customFields: []))
        content.updateContext = CipherUpdateContext(state: ImportedPasskeys([credential]))
        return DraftVaultItem(VaultItem(id: UUID().uuidString, name: "Site", isFavorite: false, isDeleted: false,
                                        creationDate: Date(), revisionDate: Date(), content: content))
    }

    func testAddsPasskeyKeepingUnknownFieldsAndNotifiesOnce() async throws {
        let api = MockVaultPassAPIClient()
        let repository = await repository(api)
        _ = try await storedLogin(repository)
        let counter = Counter()
        await repository.setOnItemsChanged { counter.increment() }

        let merged = try await repository.mergeImportedPasskeys(from: received(1), into: "item")

        XCTAssertEqual(api.updateCipherCallCount, 1)
        let body = try XCTUnwrap(api.lastUpdateBody)
        XCTAssertEqual(body.login?.fido2Credentials?.count, 1)
        XCTAssertNotNil(body.unknown["futureRootField"])
        XCTAssertNotNil(body.login?.unknown["futureLoginField"])
        guard case .login(let login) = merged.content else { return XCTFail("login") }
        XCTAssertEqual(login.passkeys.first?.credentialId, Data([1]))
        XCTAssertEqual(counter.count, 1, "AutoFill index refreshed once")
    }

    func testCredentialAlreadyOnTheItemIsSkipped() async throws {
        let api = MockVaultPassAPIClient()
        let repository = await repository(api)
        _ = try await storedLogin(repository)
        _ = try await repository.mergeImportedPasskeys(from: received(1), into: "item")
        let again = try await repository.mergeImportedPasskeys(from: received(1), into: "item")
        XCTAssertEqual(api.updateCipherCallCount, 1, "Nothing new to send")
        guard case .login(let login) = again.content else { return XCTFail("login") }
        XCTAssertEqual(login.passkeys.count, 1)

        _ = try await repository.mergeImportedPasskeys(from: received(2), into: "item")
        XCTAssertEqual(api.lastUpdateBody?.login?.fido2Credentials?.count, 2, "Existing passkeys are kept")
    }

    func testReadOnlyItemIsRefused() async throws {
        let api = MockVaultPassAPIClient()
        let repository = await repository(api)
        let collection = OrgCollection(id: "c", organizationId: "o", name: "Team", readOnly: true, hidePasswords: false)
        _ = try await storedLogin(repository, organization: "o", collections: [collection])
        do {
            _ = try await repository.mergeImportedPasskeys(from: received(1), into: "item")
            XCTFail("Read-only items cannot gain passkeys")
        } catch VaultError.readOnlyItem {}
        XCTAssertEqual(api.updateCipherCallCount, 0)
    }

    func testLockWhileWaitingSendsNothing() async throws {
        let api = MockVaultPassAPIClient()
        let repository = await repository(api)
        _ = try await storedLogin(repository)
        let gate = Gate()
        await repository.setOnItemsChanged { await gate.wait() }
        let first = Task { try await repository.deleteItem(id: "item") }
        for _ in 0..<200 where !gate.isHolding { try await Task.sleep(nanoseconds: 5_000_000) }
        XCTAssertTrue(gate.isHolding)
        let draft = received(1)
        let merge = Task { try await repository.mergeImportedPasskeys(from: draft, into: "item") }
        try await Task.sleep(nanoseconds: 20_000_000)
        await repository.clearVault()
        do {
            _ = try await merge.value
            XCTFail("A lock must stop the merge")
        } catch VaultError.vaultLocked {}
        gate.open()
        _ = try? await first.value
        XCTAssertEqual(api.updateCipherCallCount, 0)
    }

    func testRevisionConflictRetriesOnceOnTheNewerCopy() async throws {
        let api = MockVaultPassAPIClient()
        let repository = await repository(api)
        _ = try await storedLogin(repository)
        let remote = try loginObject(name: "Renamed elsewhere", revision: "2026-12-16T02:00:00Z")
        api.fetchCipherResponse = try raw(remote)
        api.updateCipherShouldThrow = VaultError.revisionConflict
        do {
            _ = try await repository.mergeImportedPasskeys(from: received(1), into: "item")
            XCTFail("The mock server always conflicts")
        } catch VaultError.revisionConflict {}
        XCTAssertEqual(api.updateCipherCallCount, 2, "One retry, on the newer copy")
        XCTAssertEqual(api.lastUpdateBody?.name, remote["name"] as? String, "The other client's edit is not overwritten")
        let reply1 = try await repository.itemDetail(id: "item")
        XCTAssertEqual(try reply1.name, "Renamed elsewhere")
    }
}
