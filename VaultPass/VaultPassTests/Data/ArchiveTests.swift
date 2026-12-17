import XCTest
@testable import VaultPass

/// Archive, distinct from Trash (Bitwarden `archivedDate`, 1Password parity): mapping, where
/// archived items are listed and left out, and servers without Archive. Mocks only; no network.
@MainActor
final class ArchiveTests: XCTestCase {

    private func login(_ id: String, name: String? = nil, favorite: Bool = false, deleted: Bool = false,
                       archived: Bool = false, folderId: String? = nil, password: String? = "hunter2") -> VaultItem {
        VaultItem(id: id, name: name ?? id, isFavorite: favorite, isDeleted: deleted,
                  creationDate: Date(timeIntervalSince1970: 0), revisionDate: Date(timeIntervalSince1970: 0),
                  content: .login(LoginContent(username: "user", password: password, uris: [], totp: nil,
                                               notes: nil, customFields: [])),
                  folderId: folderId, archivedDate: archived ? Date(timeIntervalSince1970: 1_000) : nil)
    }

    // MARK: - Mapping

    func testArchivedDateIsReadFromTheServerCipherAndNeverSentBack() throws {
        let json = #"{"id":"c1","type":2,"name":"2.x","favorite":false,"collectionIds":[],"archivedDate":"2025-06-01T12:00:00.000Z"}"#
        let raw = try JSONDecoder().decode(RawCipher.self, from: Data(json.utf8))
        XCTAssertEqual(raw.archivedDate, "2025-06-01T12:00:00.000Z")

        let encoded = try XCTUnwrap(String(data: JSONEncoder().encode(raw), encoding: .utf8))
        XCTAssertFalse(encoded.contains("archivedDate"), "archiving is its own request, never part of a save")
    }

    func testMapperSetsTheArchiveDate() throws {
        let keys = CryptoKeys(encryptionKey: Data(repeating: 0xDE, count: 32), macKey: Data(repeating: 0xAD, count: 32))
        let name = try EncString.encrypt(data: Data("Note".utf8), keys: keys).toString()
        func raw(archived: String?) -> RawCipher {
            RawCipher(id: "c1", organizationId: nil, folderId: nil, type: 2, name: name, notes: nil, favorite: false,
                      reprompt: nil, deletedDate: nil, creationDate: nil, revisionDate: nil, login: nil, card: nil,
                      identity: nil, secureNote: RawSecureNoteData(type: 0), sshKey: nil, fields: [], key: nil,
                      attachments: nil, unknown: archived.map { ["archivedDate": .string($0)] } ?? [:])
        }
        let archived = try CipherMapper().map(raw: raw(archived: "2025-06-01T12:00:00.000Z"), keys: keys).item
        XCTAssertEqual(archived.archivedDate, ISO8601DateFormatter().date(from: "2025-06-01T12:00:00Z"))
        XCTAssertTrue(archived.isArchived)
        XCTAssertFalse(archived.isInActiveVault)

        let active = try CipherMapper().map(raw: raw(archived: nil), keys: keys).item
        XCTAssertNil(active.archivedDate)
        XCTAssertTrue(active.isInActiveVault)
    }

    // MARK: - Where archived items are listed

    func testArchivedItemsAreOnlyInArchive() {
        var index = VaultSelectionIndex()
        index.rebuild(items: [login("active", favorite: true, folderId: "f"),
                              login("archived", favorite: true, archived: true, folderId: "f"),
                              login("trashed", deleted: true, archived: true)],
                      folders: [Folder(id: "f", name: "Work")], collections: [], organizations: [])

        XCTAssertEqual(index.bySelection[.archive]?.map(\.id), ["archived"])
        XCTAssertEqual(index.bySelection[.trash]?.map(\.id), ["trashed"], "Trash wins over Archive")
        for selection: SidebarSelection in [.allItems, .favorites, .folder("f"), .type(.login)] {
            XCTAssertEqual(index.bySelection[selection]?.map(\.id), ["active"], "\(selection)")
        }
        XCTAssertEqual(index.counts[.archive], 1)
        XCTAssertEqual(index.counts[.allItems], 1)
    }

    func testUnarchivingMovesTheItemBackIncrementally() {
        let archived = login("a", archived: true)
        var index = VaultSelectionIndex()
        index.rebuild(items: [archived], folders: [], collections: [], organizations: [])
        let restored = archived.with(archivedDate: .some(nil))
        index.apply(changedIDs: ["a"], in: [restored])
        XCTAssertEqual(index.bySelection[.allItems]?.map(\.id), ["a"])
        XCTAssertEqual(index.counts[.archive], 0)
    }

    func testWatchtowerLeavesArchivedItemsOut() {
        let set = SecurityCheckAnalyzer.breachCandidates(in: [login("active"), login("archived", archived: true)],
                                                          collections: [])
        XCTAssertEqual(Set(set.revisions.keys), ["active"])
    }

    func testExportsKeepArchivedItems() async throws {
        let vault = MockVaultRepository()
        vault.populate(items: [login("active"), login("archived", archived: true)], folders: [],
                             organizations: [], collections: [], syncedAt: Date())
        let ids = try await vault.itemsIncludingArchived().map(\.id)
        XCTAssertEqual(ids.sorted(), ["active", "archived"], "no duplicates, nothing lost")
    }

    func testMenusOfferArchiveOrUnarchive() {
        XCTAssertTrue(VaultMenuAction.available(item: login("a"), readOnly: false).contains(.archive))
        let archived = VaultMenuAction.available(item: login("b", archived: true), readOnly: false)
        XCTAssertTrue(archived.contains(.unarchive))
        XCTAssertFalse(archived.contains(.archive))
        XCTAssertFalse(VaultMenuAction.available(item: login("c", archived: true), readOnly: true).contains(.unarchive))
        XCTAssertEqual(VaultMenuAction.available(item: login("d", deleted: true), readOnly: false), [.restore])
    }

    // MARK: - Repository and unsupported servers

    func testArchiveCallsTheServerAndMovesTheItem() async throws {
        let api = MockVaultPassAPIClient()
        let vault = VaultRepositoryImpl(apiClient: api, crypto: MockVaultPassCryptoService())
        await vault.populate(items: [login("a")], folders: [], organizations: [], collections: [], syncedAt: Date())

        try await vault.setArchived(true, id: "a")
        XCTAssertEqual(api.archiveCalls, ["archive:a"])
        let active = try await vault.allItems()
        let archived = try await vault.items(for: .archive)
        XCTAssertTrue(active.isEmpty)
        XCTAssertEqual(archived.map(\.id), ["a"])

        try await vault.setArchived(false, id: "a")
        XCTAssertEqual(api.archiveCalls, ["archive:a", "unarchive:a"])
        let back = try await vault.allItems()
        XCTAssertEqual(back.map(\.id), ["a"])
    }

    /// A route the server does not have: 405, or a 404 without a JSON error body.
    func testUnsupportedServerIsReportedAndNothingChangesLocally() async throws {
        for (status, body) in [(404, ""), (404, "<html><body>Not Found</body></html>"), (405, "")] {
            let api = MockVaultPassAPIClient()
            api.archiveShouldThrow = APIError.httpError(statusCode: status, body: body)
            let vault = VaultRepositoryImpl(apiClient: api, crypto: MockVaultPassCryptoService())
            await vault.populate(items: [login("a")], folders: [], organizations: [], collections: [], syncedAt: Date())

            do {
                try await vault.setArchived(true, id: "a")
                XCTFail("expected archiveUnsupported for HTTP \(status)")
            } catch {
                guard case VaultError.archiveUnsupported? = error as? VaultError else {
                    return XCTFail("unexpected \(error)")
                }
            }
            XCTAssertEqual(VaultError.archiveUnsupported.localizedDescription, "This server doesn't support Archive.")
            let active = try await vault.allItems()
            XCTAssertEqual(active.map(\.id), ["a"], "no local-only archive flag")
            let supported = await vault.isArchiveSupported()
            XCTAssertFalse(supported)

            // Not asked again until the vault locks.
            api.archiveShouldThrow = nil
            do { try await vault.setArchived(true, id: "a"); XCTFail("expected archiveUnsupported") }
            catch { XCTAssertNotNil(error as? VaultError) }
            XCTAssertEqual(api.archiveCalls.count, 1)

            await vault.clearVault()
            let again = await vault.isArchiveSupported()
            XCTAssertTrue(again, "the next unlock asks the server again")
        }
    }

    private static let bitwardenNotFound = #"{"message":"Resource not found.","validationErrors":null,"object":"error"}"#

    /// Red team P2: another client deleted the item; Bitwarden answers a JSON 404 for both the
    /// archive request and the follow-up fetch. Archive stays; the item goes.
    func testItemGone404KeepsArchiveAvailable() async throws {
        let api = MockVaultPassAPIClient()
        api.archiveShouldThrow = APIError.httpError(statusCode: 404, body: Self.bitwardenNotFound)
        api.fetchCipherError = APIError.httpError(statusCode: 404, body: Self.bitwardenNotFound)
        let vault = VaultRepositoryImpl(apiClient: api, crypto: MockVaultPassCryptoService())
        await vault.populate(items: [login("a"), login("b")], folders: [], organizations: [], collections: [], syncedAt: Date())

        do { try await vault.setArchived(true, id: "a"); XCTFail("expected itemNoLongerExists") }
        catch {
            guard case VaultError.itemNoLongerExists? = error as? VaultError else { return XCTFail("unexpected \(error)") }
        }
        XCTAssertEqual(VaultError.itemNoLongerExists.localizedDescription, "This item no longer exists.")
        let supported = await vault.isArchiveSupported()
        XCTAssertTrue(supported, "one missing item says nothing about the server")
        let remaining = try await vault.allItems()
        XCTAssertEqual(remaining.map(\.id), ["b"], "the gone item leaves the list")
        let archived = try await vault.items(for: .archive)
        XCTAssertTrue(archived.isEmpty)
    }

    /// A JSON 404 while the item still exists: the archive route is what is missing.
    func testJSON404ForAnExistingItemHidesArchive() async throws {
        let api = MockVaultPassAPIClient()
        api.archiveShouldThrow = APIError.httpError(statusCode: 404, body: Self.bitwardenNotFound)
        api.fetchCipherResponse = RawCipher(id: "a", organizationId: nil, folderId: nil, type: 2, name: "2.x",
                                            notes: nil, favorite: false, reprompt: nil, deletedDate: nil,
                                            creationDate: nil, revisionDate: nil, login: nil, card: nil, identity: nil,
                                            secureNote: RawSecureNoteData(type: 0), sshKey: nil, fields: [], key: nil,
                                            attachments: nil)
        let vault = VaultRepositoryImpl(apiClient: api, crypto: MockVaultPassCryptoService())
        await vault.populate(items: [login("a")], folders: [], organizations: [], collections: [], syncedAt: Date())

        do { try await vault.setArchived(true, id: "a"); XCTFail("expected archiveUnsupported") }
        catch {
            guard case VaultError.archiveUnsupported? = error as? VaultError else { return XCTFail("unexpected \(error)") }
        }
        let supported = await vault.isArchiveSupported()
        XCTAssertFalse(supported)
        let active = try await vault.allItems()
        XCTAssertEqual(active.map(\.id), ["a"])
    }

    /// The follow-up fetch fails for another reason (offline): nothing is concluded.
    func testUnclassifiable404KeepsArchiveAndTheItem() async throws {
        let api = MockVaultPassAPIClient()
        let notFound = APIError.httpError(statusCode: 404, body: Self.bitwardenNotFound)
        api.archiveShouldThrow = notFound
        api.fetchCipherError = URLError(.notConnectedToInternet)
        let vault = VaultRepositoryImpl(apiClient: api, crypto: MockVaultPassCryptoService())
        await vault.populate(items: [login("a")], folders: [], organizations: [], collections: [], syncedAt: Date())

        do { try await vault.setArchived(true, id: "a"); XCTFail("expected the server error") }
        catch { XCTAssertEqual(error as? APIError, notFound) }
        let supported = await vault.isArchiveSupported()
        XCTAssertTrue(supported)
        let active = try await vault.allItems()
        XCTAssertEqual(active.map(\.id), ["a"])
    }

    func testOtherServerErrorsDoNotHideArchive() async throws {
        let api = MockVaultPassAPIClient()
        api.archiveShouldThrow = APIError.httpError(statusCode: 400, body: "Premium required.")
        let vault = VaultRepositoryImpl(apiClient: api, crypto: MockVaultPassCryptoService())
        await vault.populate(items: [login("a")], folders: [], organizations: [], collections: [], syncedAt: Date())

        do { try await vault.setArchived(true, id: "a"); XCTFail("expected the server error") }
        catch { XCTAssertEqual(error as? APIError, .httpError(statusCode: 400, body: "Premium required.")) }
        let supported = await vault.isArchiveSupported()
        XCTAssertTrue(supported)
    }
}
