import XCTest
@testable import VaultPass

/// Archive in the browser: the action reaches the repository, and a server without Archive
/// hides every Archive control instead of keeping a local-only flag. Mocks only.
@MainActor
final class ArchiveViewModelTests: XCTestCase {

    private var vault: MockVaultRepository!
    private var sut: VaultBrowserViewModel!

    private let item = VaultItem(
        id: "1", name: "GitHub", isFavorite: false, isDeleted: false,
        creationDate: .now, revisionDate: .now,
        content: .login(LoginContent(username: "alice", password: nil, uris: [], totp: nil, notes: nil, customFields: []))
    )

    override func setUp() async throws {
        try await super.setUp()
        vault = MockVaultRepository()
        vault.populate(items: [item], folders: [], organizations: [], collections: [], syncedAt: .now)
        let syncRepo = MockSyncTimestampRepository(storedDate: nil)
        sut = VaultBrowserViewModel(
            vault:           vault,
            search:          RepositorySearchVaultUseCase(vault: vault),
            delete:          StubDelete(),
            permanentDelete: StubPermanentDelete(),
            restore:         StubRestore(),
            createFolder:     StubCreateFolder(),
            renameFolder:     StubRenameFolder(),
            deleteFolder:     StubDeleteFolder(),
            moveItem:         StubMoveItem(),
            createCollection: StubCreateCollection(),
            renameCollection: StubRenameCollection(),
            deleteCollection: StubDeleteCollection(),
            syncTimestamp:    syncRepo,
            getLastSyncDate:  GetLastSyncDateUseCaseImpl(repository: syncRepo)
        )
        sut.archiveUseCase = ArchiveVaultItemUseCaseImpl(repository: vault)
        // Writes are allowed once the first (off-main) load has checked the vault.
        for _ in 0..<300 where sut.isReadOnly { try await Task.sleep(for: .milliseconds(10)) }
    }

    func testArchiveReachesTheRepositoryAndDeselects() async {
        sut.selectedItemIDs = ["1"]
        await sut.setArchived(true, ids: ["1"])
        XCTAssertEqual(vault.archiveCalls.map(\.id), ["1"])
        XCTAssertEqual(vault.archiveCalls.map(\.archived), [true])
        XCTAssertTrue(sut.selectedItemIDs.isEmpty, "the item left the list it was in")
        XCTAssertNil(sut.actionError)
        XCTAssertTrue(sut.isArchiveAvailable)
    }

    func testUnsupportedServerHidesArchiveAndSaysWhy() async {
        vault.stubbedArchiveError = VaultError.archiveUnsupported
        sut.sidebarSelection = .archive
        await sut.setArchived(true, ids: ["1"])

        XCTAssertEqual(sut.actionError, "This server doesn't support Archive.")
        XCTAssertFalse(sut.isArchiveAvailable)
        XCTAssertEqual(sut.sidebarSelection, .allItems)
        let archived = try? await vault.items(for: .archive)
        XCTAssertEqual(archived?.count, 0, "nothing is archived locally")

        // A later attempt does not reach the server.
        await sut.setArchived(true, ids: ["1"])
        XCTAssertEqual(vault.archiveCalls.count, 1)
    }

    func testGoneItemKeepsArchiveAndSaysSo() async {
        vault.stubbedArchiveError = VaultError.itemNoLongerExists
        sut.selectedItemIDs = ["1"]
        await sut.setArchived(true, ids: ["1"])
        XCTAssertTrue(sut.isArchiveAvailable)
        XCTAssertTrue(sut.actionError?.contains("This item no longer exists") == true)
        XCTAssertTrue(sut.selectedItemIDs.isEmpty)
    }

    func testWithoutTheUseCaseArchiveIsHidden() {
        sut.archiveUseCase = nil
        XCTAssertFalse(sut.isArchiveAvailable)
    }

    func testLockShowsArchiveAgainForTheNextUnlock() {
        sut.archiveSupportedByServer = false
        sut.clear()
        XCTAssertTrue(sut.archiveSupportedByServer)
    }
}

private final class StubDelete: DeleteVaultItemUseCase { func execute(id: String) async throws {} }
private final class StubPermanentDelete: PermanentDeleteVaultItemUseCase { func execute(id: String) async throws {} }
private final class StubRestore: RestoreVaultItemUseCase { func execute(id: String) async throws {} }
private struct StubCreateFolder: CreateFolderUseCase {
    func execute(name: String) async throws -> Folder { Folder(id: "stub", name: name) }
}
private struct StubRenameFolder: RenameFolderUseCase {
    func execute(id: String, name: String) async throws -> Folder { Folder(id: id, name: name) }
}
private struct StubDeleteFolder: DeleteFolderUseCase {
    func execute(id: String) async throws {}
}
private struct StubMoveItem: MoveItemToFolderUseCase {
    func execute(itemId: String, folderId: String?) async throws {}
    func execute(itemIds: [String], folderId: String?) async throws {}
}
private struct StubCreateCollection: CreateCollectionUseCase {
    func execute(name: String, organizationId: String) async throws -> OrgCollection {
        OrgCollection(id: "stub", organizationId: organizationId, name: name)
    }
}
private struct StubRenameCollection: RenameCollectionUseCase {
    func execute(collectionId: String, name: String, organizationId: String) async throws -> OrgCollection {
        OrgCollection(id: collectionId, organizationId: organizationId, name: name)
    }
}
private struct StubDeleteCollection: DeleteCollectionUseCase {
    func execute(collectionId: String, organizationId: String) async throws {}
}
