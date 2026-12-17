import XCTest
@testable import VaultPass

private enum TestFailure: Error { case failed }

@MainActor final class MergeOperationTests: XCTestCase {
    private func item(_ id: String) -> VaultItem {
        VaultItem(id: id, name: id, isFavorite: false, isDeleted: false,
                  creationDate: .distantPast, revisionDate: .distantPast,
                  content: .secureNote(SecureNoteContent(notes: id, customFields: [])))
    }

    private func model(_ vault: MockVaultRepository, delete: StubDeleteUseCase) -> VaultBrowserViewModel {
        let syncRepo = MockSyncTimestampRepository(storedDate: nil)
        let result = VaultBrowserViewModel(
            vault: vault, search: RepositorySearchVaultUseCase(vault: vault), delete: delete,
            permanentDelete: StubPermanentDeleteUseCase(), restore: StubRestoreUseCase(),
            createFolder: StubCreateFolder(), renameFolder: StubRenameFolder(),
            deleteFolder: StubDeleteFolder(), moveItem: StubMoveItem(),
            createCollection: StubCreateCollection(), renameCollection: StubRenameCollection(),
            deleteCollection: StubDeleteCollection(), syncTimestamp: syncRepo,
            getLastSyncDate: GetLastSyncDateUseCaseImpl(repository: syncRepo))
        result.isReadOnly = false
        return result
    }

    func testSaveFailureNeverTrashesSources() async {
        let vault = MockVaultRepository()
        vault.populate(items: [item("a"), item("b")], folders: [], organizations: [], collections: [], syncedAt: .now)
        vault.stubbedUpdateError = TestFailure.failed
        let deletion = StubDeleteUseCase(vault)
        let sut = model(vault, delete: deletion)
        let result = await sut.mergeItems(ids: ["a", "b"], keeping: "a")
        XCTAssertFalse(result)
        XCTAssertTrue(deletion.calls.isEmpty)
        XCTAssertNotNil(sut.actionError)
        sut.clear()
    }

    func testSavePrecedesTrashAndPartialFailureIsReported() async {
        let vault = MockVaultRepository()
        vault.populate(items: [item("a"), item("b"), item("c")], folders: [], organizations: [], collections: [], syncedAt: .now)
        vault.stubbedUpdateResult = item("a")
        let deletion = StubDeleteUseCase(vault)
        deletion.failID = "b"
        let sut = model(vault, delete: deletion)
        let result = await sut.mergeItems(ids: ["a", "b", "c"], keeping: "a")
        XCTAssertTrue(result)
        XCTAssertEqual(deletion.calls, ["b", "c"])
        XCTAssertEqual(vault.lastDeletedId, "c")
        XCTAssertTrue(sut.actionError?.contains("1 other item could not") == true)
        sut.clear()
    }
}

@MainActor private final class StubDeleteUseCase: DeleteVaultItemUseCase {
    let vault: MockVaultRepository
    var failID: String?
    var calls: [String] = []
    init(_ vault: MockVaultRepository) { self.vault = vault }
    func execute(id: String) async throws {
        XCTAssertEqual(vault.updateCallCount, 1, "Save must finish before Trash")
        calls.append(id)
        if id == failID { throw TestFailure.failed }
        try await vault.deleteItem(id: id)
    }
}

private final class StubPermanentDeleteUseCase: PermanentDeleteVaultItemUseCase {
    func execute(id: String) async throws {}
}

private final class StubRestoreUseCase: RestoreVaultItemUseCase {
    func execute(id: String) async throws {}
}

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

