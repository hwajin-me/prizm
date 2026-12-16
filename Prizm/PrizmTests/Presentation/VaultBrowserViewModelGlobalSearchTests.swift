import XCTest
@testable import Prizm

@MainActor
final class VaultBrowserViewModelGlobalSearchTests: XCTestCase {

    private var vault: MockVaultRepository!
    private var sut: VaultBrowserViewModel!

    private let sampleLogin = VaultItem(
        id: "1", name: "GitHub", isFavorite: false, isDeleted: false,
        creationDate: .now, revisionDate: .now,
        content: .login(LoginContent(username: "alice", password: nil, uris: [], totp: nil, notes: nil, customFields: []))
    )
    private let sampleCard = VaultItem(
        id: "2", name: "Visa", isFavorite: false, isDeleted: false,
        creationDate: .now, revisionDate: .now,
        content: .card(CardContent(cardholderName: "Alice", brand: nil, number: "4111111111111111", expMonth: nil, expYear: nil, code: nil, notes: nil, customFields: []))
    )

    override func setUp() async throws {
        try await super.setUp()
        vault = MockVaultRepository()
        await vault.populate(items: [sampleLogin, sampleCard], folders: [], organizations: [], collections: [], syncedAt: .now)
        let syncRepo = MockSyncTimestampRepository(storedDate: nil)
        sut = VaultBrowserViewModel(
            vault:           vault,
            search:          RepositorySearchVaultUseCase(vault: vault),
            delete:          StubDeleteUseCase(),
            permanentDelete: StubPermanentDeleteUseCase(),
            restore:         StubRestoreUseCase(),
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
    }

    func testClearDropsUnlockedStateAndCancelsPendingSearch() async {
        sut.itemSelection = sampleLogin
        sut.metadataItems = [sampleLogin, sampleCard]
        sut.activateGlobalSearch()
        sut.searchQuery = "GitHub"
        sut.refreshItems()
        sut.clear()
        for _ in 0..<10 { await Task.yield() }
        XCTAssertTrue(sut.displayedItems.isEmpty)
        XCTAssertNil(sut.itemSelection)
        XCTAssertTrue(sut.metadataItems.isEmpty)
        XCTAssertTrue(sut.sends.isEmpty)
        XCTAssertTrue(sut.searchQuery.isEmpty)
        XCTAssertFalse(sut.isGlobalSearch)
    }

    // MARK: - 1.1 activateGlobalSearch stores previous selection and sets flag

    func testActivateGlobalSearch_storesPreviousSelectionAndSetsFlag() {
        sut.sidebarSelection = .type(.login)
        sut.activateGlobalSearch()

        XCTAssertTrue(sut.isGlobalSearch)
        XCTAssertEqual(sut.previousSelection, .type(.login))
    }

    // MARK: - 1.2 deactivateGlobalSearch restores selection, clears query, resets flag

    func testDeactivateGlobalSearch_restoresSelectionAndClearsState() {
        sut.sidebarSelection = .favorites
        sut.activateGlobalSearch()
        sut.searchQuery = "test"

        sut.deactivateGlobalSearch()

        XCTAssertFalse(sut.isGlobalSearch)
        XCTAssertEqual(sut.searchQuery, "")
        XCTAssertEqual(sut.sidebarSelection, .favorites)
    }

    // MARK: - 1.3 search passes .allItems when isGlobalSearch is true

    func testGlobalSearch_searchesAllItems() async throws {
        sut.sidebarSelection = .type(.login)
        sut.activateGlobalSearch()
        sut.searchQuery = "Visa"

        // The search runs off the main actor, so wait for its result, not for a number of turns.
        for _ in 0..<200 where !sut.displayedItems.contains(where: { $0.name == "Visa" }) {
            try await Task.sleep(for: .milliseconds(10))
        }

        // Visa is a Card, not a Login — should still appear in global search
        XCTAssertTrue(sut.displayedItems.contains(where: { $0.name == "Visa" }))
    }

    // MARK: - 1.4 sidebar selection change deactivates global search

    func testSidebarSelectionChange_deactivatesGlobalSearch() {
        sut.activateGlobalSearch()
        XCTAssertTrue(sut.isGlobalSearch)

        sut.sidebarSelection = .type(.card)

        XCTAssertFalse(sut.isGlobalSearch)
    }

    // MARK: - 1.5 escape/clear deactivates global search and restores selection

    func testDeactivateGlobalSearch_afterEscape_restoresSelection() {
        sut.sidebarSelection = .type(.identity)
        sut.activateGlobalSearch()
        sut.searchQuery = "something"

        // Simulate escape/clear
        sut.deactivateGlobalSearch()

        XCTAssertFalse(sut.isGlobalSearch)
        XCTAssertEqual(sut.sidebarSelection, .type(.identity))
        XCTAssertEqual(sut.searchQuery, "")
    }
}

// MARK: - Stub use cases (minimal, no-op)

private final class StubDeleteUseCase: DeleteVaultItemUseCase {
    func execute(id: String) async throws {}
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

// MARK: - Selection, recents, duplicate and copy feedback (native-ui-rebuild)

extension VaultBrowserViewModelGlobalSearchTests {

    func testOneSelectedIDDrivesTheDetailItem() {
        sut.metadataItems = [sampleLogin, sampleCard]
        sut.selectedItemIDs = ["2"]
        XCTAssertEqual(sut.itemSelection?.id, "2")
    }

    func testSeveralSelectedIDsClearTheDetailItemButKeepTheSelection() {
        sut.metadataItems = [sampleLogin, sampleCard]
        sut.itemSelection = sampleLogin
        sut.selectedItemIDs = ["1", "2"]
        XCTAssertNil(sut.itemSelection)
        XCTAssertEqual(sut.selectedItemIDs, ["1", "2"])
    }

    func testSelectingAnItemElsewhereUpdatesTheListSelection() {
        sut.itemSelection = sampleCard
        XCTAssertEqual(sut.selectedItemIDs, ["2"])
        sut.itemSelection = nil
        XCTAssertTrue(sut.selectedItemIDs.isEmpty)
    }

    func testRecentItemsKeepOnlyExistingItemsMostRecentFirst() {
        sut.metadataItems = [sampleLogin, sampleCard]
        sut.recordUse("1")
        sut.recordUse("missing")
        sut.recordUse("2")
        sut.recordUse("1")
        XCTAssertEqual(sut.recentItemIDs, ["1", "2", "missing"])
        XCTAssertEqual(sut.recentItems.map(\.id), ["1", "2"])
    }

    func testRecentItemsAreForgottenWhenTheVaultLocks() async {
        sut.recordUse("1")
        NotificationCenter.default.post(name: .vaultDidLock, object: nil)
        for _ in 0..<50 where !sut.recentItemIDs.isEmpty { try? await Task.sleep(for: .milliseconds(10)) }
        XCTAssertTrue(sut.recentItemIDs.isEmpty)
    }

    func testDuplicateOpensTheCreateSheetWithACopy() async {
        await sut.refreshAccessMode()
        XCTAssertFalse(sut.isReadOnly)
        sut.duplicate(sampleLogin)
        XCTAssertEqual(sut.createItemType, .login)
        XCTAssertNotNil(sut.pendingDuplicate)
        XCTAssertNotEqual(sut.pendingDuplicate?.id, sampleLogin.id)
        sut.createItemType = nil
        XCTAssertNil(sut.pendingDuplicate, "closing the sheet drops the copy")
    }

    func testDuplicateIsRefusedWhileReadOnly() {
        sut.markOfflineReadOnly()
        sut.duplicate(sampleLogin)
        XCTAssertNil(sut.createItemType)
        XCTAssertNil(sut.pendingDuplicate)
    }

    func testCopyShowsLabelledFeedbackAndRecordsUse() {
        sut.copy("secret", label: "Password", itemID: "1")
        XCTAssertEqual(sut.copyNotice, "Copied Password")
        XCTAssertEqual(sut.recentItemIDs.first, "1")
        sut.copy("other")
        XCTAssertEqual(sut.copyNotice, "Copied")
    }

    func testListSectionsFollowDisplayedItems() async {
        sut.refreshItems()
        for _ in 0..<50 where sut.listSections.isEmpty { try? await Task.sleep(for: .milliseconds(10)) }
        XCTAssertEqual(sut.listSections.map(\.letter), ["G", "V"])
    }
}

// MARK: - Ranked full-field search

/// Returns ranked results in a fixed order and records whether concealed values were asked for.
private final class RankedSearchStub: RankedSearchVaultUseCase, @unchecked Sendable {
    let results: VaultSearchResults
    /// Returned for an empty query (the whole category).
    let all: [VaultItem]
    private(set) var lastIncludeConcealed: Bool?
    init(results: VaultSearchResults, all: [VaultItem]? = nil) {
        self.results = results
        self.all = all ?? results.items
    }
    func execute(query: String, in selection: SidebarSelection) async throws -> [VaultItem] { results.items }
    func search(_ text: String, in selection: SidebarSelection, includeConcealed: Bool) async throws -> VaultSearchResults {
        lastIncludeConcealed = includeConcealed
        return text.isEmpty ? VaultSearchResults(items: all) : results
    }
}

extension VaultBrowserViewModelGlobalSearchTests {

    private func rankedSUT(_ stub: RankedSearchStub) -> VaultBrowserViewModel {
        let syncRepo = MockSyncTimestampRepository(storedDate: nil)
        return VaultBrowserViewModel(
            vault: vault, search: stub,
            delete: StubDeleteUseCase(), permanentDelete: StubPermanentDeleteUseCase(), restore: StubRestoreUseCase(),
            createFolder: StubCreateFolder(), renameFolder: StubRenameFolder(), deleteFolder: StubDeleteFolder(),
            moveItem: StubMoveItem(), createCollection: StubCreateCollection(), renameCollection: StubRenameCollection(),
            deleteCollection: StubDeleteCollection(), syncTimestamp: syncRepo,
            getLastSyncDate: GetLastSyncDateUseCaseImpl(repository: syncRepo))
    }

    private func settle() async { for _ in 0..<20 { await Task.yield() } }

    func testRankedResultsKeepTheirOrderInOneResultsSection() async {
        let stub = RankedSearchStub(results: VaultSearchResults(
            items: [sampleCard, sampleLogin],
            matches: ["2": VaultSearchMatch(field: nil, inHiddenField: true)]))
        let model = rankedSUT(stub)
        model.searchQuery = "alice"
        model.refreshItems()
        await settle()
        XCTAssertEqual(model.listSections.map(\.letter), [ItemListBuilder.resultsTitle])
        XCTAssertEqual(model.listSections.first?.rows.map(\.id), ["2", "1"], "ranking is not re-sorted by name")
        XCTAssertEqual(model.listSections.first?.rows.first?.matchSummary, "Matched in a hidden field")
        XCTAssertEqual(model.searchResultIDs, ["1", "2"])
        XCTAssertEqual(stub.lastIncludeConcealed, false, "concealed values are off by default")
    }

    func testConcealedSearchIsOptInAndResetOnLock() async {
        let stub = RankedSearchStub(results: VaultSearchResults(items: [sampleLogin]))
        let model = rankedSUT(stub)
        model.searchQuery = "x"
        model.includeConcealedInSearch = true
        await settle()
        XCTAssertEqual(stub.lastIncludeConcealed, true)
        model.clear()
        XCTAssertFalse(model.includeConcealedInSearch)
        XCTAssertTrue(model.searchMatches.isEmpty)
    }

    func testEmptyQueryReturnsToLetterSections() async {
        let model = rankedSUT(RankedSearchStub(results: VaultSearchResults(items: [sampleLogin, sampleCard])))
        model.searchQuery = "a"
        model.refreshItems()
        await settle()
        model.searchQuery = ""
        model.refreshItems()
        await settle()
        XCTAssertNotEqual(model.listSections.map(\.letter), [ItemListBuilder.resultsTitle])
        XCTAssertNil(model.searchResultIDs)
    }
}

// MARK: - Review round: lock, stale snapshots, hidden selection

extension VaultBrowserViewModelGlobalSearchTests {

    func testLockClearsSearchTextWithoutTheView() async {
        sut.searchQuery = "hunter2"
        sut.includeConcealedInSearch = true
        NotificationCenter.default.post(name: .vaultDidLock, object: nil)
        for _ in 0..<20 { await Task.yield() }
        XCTAssertEqual(sut.searchQuery, "", "a secret typed into search must not survive a lock")
        XCTAssertFalse(sut.includeConcealedInSearch)
        XCTAssertTrue(sut.selectedItemIDs.isEmpty)
    }

    func testSingleSelectionLeavingTheListIsDeselected() async {
        let stub = RankedSearchStub(results: VaultSearchResults(items: [sampleCard]), all: [sampleLogin, sampleCard])
        let model = rankedSUT(stub)
        model.refreshItems()
        await settle()
        model.selectedItemIDs = ["1"]
        XCTAssertEqual(model.itemSelection?.id, "1")
        model.searchQuery = "visa"
        model.refreshItems()
        await settle()
        XCTAssertTrue(model.selectedItemIDs.isEmpty, "like Mail and Notes, a hidden item is not kept selected")
        XCTAssertNil(model.itemSelection)
    }

    func testCurrentItemIsNilOnceTheItemIsGone() async {
        sut.metadataItems = [sampleLogin]
        XCTAssertEqual(sut.currentItem(id: "1")?.name, "GitHub")
        sut.metadataItems = []
        XCTAssertNil(sut.currentItem(id: "1"), "actions must not run on a stale snapshot")
    }

    func testSelectionOfADeletedItemIsDropped() async {
        let ghost = VaultItem(id: "gone", name: "Gone", isFavorite: false, isDeleted: false, creationDate: .now, revisionDate: .now,
                              content: .secureNote(SecureNoteContent(notes: "secret", customFields: [])))
        sut.itemSelection = ghost
        sut.refreshItemSelection()
        await settle()
        XCTAssertNil(sut.itemSelection)
    }
}
