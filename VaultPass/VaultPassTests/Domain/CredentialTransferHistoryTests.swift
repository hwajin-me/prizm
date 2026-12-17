import XCTest
@testable import VaultPass

@MainActor
final class CredentialTransferHistoryTests: XCTestCase {
    private func note(_ id: String, revision: Date, deleted: Bool = false) -> VaultItem {
        VaultItem(id: id, name: id, isFavorite: false, isDeleted: deleted, creationDate: .distantPast,
                  revisionDate: revision, content: .secureNote(SecureNoteContent(notes: "n", customFields: [])))
    }

    private let t0 = Date(timeIntervalSinceReferenceDate: 1_000)
    private let t1 = Date(timeIntervalSinceReferenceDate: 2_000)

    // MARK: Planner

    func testExportStatusSeparatesNeverSentUnchangedAndChanged() {
        let sent = CredentialTransferRecord(date: t1, direction: .sent, counterpart: "x", outcome: .handedOff,
                                            marks: [.init(itemID: "same", revision: t0), .init(itemID: "edited", revision: t0)])
        let unknown = CredentialTransferRecord(date: t1, direction: .sent, counterpart: "x", outcome: .resultUnknown,
                                               marks: [.init(itemID: "unsure", revision: t0)])
        let received = CredentialTransferRecord(date: t1, direction: .received, counterpart: "x", outcome: .completed,
                                                marks: [.init(itemID: "fresh", revision: t0)])
        let status = CredentialTransferPlanner.exportStatus(
            items: [note("same", revision: t0), note("edited", revision: t1), note("unsure", revision: t0), note("fresh", revision: t0)],
            records: [sent, unknown, received])
        XCTAssertEqual(status["same"], .unchanged(since: t1, outcome: .handedOff))
        XCTAssertEqual(status["edited"], .changed(since: t1))
        XCTAssertEqual(status["unsure"], .unchanged(since: t1, outcome: .resultUnknown))
        // Receiving an item is not sending it.
        XCTAssertEqual(status["fresh"], .neverSent)
    }

    func testLinksFindTheItemASourceItemWentIntoAndDetectConflicts() {
        let record = CredentialTransferRecord(date: t0, direction: .received, counterpart: "Passwords", outcome: .completed,
            marks: [.init(itemID: "a", revision: t0, sourceKey: "k-a"), .init(itemID: "b", revision: t0, sourceKey: "k-b"),
                    .init(itemID: "c", revision: t0, sourceKey: "k-c"), .init(itemID: "d", revision: t0, sourceKey: "k-d")])
        let links = CredentialTransferPlanner.links(sourceKeys: ["k-a", "k-b", "k-c", "k-d", "k-new"], records: [record],
            items: [note("a", revision: t0), note("b", revision: t1), note("d", revision: t0, deleted: true)])
        XCTAssertEqual(links["k-a"]?.state, .unchanged)
        XCTAssertEqual(links["k-b"]?.state, .changedInVaultPass)
        XCTAssertEqual(links["k-c"]?.state, .missing)
        XCTAssertEqual(links["k-d"]?.state, .missing)
        XCTAssertNil(links["k-new"])
    }

    // MARK: Store

    func testStoreKeepsRecordsPerScopeOnlyOnDiskInTheGivenDirectory() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("vaultpass-history-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: directory) }
        let store = CredentialTransferHistoryStoreImpl(directory: directory)
        let record = CredentialTransferRecord(date: t0, direction: .sent, counterpart: "the app chosen in macOS",
                                              outcome: .handedOff, marks: [.init(itemID: "item-1", revision: t0)])
        try await store.append(record, scope: "https://vault.example.com\nuser-1")
        let mine = try await store.records(scope: "https://vault.example.com\nuser-1")
        let other = try await store.records(scope: "https://vault.example.com\nuser-2")
        XCTAssertEqual(mine, [record])
        XCTAssertEqual(other, [])
        // A fresh store reads the same file.
        let reread = try await CredentialTransferHistoryStoreImpl(directory: directory).records(scope: "https://vault.example.com\nuser-1")
        XCTAssertEqual(reread, [record])
        let file = try String(contentsOf: directory.appendingPathComponent("credential-transfer-history.json"), encoding: .utf8)
        XCTAssertFalse(file.contains("vault.example.com"), "The server and account appear only as a digest")
        let attributes = try FileManager.default.attributesOfItem(atPath: directory.appendingPathComponent("credential-transfer-history.json").path)
        XCTAssertEqual((attributes[.posixPermissions] as? NSNumber)?.intValue, 0o600)
        try await store.clear(scope: "https://vault.example.com\nuser-1")
        let cleared = try await store.records(scope: "https://vault.example.com\nuser-1")
        XCTAssertEqual(cleared, [])
    }

    func testDamagedHistoryIsReportedAndClearingRecovers() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("vaultpass-history-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: directory) }
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        try Data("{not json".utf8).write(to: directory.appendingPathComponent("credential-transfer-history.json"))
        let store = CredentialTransferHistoryStoreImpl(directory: directory)
        do { _ = try await store.records(scope: "s"); XCTFail("Expected a read failure") } catch {}
        try await store.clear(scope: "s")
        let recovered = try await store.records(scope: "s")
        XCTAssertEqual(recovered, [])
    }

    // MARK: Applier

    private func entry(_ name: String, tags: [String] = [], folder: String? = nil, key: String? = nil) -> CredentialImportEntry {
        var draft = DraftVaultItem.blank(type: .secureNote)
        draft.name = name
        return CredentialImportEntry(draft: draft, isDuplicate: false,
                                     origin: CredentialImportOrigin(sourceKey: key, folderPath: folder, tags: tags))
    }

    func testApplierRecreatesFoldersOnceAndAddsTags() async throws {
        let vault = MockVaultRepository()
        vault.populate(items: [], folders: [Folder(id: "existing", name: "Work")], organizations: [], collections: [], syncedAt: Date())
        let applier = CredentialImportApplier(vault: vault, create: CreateVaultItemUseCaseImpl(repository: vault),
                                              merger: nil, folders: try await vault.folders())
        let work = [entry("a", folder: "work"), entry("b", folder: "Home"), entry("c", tags: ["x", "y"], folder: "Home")]
        try await applier.apply(work.map { (entry: $0, action: .create) },
                                options: .init(recreateSourceFolders: true), generation: vault.sessionGeneration) { _ in }
        XCTAssertEqual(applier.result.created.count, 3)
        XCTAssertEqual(applier.result.foldersCreated, 1, "Existing folders are reused case-insensitively")
        XCTAssertEqual(applier.createdFolders.map(\.name), ["Home"])
        guard case .secureNote(let last)? = vault.lastCreatedDraft?.content else { return XCTFail("Expected note") }
        XCTAssertEqual(last.customFields.first { $0.name == "Tags" }?.value, "x, y")
        XCTAssertEqual(applier.result.marks.count, 3)
    }

    func testApplierUsesFirstTagAsFolderWhenAsked() async throws {
        let vault = MockVaultRepository()
        let applier = CredentialImportApplier(vault: vault, create: CreateVaultItemUseCaseImpl(repository: vault),
                                              merger: nil, folders: [])
        try await applier.apply([(entry: entry("a", tags: ["Travel/2026", "x"]), action: .create)],
                                options: .init(tagsAsFolder: true), generation: vault.sessionGeneration) { _ in }
        let names = try await vault.folders().map(\.name)
        XCTAssertEqual(names, ["Travel/2026"])
        guard case .secureNote(let note)? = vault.lastCreatedDraft?.content else { return XCTFail("Expected note") }
        XCTAssertFalse(note.customFields.contains { $0.name == "Tags" })
    }

    func testApplierUpdatesTheItemReceivedBeforeKeepingItsPlace() async throws {
        let vault = MockVaultRepository()
        let existing = VaultItem(id: "prior", name: "Old", isFavorite: true, isDeleted: false, creationDate: t0, revisionDate: t0,
            content: .secureNote(SecureNoteContent(notes: "old", customFields: [])), folderId: "folder-1")
        vault.populate(items: [existing], folders: [], organizations: [], collections: [], syncedAt: Date())
        vault.stubbedUpdateResult = existing
        let applier = CredentialImportApplier(vault: vault, create: CreateVaultItemUseCaseImpl(repository: vault),
                                              merger: nil, folders: [])
        var received = entry("New name", key: "k")
        received.prior = CredentialTransferLink(itemID: "prior", receivedAt: t0, state: .unchanged, reviewedRevision: t0)
        try await applier.apply([(entry: received, action: .update(itemID: "prior"))],
                                options: .init(folderID: "elsewhere"), generation: vault.sessionGeneration) { _ in }
        XCTAssertEqual(applier.result.updated.count, 1)
        XCTAssertEqual(vault.createCallCount, 0)
        XCTAssertEqual(vault.lastUpdatedDraft?.id, "prior")
        XCTAssertEqual(vault.lastUpdatedDraft?.name, "New name")
        XCTAssertEqual(vault.lastUpdatedDraft?.folderId, "folder-1", "An update never moves the item")
        XCTAssertEqual(applier.result.marks.first?.sourceKey, "k")
    }

    func testApplierDoesNotOverwriteAnItemEditedDuringTheReview() async throws {
        let vault = MockVaultRepository()
        // Reviewed at t0, edited in VaultPass to t1 before the user pressed Import.
        vault.populate(items: [note("prior", revision: t1)], folders: [], organizations: [], collections: [], syncedAt: Date())
        let applier = CredentialImportApplier(vault: vault, create: CreateVaultItemUseCaseImpl(repository: vault),
                                              merger: nil, folders: [])
        var received = entry("Theirs", key: "k")
        received.prior = CredentialTransferLink(itemID: "prior", receivedAt: t0, state: .unchanged, reviewedRevision: t0)
        try await applier.apply([(entry: received, action: .update(itemID: "prior"))],
                                options: .init(), generation: vault.sessionGeneration) { _ in }
        XCTAssertEqual(vault.updateCallCount, 0)
        XCTAssertEqual(applier.result.changedDuringReview, [received.id])
        XCTAssertTrue(applier.result.updated.isEmpty)
        XCTAssertTrue(applier.result.marks.isEmpty, "Nothing written, nothing recorded")
        XCTAssertTrue(applier.result.summary.contains("review them again"))
    }

    func testApplierRecordsTheItemAsItEndsUpAfterAddingPasskeysToAnUpdate() async throws {
        let vault = MockVaultRepository()
        vault.populate(items: [note("prior", revision: t0)], folders: [], organizations: [], collections: [], syncedAt: Date())
        vault.stubbedUpdateResult = note("prior", revision: t1)
        let t2 = Date(timeIntervalSinceReferenceDate: 3_000)
        let applier = CredentialImportApplier(vault: vault, create: CreateVaultItemUseCaseImpl(repository: vault),
                                              merger: FixedMerger(result: note("prior", revision: t2)), folders: [])
        var draft = DraftVaultItem.blank(type: .secureNote)
        draft.name = "With passkey"
        var received = CredentialImportEntry(draft: draft, isDuplicate: false,
                                             origin: CredentialImportOrigin(sourceKey: "k", passkeyCount: 1))
        received.prior = CredentialTransferLink(itemID: "prior", receivedAt: t0, state: .unchanged, reviewedRevision: t0)
        try await applier.apply([(entry: received, action: .update(itemID: "prior"))],
                                options: .init(), generation: vault.sessionGeneration) { _ in }
        XCTAssertEqual(applier.result.updated, [received.id])
        XCTAssertEqual(applier.result.passkeysNotAdded, 0)
        XCTAssertEqual(applier.result.marks.map(\.revision), [t2],
                       "The history keeps the revision after the merge, so the next transfer sees no false conflict")
    }

    func testAddingPasskeysWithoutAMergerFailsThatItemOnly() async throws {
        let vault = MockVaultRepository()
        let applier = CredentialImportApplier(vault: vault, create: CreateVaultItemUseCaseImpl(repository: vault),
                                              merger: nil, folders: [])
        try await applier.apply([(entry: entry("a"), action: .addPasskeys(itemID: "x")), (entry: entry("b"), action: .create)],
                                options: .init(), generation: vault.sessionGeneration) { _ in }
        XCTAssertEqual(applier.result.failed.count, 1)
        XCTAssertEqual(applier.result.created.count, 1)
    }

    func testLockStopsTheRunAndKeepsWhatWasWritten() async {
        let vault = MockVaultRepository()
        let create = LockingCreate(vault: vault)
        let applier = CredentialImportApplier(vault: vault, create: create, merger: nil, folders: [])
        let generation = vault.sessionGeneration
        do {
            try await applier.apply(["a", "b", "c"].map { (entry: entry($0), action: .create) },
                                    options: .init(), generation: generation) { _ in }
            XCTFail("Expected the lock to stop the import")
        } catch {
            XCTAssertTrue(error is VaultError)
        }
        XCTAssertEqual(applier.result.created.count, 1)
        XCTAssertTrue(applier.result.failed.isEmpty, "A lock is not counted as the item's failure")
        XCTAssertEqual(create.calls, 2)
    }
}

/// Creates the first item, then locks the vault during the second, as a real lock would.
@MainActor
private final class LockingCreate: CreateVaultItemUseCase {
    let vault: MockVaultRepository
    var calls = 0
    init(vault: MockVaultRepository) { self.vault = vault }
    func execute(draft: DraftVaultItem) async throws -> VaultItem {
        calls += 1
        if calls == 2 {
            await vault.clearVault()
            throw VaultError.vaultLocked
        }
        return VaultItem(draft)
    }
}

/// Stands in for the repository's passkey merge and returns the item it was given.
private actor FixedMerger: CredentialImportPasskeyMerging {
    let result: VaultItem
    init(result: VaultItem) { self.result = result }
    func mergeImportedPasskeys(from draft: DraftVaultItem, into itemID: String) async throws -> VaultItem { result }
}
