import XCTest
@testable import VaultPass

@MainActor
final class AppleSyncViewModelTests: XCTestCase {
    private let destination = CredentialExchangeDestination(server: "vault.example.com", account: "a@example.com",
                                                            scope: "https://vault.example.com\nuser")
    private let t0 = Date(timeIntervalSinceReferenceDate: 1_000)
    private let t1 = Date(timeIntervalSinceReferenceDate: 2_000)
    private let hasher = PlainTestHasher()
    private let passwords = CredentialExchangeSource(kind: .systemExchange, displayName: "Passwords",
                                                     identifier: "com.apple.Passwords")

    private func login(_ id: String, name: String? = nil, password: String = "one", site: String = "https://example.com",
                       notes: String? = nil, revision: Date? = nil, reprompt: Int = 0) -> VaultItem {
        VaultItem(id: id, name: name ?? id, isFavorite: false, isDeleted: false, creationDate: t0, revisionDate: revision ?? t0,
                  content: .login(LoginContent(username: "alice", password: password,
                                               uris: [LoginURI(uri: site, matchType: nil)], totp: nil, notes: notes,
                                               customFields: [])),
                  reprompt: reprompt)
    }

    private func link(_ item: VaultItem, key: String) -> AppleSyncLink {
        let fields = AppleSyncFields(item)!
        return AppleSyncLink(itemID: item.id, exchangeKey: hasher.digest(key, domain: AppleSyncPlanner.exchangeDomain),
                             appleKeys: fields.matchKeys.map { hasher.digest($0, domain: AppleSyncPlanner.matchDomain) },
                             base: AppleSyncPlanner.fingerprints(fields, hasher: hasher), vaultpassRevision: item.revisionDate,
                             syncedAt: t0)
    }

    /// A transfer from Passwords holding `items`, each with an exchange identity.
    private func batch(_ items: [(VaultItem, String)]) -> CredentialImportBatch {
        var batch = CredentialImportBatch(drafts: items.map { DraftVaultItem($0.0) }, pending: [])
        batch.source = passwords
        for (item, key) in items { batch.origins[item.id] = CredentialImportOrigin(sourceKey: key) }
        return batch
    }

    private func makeModel(vault: MockVaultRepository, store: MemorySyncStore, batch: CredentialImportBatch,
                       exporter: SendFixture = SendFixture(), create: (any CreateVaultItemUseCase)? = nil,
                       verify: (@MainActor (Data) async throws -> Void)? = nil) -> AppleSyncViewModel {
        AppleSyncViewModel(vault: vault, service: ReceiveFixture(batch: batch), exporter: exporter,
                           create: create ?? CreateVaultItemUseCaseImpl(repository: vault), merger: nil, store: store,
                           destination: { [destination] in destination }, verifyPassword: verify)
    }

    private func wait(_ model: AppleSyncViewModel, until condition: () -> Bool) async throws {
        for _ in 0..<300 where !condition() || model.busy { try await Task.sleep(for: .milliseconds(10)) }
    }

    private func reachReview(_ model: AppleSyncViewModel) async throws {
        await model.refresh()
        model.start()
        try await wait(model) { model.step == .waiting }
        XCTAssertTrue(model.isWaitingForTransfer)
        model.receive(token: UUID())
        try await wait(model) { model.step == .review }
    }

    // MARK: Whole flow

    func testReceiveReviewSaveSendRecordsLinksOnlyAfterEachSideIsConfirmed() async throws {
        let base = login("a")
        let vault = MockVaultRepository()
        vault.populate(items: [login("a", notes: "mine", revision: t1)], folders: [], organizations: [], collections: [],
                       syncedAt: Date())
        vault.stubbedUpdateResult = login("a", password: "two", notes: "mine", revision: Date(timeIntervalSinceReferenceDate: 3_000))
        let store = MemorySyncStore([destination.scope: AppleSyncState(links: [link(base, key: "ka")])])
        let exporter = SendFixture()
        let model = makeModel(vault: vault, store: store,
                          batch: batch([(login("x", password: "two"), "ka"), (login("b", site: "https://b.example"), "kb")]),
                          exporter: exporter)
        try await reachReview(model)
        XCTAssertEqual(Set(model.rows.map(\.kind)), [.update, .newFromApple])
        XCTAssertEqual(model.selection.count, 2)

        model.save()
        try await wait(model) { model.step == .readyToSend }
        XCTAssertEqual(vault.updateCallCount, 1)
        guard case .login(let written)? = vault.lastUpdatedDraft.map(VaultItem.init)?.content else { return XCTFail("Expected login") }
        XCTAssertEqual(written.password, "two", "Passwords' change is saved")
        XCTAssertEqual(written.notes, "mine", "VaultPass's own change is kept")
        XCTAssertEqual(vault.createCallCount, 1)
        var state = await store.state(destination.scope)
        XCTAssertEqual(state.links.count, 2, "Received items are linked once saved")
        XCTAssertNil(state.links.first { $0.itemID == "a" }?.pending, "Nothing is marked sent before the send")
        XCTAssertEqual(model.sendCount, 1)

        model.send()
        try await wait(model) { model.step == .finished }
        XCTAssertEqual(exporter.sent, [["a"]])
        state = await store.state(destination.scope)
        let pending = state.links.first { $0.itemID == "a" }?.pending
        XCTAssertEqual(pending?.handedOff, true, "Sent, to be confirmed on the next receive")
        XCTAssertNotNil(state.lastSync)
        XCTAssertEqual(state.attempt?.phase, .finished)
    }

    func testARepeatOfTheSameTransferChangesNothing() async throws {
        let item = login("a")
        let vault = MockVaultRepository()
        vault.populate(items: [item], folders: [], organizations: [], collections: [], syncedAt: Date())
        let store = MemorySyncStore([destination.scope: AppleSyncState(links: [link(item, key: "ka")])])
        // Passwords sends the same login back under its own item ID, with the same title.
        let model = makeModel(vault: vault, store: store, batch: batch([(login("x", name: "a"), "ka")]))
        try await reachReview(model)
        XCTAssertEqual(model.rows.map(\.kind), [.unchanged])
        model.save()
        try await wait(model) { model.step == .finished }
        XCTAssertEqual(vault.updateCallCount, 0)
        XCTAssertEqual(vault.createCallCount, 0)
    }

    // MARK: Safety

    func testItemsMissingFromThePartialTransferAreNeverDeleted() async throws {
        let item = login("a")
        let vault = MockVaultRepository()
        vault.populate(items: [item], folders: [], organizations: [], collections: [], syncedAt: Date())
        let store = MemorySyncStore([destination.scope: AppleSyncState(links: [link(item, key: "ka")])])
        let model = makeModel(vault: vault, store: store, batch: batch([]))
        try await reachReview(model)
        XCTAssertEqual(model.rows.map(\.kind), [.missingInApple])
        XCTAssertTrue(model.selection.isEmpty)
        model.save()
        try await wait(model) { model.step == .finished }
        XCTAssertEqual(vault.deleteCallCount, 0)
        let state = await store.state(destination.scope)
        XCTAssertEqual(state.links.map(\.itemID), ["a"], "The link stays until the user chooses")
        XCTAssertEqual(state.openReview, 1)
    }

    func testMovingAMissingItemToTrashNeedsAnExplicitChoice() async throws {
        let item = login("a")
        let vault = MockVaultRepository()
        vault.populate(items: [item], folders: [], organizations: [], collections: [], syncedAt: Date())
        let store = MemorySyncStore([destination.scope: AppleSyncState(links: [link(item, key: "ka")])])
        let model = makeModel(vault: vault, store: store, batch: batch([]))
        try await reachReview(model)
        model.resolutions[model.rows[0].id] = .moveToTrash
        model.save()
        try await wait(model) { model.step == .finished }
        XCTAssertEqual(vault.lastDeletedId, "a")
        let state = await store.state(destination.scope)
        XCTAssertTrue(state.links.isEmpty)
    }

    func testAnEditMadeDuringTheReviewIsNotOverwritten() async throws {
        let base = login("a")
        let vault = MockVaultRepository()
        vault.populate(items: [base], folders: [], organizations: [], collections: [], syncedAt: Date())
        let store = MemorySyncStore([destination.scope: AppleSyncState(links: [link(base, key: "ka")])])
        let model = makeModel(vault: vault, store: store, batch: batch([(login("x", password: "two"), "ka")]))
        try await reachReview(model)
        XCTAssertEqual(model.rows.first?.kind, .update)
        // Saved meanwhile on another device and synced here.
        vault.populate(items: [login("a", password: "server", revision: t1)], folders: [], organizations: [],
                       collections: [], syncedAt: Date())
        model.save()
        try await wait(model) { model.step != .review || model.errorMessage != nil || model.message != nil }
        XCTAssertEqual(vault.updateCallCount, 0)
        XCTAssertTrue(model.message?.contains("changed") == true)
    }

    func testConflictsWaitForAChoiceOfSide() async throws {
        let base = login("a")
        let vault = MockVaultRepository()
        vault.populate(items: [login("a", password: "vaultpass", revision: t1)], folders: [], organizations: [],
                       collections: [], syncedAt: Date())
        vault.stubbedUpdateResult = login("a", password: "apple", revision: Date(timeIntervalSinceReferenceDate: 3_000))
        let store = MemorySyncStore([destination.scope: AppleSyncState(links: [link(base, key: "ka")])])
        let model = makeModel(vault: vault, store: store, batch: batch([(login("x", password: "apple"), "ka")]))
        try await reachReview(model)
        let row = try XCTUnwrap(model.rows.first)
        XCTAssertEqual(row.kind, .conflict)
        XCTAssertFalse(model.selection.contains(row.id), "A conflict is never applied without a choice")
        XCTAssertNil(model.value(row: row, group: .password, side: .apple), "Secrets stay hidden until asked for")
        model.reveal(row: row, group: .password, side: .apple)
        XCTAssertEqual(model.value(row: row, group: .password, side: .apple), "apple")
        model.choose(.apple, for: .password, in: row)
        XCTAssertTrue(model.selection.contains(row.id))
        model.save()
        try await wait(model) { model.step == .finished || model.step == .readyToSend }
        XCTAssertEqual(vault.updateCallCount, 1)
        XCTAssertEqual(model.sendCount, 0)
    }

    func testLockDuringSaveStopsAndKeepsWhatWasWritten() async throws {
        let vault = MockVaultRepository()
        let store = MemorySyncStore([:])
        let create = LockingSyncCreate(vault: vault)
        let model = makeModel(vault: vault, store: store,
                          batch: batch([(login("x", site: "https://one.example"), "k1"),
                                        (login("y", site: "https://two.example"), "k2")]), create: create)
        try await reachReview(model)
        model.save()
        try await wait(model) { model.errorMessage != nil }
        let state = await store.state(destination.scope)
        XCTAssertEqual(state.links.count, 1, "The first item was saved and linked before the lock")
        XCTAssertEqual(state.attempt?.phase, .saving, "The record shows where the sync stopped")
    }

    func testCancelledSendRemovesThePendingMarks() async throws {
        let vault = MockVaultRepository()
        vault.populate(items: [login("a")], folders: [], organizations: [], collections: [], syncedAt: Date())
        let exporter = SendFixture()
        exporter.error = .cancelled
        let store = MemorySyncStore([:])
        let model = makeModel(vault: vault, store: store, batch: batch([]), exporter: exporter)
        try await reachReview(model)
        XCTAssertEqual(model.rows.map(\.kind), [.newInVaultPass])
        model.save()
        try await wait(model) { model.step == .readyToSend }
        model.send()
        try await wait(model) { exporter.sent.count == 1 }
        let state = await store.state(destination.scope)
        XCTAssertTrue(state.links.allSatisfy { $0.pending == nil })
        XCTAssertEqual(model.step, .readyToSend)
    }

    func testAnUnclearSendStaysMarkedAsPossiblySent() async throws {
        let vault = MockVaultRepository()
        vault.populate(items: [login("a")], folders: [], organizations: [], collections: [], syncedAt: Date())
        let exporter = SendFixture()
        exporter.error = .resultUnknown
        let store = MemorySyncStore([:])
        let model = makeModel(vault: vault, store: store, batch: batch([]), exporter: exporter)
        try await reachReview(model)
        model.save()
        try await wait(model) { model.step == .readyToSend }
        model.send()
        try await wait(model) { model.step == .finished }
        let state = await store.state(destination.scope)
        XCTAssertEqual(state.links.first?.pending?.handedOff, false)
    }

    func testRepromptItemsNeedTheMasterPasswordBeforeSending() async throws {
        let vault = MockVaultRepository()
        vault.populate(items: [login("a", reprompt: 1)], folders: [], organizations: [], collections: [], syncedAt: Date())
        let exporter = SendFixture()
        let verifier = SyncVerifier()
        let model = makeModel(vault: vault, store: MemorySyncStore([:]), batch: batch([]), exporter: exporter,
                          verify: { _ in verifier.calls += 1 })
        try await reachReview(model)
        XCTAssertTrue(model.selection.isEmpty, "Re-prompt items are not selected for the user")
        model.selection = [model.rows[0].id]
        model.save()
        XCTAssertTrue(model.needsMasterPassword)
        model.verifyMasterPassword(Data("synthetic".utf8))
        try await wait(model) { model.step == .readyToSend }
        model.send()
        try await wait(model) { model.step == .finished }
        XCTAssertEqual(verifier.calls, 1)
        XCTAssertEqual(exporter.verified, [true])
    }

    func testATransferForAWaitingSyncGoesToTheSyncNotThePlainImport() async throws {
        let vault = MockVaultRepository()
        let sync = makeModel(vault: vault, store: MemorySyncStore([:]), batch: batch([(login("x"), "k")]))
        await sync.refresh()
        sync.start()
        try await wait(sync) { sync.step == .waiting }
        let exchange = CredentialExchangeViewModel(vault: vault, importer: NoImportFixture(), exporter: SendFixture(),
                                                   create: CreateVaultItemUseCaseImpl(repository: vault), appleSync: sync)
        exchange.receive(token: UUID())
        XCTAssertEqual(exchange.mode, .appleSync)
        try await wait(sync) { sync.step == .review }
        XCTAssertEqual(sync.rows.map(\.kind), [.newFromApple])
    }

    func testARetriedSaveNeverCreatesTheSameItemTwice() async throws {
        let vault = MockVaultRepository()
        let store = MemorySyncStore([:])
        let model = makeModel(vault: vault, store: store, batch: batch([(login("x"), "k")]))
        try await reachReview(model)
        // The phase record succeeds; the final record after the create fails.
        await store.failSave(afterNext: 2)
        model.save()
        try await wait(model) { model.errorMessage != nil }
        XCTAssertEqual(vault.createCallCount, 1)
        XCTAssertEqual(model.step, .review)
        model.save()
        try await wait(model) { model.step == .finished }
        XCTAssertEqual(vault.createCallCount, 1, "The retry records the earlier create instead of repeating it")
        let state = await store.state(destination.scope)
        XCTAssertEqual(state.links.count, 1)
    }

    func testAnItemEditedDuringTheReviewIsNotMovedToTrash() async throws {
        let item = login("a")
        let vault = MockVaultRepository()
        vault.populate(items: [item], folders: [], organizations: [], collections: [], syncedAt: Date())
        let store = MemorySyncStore([destination.scope: AppleSyncState(links: [link(item, key: "ka")])])
        let model = makeModel(vault: vault, store: store, batch: batch([]))
        try await reachReview(model)
        model.resolutions[model.rows[0].id] = .moveToTrash
        vault.populate(items: [login("a", password: "new", revision: t1)], folders: [], organizations: [],
                       collections: [], syncedAt: Date())
        model.save()
        try await wait(model) { model.step == .finished }
        XCTAssertEqual(vault.deleteCallCount, 0)
        let state = await store.state(destination.scope)
        XCTAssertEqual(state.links.map(\.itemID), ["a"])
    }

    func testLinkingADuplicateByHandRespectsPermissionAndReprompt() async throws {
        let hidden = VaultItem(id: "h", name: "h", isFavorite: false, isDeleted: false, creationDate: t0, revisionDate: t0,
            content: .login(LoginContent(username: "alice", password: "secret", uris: [LoginURI(uri: "https://example.com", matchType: nil)],
                                         totp: nil, notes: nil, customFields: [])),
            organizationId: "org", access: ItemAccess(viewPassword: false))
        let guarded = login("g", password: "guarded", reprompt: 1)
        let vault = MockVaultRepository()
        vault.populate(items: [hidden, guarded], folders: [], organizations: [], collections: [], syncedAt: Date())
        let model = makeModel(vault: vault, store: MemorySyncStore([:]), batch: batch([(login("x", password: "apple"), "k")]),
                              verify: { _ in })
        try await reachReview(model)
        let row = try XCTUnwrap(model.rows.first { $0.kind == .possibleDuplicate })
        model.resolutions[row.id] = .linkTo("h")
        model.reveal(row: row, group: .password, side: .vaultpass)
        XCTAssertEqual(model.value(row: row, group: .password, side: .vaultpass), "Hidden by your organization")
        model.resolutions[row.id] = .linkTo("g")
        XCTAssertNil(model.value(row: row, group: .password, side: .vaultpass))
        model.reveal(row: row, group: .password, side: .vaultpass)
        XCTAssertTrue(model.needsMasterPassword, "A re-prompt item asks before its password is shown")
        model.cancelMasterPassword()
        model.choose(.apple, for: .password, in: row)
        model.save()
        XCTAssertTrue(model.needsMasterPassword, "and before a link to it is accepted")
    }

    func testCancellingASyncLetsTheNextTransferGoToTheOrdinaryImport() async throws {
        let vault = MockVaultRepository()
        let store = MemorySyncStore([:])
        let sync = makeModel(vault: vault, store: store, batch: batch([(login("x"), "k")]))
        await sync.refresh()
        sync.start()
        try await wait(sync) { sync.step == .waiting }
        sync.cancel()
        try await wait(sync) { !sync.busy }
        XCTAssertFalse(sync.isWaitingForTransfer)
        await sync.refresh()
        XCTAssertFalse(sync.isWaitingForTransfer, "The stopped record is not read as waiting")
        let state = await store.state(destination.scope)
        XCTAssertEqual(state.attempt?.phase, .stopped)
    }

    func testAnotherAccountEndsTheRunAndKeepsTheFirstAccountsRecord() async throws {
        let vault = MockVaultRepository()
        let store = MemorySyncStore([:])
        let account = DestinationBox(destination)
        let sync = AppleSyncViewModel(vault: vault, service: ReceiveFixture(batch: batch([(login("x"), "k")])),
                                      exporter: SendFixture(), create: CreateVaultItemUseCaseImpl(repository: vault),
                                      merger: nil, store: store, destination: { account.value })
        await sync.refresh()
        sync.start()
        try await wait(sync) { sync.step == .waiting }
        account.value = CredentialExchangeDestination(server: "other.example", account: "b@example.com", scope: "other")
        await sync.refresh()
        XCTAssertEqual(sync.step, .overview)
        XCTAssertFalse(sync.isWaitingForTransfer)
        try await Task.sleep(for: .milliseconds(50))
        let first = await store.state(destination.scope)
        let other = await store.state("other")
        XCTAssertEqual(first.attempt?.phase, .stopped)
        XCTAssertNil(other.attempt, "Nothing of the first account's run is written to the second")
    }

    func testRefreshIsFreeForAnAccountThatNeverSynced() async {
        let vault = MockVaultRepository()
        vault.populate(items: [login("a")], folders: [], organizations: [], collections: [], syncedAt: Date())
        let store = MemorySyncStore([:])
        let model = makeModel(vault: vault, store: store, batch: batch([]))
        await model.refresh()
        XCTAssertNil(model.status)
        let calls = await store.hasherCalls
        XCTAssertEqual(calls, 0)
        await model.refresh(onlyIfUsed: false)
        XCTAssertEqual(model.status?.waitingToSend, 1, "Opening the sync page still shows the full status")
    }

    func testReadOnlyVaultCannotStart() async {
        let vault = MockVaultRepository()
        vault.offlineReadOnly = true
        let model = makeModel(vault: vault, store: MemorySyncStore([:]), batch: batch([]))
        await model.refresh()
        model.start()
        XCTAssertEqual(model.step, .overview)
        XCTAssertNotNil(model.errorMessage)
    }

    func testStatusReportsAnInterruptedSyncAndWaitingItems() async {
        let vault = MockVaultRepository()
        vault.populate(items: [login("a")], folders: [], organizations: [], collections: [], syncedAt: Date())
        var state = AppleSyncState()
        state.attempt = AppleSyncAttempt(id: UUID(), phase: .sending, startedAt: t0, updatedAt: t0)
        let model = makeModel(vault: vault, store: MemorySyncStore([destination.scope: state]), batch: batch([]))
        await model.refresh()
        XCTAssertEqual(model.status?.interrupted, .sending)
        XCTAssertEqual(model.status?.waitingToSend, 1)
    }
}

// MARK: - Fixtures

private actor MemorySyncStore: AppleSyncStateStore {
    private var states: [String: AppleSyncState]
    private(set) var saves = 0
    private(set) var hasherCalls = 0
    /// The number of the save that fails once, counting from the store's creation.
    var failingSave: Int?
    init(_ states: [String: AppleSyncState]) { self.states = states }
    func failSave(afterNext count: Int) { failingSave = saves + count }
    func exists(scope: String) async -> Bool { states[scope] != nil }
    func load(scope: String) async throws -> AppleSyncState { states[scope] ?? AppleSyncState() }
    func save(_ state: AppleSyncState, scope: String) async throws {
        saves += 1
        if saves == failingSave { throw CocoaError(.fileWriteNoPermission) }
        states[scope] = state
    }
    func hasher(scope: String) async throws -> any AppleSyncKeyedHasher {
        hasherCalls += 1
        return PlainTestHasher()
    }
    func clearAll() async throws { states = [:] }
    func clear(scope: String) async throws { states[scope] = nil }
    func state(_ scope: String) -> AppleSyncState { states[scope] ?? AppleSyncState() }
}

@MainActor
private final class ReceiveFixture: CredentialExchangeService {
    let batch: CredentialImportBatch
    init(batch: CredentialImportBatch) { self.batch = batch }
    func receive(token: UUID) async throws -> CredentialImportBatch { batch }
    func send(items: [VaultItem], expectedGeneration: UInt64) async throws -> CredentialExportSummary {
        throw CredentialExchangeError.unavailable
    }
}

@MainActor
private final class SendFixture: ExportCredentialsUseCase {
    var error: CredentialExchangeError?
    var sent: [Set<String>] = []
    var verified: [Bool] = []
    func execute(itemIDs: Set<String>, repromptVerified: Bool) async throws -> CredentialExportSummary {
        sent.append(itemIDs)
        verified.append(repromptVerified)
        if let error { throw error }
        return .init(exportedItems: itemIDs.count, skippedAttachments: 0, skippedItems: 0, skippedPasskeys: 0,
                     exportedItemIDs: itemIDs)
    }
}

@MainActor
private struct NoImportFixture: ImportCredentialsUseCase {
    func execute(token: UUID) async throws -> CredentialImportPreview { throw CredentialExchangeError.unavailable }
}

@MainActor
private final class DestinationBox {
    var value: CredentialExchangeDestination?
    init(_ value: CredentialExchangeDestination?) { self.value = value }
}

@MainActor
private final class SyncVerifier {
    var calls = 0
}

/// Creates the first item, then locks the vault during the second, as a real lock would.
@MainActor
private final class LockingSyncCreate: CreateVaultItemUseCase {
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
