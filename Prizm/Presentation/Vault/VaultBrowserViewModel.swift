import AppKit
import Combine
import Foundation
import os.log
import SwiftUI

// MARK: - VaultBrowserViewModel

/// ViewModel for the three-pane vault browser (User Story 3).
///
/// Responsibilities:
///   - Manages sidebar selection and item list content
///   - Runs in-memory search filter in real time (FR-012)
///   - Provides clipboard copy with 30-second auto-clear (FR-011, SC-004)
///   - Surfaces the last-synced timestamp for the toolbar (FR-037, FR-041)
///   - Tracks and dismisses the sync error banner (FR-049)
@MainActor
final class VaultBrowserViewModel: ObservableObject {

    var onSessionRevoked: (() -> Void)?
    var syncAction: (() async throws -> SyncResult)?
    @Published private(set) var isSyncing = false
    var canSync: Bool { !isSyncing && syncAction != nil }

    private var syncTask: Task<SyncResult, Error>?
    private var syncGeneration = 0

    private var cancelledSyncTask: Task<SyncResult, Error>?

    func finishCancelledSync() async {
        _ = await cancelledSyncTask?.result
        cancelledSyncTask = nil
    }

    func cancelSync() {
        isReadOnly = true
        accessMode = .refreshing
        syncGeneration += 1
        if let syncTask { cancelledSyncTask = syncTask }
        syncTask?.cancel()
        syncTask = nil
        isSyncing = false
    }

    /// Runs one sync from the toolbar, the menu or the periodic timer.
    ///
    /// A connection failure is an expected state, not an error: the vault switches to
    /// read-only "Offline" and no banner is shown. The next sync (timer, reconnection or the
    /// user) retries.
    /// - Returns: `true` when the sync completed online; `false` on failure, offline or when
    ///   superseded. Used by the periodic scheduler for back-off.
    @discardableResult
    func syncNow() async -> Bool {
        guard canSync, let syncAction else { return false }
        isSyncing = true
        let generation = syncGeneration
        let task = Task { try await syncAction() }
        syncTask = task
        defer { if generation == syncGeneration { isSyncing = false; syncTask = nil } }
        do {
            let result = try await withTaskCancellationHandler { try await task.value }
                onCancel: { task.cancel() }
            guard generation == syncGeneration, !Task.isCancelled else { return false }
            await refreshAccessMode()
            guard generation == syncGeneration, !Task.isCancelled else { return false }
            recordSyncResult(result)
            return result.accessMode == .online
        } catch {
            guard generation == syncGeneration, !Task.isCancelled, !(error is CancellationError),
                  error as? SyncError != .sessionChanged else { return false }
            // Another sync (e.g. the unlock sync) is already refreshing this vault.
            if error as? SyncError == .syncInProgress { return false }
            if error as? SyncError == .unauthorized { onSessionRevoked?(); return false }
            // The repository has already made the vault read-only; mirror it in the label.
            accessMode = .offlineReadOnly
            await refreshAccessMode()
            guard generation == syncGeneration, !Task.isCancelled else { return false }
            if Self.isConnectionFailure(error) {
                syncErrorMessage = nil
            } else {
                handleSyncError(error.localizedDescription)
            }
            return false
        }
    }

    /// Offline is reported by the repository as `networkUnavailable`; a raw `URLError` can
    /// still arrive from paths that do not translate it.
    private static func isConnectionFailure(_ error: Error) -> Bool {
        if error as? SyncError == .networkUnavailable { return true }
        if case .serverUnreachable = error as? SyncError { return true }
        guard let urlError = error as? URLError else { return false }
        return [.notConnectedToInternet, .networkConnectionLost, .cannotFindHost,
                .cannotConnectToHost, .dnsLookupFailed, .timedOut].contains(urlError.code)
    }
    @Published var createTemplate: ItemTemplate?

    // MARK: - Published state

    @Published var sidebarSelection: SidebarSelection = .allItems {
        didSet {
            if oldValue != sidebarSelection {
                if isGlobalSearch { deactivateGlobalSearch(restoreSelection: false) }
                Task { @MainActor [weak self] in
                    self?.itemSelection = nil
                    self?.refreshItems()
                }
            }
        }
    }

    var verifyPassword: ((Data) async throws -> Void)?
    @Published var verifiedItemID: String?
    @Published var verificationItem: VaultItem?
    @Published var verificationError: String?
    @Published var verificationBusy = false
    private var verificationGeneration = 0
    private var afterVerification: (() -> Void)?

    func requestVerification(_ item: VaultItem, then action: (() -> Void)? = nil) {
        itemSelection = item
        verificationItem = item
        verificationError = nil
        afterVerification = action
    }
    func cancelVerification() {
        verificationGeneration += 1
        verificationItem = nil
        verificationError = nil
        verificationBusy = false
        afterVerification = nil
    }
    func verify(_ password: Data) async {
        guard !verificationBusy, let item = verificationItem, let verifyPassword else { return }
        let generation = verificationGeneration
        verificationBusy = true
        do {
            try await verifyPassword(password)
            guard generation == verificationGeneration, itemSelection?.id == item.id else { return }
            verifiedItemID = item.id
            let action = afterVerification
            cancelVerification()
            action?()
        } catch {
            guard generation == verificationGeneration else { return }
            verificationError = Self.verificationMessage(for: error)
            verificationBusy = false
        }
    }

    /// A wrong password, throttling and an unavailable check each get their own message:
    /// only the first means the typed password was wrong.
    static func verificationMessage(for error: Error) -> String {
        switch error as? AuthError {
        case .invalidCredentials?: return "Incorrect master password."
        case let authError?: return authError.errorDescription ?? error.localizedDescription
        case nil: return error.localizedDescription
        }
    }

    @Published var itemSelection: VaultItem? {
        didSet {
            if oldValue?.id != itemSelection?.id { verifiedItemID = nil; cancelVerification() }
            // Keep the list's ID selection in step; a multi-selection sets this to nil itself.
            guard !isSyncingSelection else { return }
            let ids: Set<String> = itemSelection.map { [$0.id] } ?? []
            if selectedItemIDs != ids {
                isSyncingSelection = true
                selectedItemIDs = ids
                isSyncingSelection = false
            }
        }
    }

    /// The list's selection. One ID drives the detail pane; several show the bulk-action pane.
    @Published var selectedItemIDs: Set<String> = [] {
        didSet {
            guard !isSyncingSelection, oldValue != selectedItemIDs else { return }
            isSyncingSelection = true
            defer { isSyncingSelection = false }
            if selectedItemIDs.count == 1, let id = selectedItemIDs.first {
                if itemSelection?.id != id { itemSelection = item(withID: id) }
            } else if itemSelection != nil {
                itemSelection = nil
            }
        }
    }
    private var isSyncingSelection = false

    /// Items behind the current multi-selection, in list order.
    var selectedItems: [VaultItem] {
        displayedItems.filter { selectedItemIDs.contains($0.id) }
    }

    /// The item as the vault knows it now (list, Trash or all items), or nil when it is gone.
    /// Actions resolve through this instead of acting on a snapshot taken before a sync.
    func currentItem(id: String) -> VaultItem? { item(withID: id) }

    /// The freshest copy of an item. The shown list and the vault list reload separately after
    /// a sync or save, so either can lag: the newer revision wins, and an active item the vault
    /// list no longer has is gone (deleted or moved to Trash elsewhere). Trash rows are only in
    /// the shown list.
    private func item(withID id: String) -> VaultItem? {
        let shown = list.item(id: id)
        let stored = metadataByID[id]
        switch (shown, stored) {
        case let (shown?, stored?): return stored.revisionDate > shown.revisionDate ? stored : shown
        case let (shown?, nil): return shown.isDeleted || !metadataLoaded ? shown : nil
        case let (nil, stored): return stored
        }
    }
    @Published var searchQuery:   String = "" {
        didSet { refreshItems(debounce: true) }
    }

    /// When true, search queries are scoped to `.allItems` regardless of sidebar selection.
    @Published private(set) var isGlobalSearch: Bool = false

    /// The sidebar selection that was active before global search was activated.
    private(set) var previousSelection: SidebarSelection?

    /// The list on screen: items, rows and lookups, always replaced together.
    @Published private(set) var list = ItemListSnapshot()
    /// What the newest finished search returned. Ahead of `list` while a large list is built.
    private var listSource = ItemListInput.Source()
    private var listTask: Task<Void, Never>?
    private var listGeneration = 0
    /// From this many items on, the list is built off the main actor (10,000 items took
    /// 100-200 ms). Smaller lists are built at once, so they never lag a frame behind.
    nonisolated static let backgroundListThreshold = 500

    var displayedItems: [VaultItem] { list.items }
    /// Rows grouped by letter or date, or in one ranked group while searching.
    var listSections: [ItemListSection] { list.sections }
    var listRowsByID: [String: ItemListRow] { list.rowsByID }
    /// IDs the current search returned (before the list filter); nil without a query. Screens
    /// such as Security Check filter with it without rescanning.
    var searchResultIDs: Set<String>? { list.searchResultIDs }
    /// Where each result matched, by item ID ("Matched in Notes"). Empty without a query.
    var searchMatches: [String: VaultSearchMatch] { list.source.matches }

    /// Search may also match passwords, hidden fields and other concealed values. Off by
    /// default and after every lock; matches then report only "Matched in a hidden field".
    @Published var includeConcealedInSearch = false {
        didSet { if oldValue != includeConcealedInSearch, !isResettingSearch { refreshItems() } }
    }
    private var isResettingSearch = false
    /// Sort and filter for the item list; the view mirrors them from AppStorage.
    @Published var listOptions = ItemListOptions() {
        didSet { if oldValue != listOptions { rebuildListSections() } }
    }
    /// List rows kept between rebuilds (search keystrokes, filters); emptied on lock.
    private let rowCache = ItemListRowCache()
    /// False until the vault list has loaded once; before that the shown list is all there is.
    private var metadataLoaded = false
    /// Every item not in Trash. The vault loads it through `refreshCounts()`, which builds the
    /// lookups, the metadata index and the tags off the main actor and publishes only a changed
    /// list. Assigning it directly (tests, previews) does the same work at once.
    @Published var metadataItems: [VaultItem] = [] {
        didSet {
            metadataLoaded = true
            guard !isApplyingMetadata, metadataItems != oldValue else { return }
            applyMetadata(VaultMetadataSnapshot(items: metadataItems), assignItems: false)
        }
    }
    private var isApplyingMetadata = false
    private var metadataRefresh: Task<Void, Never>?
    /// Set by `refreshCounts()`; the running refresh loads once more instead of a second one
    /// starting next to it.
    private var metadataRefreshPending = false

    /// `assignItems` is false when `metadataItems` already holds the snapshot's items.
    private func applyMetadata(_ snapshot: VaultMetadataSnapshot, assignItems: Bool = true) {
        isApplyingMetadata = true
        metadataByID = snapshot.byID
        metadataIndex = snapshot.index
        if assignItems { metadataItems = snapshot.items }
        isApplyingMetadata = false
        // One bump per changed list (not per render) keeps unchanged reloads from re-running
        // dependent work such as Security Check.
        itemsRevision &+= 1
        publishTagTree(snapshot.tagTree)
    }

    /// The snapshot for `items` built off the main actor, or nil when nothing changed: comparing
    /// and parsing 10,000 decrypted items took seconds of main-thread time.
    @concurrent nonisolated static func metadataSnapshot(_ items: [VaultItem], previous: [VaultItem]) async -> VaultMetadataSnapshot? {
        let active = items.filter { !$0.isDeleted }
        guard !Task.isCancelled, active != previous else { return nil }
        return VaultMetadataSnapshot(items: active)
    }

    @concurrent nonisolated static func metadataIndex(of items: [VaultItem]) async -> ItemMetadataIndex {
        ItemMetadataIndex(items: items)
    }

    // MARK: - Sidebar tags and hidden categories

    /// The sidebar's Tags section (`ItemTags`), rebuilt off the main actor whenever the vault
    /// list changes; empty when no item has a tag.
    @Published private(set) var tagTree: [ItemTagNode] = []

    /// Settings > Appearance > Sidebar (`HiddenSidebarCategories` keys). Only the sidebar
    /// changes: the items stay in All Items and search. The app assigns this from the synced
    /// settings.
    @Published var hiddenSidebarCategories: Set<String> = [] {
        didSet {
            guard hiddenSidebarCategories != oldValue else { return }
            if let previous = previousSelection, HiddenSidebarCategories.isHidden(previous, in: hiddenSidebarCategories) {
                previousSelection = .allItems
            }
            leaveUnavailableSelection()
        }
    }

    /// Whether the sidebar shows `selection` (a category row, or the Tags section for `.tag`).
    func showsInSidebar(_ selection: SidebarSelection) -> Bool {
        !HiddenSidebarCategories.isHidden(selection, in: hiddenSidebarCategories)
    }

    /// A hidden category, or a tag no item has any more, cannot stay selected: like a deleted
    /// folder, the sidebar moves to All Items.
    private func leaveUnavailableSelection() {
        guard sidebarSelection != .allItems else { return }
        var gone = HiddenSidebarCategories.isHidden(sidebarSelection, in: hiddenSidebarCategories)
        if case .tag(let path) = sidebarSelection, metadataLoaded {
            gone = gone || !tagTree.lazy.flatMap(\.allPaths).contains { $0.caseInsensitiveCompare(path) == .orderedSame }
        }
        if gone { sidebarSelection = .allItems }
    }

    private func publishTagTree(_ tree: [ItemTagNode]) {
        if tree != tagTree { tagTree = tree }
        leaveUnavailableSelection()
    }

    /// Results limited to one tag (and tags nested under it), off the main actor.
    @concurrent nonisolated static func results(_ results: VaultSearchResults, taggedWith path: String) async -> VaultSearchResults {
        let items = results.items.filter { ItemTags.item($0, hasTag: path) }
        let ids = Set(items.map(\.id))
        return VaultSearchResults(items: items, matches: results.matches.filter { ids.contains($0.key) })
    }
    /// Bumped whenever the full item list is replaced (sync, edit, delete). Screens that re-run
    /// work on vault changes compare this instead of thousands of items.
    @Published private(set) var itemsRevision = 0
    /// Related-item and "Sign in with" links, rebuilt with `itemsRevision`.
    private(set) var metadataIndex = ItemMetadataIndex()
    private var metadataByID: [String: VaultItem] = [:]
    @Published private(set) var itemCounts: [SidebarSelection: Int] = [:]
    @Published private(set) var folders: [Folder] = []
    @Published private(set) var organizations: [Organization] = [] {
        didSet { if oldValue != organizations { rebuildListSections() } }
    }
    @Published private(set) var collections: [OrgCollection] = [] {
        didSet { if oldValue != collections { rebuildListSections() } }
    }

    /// Collection permissions for one item (detail pane, menus, shortcuts).
    func permissions(for item: VaultItem) -> ItemPermissions {
        item.organizationId == nil ? .full : ItemPermissions(item: item, collections: collections)
    }
    /// Text and file Sends; owns loading, create, edit and delete.
    let sendList: SendListViewModel
    var sends: [TextSend] { sendList.sends }

    func shareItem(_ item: VaultItem, organizationId: String, collectionIds: [String]) async throws {
        guard !isReadOnly else { throw VaultAccessError.readOnly }
        do {
            let updated = try await vault.shareItem(id: item.id, organizationId: organizationId,
                                                    collectionIds: collectionIds)
            itemSelection = updated
            refreshItems()
            refreshCounts()
        } catch let error as SharingError {
            if case .sharedButRefreshNeeded = error {
                itemSelection = nil
                lastSyncedAt = nil
                syncStatusLabel = lastSyncedAt.syncStatusLabel()
                syncErrorMessage = error.localizedDescription
                refreshItems()
                refreshCounts()
            }
            throw error
        }
    }

    func refreshSends() async {
        guard !isReadOnly else { return }
        await sendList.refresh()
    }

    func createSend(_ draft: TextSendDraft) async throws {
        guard !isReadOnly else { throw VaultAccessError.readOnly }
        _ = try await sendList.create(draft)
    }

    func deleteSend(_ send: TextSend) async {
        guard allowMutation() else { return }
        await sendList.delete(send)
    }

    func clearSends() { sendList.clear() }

    var selectedFolderId: String? {
        if case .folder(let id) = sidebarSelection { return id }
        return nil
    }

    /// Non-nil when the active sidebar selection is a specific collection.
    /// Used to pre-fill the collection picker when creating items from a collection context (task 5.9).
    var selectedCollectionId: String? {
        if case .collection(let id) = sidebarSelection { return id }
        return nil
    }
    @Published private(set) var lastSyncedAt: Date?
    @Published var syncErrorMessage: String? = nil
    /// Reflects whether the edit sheet is currently open. Used by `MenuBarViewModel`
    /// to enable/disable the Edit and Save menu bar actions.
    @Published private(set) var editSheetOpen: Bool = false

    // MARK: - Published state (trash actions)

    /// Writes remain disabled until the Domain access mode has been loaded.
    @Published private(set) var isReadOnly = true

    /// Mutation failures are surfaced as an alert.
    @Published var actionError: String? = nil

    /// Set to a non-nil `ItemType` to present the create sheet for that type.
    /// Automatically cleared if the user switches to Trash.
    @Published var createItemType: ItemType? = nil {
        didSet {
            if createItemType != nil && (sidebarSelection == .trash || isReadOnly) { createItemType = nil }
            if createItemType == nil { pendingDuplicate = nil }
        }
    }

    /// Set by `duplicate(_:)`; the create sheet loads it instead of a blank draft.
    private(set) var pendingDuplicate: DraftVaultItem?

    /// Opens the create sheet with a copy of `item` (new ID, no passkeys or attachments).
    func duplicate(_ item: VaultItem) {
        guard allowMutation(), !item.isDeleted else { return }
        createTemplate = nil
        pendingDuplicate = ItemDuplicate.draft(from: item)
        createItemType = item.displayType
        recordUse(item.id)
    }

    // MARK: - Dependencies

    private let vault:                  any VaultRepository
    private let search:                 any SearchVaultUseCase
    private let deleteUseCase:          any DeleteVaultItemUseCase
    private let permanentDeleteUseCase: any PermanentDeleteVaultItemUseCase
    private let restoreUseCase:         any RestoreVaultItemUseCase
    private let createFolderUseCase:      any CreateFolderUseCase
    private let renameFolderUseCase:      any RenameFolderUseCase
    private let deleteFolderUseCase:      any DeleteFolderUseCase
    private let moveItemUseCase:          any MoveItemToFolderUseCase
    private let createCollectionUseCase:  any CreateCollectionUseCase
    private let renameCollectionUseCase:  any RenameCollectionUseCase
    private let deleteCollectionUseCase:  any DeleteCollectionUseCase
    private var syncTimestamp:          any SyncTimestampRepository
    private var getLastSyncDate:        any GetLastSyncDateUseCase
    private let logger = Logger(subsystem: "com.prizm", category: "VaultBrowserViewModel")

    // MARK: - Menu bar action relay

    /// Incremented each time the "Item > Edit" menu bar action fires (spec §9.3).
    /// `ItemDetailView` uses `.onChange(of: editTrigger)` to open the edit sheet.
    /// An integer counter (rather than a Combine PassthroughSubject) keeps the relay
    /// within the async/await pattern mandated by CLAUDE.md.
    @Published private(set) var editTrigger: Int = 0

    /// Incremented each time the "Item > Save" menu bar action fires (spec §9.4).
    /// `ItemDetailView` uses `.onChange(of: saveTrigger)` to call `save()`.
    @Published private(set) var saveTrigger: Int = 0

    func triggerEdit() { if !isReadOnly { editTrigger += 1 } }
    func triggerSave() { saveTrigger += 1 }

    // MARK: - Sync label refresh timer

    /// Fires every 60 seconds to re-evaluate the relative sync label while the app is open.
    /// Invalidated in `deinit` to prevent the timer outliving the ViewModel.
    // nonisolated(unsafe) is required because deinit is always nonisolated in Swift 6,
    // and Timer is non-Sendable. The timer is only mutated on MainActor, so this is safe.
    nonisolated(unsafe) private var labelRefreshTimer: Timer?

    /// Relative label derived from `lastSyncedAt`, refreshed every 60 seconds.
    @Published private(set) var syncStatusLabel: String = "Never synced"

    // MARK: - Clipboard auto-clear


    // MARK: - Init

    init(
        vault:             any VaultRepository,
        search:            any SearchVaultUseCase,
        delete:            any DeleteVaultItemUseCase,
        permanentDelete:   any PermanentDeleteVaultItemUseCase,
        restore:           any RestoreVaultItemUseCase,
        createFolder:      any CreateFolderUseCase,
        renameFolder:      any RenameFolderUseCase,
        deleteFolder:      any DeleteFolderUseCase,
        moveItem:          any MoveItemToFolderUseCase,
        createCollection:  any CreateCollectionUseCase,
        renameCollection:  any RenameCollectionUseCase,
        deleteCollection:  any DeleteCollectionUseCase,
        syncTimestamp:     any SyncTimestampRepository,
        getLastSyncDate:   any GetLastSyncDateUseCase,
        textSend:         (any TextSendUseCase)? = nil
    ) {
        self.vault                  = vault
        self.sendList               = SendListViewModel(useCase: textSend)
        self.search                 = search
        self.deleteUseCase          = delete
        self.permanentDeleteUseCase = permanentDelete
        self.restoreUseCase         = restore
        self.createFolderUseCase    = createFolder
        self.renameFolderUseCase    = renameFolder
        self.deleteFolderUseCase    = deleteFolder
        self.moveItemUseCase        = moveItem
        self.createCollectionUseCase = createCollection
        self.renameCollectionUseCase = renameCollection
        self.deleteCollectionUseCase = deleteCollection
        self.syncTimestamp          = syncTimestamp
        self.getLastSyncDate        = getLastSyncDate
        refreshItems()
        refreshCounts()
        refreshFolders()
        refreshOrganizations()
        lastSyncedAt    = getLastSyncDate.execute()
        syncStatusLabel = lastSyncedAt.syncStatusLabel()
        startLabelRefreshTimer()
        recentLockObserver = NotificationCenter.default.addObserver(forName: .vaultDidLock, object: nil, queue: .main) { [weak self] _ in
            // The browser view may not be on screen (window closed, menu bar only), so the model
            // clears itself: search text (possibly a secret typed with hidden-field search on),
            // results, selection and decrypted items.
            MainActor.assumeIsolated {
                self?.clear()
                self?.forgetRecentItems()
            }
        }
        fieldIntegrationsObserver = NotificationCenter.default.addObserver(
            forName: FieldIntegrations.didChangeNotification, object: nil, queue: .main) { [weak self] _ in
            MainActor.assumeIsolated { self?.fieldIntegrationsDidChange() }
        }
    }

    /// Settings > Custom Fields renamed or switched a feature: links, icons and hidden fields
    /// read differently now. The metadata index is rebuilt off the main actor, and the bumped
    /// revision makes the detail pane and editor re-read; the search index notices the new
    /// configuration revision and rebuilds on the next search.
    func fieldIntegrationsDidChange() {
        // The items stay equal, so the refresh alone would keep rows with the old icons.
        rebuildListSections()
        refreshItems()
        let items = metadataItems
        let revision = itemsRevision
        let generation = lockGeneration
        Task { [weak self] in
            let index = await Self.metadataIndex(of: items)
            // A newer vault list brought its own index, built with the new settings.
            guard let self, generation == self.lockGeneration, revision == self.itemsRevision else { return }
            self.metadataIndex = index
            self.itemsRevision &+= 1
        }
    }

    deinit {
        labelRefreshTimer?.invalidate()
        if let recentLockObserver { NotificationCenter.default.removeObserver(recentLockObserver) }
        if let fieldIntegrationsObserver { NotificationCenter.default.removeObserver(fieldIntegrationsObserver) }
    }

    // MARK: - Timer

    private func startLabelRefreshTimer() {
        // Re-evaluate the relative label every 60 seconds so "2 minutes ago" stays accurate
        // without requiring a view reload. The timer is weak-captured to avoid a retain cycle.
        labelRefreshTimer = Timer.scheduledTimer(withTimeInterval: 60, repeats: true) { [weak self] _ in
            Task { @MainActor [weak self] in
                guard let self else { return }
                // Guard against no-op updates: only assign when the label text changes,
                // avoiding unnecessary SwiftUI re-renders every 60 seconds.
                let updated = lastSyncedAt.syncStatusLabel()
                if syncStatusLabel != updated { syncStatusLabel = updated }
            }
        }
    }

    // MARK: - Actions

    /// Activates global search mode: stores the current sidebar selection and sets the flag.
    func activateGlobalSearch() {
        guard !isGlobalSearch else { return }
        previousSelection = sidebarSelection
        isGlobalSearch = true
        refreshItems()
    }

    /// Deactivates global search mode: restores the previous sidebar selection and clears the query.
    /// - Parameter restoreSelection: When `true` (default), restores the sidebar selection
    ///   that was active before global search. Pass `false` when the caller already set a new selection.
    func deactivateGlobalSearch(restoreSelection: Bool = true) {
        guard isGlobalSearch else { return }
        let saved = previousSelection
        isGlobalSearch = false
        previousSelection = nil
        if restoreSelection, let previous = saved {
            sidebarSelection = previous
        }
        searchQuery = ""
    }

    /// Pasteboard type from the nspasteboard.org convention (http://nspasteboard.org). Clipboard
    /// managers that honor it, such as most password-aware ones, skip items carrying it.
    nonisolated static let concealedType = NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType")

    /// Replaces the pasteboard contents with `value`, flagged as concealed.
    ///
    /// Security goal: copied passwords and one-time codes should not be recorded in a
    /// clipboard manager's history. Intentionally NOT done: this does not stop a process that
    /// reads the pasteboard directly; the 30-second auto-clear below limits that window.
    static func writeConcealed(_ value: String, to pasteboard: NSPasteboard) {
        pasteboard.clearContents()
        pasteboard.setString(value, forType: .string)
        // The marker's value is ignored by consumers; only its presence matters.
        pasteboard.setString("", forType: concealedType)
    }

    /// Copies `value` to the pasteboard and schedules a 30-second auto-clear (FR-011).
    /// Shows a short "Copied" capsule and has VoiceOver announce it; the value is never spoken.
    func copy(_ value: String, label: String? = nil, itemID: String? = nil) {
        SecretClipboard.shared.copy(value)
        if let itemID { recordUse(itemID) }
        let notice = label.map { "Copied \($0)" } ?? "Copied"
        copyNotice = notice
        AccessibilityNotification.Announcement(notice).post()
        copyNoticeTask?.cancel()
        copyNoticeTask = Task { [weak self] in
            do { try await Task.sleep(for: FeedbackTiming.copiedVisible) } catch { return }
            self?.copyNotice = nil
        }
    }

    @Published private(set) var copyNotice: String?
    private var copyNoticeTask: Task<Void, Never>?

    // MARK: - Recently used

    /// Most recent first. IDs only, in memory, emptied when the vault locks or the user signs
    /// out (both post `.vaultDidLock`), so nothing about the vault outlives the session.
    @Published private(set) var recentItemIDs: [String] = []
    private nonisolated(unsafe) var recentLockObserver: NSObjectProtocol?
    private nonisolated(unsafe) var fieldIntegrationsObserver: NSObjectProtocol?

    func recordUse(_ id: String) {
        recentItemIDs = RecentItems.recording(id, in: recentItemIDs)
    }

    func forgetRecentItems() { recentItemIDs = [] }

    /// Recently used items that still exist and are not in Trash.
    var recentItems: [VaultItem] { RecentItems.resolve(recentItemIDs, in: metadataByID) }

    /// Builds the list again from the newest items, options and permissions. A large list is
    /// built off the main actor; the previous one stays on screen until the new one is complete,
    /// and only the newest build is published.
    private func rebuildListSections() {
        guard let pane = listSource.pane else { return }   // nothing loaded, or locked
        listTask?.cancel()
        listTask = nil
        listGeneration += 1
        let generation = listGeneration
        // The Codes pane has no sort or filter menu: always every code, A to Z.
        let input = ItemListInput(source: listSource, organizations: organizations, collections: collections,
                                  options: pane == .verificationCodes ? ItemListOptions() : listOptions)
        // Taken here, not in the task: a lock before the task runs must shut this build out.
        let cache = rowCache.prepare(collections: collections, configurationRevision: FieldIntegrations.revision,
                                     itemCount: input.source.items.count)
        guard input.source.items.count >= Self.backgroundListThreshold else {
            publish(ItemListSnapshot(input, cache: cache))
            return
        }
        listTask = Task { [weak self] in
            guard let snapshot = await ItemListSnapshot.build(input, cache: cache),
                  let self, generation == self.listGeneration else { return }
            listTask = nil
            publish(snapshot)
        }
    }

    private func publish(_ snapshot: ItemListSnapshot) {
        list = snapshot
        // A running search may be about to add the selected item (just created or restored); it
        // checks the selection itself when it ends.
        if finishedSearchGeneration == searchGeneration { pruneHiddenSelection() }
    }

    /// Like Mail and Notes: a selected item that leaves the list (search, filter, sync, delete)
    /// is deselected, single or multiple, so the detail pane, Item menu and bulk actions never
    /// act on an item the user cannot see. Screens with their own list (Codes, Trash, Security
    /// Check) check against their items, not the filtered regular list. An open editor keeps
    /// its item so a draft is never lost.
    private func pruneHiddenSelection() {
        guard !selectedItemIDs.isEmpty, !editSheetOpen else { return }
        let ownList = list.pane == .verificationCodes || list.pane == .trash || list.pane == .securityCheck
        let visible = selectedItemIDs.filter { ownList ? list.indexByID[$0] != nil : list.rowsByID[$0] != nil }
        if visible != selectedItemIDs { selectedItemIDs = visible }
    }

    /// Dismisses the sync error banner (FR-049).
    func dismissSyncError() {
        syncErrorMessage = nil
    }

    // MARK: - Refresh

    /// Refreshes the Domain write boundary after sync or offline unlock.
    func refreshAccessMode() async {
        let generation = syncGeneration
        let offline = await vault.isReadOnly()
        guard generation == syncGeneration else { return }
        if !offline, accessMode != .refreshing, let id = itemSelection?.id {
            // Resolve the selected object from the newly refreshed store before writes resume.
            let reload = await reloadSelection(id: id)
            guard generation == syncGeneration, itemSelection?.id == id else { return }
            apply(reload, to: id)
        }
        guard generation == syncGeneration else { return }
        isReadOnly = accessMode != .online || offline

    }

    private func allowMutation() -> Bool {
        guard !isReadOnly else {
            actionError = VaultAccessError.readOnly.localizedDescription
            return false
        }
        return true
    }

    /// Reloads items for the current selection and search query.
    private var searchTask: Task<Void, Never>?
    private var searchGeneration = 0
    /// The newest search that has ended. Behind `searchGeneration` while one is running.
    private var finishedSearchGeneration = 0
    private var lockGeneration = 0

    /// Called by the lock path before releasing the unlocked browser.
    func clear() {
        // Rows hold decrypted items; nothing outlives a lock.
        rowCache.removeAll()
        cancelSync()
        verifiedItemID = nil
        cancelVerification()
        lockGeneration += 1
        listTask?.cancel()
        listTask = nil
        listGeneration += 1
        searchTask?.cancel()
        searchGeneration += 1
        searchQuery = ""
        searchTask?.cancel()
        searchGeneration += 1
        finishedSearchGeneration = searchGeneration
        isGlobalSearch = false
        previousSelection = nil
        isResettingSearch = true
        includeConcealedInSearch = false
        isResettingSearch = false
        listSource = ItemListInput.Source()
        list = ItemListSnapshot()
        itemSelection = nil
        selectedItemIDs = []
        // Tag names are vault content: none outlives a lock, also not from a refresh still running.
        metadataRefresh?.cancel()
        metadataRefresh = nil
        metadataRefreshPending = false
        tagTree = []
        metadataItems = []
        // Not loaded again until the next unlock reloads the vault list.
        metadataLoaded = false
        folders = []
        organizations = []
        collections = []
        itemCounts = [:]
        clearSends()
        createItemType = nil
        createTemplate = nil
        actionError = nil
        syncErrorMessage = nil
    }

    func refreshItems(debounce: Bool = false) {
        searchTask?.cancel()
        searchGeneration += 1
        let generation = searchGeneration
        let query = searchQuery
        let includeConcealed = includeConcealedInSearch
        let scope: SidebarSelection = isGlobalSearch ? {
            if case .folder = sidebarSelection { return sidebarSelection }
            return .allItems
        }() : {
            switch sidebarSelection {
            // Security Check filters its own rows; tags are fields, filtered below.
            case .securityCheck, .tag: return .allItems
            default: return sidebarSelection
            }
        }()
        let tag: String? = if !isGlobalSearch, case .tag(let path) = sidebarSelection { path } else { nil }
        // Global results always use the regular list, also when started from Trash or Codes.
        let pane: SidebarSelection = isGlobalSearch ? .allItems : sidebarSelection
        let isRanked = !query.trimmingCharacters(in: .whitespaces).isEmpty
        searchTask = Task { [weak self] in
            guard let self else { return }
            do {
                // Typing restarts this task, so a burst of keystrokes runs one search.
                if debounce { try await Task.sleep(for: .milliseconds(200)) }
                var results: VaultSearchResults
                if let ranked = search as? any RankedSearchVaultUseCase {
                    results = try await ranked.search(query, in: scope, includeConcealed: includeConcealed)
                } else {
                    results = VaultSearchResults(items: try await search.execute(query: query, in: scope))
                }
                if let tag { results = await Self.results(results, taggedWith: tag) }
                guard !Task.isCancelled, generation == searchGeneration else { return }
                // Comparing thousands of decrypted items field by field is done off the main
                // actor; typing stays responsive while the previous list is still shown.
                let itemsChanged = await Self.itemsDiffer(listSource.items, results.items)
                guard !Task.isCancelled, generation == searchGeneration else { return }
                finishedSearchGeneration = generation
                if itemsChanged || listSource.matches != results.matches || listSource.isRanked != isRanked
                    || listSource.pane != pane {
                    listSource = ItemListInput.Source(items: results.items, matches: results.matches,
                                                      isRanked: isRanked, pane: pane)
                    rebuildListSections()
                } else if listTask == nil {
                    // A list built while this search ran left the selection alone; check it now.
                    pruneHiddenSelection()
                }
            } catch is CancellationError {
                // Replaced by a newer search, or the vault locked.
                if generation == searchGeneration { finishedSearchGeneration = generation }
            } catch {
                guard !Task.isCancelled, generation == searchGeneration else { return }
                logger.error("Failed to load vault items: \(error.localizedDescription, privacy: .public)")
                finishedSearchGeneration = generation
                listSource = ItemListInput.Source(isRanked: isRanked, pane: pane)
                rebuildListSections()
            }
        }
    }

    /// Whether a search changed the listed items, off the main actor. Compares what identifies
    /// a version of a row: ID and order, the dates the list sorts and groups by, and every value
    /// a row shows or a list filter reads (`rowInputsEqual`). Comparing whole decrypted items,
    /// passwords and history included, cost milliseconds per keystroke on 10,000 items.
    @concurrent nonisolated static func itemsDiffer(_ old: [VaultItem], _ new: [VaultItem]) async -> Bool {
        guard old.count == new.count else { return true }
        return zip(old, new).contains { !sameListedVersion($0, $1) }
    }

    nonisolated static func sameListedVersion(_ lhs: VaultItem, _ rhs: VaultItem) -> Bool {
        lhs.id == rhs.id && lhs.revisionDate == rhs.revisionDate && lhs.creationDate == rhs.creationDate
            && rowInputsEqual(lhs, rhs)
    }

    /// The inputs of `ItemListRow` and the list filters. The revision date alone is not enough:
    /// favorite, folder and attachment changes are patched locally without a new revision
    /// (`updateAttachments`), and a missed one would leave a wrong badge on the row.
    nonisolated static func rowInputsEqual(_ lhs: VaultItem, _ rhs: VaultItem) -> Bool {
        // Per-user and sharing state: favorite star, re-prompt lock, shared badge, permissions.
        guard lhs.name == rhs.name, lhs.isFavorite == rhs.isFavorite, lhs.folderId == rhs.folderId,
              lhs.isDeleted == rhs.isDeleted, lhs.reprompt == rhs.reprompt,
              lhs.organizationId == rhs.organizationId, lhs.collectionIds == rhs.collectionIds,
              // Attachment badge and the "With Attachments" filter.
              lhs.attachments.map(\.id) == rhs.attachments.map(\.id),
              // Custom icon, template symbol and subtitle, tags.
              lhs.metadataFields == rhs.metadataFields
        else { return false }
        switch (lhs.content, rhs.content) {
        case let (.login(a), .login(b)):
            // Subtitle, favicon host, one-time code and passkey badges and filters.
            return a.username == b.username && a.uris.first == b.uris.first && a.totp == b.totp
                && a.passkeys.count == b.passkeys.count
        case let (.card(a), .card(b)):
            return a.number == b.number && a.brand == b.brand
        case let (.identity(a), .identity(b)):
            // Names, email, company and document numbers all feed the subtitle.
            return a == b
        case let (.secureNote(a), .secureNote(b)):
            return a.notes == b.notes
        case let (.sshKey(a), .sshKey(b)):
            return a.keyFingerprint == b.keyFingerprint
        default:
            return false
        }
    }

    // MARK: - Empty list recovery

    /// The sidebar scope a search is limited to, named for the empty state ("Work", "Login");
    /// nil when the search already covers all items.
    var searchScopeTitle: String? {
        guard !isGlobalSearch else { return nil }
        switch sidebarSelection {
        case .allItems, .trash, .verificationCodes, .securityCheck, .newFolder, .newCollection: return nil
        case .folder(let id): return folders.first { $0.id == id }?.name ?? "Folder"
        case .collection(let id): return collections.first { $0.id == id }?.name ?? "Collection"
        case .organization(let id): return organizations.first { $0.id == id }?.name ?? "Organization"
        case .favorites, .type, .template, .tag: return sidebarSelection.displayName
        }
    }

    /// "Search All Items" in an empty result: widens the search to every item and keeps the
    /// query the user typed.
    func searchAllItems() {
        if isGlobalSearch {
            // Leaving global search would clear the query; the new scope is all items anyway.
            isGlobalSearch = false
            previousSelection = nil
        }
        if sidebarSelection == .allItems { refreshItems() } else { sidebarSelection = .allItems }
    }

    @Published private(set) var pendingPasskeyIssues: [PendingPasskeyIssue] = []
    @Published private(set) var pendingPasskeyRetry = false
    @Published private(set) var failedDecryptionCount = 0
    var discardSyncIssueAction: ((UUID) async throws -> Void)?
    var hasSyncIssues: Bool { !pendingPasskeyIssues.isEmpty || pendingPasskeyRetry || failedDecryptionCount > 0 }

    @Published private(set) var accessMode: VaultAccessMode = .online
    var accessStatusLabel: String {
        switch accessMode {
        case .online: syncStatusLabel
        case .refreshing: "Refreshing — read-only vault"
        case .offlineReadOnly: "Offline — read-only vault"
        }
    }

    func markOfflineReadOnly() {
        accessMode = .offlineReadOnly
        isReadOnly = true
    }

    func recordSyncResult(_ result: SyncResult) {
        accessMode = result.accessMode
        isReadOnly = accessMode != .online || itemSelection != nil
        if accessMode == .online, itemSelection != nil {
            Task { await refreshAccessMode() }
        }
        pendingPasskeyIssues = result.pendingPasskeyIssues
        pendingPasskeyRetry = result.pendingPasskeyRetry
        failedDecryptionCount = result.failedDecryptionCount
        handleSyncCompleted(syncedAt: result.syncedAt)
        if accessMode == .refreshing { syncStatusLabel = "Refreshing — read-only vault" }
    }

    func discardSyncIssue(_ id: UUID) async {
        guard let discardSyncIssueAction else { return }
        do {
            try await discardSyncIssueAction(id)
            pendingPasskeyIssues.removeAll { $0.id == id }
        } catch { handleSyncError(error.localizedDescription) }
    }

    /// Re-reads the currently selected item from the vault store and updates `itemSelection`.
    ///
    /// Called after a successful attachment upload so the detail pane reflects the new
    /// attachment list without requiring a full vault sync. Safe to call on cancel — if
    /// the item hasn't changed the assignment is a no-op.
    func refreshItemSelection() {
        guard let currentId = itemSelection?.id else { return }
        Task { [weak self] in
            guard let self else { return }
            let reload = await reloadSelection(id: currentId)
            guard itemSelection?.id == currentId else { return }
            apply(reload, to: currentId)
        }
    }

    /// What re-reading the selected item found.
    enum SelectionReload {
        case updated(VaultItem)
        /// Deleted or moved away (sync, another device): the old copy must go.
        case gone
        /// Reading failed for another reason (decryption, a lock in progress, cancellation).
        case failed
    }

    /// Only a missing item deselects. Any other failure keeps the selection: deselecting would
    /// look like the item had been deleted, and the detail pane re-reads it on the next change.
    func reloadSelection(id: String) async -> SelectionReload {
        do {
            return .updated(try await vault.itemDetail(id: id))
        } catch VaultError.itemNotFound {
            logger.info("Selected item is no longer in the vault")
            return .gone
        } catch is CancellationError {
            // Replaced by a newer refresh or a lock, which handles the selection itself.
            return .failed
        } catch {
            // The error type only: messages can carry item details.
            logger.error("Could not reload the selected item, keeping it: \(String(describing: type(of: error)), privacy: .public)")
            return .failed
        }
    }

    private func apply(_ reload: SelectionReload, to id: String) {
        switch reload {
        case .updated(let item): itemSelection = item
        case .gone: itemSelection = nil
        case .failed: break
        }
    }

    /// Refreshes sidebar item counts from the vault store.
    ///
    /// Saves, deletes and syncs call this in bursts; one refresh runs at a time and loads once
    /// more afterwards if asked meanwhile.
    func refreshCounts() {
        metadataRefreshPending = true
        guard metadataRefresh == nil else { return }
        let generation = lockGeneration
        metadataRefresh = Task { [weak self] in
            while let self, self.metadataRefreshPending, generation == self.lockGeneration {
                self.metadataRefreshPending = false
                do {
                    let counts = try await self.vault.itemCounts()
                    let items = try await self.vault.allItems()
                    let snapshot = await Self.metadataSnapshot(items, previous: self.metadataItems)
                    guard generation == self.lockGeneration else { return }
                    if self.itemCounts != counts { self.itemCounts = counts }
                    self.metadataLoaded = true
                    if let snapshot { self.applyMetadata(snapshot) }
                    await self.refreshAccessMode()
                } catch {
                    self.logger.error("Failed to load item counts: \(error.localizedDescription, privacy: .public)")
                }
            }
            // After a lock, a new session's refresh owns the slot.
            if let self, generation == self.lockGeneration { self.metadataRefresh = nil }
        }
    }

    /// Re-scopes the sync timestamp repository to a newly resolved account email.
    ///
    /// Called by `RootViewModel` immediately after a login or unlock transition to `.vault`,
    /// before `handleSyncCompleted` — ensures the timestamp is written to and read from
    /// the correct per-account UserDefaults key even on first launch (when the email was
    /// not yet known at `AppContainer.init()` time).
    func updateSyncTimestamp(
        repository: any SyncTimestampRepository,
        useCase:    any GetLastSyncDateUseCase
    ) {
        self.syncTimestamp   = repository
        self.getLastSyncDate = useCase
        // Reload the persisted timestamp from the now-correct account-scoped key.
        lastSyncedAt    = useCase.execute()
        syncStatusLabel = lastSyncedAt.syncStatusLabel()
    }

    /// Called after a successful sync to update counts, items, and timestamp.
    ///
    /// Also persists the timestamp via `SyncTimestampRepository` so it survives app restarts.
    /// Error paths MUST NOT call this method — the stored timestamp reflects the last *successful* sync.
    func handleSyncCompleted(syncedAt: Date) {
        lastSyncedAt = syncedAt
        syncStatusLabel = syncedAt.syncStatusLabel()
        if accessMode == .online { syncTimestamp.recordSuccessfulSync() }
        refreshItems()
        refreshCounts()
        refreshFolders()
        refreshOrganizations()
        // Re-read the selected item from the vault store so its attachment list
        // reflects the latest sync data. Without this, itemSelection can be a
        // stale copy (e.g. from before a cipher-key fix that silently dropped
        // attachments), and the detail pane would show "No attachments" even
        // after a sync that correctly mapped them.
        refreshItemSelection()
        syncErrorMessage = nil
    }

    /// Called when a sync fails mid-session (FR-049).
    func handleSyncError(_ message: String) {
        syncErrorMessage = message
    }

    /// Called by `ItemDetailView` when the edit sheet opens or closes.
    func handleEditSheetState(_ open: Bool) {
        editSheetOpen = open
    }

    /// Called after a successful item edit save to refresh the list pane and detail pane.
    ///
    /// Updates `itemSelection` so the detail pane reflects the saved values, then
    /// refreshes the item list and sidebar counts so any name change appears immediately.
    func handleItemSaved(_ updatedItem: VaultItem) {
        itemSelection = updatedItem
        refreshItems()
        refreshCounts()
    }

    // MARK: - Toggle Favorite

    func toggleFavorite(item: VaultItem) {
        guard allowMutation() else { return }
        Task {
            var draft = DraftVaultItem(item)
            draft.isFavorite.toggle()
            do {
                let updated = try await vault.update(draft)
                handleItemSaved(updated)
            } catch {
                logger.error("Toggle favorite failed: \(error.localizedDescription, privacy: .public)")
                actionError = error.localizedDescription
            }
        }
    }

    // MARK: - Bulk actions (multi-selection)

    /// Sets or clears Favorite on every item. The repository has no batch update, so items are
    /// saved one by one; the first failure stops the run and is reported.
    func setFavorite(_ favorite: Bool, ids: [String]) async {
        guard allowMutation() else { return }
        for id in ids {
            guard let current = item(withID: id), current.isFavorite != favorite else { continue }
            var draft = DraftVaultItem(current)
            draft.isFavorite = favorite
            do { _ = try await vault.update(draft) } catch {
                logger.error("Bulk favorite failed: \(error.localizedDescription, privacy: .public)")
                actionError = error.localizedDescription
                break
            }
        }
        refreshItems()
        refreshItemSelection()
        refreshCounts()
    }

    /// Moves every item to Trash, one request each; stops at the first failure.
    func moveToTrash(ids: [String]) async {
        guard allowMutation() else { return }
        var removed: Set<String> = []
        // Items in read-only collections are skipped up front and reported, not attempted.
        let blocked = ids.filter { id in item(withID: id).map { !permissions(for: $0).delete } ?? false }
        for id in ids where !blocked.contains(id) {
            do {
                try await deleteUseCase.execute(id: id)
                removed.insert(id)
            } catch {
                logger.error("Bulk move to Trash failed: \(error.localizedDescription, privacy: .public)")
                actionError = error.localizedDescription
                break
            }
        }
        if !blocked.isEmpty, actionError == nil {
            actionError = blocked.count == 1
                ? "1 item was not moved to Trash: \(ItemPermissions.readOnlyReason.lowercased())."
                : "\(blocked.count) items were not moved to Trash: \(ItemPermissions.readOnlyReason.lowercased())."
        }
        selectedItemIDs.subtract(removed)
        if let id = itemSelection?.id, removed.contains(id) { itemSelection = nil }
        refreshItems()
        refreshCounts()
    }

    // MARK: - Delete / Restore / Empty Trash

    /// Restores several trashed items. Keeps going past a failure, then reports how many did
    /// not come back and why; refreshes once at the end.
    func restore(ids: [String]) async {
        await performTrashBatch(ids, verb: "restored", allowed: \.restore) { try await self.restoreUseCase.execute(id: $0) }
    }

    /// Permanently deletes several trashed items (irreversible; the caller confirms first).
    func permanentlyDelete(ids: [String]) async {
        await performTrashBatch(ids, verb: "deleted", allowed: \.delete,
                                precheck: { await self.trashState(of: $0) }) { try await self.permanentDeleteUseCase.execute(id: $0) }
    }

    /// Permanently deletes everything in Trash, also items a search currently hides.
    func emptyTrash() async {
        guard allowMutation() else { return }
        do {
            let trashed = try await vault.items(for: .trash)
            await permanentlyDelete(ids: trashed.map(\.id))
        } catch {
            logger.error("Empty Trash failed to list items: \(error.localizedDescription, privacy: .public)")
            actionError = "Trash could not be emptied. \(error.localizedDescription)"
        }
    }

    /// Number of items in Trash, for "Empty Trash…" and its confirmation.
    var trashCount: Int { itemCounts[.trash] ?? 0 }

    /// One request per item, as the server has no bulk restore or delete for single ciphers.
    /// Items whose collection forbids the action are skipped and counted as failures.
    private func performTrashBatch(_ ids: [String], verb: String, allowed: KeyPath<ItemPermissions, Bool>,
                                   precheck: ((String) async -> TrashState)? = nil,
                                   action: (String) async throws -> Void) async {
        guard allowMutation(), !ids.isEmpty else { return }
        var done: Set<String> = []
        var kept = 0
        var failures = 0
        var firstError: String?
        for id in ids {
            if let item = item(withID: id), !permissions(for: item)[keyPath: allowed] {
                failures += 1
                firstError = firstError ?? ItemPermissions.readOnlyReason
                continue
            }
            // The IDs were taken when the user confirmed; earlier requests take time, and a sync
            // or another window may have restored or removed an item since. Look again right
            // before its request (the repository refuses too, under the item's lease).
            switch await precheck?(id) ?? .trashed {
            case .trashed: break
            case .restored: kept += 1; continue
            case .gone: done.insert(id); continue
            }
            do {
                try await action(id)
                done.insert(id)
            } catch VaultError.notInTrash {
                kept += 1
            } catch {
                failures += 1
                firstError = firstError ?? error.localizedDescription
                logger.error("Trash batch action failed: \(error.localizedDescription, privacy: .public)")
            }
        }
        logger.info("Trash batch: \(done.count, privacy: .public) \(verb, privacy: .public), \(failures, privacy: .public) failed")
        var messages: [String] = []
        if failures > 0 {
            messages.append(Self.trashBatchFailureMessage(failed: failures, total: ids.count, verb: verb, reason: firstError))
        }
        if kept > 0 { messages.append(Self.restoredMeanwhileMessage(kept)) }
        if !messages.isEmpty { actionError = messages.joined(separator: " ") }
        selectedItemIDs.subtract(done)
        if let id = itemSelection?.id, done.contains(id) { itemSelection = nil }
        refreshItems()
        refreshCounts()
    }

    /// Where an item stands just before a permanent deletion.
    enum TrashState { case trashed, restored, gone }

    private func trashState(of id: String) async -> TrashState {
        do {
            return try await vault.itemDetail(id: id).isDeleted ? .trashed : .restored
        } catch VaultError.itemNotFound {
            // Deleted elsewhere already: the goal is reached.
            return .gone
        } catch {
            // Unknown: let the repository decide; it checks again under the item's lease.
            logger.error("Could not re-check a trashed item: \(String(describing: type(of: error)), privacy: .public)")
            return .trashed
        }
    }

    nonisolated static func restoredMeanwhileMessage(_ count: Int) -> String {
        count == 1 ? "1 item was restored and kept." : "\(count) items were restored and kept."
    }

    nonisolated static func trashBatchFailureMessage(failed: Int, total: Int, verb: String, reason: String?) -> String {
        let count = total == 1 ? "The item could not be \(verb)" : "\(failed) of \(total) items could not be \(verb)"
        guard let reason, !reason.isEmpty else { return count + "." }
        return "\(count): \(reason.hasSuffix(".") ? String(reason.dropLast()) : reason)."
    }

    /// Soft-deletes `id`, moving it to Trash.
    ///
    /// On success refreshes the active list and sidebar counts. If the deleted item was
    /// selected in the detail pane, it is deselected so the empty-state appears.
    /// Errors are surfaced via `actionError` for the Presentation layer to show as an alert.
    func performSoftDelete(id: String) async {
        guard allowMutation() else { return }
        do {
            try await deleteUseCase.execute(id: id)
            logger.info("Item soft-deleted: \(id, privacy: .public)")
            if itemSelection?.id == id {
                let index = listSource.items.firstIndex { $0.id == id } ?? 0
                let remaining = listSource.items.filter { $0.id != id }
                itemSelection = remaining.isEmpty ? nil : remaining[min(index, remaining.count - 1)]
                listSource.items = remaining
                rebuildListSections()
                refreshItems()
            } else {
                refreshItems()
            }
            refreshCounts()
        } catch {
            logger.error("Soft-delete failed for \(id, privacy: .public): \(error.localizedDescription, privacy: .public)")
            actionError = error.localizedDescription
        }
    }

    /// Restores the trashed item with `id` to the active vault.
    ///
    /// On success refreshes the list and sidebar counts. If the restored item was selected
    /// in the detail pane, deselects it (it has moved to the active vault).
    func performRestore(id: String) async {
        guard allowMutation() else { return }
        do {
            try await restoreUseCase.execute(id: id)
            logger.info("Item restored: \(id, privacy: .public)")
            if itemSelection?.id == id { itemSelection = nil }
            refreshItems()
            refreshCounts()
        } catch {
            logger.error("Restore failed for \(id, privacy: .public): \(error.localizedDescription, privacy: .public)")
            actionError = error.localizedDescription
        }
    }

    /// Permanently deletes the trashed item with `id`.
    ///
    /// The item must already be in Trash (`isDeleted == true`). Calls `DELETE /ciphers/{id}`
    /// via `PermanentDeleteVaultItemUseCase`, which permanently removes the cipher from the server.
    /// The caller is responsible for showing a confirmation alert before invoking this method.
    func performPermanentDelete(id: String) async {
        guard allowMutation() else { return }
        do {
            try await permanentDeleteUseCase.execute(id: id)
            logger.info("Item permanently deleted: \(id, privacy: .public)")
            if itemSelection?.id == id { itemSelection = nil }
            refreshItems()
            refreshCounts()
        } catch {
            logger.error("Permanent delete failed for \(id, privacy: .public): \(error.localizedDescription, privacy: .public)")
            actionError = error.localizedDescription
        }
    }

    // MARK: - Folder CRUD

    func createFolder(name: String) {
        guard allowMutation() else { return }
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        Task {
            do {
                _ = try await createFolderUseCase.execute(name: trimmed)
                refreshFolders()
                refreshCounts()
            } catch {
                logger.error("Create folder failed: \(error.localizedDescription, privacy: .public)")
                actionError = error.localizedDescription
            }
        }
    }

    func renameFolder(id: String, name: String) {
        guard allowMutation() else { return }
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        Task {
            do {
                _ = try await renameFolderUseCase.execute(id: id, name: trimmed)
                refreshFolders()
            } catch {
                logger.error("Rename folder failed: \(error.localizedDescription, privacy: .public)")
                actionError = error.localizedDescription
            }
        }
    }

    func deleteFolder(id: String) {
        guard allowMutation() else { return }
        Task {
            do {
                let wasSelected = if case .folder(let fid) = sidebarSelection { fid == id } else { false }
                try await deleteFolderUseCase.execute(id: id)
                if wasSelected { sidebarSelection = .allItems }
                refreshFolders()
                refreshItems()
                refreshCounts()
            } catch {
                logger.error("Delete folder failed: \(error.localizedDescription, privacy: .public)")
                actionError = error.localizedDescription
            }
        }
    }

    /// `folderId` nil moves the items out of any folder.
    /// Which dropped IDs may move to a folder: items this vault knows, not in Trash, that the
    /// user can edit. A drop carries plain strings (any app can drag text onto a folder), and a
    /// multi-row drag joins its IDs with newlines.
    func folderDropIDs(_ payloads: [String]) -> (accepted: [String], rejected: Int) {
        var seen: Set<String> = []
        var accepted: [String] = []
        var rejected = 0
        for id in payloads.flatMap({ $0.split(whereSeparator: \.isNewline).map(String.init) })
            where seen.insert(id).inserted {
            if let item = item(withID: id), !item.isDeleted, permissions(for: item).edit {
                accepted.append(id)
            } else {
                rejected += 1
            }
        }
        return (accepted, rejected)
    }

    /// Handles a drop on a folder. Returns false (the drop is refused, nothing moves) when no
    /// payload is a movable item; moves the valid ones and says how many were left out otherwise.
    func dropItems(_ payloads: [String], onFolder folderId: String) -> Bool {
        guard !isReadOnly else { return false }
        let (accepted, rejected) = folderDropIDs(payloads)
        guard !accepted.isEmpty else {
            logger.info("Folder drop refused: no movable items")
            return false
        }
        if rejected > 0 {
            actionError = rejected == 1
                ? "1 item was not moved: it is in Trash, read-only or no longer in the vault."
                : "\(rejected) items were not moved: they are in Trash, read-only or no longer in the vault."
        }
        moveItemsToFolder(itemIds: accepted, folderId: folderId)
        return true
    }

    func moveItemsToFolder(itemIds: [String], folderId: String?) {
        guard allowMutation() else { return }
        Task {
            do {
                if itemIds.count == 1, let id = itemIds.first {
                    try await moveItemUseCase.execute(itemId: id, folderId: folderId)
                } else {
                    try await moveItemUseCase.execute(itemIds: itemIds, folderId: folderId)
                }
                refreshItems()
                refreshItemSelection()
                refreshCounts()
            } catch {
                logger.error("Move to folder failed: \(error.localizedDescription, privacy: .public)")
                actionError = error.localizedDescription
            }
        }
    }

    // MARK: - Refresh

    func refreshFolders() {
        let generation = lockGeneration
        Task { [weak self] in
            guard let self else { return }
            do {
                let loaded = try await vault.folders()
                guard generation == lockGeneration else { return }
                folders = loaded
            } catch {
                logger.error("Failed to load folders: \(error.localizedDescription, privacy: .public)")
            }
        }
    }

    func refreshOrganizations() {
        let generation = lockGeneration
        Task { [weak self] in
            guard let self else { return }
            do {
                let loadedOrganizations = try await vault.organizations()
                let loadedCollections = try await vault.collections()
                guard generation == lockGeneration else { return }
                organizations = loadedOrganizations
                collections = loadedCollections
            } catch {
                logger.error("Failed to load organizations: \(error.localizedDescription, privacy: .public)")
            }
        }
    }

    // MARK: - Collection CRUD

    func createCollection(name: String, organizationId: String) {
        guard allowMutation() else { return }
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        Task {
            do {
                _ = try await createCollectionUseCase.execute(name: trimmed, organizationId: organizationId)
                refreshOrganizations()
                refreshCounts()
            } catch {
                logger.error("Create collection failed: \(error.localizedDescription, privacy: .public)")
                actionError = error.localizedDescription
            }
        }
    }

    func renameCollection(id: String, organizationId: String, name: String) {
        guard allowMutation() else { return }
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        Task {
            do {
                _ = try await renameCollectionUseCase.execute(collectionId: id, name: trimmed,
                                                               organizationId: organizationId)
                refreshOrganizations()
                refreshCounts()
            } catch {
                logger.error("Rename collection failed: \(error.localizedDescription, privacy: .public)")
                actionError = error.localizedDescription
            }
        }
    }

    func deleteCollection(id: String, organizationId: String) {
        guard allowMutation() else { return }
        Task {
            do {
                let wasSelected = if case .collection(let cid) = sidebarSelection { cid == id } else { false }
                try await deleteCollectionUseCase.execute(collectionId: id, organizationId: organizationId)
                if wasSelected { sidebarSelection = .allItems }
                refreshOrganizations()
                refreshCounts()
            } catch {
                logger.error("Delete collection failed: \(error.localizedDescription, privacy: .public)")
                actionError = error.localizedDescription
            }
        }
    }

}
