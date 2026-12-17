import Foundation
import CryptoKit
import os.log

// MARK: - VaultRepositoryImpl

/// In-memory vault store, populated by `SyncRepositoryImpl` after each sync.
///
/// All items are held in a flat `[VaultItem]` array. `populate()` and folder/collection changes
/// rebuild the sidebar and search indexes; an item edit updates only that item's entries
/// (`itemsChanged(_:)`), so reads stay lookups and edits stay cheap on large vaults.
///
/// Thread safety: this type is a Swift `actor`. All mutations and reads execute on the
/// actor's cooperative-thread-pool executor — never on the main thread.
actor VaultRepositoryImpl: VaultRepository {

    private let logger = Logger(subsystem: "com.prizm", category: "VaultRepository")

    // MARK: - Dependencies (write path)

    private let apiClient:   any PrizmAPIClientProtocol
    private let crypto:      any PrizmCryptoService
    // `nonisolated`: CipherMapper is Sendable with no mutable state; marking it nonisolated
    // allows the actor init to be called from @MainActor without an actor hop.
    nonisolated private let mapper: CipherMapper
    private let orgKeyCache: OrgKeyCache
    private let accessState: VaultAccessState?
    private let vaultKeyCache: VaultKeyCache
    /// Local field history; nil when the feature is not wired (tests, AutoFill).
    private let itemHistory: ItemHistoryRepositoryImpl?

    // MARK: - Raw stores

    private var items: [VaultItem] = []
    private var folderStore: [Folder] = []
    private var organizationStore: [Organization] = []
    private var collectionStore: [OrgCollection] = []

    /// Internal sync timestamp; not exposed on the protocol (use `GetLastSyncDateUseCase`).
    private(set) var lastSyncedAt: Date? = nil

    // MARK: - Mutation bookkeeping

    /// Items whose server revision is unknown after a committed mutation. A save first retries
    /// the refresh; a sync (populate) or lock clears the set, so nothing stays blocked.
    private var staleMutationIds: Set<String> = []
    /// Our own confirmed content writes, keyed by the context they replaced. A second window of
    /// the same save (double click) finds the confirmed revision here instead of conflicting.
    private var ownSuccessors: [CipherUpdateContext: VaultItem] = [:]
    /// Draft ID → server ID of items created this session, so a repeated create of the same
    /// draft returns the existing item instead of making a copy.
    private var createdDraftIds: [String: String] = [:]
    /// Per-item serialization of writes: a save waits for an attachment refresh or another
    /// save of the same item, then rebases on its confirmed revision.
    /// Owner token of each item being written. Cleared on lock: a stale owner's release is
    /// then a no-op, and its own generation check stops it before any further mutation.
    private var busyItemIds: [String: UInt64] = [:]
    private var itemWaiters: [String: [ItemWaiter]] = [:]
    private var nextLeaseToken: UInt64 = 0
    /// Open `beginBulkChanges()` calls; while non-zero, index rebuilds and notifications wait.
    private var bulkDepth = 0
    private var bulkChanged = false
    private var onItemsChanged: (@Sendable () async -> Void)?

    /// Called once after every successful change to items, folders or collections, never after
    /// a lock. Owners of derived indexes (search, related items) rebuild from here.
    func setOnItemsChanged(_ handler: (@Sendable () async -> Void)?) {
        onItemsChanged = handler
    }

    // MARK: - Read indexes

    /// Sidebar lists and counts: rebuilt on population and folder/collection changes, updated
    /// per item on item edits (see `VaultSelectionIndex`).
    /// Every item list `allItems()` serves comes from here, so a change here is a change of
    /// the items. Folder and collection changes bump the revision too; that only costs a
    /// cache rebuild. Bumped on the actor, in the same step as the change.
    private var selectionIndex = VaultSelectionIndex() {
        didSet { itemsRevision &+= 1 }
    }

    private(set) var itemsRevision: UInt64 = 0

    /// Pre-filtered, sorted item lists keyed by SidebarSelection.
    private var _bySelection: [SidebarSelection: [VaultItem]] { selectionIndex.bySelection }

    /// Pre-computed counts keyed by SidebarSelection.
    private var _counts: [SidebarSelection: Int] { selectionIndex.counts }

    // MARK: - Init

    // `nonisolated` avoids a Swift 6 strict-concurrency error when this init is called
    // from a `@MainActor` context (e.g. AppContainer): stored properties are initialized
    // before the actor is "live", so the actor executor is not yet involved.
    init(
        apiClient:   any PrizmAPIClientProtocol,
        crypto:      any PrizmCryptoService,
        mapper:      CipherMapper = CipherMapper(),
        orgKeyCache: OrgKeyCache = OrgKeyCache(),
        accessState: VaultAccessState? = nil,
        vaultKeyCache: VaultKeyCache = VaultKeyCache(),
        itemHistory: ItemHistoryRepositoryImpl? = nil
    ) {
        self.apiClient         = apiClient
        self.crypto            = crypto
        self.mapper            = mapper
        self.orgKeyCache       = orgKeyCache
        self.accessState = accessState
        self.vaultKeyCache = vaultKeyCache
        self.itemHistory = itemHistory
    }

    // MARK: - Write side (called by SyncRepositoryImpl)

    private(set) var sessionGeneration: UInt64 = 0

    func isReadOnly() async -> Bool {
        guard let accessState else { return false }
        return await accessState.mode != .online
    }

    func populate(items: [VaultItem], folders: [Folder], organizations: [Organization],
                  collections: [OrgCollection], syncedAt: Date, expectedGeneration: UInt64) throws {
        guard expectedGeneration == sessionGeneration else { throw SyncError.sessionChanged }
        populate(items: items, folders: folders, organizations: organizations,
                 collections: collections, syncedAt: syncedAt)
    }

    func populate(items: [VaultItem], folders: [Folder], organizations: [Organization],
                  collections: [OrgCollection], syncedAt: Date) {
        // A full sync supersedes every pending refresh and local successor.
        staleMutationIds.removeAll()
        ownSuccessors.removeAll()
        recordSyncedChanges(from: self.items, to: items, collections: collections)
        self.items             = items
        self.folderStore       = folders
        self.organizationStore = organizations
        self.collectionStore   = collections
        self.lastSyncedAt      = syncedAt
        bulkChanged = false
        buildIndexes()
        logger.info("Vault populated: \(items.count) item(s), \(folders.count) folder(s), \(organizations.count) org(s), \(collections.count) collection(s)")
    }

    func clearVault() async {
        // Bumped first, before any suspension: every in-flight write checks it after each await.
        sessionGeneration &+= 1
        // Revision pairs captured before this point carry the old history ticket and are dropped.
        itemHistory?.invalidate()
        invalidateItemLeases()
        ownSuccessors.removeAll()
        staleMutationIds.removeAll()
        createdDraftIds.removeAll()
        bulkDepth = 0
        bulkChanged = false
        items             = []
        folderStore       = []
        organizationStore = []
        collectionStore   = []
        lastSyncedAt      = nil
        selectionIndex.removeAll()
        searchIndex.removeAll()
        // Decrypted history goes with the decrypted vault.
        await itemHistory?.lock()
        // Organization keys share the vault lifecycle, including sign-out.
        await vaultKeyCache.clear()
        await orgKeyCache.clear()
        logger.info("Vault cleared")
    }

    // MARK: - Bulk changes

    /// `async` on purpose: `VaultRepository` has an `async` no-op default, which an `await`
    /// call would otherwise prefer over a synchronous method, silently skipping the bulk mode.
    func beginBulkChanges() async {
        bulkDepth += 1
    }

    func endBulkChanges() async {
        guard bulkDepth > 0 else { return }
        bulkDepth -= 1
        guard bulkDepth == 0, bulkChanged else { return }
        bulkChanged = false
        let generation = sessionGeneration
        buildIndexes()
        await notifyChanged(generation)
    }

    /// Rebuilds the read indexes now, or once at the end of a bulk change. For folder,
    /// collection and organization changes; item edits use `itemsChanged(_:)`.
    private func indexesChanged() {
        if bulkDepth > 0 { bulkChanged = true } else { buildIndexes() }
    }

    /// Item edits: moves only these items between sidebar lists and re-indexes only their
    /// search entries, instead of re-sorting the whole vault on the actor (a 5,000-item vault
    /// would otherwise delay every search keystroke behind each edit).
    private func itemsChanged<IDs: Sequence>(_ ids: IDs) where IDs.Element == String {
        guard bulkDepth == 0 else {
            bulkChanged = true
            return
        }
        for change in selectionIndex.apply(changedIDs: ids, in: items) {
            if let item = change.item {
                guard searchIndex.update(item) else { return buildIndexes() }
            } else {
                searchIndex.remove(id: change.id)
            }
        }
    }

    /// Notifies once per successful change; never for a session that has been locked since.
    private func notifyChanged(_ generation: UInt64) async {
        guard generation == sessionGeneration else { return }
        if bulkDepth > 0 { bulkChanged = true; return }
        await onItemsChanged?()
    }

    // MARK: - Per-item serialization

    private nonisolated struct ItemLease { let id: String; let token: UInt64 }
    private nonisolated struct ItemWaiter { let token: UInt64; let continuation: CheckedContinuation<Bool, Never> }

    /// Waits for exclusive use of one item. FIFO; ownership is handed directly to the next
    /// waiter so no later caller can barge in. Throws `CancellationError` if the task is
    /// cancelled while queued, and `VaultError.vaultLocked` if the vault locked meanwhile.
    /// Every queued continuation is resumed exactly once: by `releaseItem`, `cancelWaiter` or
    /// `clearVault`, whichever first removes it from the queue.
    private func acquireItem(_ id: String, generation: UInt64) async throws -> ItemLease {
        try Task.checkCancellation()
        guard generation == sessionGeneration else { throw VaultError.vaultLocked }
        nextLeaseToken &+= 1
        let token = nextLeaseToken
        if busyItemIds[id] == nil {
            busyItemIds[id] = token
        } else {
            let granted = await withTaskCancellationHandler {
                await withCheckedContinuation { (continuation: CheckedContinuation<Bool, Never>) in
                    itemWaiters[id, default: []].append(ItemWaiter(token: token, continuation: continuation))
                }
            } onCancel: {
                Task { await self.cancelWaiter(id: id, token: token) }
            }
            guard granted else {
                try Task.checkCancellation()
                throw VaultError.vaultLocked
            }
        }
        let lease = ItemLease(id: id, token: token)
        do {
            try Task.checkCancellation()
            guard generation == sessionGeneration else { throw VaultError.vaultLocked }
        } catch {
            releaseItem(lease)
            throw error
        }
        return lease
    }

    private func releaseItem(_ lease: ItemLease) {
        // A lock since acquisition invalidated this lease; the item may already be someone else's.
        guard busyItemIds[lease.id] == lease.token else { return }
        guard var waiters = itemWaiters[lease.id], !waiters.isEmpty else {
            busyItemIds[lease.id] = nil
            return
        }
        let next = waiters.removeFirst()
        itemWaiters[lease.id] = waiters.isEmpty ? nil : waiters
        busyItemIds[lease.id] = next.token
        next.continuation.resume(returning: true)
    }

    private func cancelWaiter(id: String, token: UInt64) {
        guard var waiters = itemWaiters[id], let index = waiters.firstIndex(where: { $0.token == token }) else { return }
        let waiter = waiters.remove(at: index)
        itemWaiters[id] = waiters.isEmpty ? nil : waiters
        waiter.continuation.resume(returning: false)
    }

    /// Lock: every queued writer gives up with `vaultLocked`, and no item stays busy into the
    /// next session.
    private func invalidateItemLeases() {
        let waiting = itemWaiters.values.flatMap { $0 }
        itemWaiters.removeAll()
        busyItemIds.removeAll()
        for waiter in waiting { waiter.continuation.resume(returning: false) }
    }

    // MARK: - Mutation helpers

    /// Called right before each write is encrypted and sent, so a cancelled task sends nothing.
    private func currentVaultKeys() async throws -> CryptoKeys {
        try Task.checkCancellation()
        do {
            return try await crypto.currentKeys()
        } catch PrizmCryptoServiceError.vaultLocked {
            throw VaultError.vaultLocked
        }
    }

    private func encryptionKeys(for organizationId: String?, vaultKeys: CryptoKeys,
                                orgKeys: [String: CryptoKeys]) throws -> CryptoKeys {
        guard let organizationId else { return vaultKeys }
        guard let orgKey = orgKeys[organizationId] else {
            throw VaultError.organizationKeyUnavailable(organizationId)
        }
        return orgKey
    }

    /// Publishes an item's effective key unless the session ended. A sync that republished the
    /// key cache meanwhile is not an error: the key is written into the current generation.
    /// A lock clears the cache after bumping `sessionGeneration`, so no key survives a lock.
    private func publishKey(_ key: Data, for id: String, generation: UInt64) async throws {
        let keyGeneration = await vaultKeyCache.generation
        guard generation == sessionGeneration else { throw VaultError.vaultLocked }
        try await vaultKeyCache.replaceKey(key, for: id, expectedGeneration: keyGeneration)
        guard generation == sessionGeneration else { throw VaultError.vaultLocked }
    }

    private func dropKey(for id: String, generation: UInt64) async {
        let keyGeneration = await vaultKeyCache.generation
        guard generation == sessionGeneration else { return }
        await vaultKeyCache.removeKey(for: id, expectedGeneration: keyGeneration)
    }

    /// Stores a server-confirmed copy. Some servers omit `collectionIds` on single-cipher
    /// responses; the local membership is then the one just written.
    private func storeLocal(_ item: VaultItem, changedBy source: ItemFieldChange.Source = .thisMac) {
        if let index = items.firstIndex(where: { $0.id == item.id }) {
            let previous = items[index]
            let keep = item.collectionIds.isEmpty && item.organizationId != nil
            items[index] = keep ? item.with(collectionIds: previous.collectionIds) : item
            if previous.revisionDate != item.revisionDate {
                recordHistory([ItemRevisionPair(old: previous, new: items[index])], source: source)
            }
        } else {
            items.append(item)
        }
    }

    // MARK: - Item history

    /// Hands changed revisions to the history store without waiting: history is best effort
    /// and must never delay or fail a save. Field comparison runs on the history actor, in
    /// the order enqueued. The ticket is taken now, while these pairs belong to the current
    /// session; a lock or sign-out before they are written makes the history drop them.
    private func recordHistory(_ pairs: [ItemRevisionPair], source: ItemFieldChange.Source,
                               removedItemIDs: [String] = []) {
        guard let itemHistory, !pairs.isEmpty || !removedItemIDs.isEmpty else { return }
        itemHistory.enqueue(pairs, source: source, collections: collectionStore, removedItemIDs: removedItemIDs,
                            ticket: itemHistory.ticket())
    }

    /// Compares only items whose revision changed, so a 5,000-item sync costs one dictionary
    /// pass here; items that disappeared have their history forgotten.
    private func recordSyncedChanges(from old: [VaultItem], to new: [VaultItem], collections: [OrgCollection]) {
        guard let itemHistory, !old.isEmpty else { return }
        var previous = Dictionary(old.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        var pairs: [ItemRevisionPair] = []
        let recording = itemHistory.recordingEnabled()
        for item in new {
            guard let before = previous.removeValue(forKey: item.id) else { continue }
            if recording, before.revisionDate != item.revisionDate { pairs.append(ItemRevisionPair(old: before, new: item)) }
        }
        let removed = Array(previous.keys)
        guard !pairs.isEmpty || !removed.isEmpty else { return }
        itemHistory.enqueue(pairs, source: .otherDevice, collections: collections, removedItemIDs: removed,
                            ticket: itemHistory.ticket())
    }

    private func requireEditable(_ id: String) throws {
        guard let item = items.first(where: { $0.id == id }) else { return }
        guard item.canEdit(in: collectionStore) else { throw VaultError.readOnlyItem }
    }

    private func requireWritableCollections(_ ids: [String]) throws {
        let chosen = collectionStore.filter { ids.contains($0.id) }
        guard !chosen.contains(where: \.readOnly) else { throw VaultError.readOnlyCollection }
    }

    /// Advance only contexts known to have been superseded by our own confirmed writes.
    private func rememberSuccessor(from old: CipherUpdateContext?, to item: VaultItem) {
        guard let old else { return }
        let ancestors = ownSuccessors.compactMap { key, value in
            value.content.updateContext == old ? key : nil
        }
        for key in ancestors { ownSuccessors[key] = item }
        ownSuccessors[old] = item
    }

    /// The confirmed copy a draft may be saved on top of without losing anyone's change:
    /// our own write of the same edit (a repeated save), or any copy that differs from the
    /// draft's base only in per-user metadata or attachments (icon upload, favorite, folder).
    private func rebaseTarget(for draft: DraftVaultItem) -> VaultItem? {
        guard let context = draft.updateContext, context.state is PreservedCipher else { return nil }
        if let successor = ownSuccessors[context] {
            if sameEncryptedContent(context, successor.content.updateContext)
                || sameEditableContent(draft, successor) { return successor }
            return nil
        }
        if let current = items.first(where: { $0.id == draft.id }),
           current.content.updateContext != context,
           sameEncryptedContent(context, current.content.updateContext) { return current }
        return nil
    }

    /// Keeps the user's edits and any folder/favorite the user changed; takes everything
    /// else, including the optimistic-concurrency revision, from `item`.
    private func rebased(_ source: DraftVaultItem, onto item: VaultItem) -> DraftVaultItem {
        let original = (source.updateContext?.state as? PreservedCipher)?.raw
        let folder = source.folderId == original?.folderId ? item.folderId : source.folderId
        let favorite = source.isFavorite == original?.favorite ? item.isFavorite : source.isFavorite
        return DraftVaultItem(id: source.id, folderId: folder, name: source.name,
            isFavorite: favorite, isDeleted: source.isDeleted,
            creationDate: source.creationDate, revisionDate: item.revisionDate,
            content: source.content, reprompt: source.reprompt, organizationId: source.organizationId,
            collectionIds: source.collectionIds, updateContext: item.content.updateContext)
    }

    /// Metadata-only responses may advance an open editor. Content changes from another client
    /// must retain the original optimistic-concurrency token.
    private func sameEncryptedContent(_ lhs: CipherUpdateContext?, _ rhs: CipherUpdateContext?) -> Bool {
        guard let a = (lhs?.state as? PreservedCipher)?.raw,
              let b = (rhs?.state as? PreservedCipher)?.raw else { return false }
        func normalized(_ raw: RawCipher) -> NSDictionary? {
            guard let data = try? JSONEncoder().encode(raw),
                  var object = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else { return nil }
            for key in ["revisionDate", "deletedDate", "attachments", "folderId", "favorite", "collectionIds"] {
                object.removeValue(forKey: key)
            }
            return object as NSDictionary
        }
        guard let left = normalized(a), let right = normalized(b) else { return false }
        return left == right
    }

    /// True when saving `draft` would write the same plaintext `item` already holds.
    private func sameEditableContent(_ draft: DraftVaultItem, _ item: VaultItem) -> Bool {
        let edited = VaultItem(draft)
        return edited.name == item.name && edited.reprompt == item.reprompt
            && edited.organizationId == item.organizationId
            && Set(edited.collectionIds) == Set(item.collectionIds)
            && edited.content.comparable == item.content.comparable
    }

    // MARK: - Index builder

    /// Non-secret search text of every item; concealed values are never stored in it.
    private var searchIndex = VaultSearchIndex()

    private func buildIndexes() {
        selectionIndex.rebuild(items: items, folders: folderStore, collections: collectionStore,
                               organizations: organizationStore)
        // Re-indexes only items that changed; see `VaultSearchIndex.rebuild`.
        searchIndex.rebuild(items: items, folders: folderStore, collections: collectionStore,
                            organizations: organizationStore)
    }

    // MARK: - Read side

    func allItems() async throws -> [VaultItem] {
        _bySelection[.allItems] ?? []
    }

    /// One actor step: the items and their revision cannot come from different moments.
    func itemsSnapshot() async throws -> VaultItemsSnapshot {
        VaultItemsSnapshot(items: _bySelection[.allItems] ?? [], revision: itemsRevision)
    }

    func folders() async throws -> [Folder] {
        folderStore.sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
    }

    func organizations() async throws -> [Organization] {
        organizationStore.sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
    }

    func collections() async throws -> [OrgCollection] {
        collectionStore.sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
    }

    func items(for collection: String) async throws -> [VaultItem] {
        _bySelection[.collection(collection)] ?? []
    }

    func items(for selection: SidebarSelection) async throws -> [VaultItem] {
        switch selection {
        case .newFolder, .newCollection:
            return []
        default:
            return _bySelection[selection] ?? []
        }
    }

    func searchItems(query: String, in selection: SidebarSelection) async throws -> [VaultItem] {
        try await search(VaultSearchQuery(query), in: selection, includeConcealed: false).items
    }

    func itemCounts() async throws -> [SidebarSelection: Int] {
        _counts
    }

    func itemDetail(id: String) async throws -> VaultItem {
        guard let item = items.first(where: { $0.id == id }) else {
            throw VaultError.itemNotFound(id)
        }
        return item
    }

    // MARK: - Update (write path — called by EditVaultItemUseCaseImpl)

    /// Re-encrypts `draft`, calls `PUT /api/ciphers/{id}`, splices the server-confirmed
    /// item into the in-memory cache, and returns it.
    ///
    /// - Security goal: the vault's symmetric keys are used to re-encrypt every sensitive
    ///   field before the request leaves the device. The re-encryption boundary is the call
    ///   to `CipherMapper.toRawCipher` — after that point only EncString ciphertext exists
    ///   in the `RawCipher` struct. Plaintext is never serialised into the JSON body.
    ///   Algorithm: EncString type-2 (AES-256-CBC + HMAC-SHA256); see `CipherMapper.toRawCipher`
    ///   for the full algorithm reference and security notes.
    ///
    /// - Data flow (re-encryption boundary):
    ///   1. Obtain current symmetric keys from `PrizmCryptoService` — throws immediately
    ///      if the vault is locked, preventing writes from a locked state.
    ///   2. `CipherMapper.toRawCipher` encrypts every sensitive field with the vault key.
    ///      No plaintext value crosses this call boundary in the outbound direction.
    ///   3. The encrypted `RawCipher` is sent via `PUT /api/ciphers/{id}`.
    ///   4. The server response is decoded and re-mapped to a `VaultItem` — we use the
    ///      *response* (not the draft) so the server's revision date and any server-side
    ///      normalisation are captured correctly.
    ///   5. The in-memory cache is patched in-place so the UI reflects the latest state
    ///      without triggering a full re-sync.
    ///
    /// - What is NOT done:
    ///   • Biometric re-authentication is not required before writing (see TODO below).
    ///   • Offline writes are not queued; a network failure surfaces as a thrown error
    ///     and leaves the local cache unchanged (see TODO below).
    ///
    /// - Concurrency: saves of one item run one at a time. A save based on a copy that has
    ///   since changed only in metadata (our attachment, favorite or folder change, or our own
    ///   identical save) is rebased on the newer revision; a content change made elsewhere is
    ///   reported as `VaultError.revisionConflict` and the newer copy is stored locally.
    ///
    /// - Throws: `VaultError.vaultLocked` if the vault is locked (translated from `PrizmCryptoServiceError`).
    /// - Throws: `VaultError.readOnlyItem` when every collection holding the item is read-only.
    /// - Throws: `APIError` on network or HTTP failure.
    /// - Throws: `CipherMapperError` if the reverse mapper or response mapper fails.
    func update(_ submitted: DraftVaultItem) async throws -> VaultItem {
        let generation = sessionGeneration
        let lease = try await acquireItem(submitted.id, generation: generation)
        defer { releaseItem(lease) }
        return try await updateHoldingLease(submitted, generation: generation)
    }

    /// The body of `update`, for callers that already hold the item's lease.
    private func updateHoldingLease(_ submitted: DraftVaultItem, generation: UInt64) async throws -> VaultItem {
        let id = submitted.id
        guard generation == sessionGeneration else { throw VaultError.vaultLocked }
        try await accessState?.requireWritable()
        if staleMutationIds.contains(id) { await refreshMutation(id: id) }
        guard generation == sessionGeneration else { throw VaultError.vaultLocked }
        guard !staleMutationIds.contains(id) else { throw VaultError.revisionConflict }
        let target = rebaseTarget(for: submitted)
        let draft = target.map { rebased(submitted, onto: $0) } ?? submitted

        // Favorite and folder are per-user metadata (`PUT /ciphers/{id}/partial`): no revision,
        // no re-encryption, and allowed on read-only collection items.
        if let current = items.first(where: { $0.id == draft.id }), sameEditableContent(draft, current),
           draft.folderId != current.folderId || draft.isFavorite != current.isFavorite {
            try await apiClient.updateCipherPartial(id: draft.id, folderId: draft.folderId, favorite: draft.isFavorite)
            guard generation == sessionGeneration else { throw VaultError.vaultLocked }
            guard let index = items.firstIndex(where: { $0.id == draft.id }) else { throw VaultError.itemNotFound(draft.id) }
            items[index] = items[index].with(isFavorite: draft.isFavorite, folderId: .some(draft.folderId))
            let updated = items[index]
            itemsChanged([draft.id])
            await notifyChanged(generation)
            logger.info("Vault item metadata updated: \(draft.id, privacy: .public)")
            return updated
        }

        try requireEditable(draft.id)
        // TODO: Require biometric re-auth before encrypting and sending — deferred pending
        // SecureEnclave entitlement approval.
        let vaultKeys = try await currentVaultKeys()
        let orgKeysSnapshot = await orgKeyCache.snapshot()
        guard generation == sessionGeneration else { throw VaultError.vaultLocked }
        let keys = try encryptionKeys(for: draft.organizationId, vaultKeys: vaultKeys, orgKeys: orgKeysSnapshot)

        var sent = draft
        let updatedRaw: RawCipher
        do {
            // TODO: Queue encrypted rawCipher for offline persistence (deferred — requires WAL).
            updatedRaw = try await apiClient.updateCipher(id: draft.id, cipher: mapper.toRawCipher(draft, encryptedWith: keys))
        } catch VaultError.revisionConflict {
            guard generation == sessionGeneration else { throw VaultError.vaultLocked }
            // Someone wrote after our base. Retry once only if that write left the encrypted
            // content alone (attachment, favorite, folder); a real edit elsewhere still conflicts.
            guard let fresh = await serverCopyIfMetadataOnly(for: draft, generation: generation,
                                                            vaultKeys: vaultKeys, orgKeys: orgKeysSnapshot) else {
                throw VaultError.revisionConflict
            }
            sent = rebased(draft, onto: fresh)
            updatedRaw = try await apiClient.updateCipher(id: draft.id, cipher: mapper.toRawCipher(sent, encryptedWith: keys))
        }
        guard generation == sessionGeneration else { throw VaultError.vaultLocked }

        // The write committed. Until the confirmed copy is stored, the local revision is unknown.
        staleMutationIds.insert(draft.id)
        let (mapped, effectiveKey) = try mapper.map(raw: updatedRaw, vaultKeys: vaultKeys, orgKeys: orgKeysSnapshot)
        try await publishKey(effectiveKey, for: mapped.id, generation: generation)
        // PUT /api/ciphers/{id} returns the pre-update collection state.
        var updatedItem = draft.organizationId != nil ? mapped.with(collectionIds: draft.collectionIds) : mapped
        storeLocal(updatedItem)
        rememberSuccessor(from: sent.updateContext, to: updatedItem)
        staleMutationIds.remove(draft.id)
        itemsChanged([draft.id, updatedItem.id])

        if draft.organizationId != nil {
            do {
                try await apiClient.updateCipherCollections(id: draft.id, collectionIds: draft.collectionIds)
            } catch {
                guard generation == sessionGeneration else { throw VaultError.vaultLocked }
                lastSyncedAt = nil
                logger.error("Item updated but collection update failed")
                await refreshMutation(id: draft.id)
                await notifyChanged(generation)
                throw SharingError.updatedButCollectionsFailed(draft.id)
            }
            guard generation == sessionGeneration else { throw VaultError.vaultLocked }
            // A collection change can move the revision; read it back for the next save.
            await refreshMutation(id: draft.id)
            guard generation == sessionGeneration else { throw VaultError.vaultLocked }
            if let current = items.first(where: { $0.id == draft.id }) { updatedItem = current }
        }
        await notifyChanged(generation)
        logger.info("Vault item updated: \(draft.id, privacy: .public)")
        return updatedItem
    }

    /// Fetches the server copy after a revision conflict and stores it locally. Returns it when
    /// it differs from the draft's base only in metadata; nil when another client changed the
    /// content (the caller reports the conflict) or the fetch failed.
    private func serverCopyIfMetadataOnly(for draft: DraftVaultItem, generation: UInt64,
                                          vaultKeys: CryptoKeys, orgKeys: [String: CryptoKeys]) async -> VaultItem? {
        do {
            let raw = try await apiClient.fetchCipher(id: draft.id)
            guard generation == sessionGeneration else { return nil }
            let (fresh, effectiveKey) = try mapper.map(raw: raw, vaultKeys: vaultKeys, orgKeys: orgKeys)
            try await publishKey(effectiveKey, for: fresh.id, generation: generation)
            let previous = items.first(where: { $0.id == draft.id })?.content.updateContext
            storeLocal(fresh, changedBy: .otherDevice)
            itemsChanged([draft.id, fresh.id])
            guard sameEncryptedContent(draft.updateContext, fresh.content.updateContext) else {
                // Show the other client's version; the open editor keeps its conflict state.
                await notifyChanged(generation)
                return nil
            }
            if sameEncryptedContent(previous, fresh.content.updateContext) {
                rememberSuccessor(from: previous, to: fresh)
            }
            return items.first(where: { $0.id == draft.id }) ?? fresh
        } catch {
            logger.error("Conflict refresh failed; sync required")
            return nil
        }
    }

    func shareItem(id: String, organizationId: String, collectionIds: [String]) async throws -> VaultItem {
        let generation = sessionGeneration
        let lease = try await acquireItem(id, generation: generation)
        defer { releaseItem(lease) }
        guard generation == sessionGeneration else { throw VaultError.vaultLocked }
        if staleMutationIds.contains(id) { await refreshMutation(id: id) }
        guard !staleMutationIds.contains(id) else { throw VaultError.revisionConflict }
        // Capture both epochs before reading any keys. Lock can run at every await.
        let keyGeneration = await vaultKeyCache.generation
        guard sessionGeneration == generation else { throw VaultError.vaultLocked }
        let cryptoGeneration = await crypto.sessionGeneration
        guard sessionGeneration == generation else { throw VaultError.vaultLocked }
        try await accessState?.requireWritable()
        try await validateShareSession(generation, keyGeneration: keyGeneration, cryptoGeneration: cryptoGeneration)
        guard !collectionIds.isEmpty,
              collectionIds.allSatisfy({ id in collectionStore.contains {
                  $0.id == id && $0.organizationId == organizationId
              } }) else { throw SharingError.collectionRequired }
        // Any member may share into a collection they can edit (Bitwarden `ShareAsync`);
        // managing collections is not required.
        try requireWritableCollections(collectionIds)
        guard let item = items.first(where: { $0.id == id }) else { throw VaultError.itemNotFound(id) }
        guard item.organizationId == nil else { throw SharingError.personalItemRequired }
        let personalKeys = try await crypto.currentKeys()
        try await validateShareSession(generation, keyGeneration: keyGeneration, cryptoGeneration: cryptoGeneration)
        let orgKeys = await orgKeyCache.snapshot()
        try await validateShareSession(generation, keyGeneration: keyGeneration, cryptoGeneration: cryptoGeneration)
        guard let orgKey = orgKeys[organizationId] else {
            throw VaultError.organizationKeyUnavailable(organizationId)
        }
        let cipher = try mapper.share(item: item, personalKeys: personalKeys, organizationKeys: orgKey,
                                      organizationId: organizationId, collectionIds: collectionIds)
        // No suspension between the last validation and dispatch.
        guard sessionGeneration == generation else { throw VaultError.vaultLocked }
        let response = try await apiClient.shareCipher(id: id, cipher: cipher, collectionIds: collectionIds)
        do {
            try await validateShareSession(generation, keyGeneration: keyGeneration, cryptoGeneration: cryptoGeneration)
            guard response.id == id, response.organizationId == organizationId else {
                throw SharingError.sharedButRefreshNeeded(id)
            }
            let (updated, effectiveKey) = try mapper.map(raw: response, vaultKeys: personalKeys, orgKeys: orgKeys)
            guard sessionGeneration == generation else { throw VaultError.vaultLocked }
            try await vaultKeyCache.replaceKey(effectiveKey, for: id, expectedGeneration: keyGeneration)
            try await validateShareSession(generation, keyGeneration: keyGeneration, cryptoGeneration: cryptoGeneration)
            guard let current = items.firstIndex(where: { $0.id == id }) else { throw VaultError.itemNotFound(id) }
            items[current] = updated.collectionIds.isEmpty ? updated.with(collectionIds: collectionIds) : updated
            // The personal copy is gone; an editor opened on it must not be rebased.
            ownSuccessors = ownSuccessors.filter { $0.value.id != id }
            itemsChanged([id])
            await notifyChanged(generation)
            logger.info("Personal cipher shared to organization")
            return items[current]
        } catch {
            // The remote mutation succeeded. Never retain a personal cipher or its old
            // attachment key. A new session's state must not be invalidated by this one.
            if sessionGeneration == generation {
                staleMutationIds.insert(id)
                items.removeAll { $0.id == id }
                ownSuccessors = ownSuccessors.filter { $0.value.id != id }
                lastSyncedAt = nil
                itemsChanged([id])
                await vaultKeyCache.removeKey(for: id, expectedGeneration: keyGeneration)
                await notifyChanged(generation)
            }
            throw SharingError.sharedButRefreshNeeded(id)
        }
    }

    private func validateShareSession(_ generation: UInt64, keyGeneration: UInt64, cryptoGeneration: UInt64) async throws {
        guard sessionGeneration == generation else { throw VaultError.vaultLocked }
        let currentCryptoGeneration = await crypto.sessionGeneration
        guard sessionGeneration == generation, currentCryptoGeneration == cryptoGeneration else {
            throw VaultError.vaultLocked
        }
        let currentKeyGeneration = await vaultKeyCache.generation
        guard sessionGeneration == generation, currentKeyGeneration == keyGeneration else {
            throw VaultError.vaultLocked
        }
    }

    // MARK: - Create (write path)

    func create(_ draft: DraftVaultItem) async throws -> VaultItem {
        let generation = sessionGeneration
        let lease = try await acquireItem(draft.id, generation: generation)
        defer { releaseItem(lease) }
        guard generation == sessionGeneration else { throw VaultError.vaultLocked }
        if let createdId = createdDraftIds[draft.id] {
            // The same draft again (double click, or a retry after a lost response).
            if let existing = items.first(where: { $0.id == createdId }) { return existing }
            throw VaultError.itemNotFound(createdId)
        }
        try await accessState?.requireWritable()
        if draft.organizationId != nil { try requireWritableCollections(draft.collectionIds) }
        let vaultKeys = try await currentVaultKeys()
        let orgKeysSnapshot = await orgKeyCache.snapshot()
        guard generation == sessionGeneration else { throw VaultError.vaultLocked }
        let keys = try encryptionKeys(for: draft.organizationId, vaultKeys: vaultKeys, orgKeys: orgKeysSnapshot)
        let rawCipher = try mapper.toRawCipher(draft, encryptedWith: keys)

        let createdRaw: RawCipher
        if draft.organizationId != nil {
            createdRaw = try await apiClient.createOrgCipher(cipher: rawCipher)
        } else {
            createdRaw = try await apiClient.createCipher(cipher: rawCipher)
        }
        guard generation == sessionGeneration else { throw VaultError.vaultLocked }
        createdDraftIds[draft.id] = createdRaw.id

        let createdItem: VaultItem
        do {
            let (mapped, effectiveKey) = try mapper.map(raw: createdRaw, vaultKeys: vaultKeys, orgKeys: orgKeysSnapshot)
            // Publish the effective organization/item key immediately: an attachment added
            // before the next sync must use it.
            try await publishKey(effectiveKey, for: mapped.id, generation: generation)
            createdItem = draft.organizationId != nil && mapped.collectionIds.isEmpty
                ? mapped.with(collectionIds: draft.collectionIds) : mapped
        } catch VaultError.vaultLocked {
            throw VaultError.vaultLocked
        } catch {
            // The item exists on the server; load it rather than let a retry create a copy.
            logger.error("Created item could not be read back; refreshing it")
            await refreshMutation(id: createdRaw.id)
            guard generation == sessionGeneration else { throw VaultError.vaultLocked }
            guard let loaded = items.first(where: { $0.id == createdRaw.id }) else { throw error }
            await notifyChanged(generation)
            return loaded
        }
        storeLocal(createdItem)
        itemsChanged([createdItem.id])
        await notifyChanged(generation)
        logger.info("Vault item created: \(createdItem.id, privacy: .public)")
        return createdItem
    }

    // MARK: - Delete / Restore / Empty Trash

    /// Soft-deletes the active item with `id` by calling `PUT /ciphers/{id}/delete`.
    ///
    /// - Security goal: no vault key material is needed — only the cipher ID is sent.
    ///   The access token (held by `PrizmAPIClientImpl`) authorises the operation.
    /// - Bitwarden endpoint: `PUT /api/ciphers/{id}/delete` — moves the cipher to Trash.
    func deleteItem(id: String) async throws {
        let generation = sessionGeneration
        let lease = try await acquireItem(id, generation: generation)
        defer { releaseItem(lease) }
        guard generation == sessionGeneration else { throw VaultError.vaultLocked }
        try await accessState?.requireWritable()
        guard let item = items.first(where: { $0.id == id }) else { return }
        guard item.canDelete(in: collectionStore) else { throw VaultError.readOnlyItem }
        try await apiClient.softDeleteCipher(id: id)
        guard generation == sessionGeneration else { throw VaultError.vaultLocked }
        if let index = items.firstIndex(where: { $0.id == id }) {
            items[index] = items[index].with(isDeleted: true)
            itemsChanged([id])
        }
        await refreshMutation(id: id)
        await notifyChanged(generation)
        logger.info("Vault item soft-deleted: \(id, privacy: .public)")
    }

    /// Permanently deletes the trashed item with `id` by calling `DELETE /ciphers/{id}`.
    ///
    /// - Security goal: same as `deleteItem` — only the cipher ID is sent; no key material.
    /// - Bitwarden endpoint: `DELETE /api/ciphers/{id}` — permanently removes the cipher.
    func permanentDeleteItem(id: String) async throws {
        let generation = sessionGeneration
        let lease = try await acquireItem(id, generation: generation)
        defer { releaseItem(lease) }
        guard generation == sessionGeneration else { throw VaultError.vaultLocked }
        try await accessState?.requireWritable()
        guard let item = items.first(where: { $0.id == id }) else { return }
        // Checked under the item's lease, so a restore (here or from a sync) that finished while
        // this call waited is seen: an active item is never deleted for good. The server would
        // accept it, as DELETE /ciphers/{id} also removes items outside Trash.
        guard item.isDeleted else { throw VaultError.notInTrash }
        guard item.canDelete(in: collectionStore) else { throw VaultError.readOnlyItem }
        try await apiClient.permanentDeleteCipher(id: id)
        guard generation == sessionGeneration else { throw VaultError.vaultLocked }
        items.removeAll { $0.id == id }
        staleMutationIds.remove(id)
        ownSuccessors = ownSuccessors.filter { $0.value.id != id }
        createdDraftIds = createdDraftIds.filter { $0.value != id }
        itemsChanged([id])
        await dropKey(for: id, generation: generation)
        recordHistory([], source: .thisMac, removedItemIDs: [id])
        await notifyChanged(generation)
        logger.info("Vault item permanently deleted: \(id, privacy: .public)")
    }

    /// Restores the trashed item with `id` by calling `PUT /api/ciphers/{id}/restore`.
    ///
    /// - Security goal: same as `deleteItem` — only the cipher ID is sent; no key material.
    func restoreItem(id: String) async throws {
        let generation = sessionGeneration
        let lease = try await acquireItem(id, generation: generation)
        defer { releaseItem(lease) }
        guard generation == sessionGeneration else { throw VaultError.vaultLocked }
        try await accessState?.requireWritable()
        guard let item = items.first(where: { $0.id == id }) else { return }
        guard item.canRestore(in: collectionStore) else { throw VaultError.readOnlyItem }
        try await apiClient.restoreCipher(id: id)
        guard generation == sessionGeneration else { throw VaultError.vaultLocked }
        if let index = items.firstIndex(where: { $0.id == id }) {
            items[index] = items[index].with(isDeleted: false)
            itemsChanged([id])
        }
        await refreshMutation(id: id)
        await notifyChanged(generation)
        logger.info("Vault item restored: \(id, privacy: .public)")
    }

    // MARK: - Mutation refresh

    /// Reads back one cipher after a committed mutation so the next save carries its revision.
    /// On failure the item stays in `staleMutationIds`; the next save retries and a sync clears it.
    private func refreshMutation(id: String) async {
        staleMutationIds.insert(id)
        let generation = sessionGeneration
        do {
            let raw = try await apiClient.fetchCipher(id: id)
            guard generation == sessionGeneration else { return }
            let keys = try await crypto.currentKeys()
            let orgKeys = await orgKeyCache.snapshot()
            guard generation == sessionGeneration else { return }
            let (item, effectiveKey) = try mapper.map(raw: raw, vaultKeys: keys, orgKeys: orgKeys)
            try await publishKey(effectiveKey, for: id, generation: generation)
            if let previous = items.first(where: { $0.id == id })?.content.updateContext,
               sameEncryptedContent(previous, item.content.updateContext) {
                rememberSuccessor(from: previous, to: item)
            }
            storeLocal(item)
            staleMutationIds.remove(id)
            itemsChanged([id])
        } catch { logger.error("Mutation metadata refresh failed; sync required") }
    }

    // MARK: - Attachment cache patch

    /// Replaces the `attachments` array for the item identified by `cipherId` in the
    /// in-memory store without triggering a full re-sync.
    func updateAttachments(_ attachments: [Attachment], for cipherId: String) async {
        let generation = sessionGeneration
        let lease: ItemLease
        do {
            lease = try await acquireItem(cipherId, generation: generation)
        } catch {
            logger.info("Attachment list not patched: vault locked or task cancelled; next sync refreshes it")
            return
        }
        defer { releaseItem(lease) }
        guard generation == sessionGeneration else { return }
        guard let index = items.firstIndex(where: { $0.id == cipherId }) else {
            logger.error("updateAttachments: cipher not found in cache — id=\(cipherId, privacy: .public)")
            return
        }
        items[index] = items[index].with(attachments: attachments)
        itemsChanged([cipherId])
        await refreshMutation(id: cipherId)
        await notifyChanged(generation)
        logger.info("Vault item attachments updated: cipher=\(cipherId, privacy: .public) count=\(attachments.count, privacy: .public)")
    }

    // MARK: - Folder CRUD

    func createFolder(name: String) async throws -> Folder {
        let generation = sessionGeneration
        try await accessState?.requireWritable()
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { throw VaultError.decryptionFailed("empty folder name") }
        let encName = try await encryptFolderName(trimmed)
        let raw = try await apiClient.createFolder(encryptedName: encName)
        guard generation == sessionGeneration else { throw VaultError.vaultLocked }
        let folder = Folder(id: raw.id, name: trimmed)
        folderStore.append(folder)
        indexesChanged()
        await notifyChanged(generation)
        logger.info("Folder created: \(raw.id, privacy: .public)")
        return folder
    }

    func renameFolder(id: String, name: String) async throws -> Folder {
        let generation = sessionGeneration
        try await accessState?.requireWritable()
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { throw VaultError.decryptionFailed("empty folder name") }
        let encName = try await encryptFolderName(trimmed)
        _ = try await apiClient.updateFolder(id: id, encryptedName: encName)
        guard generation == sessionGeneration else { throw VaultError.vaultLocked }
        let folder = Folder(id: id, name: trimmed)
        if let idx = folderStore.firstIndex(where: { $0.id == id }) {
            folderStore[idx] = folder
        }
        indexesChanged()
        await notifyChanged(generation)
        logger.info("Folder renamed: \(id, privacy: .public)")
        return folder
    }

    func deleteFolder(id: String) async throws {
        let generation = sessionGeneration
        try await accessState?.requireWritable()
        try await apiClient.deleteFolder(id: id)
        guard generation == sessionGeneration else { throw VaultError.vaultLocked }
        folderStore.removeAll { $0.id == id }
        // Unfolder items that were in this folder (server does this too).
        for i in items.indices where items[i].folderId == id {
            items[i] = items[i].with(folderId: .some(nil))
        }
        indexesChanged()
        await notifyChanged(generation)
        logger.info("Folder deleted: \(id, privacy: .public)")
    }

    // MARK: - Collection CRUD

    /// Creates a new collection within an organization.
    ///
    /// - Security goal: collection names are encrypted with the *org* symmetric key
    ///   (not the vault key) so that all members of the organization can decrypt them.
    ///   Reference: Bitwarden Security Whitepaper §4 — "Organization Key Wrapping".
    func createCollection(name: String, organizationId: String) async throws -> OrgCollection {
        let generation = sessionGeneration
        try await accessState?.requireWritable()
        try requireCollectionManager(organizationId)
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { throw VaultError.decryptionFailed("empty collection name") }
        let encName = try await encryptCollectionName(trimmed, organizationId: organizationId)
        let raw = try await apiClient.createCollection(organizationId: organizationId,
                                                        encryptedName: encName)
        guard generation == sessionGeneration else { throw VaultError.vaultLocked }
        let collection = OrgCollection(id: raw.id, organizationId: organizationId, name: trimmed)
        collectionStore.append(collection)
        indexesChanged()
        await notifyChanged(generation)
        logger.info("Collection created: \(raw.id, privacy: .public)")
        return collection
    }

    /// Renames an existing collection. New name encrypted with the org key.
    func renameCollection(id: String, organizationId: String, name: String) async throws -> OrgCollection {
        let generation = sessionGeneration
        try await accessState?.requireWritable()
        try requireCollectionManager(organizationId)
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { throw VaultError.decryptionFailed("empty collection name") }
        let encName = try await encryptCollectionName(trimmed, organizationId: organizationId)
        _ = try await apiClient.renameCollection(id: id, organizationId: organizationId,
                                                  encryptedName: encName)
        guard generation == sessionGeneration else { throw VaultError.vaultLocked }
        let existing = collectionStore.first(where: { $0.id == id })
        let collection = OrgCollection(id: id, organizationId: organizationId, name: trimmed,
                                       readOnly: existing?.readOnly ?? false,
                                       hidePasswords: existing?.hidePasswords ?? false)
        if let idx = collectionStore.firstIndex(where: { $0.id == id }) {
            collectionStore[idx] = collection
        }
        indexesChanged()
        await notifyChanged(generation)
        logger.info("Collection renamed: \(id, privacy: .public)")
        return collection
    }

    /// Deletes a collection from an organization and removes it from the local cache.
    ///
    /// Items that were in the collection are NOT deleted — they remain in the vault
    /// with stale `collectionIds` entries that no longer match a known collection.
    func deleteCollection(id: String, organizationId: String) async throws {
        let generation = sessionGeneration
        try await accessState?.requireWritable()
        try requireCollectionManager(organizationId)
        try await apiClient.deleteCollection(id: id, organizationId: organizationId)
        guard generation == sessionGeneration else { throw VaultError.vaultLocked }
        collectionStore.removeAll { $0.id == id }
        indexesChanged()
        await notifyChanged(generation)
        logger.info("Collection deleted: \(id, privacy: .public)")
    }

    // MARK: - Move to folder

    /// Folders are per-user metadata (`PUT /ciphers/{id}/partial`), so read-only items may move.
    func moveItemToFolder(itemId: String, folderId: String?) async throws {
        let generation = sessionGeneration
        let lease = try await acquireItem(itemId, generation: generation)
        defer { releaseItem(lease) }
        guard generation == sessionGeneration else { throw VaultError.vaultLocked }
        try await accessState?.requireWritable()
        guard let snapshot = items.first(where: { $0.id == itemId }) else { return }
        try await apiClient.updateCipherPartial(id: itemId, folderId: folderId, favorite: snapshot.isFavorite)
        guard generation == sessionGeneration else { throw VaultError.vaultLocked }
        if let index = items.firstIndex(where: { $0.id == itemId }) {
            items[index] = items[index].with(folderId: .some(folderId))
            itemsChanged([itemId])
        }
        await refreshMutation(id: itemId)
        await notifyChanged(generation)
        logger.info("Item moved to folder: \(itemId, privacy: .public)")
    }

    /// One request for the whole selection (`PUT /ciphers/move`). The ciphers' encrypted
    /// content is untouched, so an open editor rebases on the moved copy when it saves, and
    /// a revision the server may have advanced is recovered by the save's conflict retry.
    func moveItemsToFolder(itemIds: [String], folderId: String?) async throws {
        let generation = sessionGeneration
        try await accessState?.requireWritable()
        try await apiClient.moveCiphersToFolder(ids: itemIds, folderId: folderId)
        guard generation == sessionGeneration else { throw VaultError.vaultLocked }
        let moved = Set(itemIds)
        for index in items.indices where moved.contains(items[index].id) {
            items[index] = items[index].with(folderId: .some(folderId))
        }
        itemsChanged(moved)
        await notifyChanged(generation)
        logger.info("Bulk move to folder: \(itemIds.count, privacy: .public) item(s)")
    }

    // MARK: - Private helpers

    private func requireCollectionManager(_ organizationId: String) throws {
        guard organizationStore.contains(where: { $0.id == organizationId && $0.canManageCollections }) else {
            throw SharingError.collectionPermissionDenied
        }
    }

    /// Encrypts a plaintext folder name as a type-2 EncString using the current vault keys.
    ///
    /// - Security: AES-256-CBC + HMAC-SHA256 (Encrypt-then-MAC) with a fresh random IV.
    ///   Same algorithm as cipher field encryption in `CipherMapper.encryptString`.
    private func encryptFolderName(_ name: String) async throws -> String {
        let keys: CryptoKeys
        do {
            keys = try await crypto.currentKeys()
        } catch PrizmCryptoServiceError.vaultLocked {
            throw VaultError.vaultLocked
        }
        guard let data = name.data(using: .utf8) else {
            throw VaultError.decryptionFailed("utf8-encode")
        }
        return try EncString.encrypt(data: data, keys: keys).toString()
    }

    /// Encrypts a plaintext collection name using the organization's symmetric key.
    ///
    /// - Security goal: collection names are org-key-encrypted so any org member
    ///   can read them. The vault key is NOT used — it is per-user, not per-org.
    ///   Algorithm: EncString type-2 (AES-256-CBC + HMAC-SHA256).
    private func encryptCollectionName(_ name: String, organizationId: String) async throws -> String {
        _ = try await crypto.currentKeys()
        let orgSnapshot = await orgKeyCache.snapshot()
        guard let orgKey = orgSnapshot[organizationId] else {
            throw VaultError.organizationKeyUnavailable(organizationId)
        }
        guard let data = name.data(using: .utf8) else {
            throw VaultError.decryptionFailed("utf8-encode")
        }
        return try EncString.encrypt(data: data, keys: orgKey).toString()
    }
}

// MARK: - ItemContent search / type matching

nonisolated private extension ItemContent {

    /// Plaintext only: no update context and no source positions, so two copies holding the
    /// same values compare equal however they were produced.
    var comparable: ItemContent {
        var copy = self
        copy.updateContext = nil
        if case .login(let login) = copy {
            copy = .login(LoginContent(username: login.username, password: login.password,
                uris: login.uris.map { LoginURI(uri: $0.uri, matchType: $0.matchType) }, totp: login.totp,
                notes: login.notes, customFields: login.customFields, passkeys: login.passkeys,
                hasUsableOneTimeCode: login.hasUsableOneTimeCode))
        }
        return copy
    }

    func matchesItemType(_ type: ItemType) -> Bool {
        switch (self, type) {
        case (.login,      .login):      return true
        case (.card,       .card):       return true
        case (.identity,   .identity):   return true
        case (.secureNote, .secureNote): return true
        case (.sshKey,     .sshKey):     return true
        default:                         return false
        }
    }
}

nonisolated private extension VaultItem {
}


extension VaultRepositoryImpl: PasskeyRemovalRepository {
    /// Uses the effective item/organization key (Bitwarden whitepaper §4). Normal
    /// update enforces write access; no private key is decrypted to remove an entry.
    func removePasskey(itemId: String, credentialId: Data) async throws {
        try await accessState?.requireWritable()
        let generation = sessionGeneration
        let item = try await itemDetail(id: itemId)
        guard let context = item.content.updateContext else { throw PasskeyError.invalidStoredCredential }
        let vaultKeys = try await crypto.currentKeys()
        let organizations = await orgKeyCache.snapshot()
        let keys: CryptoKeys
        if let org = item.organizationId {
            guard let value = organizations[org] else { throw VaultError.organizationKeyUnavailable(org) }
            keys = value
        } else { keys = vaultKeys }
        var content = item.content
        content.updateContext = try await mapper.removingPasskey(credentialId: credentialId, from: context, wrappingKeys: keys)
        let draftItem = VaultItem(id: item.id, name: item.name, isFavorite: item.isFavorite, isDeleted: item.isDeleted,
            creationDate: item.creationDate, revisionDate: item.revisionDate, content: content, reprompt: item.reprompt,
            attachments: item.attachments, folderId: item.folderId, organizationId: item.organizationId, collectionIds: item.collectionIds)
        guard generation == sessionGeneration else { throw VaultError.vaultLocked }
        _ = try await update(DraftVaultItem(draftItem))
    }
}

struct RemovePasskeyUseCaseImpl: RemovePasskeyUseCase {
    let repository: any PasskeyRemovalRepository
    func execute(itemId: String, credentialId: Data) async throws {
        try await repository.removePasskey(itemId: itemId, credentialId: credentialId)
    }
}

extension VaultRepositoryImpl: CredentialImportPasskeyMerging {
    /// Adds passkeys received through Credential Exchange to an existing login.
    ///
    /// - Security goal: received private keys leave their CryptoKit handles only to be
    ///   encrypted with the item's effective key (Bitwarden Security Whitepaper §4) by
    ///   `CipherMapper.addingPasskey`; every other wire field, unknown fields and the item's
    ///   existing passkeys are kept as stored.
    /// - Runs under the item's write lease, so it cannot interleave with another save of the
    ///   same item, and re-checks the session after every await.
    /// - A credential ID already on the item is skipped (a re-import is not an error).
    /// - A revision conflict stores the newer server copy; the passkeys are then added to that
    ///   copy once more. A second conflict is reported.
    /// - Intentionally NOT done: no key material reaches the item history; it records only
    ///   that a passkey (site and user name) was added.
    func mergeImportedPasskeys(from draft: DraftVaultItem, into itemID: String) async throws -> VaultItem {
        let generation = sessionGeneration
        let lease = try await acquireItem(itemID, generation: generation)
        defer { releaseItem(lease) }
        try await accessState?.requireWritable()
        guard generation == sessionGeneration else { throw VaultError.vaultLocked }
        guard let imported = (draft.updateContext?.state as? ImportedPasskeys)?.credentials, !imported.isEmpty else {
            guard let item = items.first(where: { $0.id == itemID }) else { throw VaultError.itemNotFound(itemID) }
            return item
        }
        do {
            return try await mergePasskeysHoldingLease(imported, into: itemID, generation: generation)
        } catch VaultError.revisionConflict {
            guard generation == sessionGeneration else { throw VaultError.vaultLocked }
            return try await mergePasskeysHoldingLease(imported, into: itemID, generation: generation)
        }
    }

    private func mergePasskeysHoldingLease(_ imported: [CryptoKitPasskeyCredential], into itemID: String,
                                           generation: UInt64) async throws -> VaultItem {
        guard let item = items.first(where: { $0.id == itemID }) else { throw VaultError.itemNotFound(itemID) }
        guard item.canEdit(in: collectionStore) else { throw VaultError.readOnlyItem }
        guard case .login = item.content, var context = item.content.updateContext else {
            throw PasskeyError.invalidStoredCredential
        }
        let vaultKeys = try await currentVaultKeys()
        let orgKeys = await orgKeyCache.snapshot()
        guard generation == sessionGeneration else { throw VaultError.vaultLocked }
        let keys = try encryptionKeys(for: item.organizationId, vaultKeys: vaultKeys, orgKeys: orgKeys)
        var present = Set(try mapper.passkeyCredentials(in: context, wrappingKeys: keys).map(\.credentialId))
        var added = 0
        for credential in imported where !present.contains(credential.credentialId) {
            context = try mapper.addingPasskey(credential, to: context, wrappingKeys: keys)
            present.insert(credential.credentialId)
            added += 1
        }
        guard added > 0 else { return item }
        var content = item.content
        content.updateContext = context
        let merged = VaultItem(id: item.id, name: item.name, isFavorite: item.isFavorite, isDeleted: item.isDeleted,
            creationDate: item.creationDate, revisionDate: item.revisionDate, content: content, reprompt: item.reprompt,
            attachments: item.attachments, folderId: item.folderId, organizationId: item.organizationId,
            collectionIds: item.collectionIds, access: item.access)
        let saved = try await updateHoldingLease(DraftVaultItem(merged), generation: generation)
        logger.info("Imported passkeys added to an existing item: \(added, privacy: .public)")
        return saved
    }
}

extension VaultRepositoryImpl: CredentialExchangePasskeySource {
    /// Security goal: decrypt passkey private keys only for an export the user approved, only
    /// for the items selected, and hand them over in memory (CXF `Passkey.key`, PKCS#8 DER).
    /// Keys are unwrapped with the item's effective key (Bitwarden Security Whitepaper §4).
    /// Unreadable credentials are left out; the caller counts them as skipped. Items whose
    /// passwords an organization hides are never decrypted here.
    func exportablePasskeys(itemIds: [String]) async throws -> [String: [ExportablePasskey]] {
        let generation = sessionGeneration
        let vaultKeys = try await currentVaultKeys()
        let orgKeys = await orgKeyCache.snapshot()
        guard generation == sessionGeneration else { throw VaultError.vaultLocked }
        var result: [String: [ExportablePasskey]] = [:]
        for id in itemIds {
            guard let item = items.first(where: { $0.id == id }), item.canViewPassword(in: collectionStore),
                  let context = item.content.updateContext, context.state is PreservedCipher,
                  let wrapping = try? encryptionKeys(for: item.organizationId, vaultKeys: vaultKeys, orgKeys: orgKeys),
                  let credentials = try? mapper.passkeyCredentials(in: context, wrappingKeys: wrapping) else { continue }
            result[id] = credentials.compactMap { credential in
                guard let stored = credential as? CryptoKitPasskeyCredential,
                      let der = try? stored.withPrivateKey({ $0.derRepresentation }) else { return nil }
                return ExportablePasskey(credentialID: stored.credentialId, rpId: stored.rpId, userName: stored.userName,
                                         userDisplayName: stored.userDisplayName, userHandle: stored.userHandle, pkcs8: der)
            }
        }
        return result
    }
}

// MARK: - Search

extension VaultRepositoryImpl: VaultSearchRepository {
    /// Takes a snapshot on the actor (copy-on-write, no copying here) and ranks it off the
    /// actor, so a keystroke never waits behind an edit or sync and an edit never waits behind
    /// a search. Cancelling the calling task (a newer keystroke) stops the ranking.
    func search(_ query: VaultSearchQuery, in selection: SidebarSelection,
                includeConcealed: Bool) async throws -> VaultSearchResults {
        let base = _bySelection[selection] ?? []
        return try await Self.rank(query, in: base, index: searchIndex, collections: collectionStore,
                                   includeConcealed: includeConcealed)
    }

    @concurrent
    private static func rank(_ query: VaultSearchQuery, in base: [VaultItem], index: VaultSearchIndex,
                             collections: [OrgCollection], includeConcealed: Bool) async throws -> VaultSearchResults {
        try Task.checkCancellation()
        let hidden = try includeConcealed
            ? VaultConcealedSearch.matches(query, in: base, collections: collections) : [:]
        return try index.search(query, in: base, concealedMatches: hidden)
    }
}
