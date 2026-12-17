import Foundation
import CryptoKit
import os

/// Main-app storage for item history. Not shared with the AutoFill extension, which never
/// needs it.
nonisolated struct ItemHistoryLocation: EncryptedVaultCacheLocation {
    var directory: URL {
        get throws {
            try FileManager.default.url(for: .applicationSupportDirectory, in: .userDomainMask,
                                        appropriateFor: nil, create: true)
                .appendingPathComponent("VaultPass/ItemHistory", isDirectory: true)
        }
    }
}

/// An item as stored before and after one revision.
nonisolated struct ItemRevisionPair: Sendable {
    let old: VaultItem
    let new: VaultItem
}

/// Captured when revision pairs are made. A lock, sign-out or history wipe after that point
/// changes the epoch, and the pairs are dropped instead of being written into a later session
/// (possibly another account's). `account` is the account the history was open for in that
/// epoch, when known; an account switch always passes through sign-out, which bumps the epoch.
nonisolated struct ItemHistoryTicket: Sendable, Equatable {
    let epoch: UInt64
    let account: String?
}

/// Lock-protected so the vault can take a ticket and invalidate synchronously, without an
/// actor hop that could reorder against a lock.
private nonisolated final class HistoryEpoch: @unchecked Sendable {
    private let lock = NSLock()
    private var epoch: UInt64 = 0
    private var account: String?

    var ticket: ItemHistoryTicket { lock.withLock { ItemHistoryTicket(epoch: epoch, account: account) } }
    var current: UInt64 { lock.withLock { epoch } }

    func bump() {
        lock.withLock {
            epoch &+= 1
            account = nil
        }
    }

    func bind(_ account: String, epoch expected: UInt64) {
        lock.withLock { if epoch == expected { self.account = account } }
    }
}

/// Local, encrypted history of field changes (see `ItemHistoryRepository`).
///
/// - Security goal: earlier secrets (old passwords, notes, national numbers) stay unreadable
///   on disk without the account's user key, exactly like the offline vault copy, and are gone
///   after sign-out.
/// - Algorithm: the same scheme as attachments (Bitwarden Security Whitepaper, "Attachments"):
///   a random 64-byte file key encrypts the JSON with AES-256-CBC + HMAC-SHA256
///   (Encrypt-then-MAC, `VaultPassCryptoService.encryptData`); the file key is stored wrapped as a
///   type-2 EncString under the user key (`encryptAttachmentKey`). No new algorithm.
/// - File protection: owner-only directories (0700) and files (0600), atomic writes, the same
///   as `EncryptedVaultCache`. One directory per account, named by the SHA-256 of the account
///   ID so the ID itself is not on disk in clear.
/// - Layout (version 2): `key.json` holds the wrapped file key and, encrypted, the account ID
///   and a random name key; each item's changes are a separate encrypted file named by
///   HMAC-SHA256(name key, item ID) (RFC 2104), so one edit rewrites one small file and the
///   names reveal neither item IDs nor which IDs exist (an unkeyed hash could be checked
///   against known IDs). Every write is a single atomic file replacement; the key file is
///   written before any item file, and a file that cannot be read back is deleted, so a crash
///   never leaves history that is partly readable under two keys. Version 1 (`history.json`,
///   the whole history in one file) is migrated on first open and then removed.
/// - `index.json`, encrypted with the same file key, lists each item's change IDs, dates and
///   sizes (no values), so opening decrypts only the items that are asked for. It is deleted
///   before item files change and written again after (`commit`): an index on disk always
///   matches the item files, and a missing or unreadable one is rebuilt in the background.
/// - Decrypted history lives in memory only while unlocked, and only for the `Limits.cachedItems`
///   most recently used items; `lock()` drops it, and drops queued recordings at once.
/// - Intentionally NOT done: the history is never uploaded, and no value, item name or field
///   name is ever logged. A failure to record is logged and dropped; it never fails a save.
actor ItemHistoryRepositoryImpl: ItemHistoryRepository {

    nonisolated enum Limits {
        static let changesPerItem = ItemHistoryRetention.changesPerItem
        static let maxAge: TimeInterval = ItemHistoryRetention.maxAge
        /// Bound on the serialized history, so a vault of long notes cannot grow it without end.
        static let maxTotalBytes = 4 * 1024 * 1024
        /// Longer old values (large notes, keys) are cut and flagged `truncated`.
        static let maxValueCharacters = 8 * 1024
        static let keyFileName = "key.json"
        static let indexFileName = "index.json"
        static let itemsDirectoryName = "items"
        static let itemFileExtension = "history"
        /// Version 1: the whole history in one file.
        static let legacyFileName = "history.json"
        /// Decrypted item histories kept in memory (`loaded`).
        static let cachedItems = 32
        /// Pending recordings that are logged as a backlog (once per crossing).
        static let backlogWarning = 256
    }

    /// Version 1 payload, read only for migration.
    private nonisolated struct LegacyPayload: Codable {
        let accountID: String
        var changes: [String: [ItemFieldChange]]
    }

    /// Encrypted content of `key.json`.
    private nonisolated struct KeyPayload: Codable {
        let accountID: String
        let nameKey: Data
    }

    /// Encrypted content of one item file. The IDs are checked on read, so a file renamed or
    /// copied between accounts is never attributed to another item.
    private nonisolated struct ItemPayload: Codable {
        let accountID: String
        let itemID: String
        let changes: [ItemFieldChange]
    }

    /// Encrypted content of `index.json`.
    private nonisolated struct IndexPayload: Codable {
        let accountID: String
        let items: [String: [ChangeStub]]
    }

    private nonisolated struct Envelope: Codable {
        let version: Int
        let wrappedKey: String
        let payload: Data
    }

    private nonisolated enum Job: Sendable {
        case record(ItemHistoryTicket, [ItemRevisionPair], ItemFieldChange.Source, [OrgCollection], [String])
        case barrier(CheckedContinuation<Void, Never>)
    }

    /// Metadata of one stored change, kept for every item while open and persisted in the
    /// index: enough to apply the age, per-item and total-size limits without any old value.
    private nonisolated struct ChangeStub: Codable {
        let id: UUID
        let date: Date
        let size: Int
    }

    private nonisolated struct Opened {
        /// Identifies this open, so background maintenance never acts on a later one.
        let session: UUID
        let epoch: UInt64
        let accountID: String
        let cryptoGeneration: UInt64
        let fileKey: Data
        let wrappedKey: String
        let nameKey: Data
        /// Items with history, without values. Decrypted changes live only in `loaded`.
        var index: [String: [ChangeStub]]
        /// False while the index is being rebuilt: items missing from it may still have a file,
        /// and it is not written to disk until the rebuild has seen every file.
        var indexComplete: Bool
        /// The index file was deleted for item writes and is not written back yet: in memory
        /// it is current, on disk it is absent (so a crash now means a rebuild, never a stale
        /// index). Written by `writePendingIndex` after a debounce, on flush, lock and close.
        var indexPending = false
    }

    private let logger = Logger(subsystem: "com.vaultpass", category: "ItemHistory")
    private let crypto: any VaultPassCryptoService
    private let location: any EncryptedVaultCacheLocation
    private let accountID: @MainActor @Sendable () throws -> String?
    private let now: @Sendable () -> Date
    /// Read without isolation so the vault can skip building comparisons when recording is off.
    nonisolated let recordingEnabled: @Sendable () -> Bool

    private var opened: Opened?
    /// Decrypted histories of recently viewed or changed items. Memory no longer grows with the
    /// whole vault's history: other items are decrypted from disk on demand. Emptied whenever
    /// `opened` ends (lock, sign-out, account switch, wipe).
    private var loaded = RecentlyUsedCache<[ItemFieldChange]>(capacity: Limits.cachedItems)
    /// Index rebuild or pruning for the current open; cancelled when it ends.
    private var maintenance: Task<Void, Never>?
    /// The debounced index write for the current open, if one is scheduled.
    private var indexWrite: Task<Void, Never>?
    /// How long item writes may accumulate before the index is written back once.
    private let indexWriteDelay: Duration
    /// Bumped by `invalidate()`, `lock()` and `clearAll()`; work from before is abandoned.
    private nonisolated let epoch = HistoryEpoch()
    /// Single consumer, so recordings are applied in the order they were enqueued.
    private nonisolated let jobs: HistoryJobQueue<Job>

    init(crypto: any VaultPassCryptoService,
         location: any EncryptedVaultCacheLocation = ItemHistoryLocation(),
         accountID: @escaping @MainActor @Sendable () throws -> String?,
         recordingEnabled: @escaping @Sendable () -> Bool = { AppDefaults.itemHistoryEnabled },
         now: @escaping @Sendable () -> Date = { Date() },
         indexWriteDelay: Duration = .seconds(1)) {
        self.crypto = crypto
        self.location = location
        self.accountID = accountID
        self.recordingEnabled = recordingEnabled
        self.now = now
        self.indexWriteDelay = indexWriteDelay
        let jobs = HistoryJobQueue<Job>(warnAfter: Limits.backlogWarning)
        self.jobs = jobs
        Task { [weak self] in
            while let job = await jobs.next() {
                guard let self else {
                    // A flush waiting on a released repository must not hang.
                    if case .barrier(let continuation) = job { continuation.resume() }
                    continue
                }
                await self.run(job)
            }
        }
    }

    deinit { jobs.finish() }

    // MARK: - Test hooks

    /// IDs of the decrypted histories held in memory, least recently used first. For tests.
    var loadedItemIDs: [String] { loaded.keys }

    /// Item files decrypted since this repository was made. For tests.
    private(set) var decryptedItemFileCount = 0

    /// Index files written since this repository was made. For tests.
    private(set) var indexWriteCount = 0

    /// Recordings waiting in the queue (not the one being applied). For tests.
    nonisolated var queuedRecordingCount: Int {
        jobs.count { job in
            if case .record = job { return true }
            return false
        }
    }

    /// Whether the open history's index covers every item file. For tests.
    var indexIsComplete: Bool { opened?.indexComplete ?? false }

    /// Returns once the background rebuild or pruning started by the last open has ended. For tests.
    func waitForMaintenance() async {
        if let maintenance { await maintenance.value }
    }

    // MARK: - ItemHistoryRepository

    func changes(for itemID: String) async throws -> [ItemFieldChange] {
        guard try await open() else { throw ItemHistoryError.locked }
        return try history(for: itemID).sorted { $0.date > $1.date }
    }

    func clear(itemID: String) async throws {
        guard try await open() else { throw ItemHistoryError.locked }
        guard try hasHistory(itemID) else { return }
        try persist([itemID: []])
    }

    /// Deletes one account's history (its sign-out); other accounts keep theirs.
    func clear(accountID: String) async throws {
        let current = try? await self.accountID()
        let isCurrent = opened?.accountID == accountID || current == accountID
        if isCurrent {
            // Abandon queued work so nothing is written back into the deleted directory.
            endEpoch()
            close(writingIndex: false)
        }
        let directory = try location.directory
            .appendingPathComponent(Self.directoryName(for: accountID), isDirectory: true)
        if FileManager.default.fileExists(atPath: directory.path) {
            try FileManager.default.removeItem(at: directory)
        }
    }

    func clearAll() async throws {
        endEpoch()
        close(writingIndex: false)
        let directory = try location.directory
        if FileManager.default.fileExists(atPath: directory.path) {
            try FileManager.default.removeItem(at: directory)
        }
    }

    // MARK: - Recording (called by VaultRepositoryImpl)

    /// Drops the decrypted history and every queued recording. Called when the vault locks.
    func lock() {
        endEpoch()
        close()
    }

    /// Synchronous part of a lock: tickets taken before this call are refused from now on, and
    /// recordings already queued under them are dropped before this returns.
    nonisolated func invalidate() { endEpoch() }

    /// A ticket for revision pairs made now.
    nonisolated func ticket() -> ItemHistoryTicket { epoch.ticket }

    /// Queues a recording without waiting. Applied strictly in call order and never merged:
    /// merging A→B with B→C would lose B, a value the history must keep. Pairs whose session
    /// has already ended are refused here, so their plaintext is never queued.
    nonisolated func enqueue(_ pairs: [ItemRevisionPair], source: ItemFieldChange.Source, collections: [OrgCollection],
                             removedItemIDs: [String] = [], ticket: ItemHistoryTicket) {
        // Checked under the queue's lock: `endEpoch` bumps first and purges after, so a pair is
        // either refused here or queued in time to be purged.
        let queued = jobs.push(.record(ticket, pairs, source, collections, removedItemIDs),
                               unless: { ticket.epoch != epoch.current })
        if !queued { logger.info("Item history not recorded: changes belong to an ended session") }
    }

    /// Returns once everything enqueued before this call has been applied.
    func flush() async {
        await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
            if !jobs.push(.barrier(continuation)) { continuation.resume() }
        }
        // Everything enqueued before is applied: put the index back now, not after the debounce.
        writePendingIndex()
    }

    /// Ends the epoch and drops every queued recording made in an earlier one.
    ///
    /// Security goal: a queued pair holds the old and new item in plaintext (passwords, notes).
    /// They are dropped, not recorded: `record` refuses a ticket from an ended epoch anyway, and
    /// encrypting them first would need the keys the lock is tearing down. Removing them from
    /// the queue releases its references at once; Swift strings cannot be wiped in place, so
    /// this is the earliest point their memory can go. Barriers stay, in order, so every
    /// `flush()` still returns. The one recording the consumer may be applying right now holds
    /// its pairs only until `record` checks the epoch and returns.
    private nonisolated func endEpoch() {
        epoch.bump()
        let current = epoch.current
        let dropped = jobs.removeAll { job in
            if case .record(let ticket, _, _, _, _) = job { return ticket.epoch != current }
            return false
        }
        if dropped > 0 { logger.info("Item history: \(dropped, privacy: .public) queued recordings dropped at lock") }
    }

    private func run(_ job: Job) async {
        switch job {
        case .record(let ticket, let pairs, let source, let collections, let removed):
            await record(pairs, source: source, collections: collections, removedItemIDs: removed, ticket: ticket)
        case .barrier(let continuation):
            continuation.resume()
        }
    }

    /// Records the fields that differ between each pair's old and new version.
    ///
    /// Only pairs whose revision changed are compared. Items whose passwords the user may not
    /// view (collection "hide passwords" or the server's `viewPassword: false`) are skipped
    /// entirely. Never throws: a failure is logged without content.
    func record(_ pairs: [ItemRevisionPair], source: ItemFieldChange.Source, collections: [OrgCollection],
                removedItemIDs: [String] = [], ticket: ItemHistoryTicket? = nil) async {
        let ticket = ticket ?? self.ticket()
        guard ticket.epoch == epoch.current else {
            logger.info("Item history not recorded: changes belong to an ended session")
            return
        }
        guard recordingEnabled() || !removedItemIDs.isEmpty else { return }
        let date = now()
        var additions: [String: [ItemFieldChange]] = [:]
        if recordingEnabled() {
            for pair in pairs where pair.old.id == pair.new.id && pair.old.revisionDate != pair.new.revisionDate {
                guard pair.old.canViewPassword(in: collections), pair.new.canViewPassword(in: collections) else { continue }
                let deltas = ItemFieldDiff.deltas(from: pair.old, to: pair.new)
                guard !deltas.isEmpty else { continue }
                additions[pair.new.id] = deltas.map { delta in
                    let value = delta.oldValue
                    let truncated = (value?.count ?? 0) > Limits.maxValueCharacters
                    return ItemFieldChange(id: UUID(), itemID: pair.new.id, fieldKey: delta.fieldKey, label: delta.label,
                                           oldValue: truncated ? value.map { String($0.prefix(Limits.maxValueCharacters)) } : value,
                                           change: delta.change, concealed: delta.concealed, date: date,
                                           source: source, truncated: truncated)
                }
            }
        }
        guard !additions.isEmpty || !removedItemIDs.isEmpty else { return }
        do {
            guard try await open(), ticket.epoch == epoch.current, let state = opened, state.epoch == ticket.epoch,
                  ticket.account == nil || ticket.account == state.accountID else {
                logger.info("Item history not recorded: vault locked or session changed")
                return
            }
            var updates: [String: [ItemFieldChange]] = [:]
            for id in removedItemIDs {
                if try hasHistory(id) { updates[id] = [] }
            }
            for (id, list) in additions {
                // The item's earlier changes are read now, on demand, and stay in the cache.
                updates[id] = try history(for: id) + list
            }
            guard !updates.isEmpty else { return }
            try persist(updates)
        } catch {
            logger.error("Item history not recorded: \(String(describing: type(of: error)), privacy: .public)")
        }
    }

    // MARK: - Storage

    /// Ends the open history, stops its maintenance and forgets every decrypted change.
    ///
    /// A pending index is written first (lock, account or key change), so the next open finds
    /// it; `writingIndex: false` when the history is about to be deleted anyway.
    private func close(writingIndex: Bool = true) {
        if writingIndex { writePendingIndex() }
        indexWrite?.cancel()
        indexWrite = nil
        maintenance?.cancel()
        maintenance = nil
        opened = nil
        loaded.removeAll()
    }

    /// Opens (or creates) the current account's history. False while locked or signed out.
    ///
    /// Opening decrypts the key file and the index only; item files are decrypted when asked
    /// for. Pruning, and rebuilding a missing or unreadable index, run afterwards in the
    /// background (`maintain`), a file at a time, so a lock is never held up behind them.
    private func open() async throws -> Bool {
        let started = epoch.current
        guard await crypto.isUnlocked, let account = try await accountID() else { return false }
        let generation = await crypto.sessionGeneration
        if let opened, opened.epoch == started, opened.accountID == account, opened.cryptoGeneration == generation { return true }
        let keys: CryptoKeys
        do { keys = try await crypto.currentKeys() } catch { return false }
        // Every await above may have raced a lock or another open.
        guard started == epoch.current, await crypto.sessionGeneration == generation else { return false }
        if let opened, opened.epoch == started, opened.accountID == account, opened.cryptoGeneration == generation { return true }
        // A history of another account, session or key generation must not leave plaintext behind.
        close()

        let root = try location.directory
        let directory = root.appendingPathComponent(Self.directoryName(for: account), isDirectory: true)
        // Other accounts' directories stay: several accounts can be signed in, and each
        // history is readable only with its own user key. History written before several
        // accounts were supported already lives in its account's directory, so nothing moves.
        let fileManager = FileManager.default
        let keyURL = directory.appendingPathComponent(Limits.keyFileName)
        let legacyURL = directory.appendingPathComponent(Limits.legacyFileName)
        let itemsURL = directory.appendingPathComponent(Limits.itemsDirectoryName, isDirectory: true)
        let indexURL = directory.appendingPathComponent(Limits.indexFileName)

        var keyInfo: (fileKey: Data, wrappedKey: String, nameKey: Data)?
        if fileManager.fileExists(atPath: keyURL.path) {
            do {
                let envelope = try JSONDecoder().decode(Envelope.self, from: Data(contentsOf: keyURL))
                let key = try crypto.decryptAttachmentKey(envelope.wrappedKey, cipherKey: keys)
                let payload = try JSONDecoder().decode(KeyPayload.self,
                                                       from: crypto.decryptData(envelope.payload, attachmentKey: key))
                if payload.accountID == account {
                    keyInfo = (key, envelope.wrappedKey, payload.nameKey)
                } else {
                    logger.error("Item history belonged to another account; starting a new one")
                }
            } catch {
                // Unreadable under this user key (key rotation, damage): it can never be read
                // again, so a fresh history replaces it.
                logger.error("Item history unreadable; starting a new one: \(String(describing: type(of: error)), privacy: .public)")
            }
        }

        var legacy: [String: [ItemFieldChange]] = [:]
        var legacyKey: (fileKey: Data, wrappedKey: String)?
        if fileManager.fileExists(atPath: legacyURL.path) {
            do {
                let envelope = try JSONDecoder().decode(Envelope.self, from: Data(contentsOf: legacyURL))
                let key = try crypto.decryptAttachmentKey(envelope.wrappedKey, cipherKey: keys)
                let payload = try JSONDecoder().decode(LegacyPayload.self,
                                                       from: crypto.decryptData(envelope.payload, attachmentKey: key))
                if payload.accountID == account {
                    legacy = payload.changes
                    legacyKey = (key, envelope.wrappedKey)
                }
            } catch {
                logger.error("Earlier item history unreadable; dropping it: \(String(describing: type(of: error)), privacy: .public)")
            }
        }

        let writesKeyFile = keyInfo == nil
        if keyInfo == nil {
            // Item files and the index are only readable with the key file that made them.
            if fileManager.fileExists(atPath: itemsURL.path) { try fileManager.removeItem(at: itemsURL) }
            if fileManager.fileExists(atPath: indexURL.path) { try fileManager.removeItem(at: indexURL) }
            let fileKey = try legacyKey?.fileKey ?? crypto.generateAttachmentKey()
            let wrappedKey = try legacyKey?.wrappedKey ?? crypto.encryptAttachmentKey(fileKey, cipherKey: keys)
            let nameKey = try crypto.generateAttachmentKey()
            keyInfo = (fileKey, wrappedKey, nameKey)
        }
        guard let key = keyInfo else { return false }

        var candidate = Opened(session: UUID(), epoch: started, accountID: account, cryptoGeneration: generation,
                               fileKey: key.fileKey, wrappedKey: key.wrappedKey, nameKey: key.nameKey,
                               index: [:], indexComplete: true)
        // The key file names every item file; only once it is on disk may the history be used,
        // otherwise item files written now could never be read again. On failure `opened`
        // stays nil and the next call retries from the start.
        if writesKeyFile {
            try writeKeyFile(for: candidate)
        } else if let index = try readIndex(at: indexURL, state: candidate) {
            candidate.index = index
        } else {
            candidate.indexComplete = false
        }
        opened = candidate
        epoch.bind(account, epoch: started)
        // No await from here to the return, so the maintenance task cannot start before the
        // caller's own read: the item asked for is never queued behind a rebuild.
        startMaintenance()
        // Merge, not replace: a migration interrupted by a crash runs again over files it wrote.
        var migrated: [String: [ItemFieldChange]] = [:]
        for (id, list) in legacy {
            let existing = try history(for: id)
            let known = Set(existing.map(\.id))
            migrated[id] = existing + list.filter { !known.contains($0.id) }
        }
        // Also applies the total-size limit to what was read.
        try persist(migrated)
        if writesKeyFile { storeIndex() }
        if fileManager.fileExists(atPath: legacyURL.path) { try fileManager.removeItem(at: legacyURL) }
        return true
    }

    /// The stored index, or nil when there is none or it cannot be used (then it is deleted and
    /// rebuilt). Throws only when an unusable index cannot be deleted: it must not be trusted
    /// by a later open after the item files have moved on.
    private func readIndex(at url: URL, state: Opened) throws -> [String: [ChangeStub]]? {
        let fileManager = FileManager.default
        guard fileManager.fileExists(atPath: url.path) else {
            logger.info("Item history index missing; rebuilding it")
            return nil
        }
        do {
            let payload = try JSONDecoder().decode(IndexPayload.self,
                                                   from: crypto.decryptData(Data(contentsOf: url), attachmentKey: state.fileKey))
            guard payload.accountID == state.accountID else { throw CocoaError(.fileReadCorruptFile) }
            return payload.items
        } catch {
            logger.error("Item history index unreadable; rebuilding it: \(String(describing: type(of: error)), privacy: .public)")
            try fileManager.removeItem(at: url)
            return nil
        }
    }

    // MARK: Background maintenance

    private func startMaintenance() {
        maintenance?.cancel()
        guard let session = opened?.session else { return }
        maintenance = Task(priority: .utility) { [weak self] in
            await self?.maintain(session: session)
        }
    }

    /// Rebuilds a missing index, or prunes what expired since the last open. One item file per
    /// step with a yield in between, so `lock()` and reads interleave instead of waiting.
    private func maintain(session: UUID) async {
        do {
            if opened?.session == session, opened?.indexComplete == false {
                try await rebuildIndex(session: session)
            } else {
                try await pruneExpired(session: session)
            }
        } catch is CancellationError {
            logger.debug("Item history maintenance stopped: history closed")
        } catch {
            logger.error("Item history maintenance failed: \(String(describing: type(of: error)), privacy: .public)")
        }
    }

    /// Lets other work on the actor run, then stops if this open has ended meanwhile.
    private func checkpoint(_ session: UUID) async throws {
        await Task.yield()
        try Task.checkCancellation()
        guard let state = opened, state.session == session, state.epoch == epoch.current else {
            throw CancellationError()
        }
    }

    /// Reads every item file once, one per step: applies the age and per-item limits and fills
    /// the index from what is actually on disk. Files that cannot be decrypted or do not belong
    /// here are deleted. Reads and recordings meanwhile go to the files directly
    /// (`hasHistory`), so nothing waits for the rebuild.
    private func rebuildIndex(session: UUID) async throws {
        guard let state = opened, state.session == session else { return }
        let fileManager = FileManager.default
        let itemsURL = try itemsDirectory(for: state)
        var files: [URL] = []
        if fileManager.fileExists(atPath: itemsURL.path) {
            files = try fileManager.contentsOfDirectory(at: itemsURL, includingPropertiesForKeys: nil)
        }
        for file in files where file.pathExtension == Limits.itemFileExtension {
            try await checkpoint(session)
            guard let current = opened else { return }
            // Read now, not at listing time: a recording since then is already in the file.
            guard let payload = readItemFile(file, state: current, expectedItemID: nil) else { continue }
            let kept = pruned(payload.changes)
            if kept.count != payload.changes.count {
                try commit([payload.itemID: kept])
            } else {
                opened?.index[payload.itemID] = kept.isEmpty ? nil : kept.map(Self.stub)
            }
        }
        try await checkpoint(session)
        opened?.indexComplete = true
        storeIndex()
        // The total-size limit needs the whole index; recordings during the rebuild saw part.
        try persist([:])
    }

    /// Applies the age limit to items the index shows as expired, one per step; then the
    /// total-size limit. Nothing is decrypted for items that need no change.
    private func pruneExpired(session: UUID) async throws {
        guard let state = opened, state.session == session else { return }
        let cutoff = now().addingTimeInterval(-Limits.maxAge)
        var expired: [String] = []
        for (id, stubs) in state.index
        where stubs.count > Limits.changesPerItem || stubs.contains(where: { $0.date < cutoff }) {
            expired.append(id)
        }
        for id in expired {
            try await checkpoint(session)
            // Prunes and rewrites (or deletes) the file; the result is not kept in memory.
            _ = try readCurrent(id)
        }
        try await checkpoint(session)
        try persist([:])
    }

    // MARK: Reading

    /// Whether the item may have stored history: from the index, or, while it is being
    /// rebuilt, from its file being there.
    private func hasHistory(_ itemID: String) throws -> Bool {
        guard let state = opened else { return false }
        if state.index[itemID] != nil { return true }
        guard !state.indexComplete else { return false }
        let url = try itemURL(itemID, state: state)
        return FileManager.default.fileExists(atPath: url.path)
    }

    /// The item's changes: from the cache, else decrypted from its file (then cached).
    private func history(for itemID: String) throws -> [ItemFieldChange] {
        if let cached = loaded.value(for: itemID) { return cached }
        guard let changes = try readCurrent(itemID) else { return [] }
        loaded.insert(changes, for: itemID)
        return changes
    }

    /// Decrypts one item's file and applies the age and per-item limits, rewriting the file
    /// at once when they removed changes, so expired values leave the disk on first read
    /// rather than at the next maintenance pass. Nil when the item has no readable history.
    /// Does not touch the cache.
    private func readCurrent(_ itemID: String) throws -> [ItemFieldChange]? {
        guard let state = opened, try hasHistory(itemID) else { return nil }
        let url = try itemURL(itemID, state: state)
        guard let payload = readItemFile(url, state: state, expectedItemID: itemID) else {
            // Missing, or deleted as unreadable: forget it so the limits do not count it.
            if state.index[itemID] != nil { try commit([itemID: []]) }
            return nil
        }
        let kept = pruned(payload.changes)
        if kept.count != payload.changes.count {
            try commit([itemID: kept])
        } else if !state.indexComplete {
            // Learnt before the rebuild reached this file.
            opened?.index[itemID] = kept.isEmpty ? nil : kept.map(Self.stub)
        }
        return kept.isEmpty ? nil : kept
    }

    /// Decrypts and checks one item file; deletes it when it is unreadable or misplaced.
    private func readItemFile(_ file: URL, state: Opened, expectedItemID: String?) -> ItemPayload? {
        let fileManager = FileManager.default
        guard fileManager.fileExists(atPath: file.path) else { return nil }
        decryptedItemFileCount += 1
        do {
            let payload = try JSONDecoder().decode(ItemPayload.self,
                                                   from: crypto.decryptData(Data(contentsOf: file), attachmentKey: state.fileKey))
            guard payload.accountID == state.accountID, expectedItemID == nil || payload.itemID == expectedItemID,
                  file.lastPathComponent == Self.itemFileName(for: payload.itemID, nameKey: state.nameKey) else {
                throw CocoaError(.fileReadCorruptFile)
            }
            return payload
        } catch {
            logger.error("Item history file unreadable; removing it: \(String(describing: type(of: error)), privacy: .public)")
            do { try fileManager.removeItem(at: file) } catch {
                logger.error("Unreadable item history file could not be removed: \(String(describing: type(of: error)), privacy: .public)")
            }
            return nil
        }
    }

    private func pruned(_ list: [ItemFieldChange]) -> [ItemFieldChange] {
        let cutoff = now().addingTimeInterval(-Limits.maxAge)
        var kept = list.filter { $0.date >= cutoff }.sorted { $0.date < $1.date }
        if kept.count > Limits.changesPerItem { kept.removeFirst(kept.count - Limits.changesPerItem) }
        return kept
    }

    /// The oldest changes, across all items, that must go to bring the history under
    /// `maxTotalBytes`, by item. Uses the index only; nothing is decrypted to decide.
    nonisolated private static func overBudget(_ index: [String: [ChangeStub]]) -> [String: Set<UUID>] {
        var total = index.values.reduce(0) { $0 + $1.reduce(0) { $0 + $1.size } }
        guard total > Limits.maxTotalBytes else { return [:] }
        let oldestFirst = index.flatMap { id, stubs in stubs.map { (id, $0) } }.sorted { $0.1.date < $1.1.date }
        var drop: [String: Set<UUID>] = [:]
        for (id, stub) in oldestFirst where total > Limits.maxTotalBytes {
            drop[id, default: []].insert(stub.id)
            total -= stub.size
        }
        return drop
    }

    nonisolated private static func stub(_ change: ItemFieldChange) -> ChangeStub {
        ChangeStub(id: change.id, date: change.date, size: estimatedSize(change))
    }

    nonisolated private static func estimatedSize(_ change: ItemFieldChange) -> Int {
        // JSON keys, UUID, dates and flags are roughly 200 bytes per change.
        200 + change.itemID.utf8.count + change.fieldKey.utf8.count + change.label.utf8.count
            + (change.oldValue?.utf8.count ?? 0)
    }

    // MARK: Writing

    private func accountDirectory(for state: Opened) throws -> URL {
        let directory = try location.directory
            .appendingPathComponent(Self.directoryName(for: state.accountID), isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true,
                                               attributes: [.posixPermissions: 0o700])
        return directory
    }

    private func itemsDirectory(for state: Opened) throws -> URL {
        try accountDirectory(for: state).appendingPathComponent(Limits.itemsDirectoryName, isDirectory: true)
    }

    private func itemURL(_ itemID: String, state: Opened) throws -> URL {
        try itemsDirectory(for: state).appendingPathComponent(Self.itemFileName(for: itemID, nameKey: state.nameKey))
    }

    private func writeKeyFile(for state: Opened) throws {
        let plaintext = try JSONEncoder().encode(KeyPayload(accountID: state.accountID, nameKey: state.nameKey))
        let envelope = Envelope(version: 2, wrappedKey: state.wrappedKey,
                                payload: try crypto.encryptData(plaintext, attachmentKey: state.fileKey))
        try Self.write(JSONEncoder().encode(envelope),
                       to: accountDirectory(for: state).appendingPathComponent(Limits.keyFileName))
    }

    /// One encrypted file per item; an empty list deletes the file.
    private func writeItemFile(_ itemID: String, changes: [ItemFieldChange], state: Opened) throws {
        let items = try itemsDirectory(for: state)
        try FileManager.default.createDirectory(at: items, withIntermediateDirectories: true,
                                               attributes: [.posixPermissions: 0o700])
        let url = items.appendingPathComponent(Self.itemFileName(for: itemID, nameKey: state.nameKey))
        guard !changes.isEmpty else {
            if FileManager.default.fileExists(atPath: url.path) { try FileManager.default.removeItem(at: url) }
            return
        }
        let plaintext = try JSONEncoder().encode(ItemPayload(accountID: state.accountID, itemID: itemID, changes: changes))
        try Self.write(crypto.encryptData(plaintext, attachmentKey: state.fileKey), to: url)
    }

    /// The only way item files change while open. With a complete index, the index file is
    /// deleted before the first item write of a burst, so a crash before it is written back
    /// leaves no index (rebuilt on the next open) rather than one that disagrees with the
    /// files. A deletion that fails stops the write. Writing it back is coalesced
    /// (`scheduleIndexWrite`): a burst of recordings encrypts and writes the index once, not
    /// once per recording. During a rebuild the index is neither written nor trusted.
    private func commit(_ files: [String: [ItemFieldChange]]) throws {
        guard let state = opened, !files.isEmpty else { return }
        if state.indexComplete, !state.indexPending {
            let url = try accountDirectory(for: state).appendingPathComponent(Limits.indexFileName)
            if FileManager.default.fileExists(atPath: url.path) { try FileManager.default.removeItem(at: url) }
            opened?.indexPending = true
        }
        for (id, list) in files {
            try writeItemFile(id, changes: list, state: state)
            opened?.index[id] = list.isEmpty ? nil : list.map(Self.stub)
            if list.isEmpty { loaded.remove(id) } else { loaded.replaceIfPresent(list, for: id) }
        }
        scheduleIndexWrite()
    }

    /// One delayed write per burst: later commits before it fires only update the index in memory.
    private func scheduleIndexWrite() {
        guard indexWrite == nil, let session = opened?.session, opened?.indexPending == true else { return }
        let delay = indexWriteDelay
        indexWrite = Task { [weak self] in
            do { try await Task.sleep(for: delay) } catch {
                // Cancelled by `close`, which has already written the index.
                return
            }
            await self?.indexWriteFired(session: session)
        }
    }

    private func indexWriteFired(session: UUID) {
        indexWrite = nil
        guard opened?.session == session else { return }
        writePendingIndex()
    }

    /// Writes the index if item writes left it deleted.
    private func writePendingIndex() {
        guard opened?.indexPending == true else { return }
        storeIndex()
    }

    /// Writes the index when complete. A failure is logged and not thrown: the index is
    /// derived from the item files, and without it the next open rebuilds it in the background.
    private func storeIndex() {
        guard let state = opened, state.indexComplete else { return }
        do {
            let plaintext = try JSONEncoder().encode(IndexPayload(accountID: state.accountID, items: state.index))
            try Self.write(crypto.encryptData(plaintext, attachmentKey: state.fileKey),
                           to: accountDirectory(for: state).appendingPathComponent(Limits.indexFileName))
            indexWriteCount += 1
            // The file now matches memory again. Left pending on failure, so the next flush,
            // lock or debounce retries.
            opened?.indexPending = false
        } catch {
            logger.error("Item history index not written; it will be rebuilt: \(String(describing: type(of: error)), privacy: .public)")
        }
    }

    /// Stores new change lists (empty = delete): applies the per-item and age limits, then the
    /// total-size limit across items (reading on demand only the items that lose changes),
    /// and rewrites only the files that changed.
    private func persist(_ updates: [String: [ItemFieldChange]]) throws {
        guard let state = opened else { return }
        var dirty: [String: [ItemFieldChange]] = [:]
        // The index as it will be, so the budget counts these updates before anything is written.
        var index = state.index
        for (id, list) in updates {
            let kept = pruned(list)
            dirty[id] = kept
            index[id] = kept.isEmpty ? nil : kept.map(Self.stub)
        }
        for (id, drop) in Self.overBudget(index) {
            guard let list = try dirty[id] ?? readCurrent(id) else { continue }
            dirty[id] = list.filter { !drop.contains($0.id) }
        }
        try commit(dirty)
        for id in updates.keys {
            if let list = dirty[id], !list.isEmpty { loaded.insert(list, for: id) }
        }
    }

    /// One atomic replacement per file, owner-only.
    nonisolated private static func write(_ data: Data, to url: URL) throws {
        var options: Data.WritingOptions = [.atomic]
        #if os(iOS) || os(tvOS) || os(watchOS) || os(visionOS)
        options.insert(.completeFileProtectionUntilFirstUserAuthentication)
        #endif
        // macOS has no iOS Data Protection class; sandbox + owner-only permissions apply.
        try data.write(to: url, options: options)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
    }

    /// Security goal: an item file's name must not reveal the item ID or let anyone test
    /// whether a known ID has history. HMAC-SHA256 (RFC 2104) keyed with the random name key
    /// that is stored only encrypted in `key.json`. Not a confidentiality mechanism for the
    /// content, which is encrypted separately.
    nonisolated static func itemFileName(for itemID: String, nameKey: Data) -> String {
        HMAC<SHA256>.authenticationCode(for: Data(itemID.utf8), using: SymmetricKey(data: nameKey))
            .map { String(format: "%02x", $0) }.joined() + "." + Limits.itemFileExtension
    }

    nonisolated static func directoryName(for accountID: String) -> String {
        SHA256.hash(data: Data(accountID.utf8)).map { String(format: "%02x", $0) }.joined()
    }
}

// MARK: - Bounded memory helpers

/// A small least-recently-used map. Linear bookkeeping: capacities here are a few dozen.
nonisolated struct RecentlyUsedCache<Value> {
    let capacity: Int
    private var values: [String: Value] = [:]
    /// Least recently used first.
    private(set) var keys: [String] = []

    init(capacity: Int) { self.capacity = max(1, capacity) }

    mutating func value(for key: String) -> Value? {
        guard let value = values[key] else { return nil }
        touch(key)
        return value
    }

    mutating func insert(_ value: Value, for key: String) {
        values[key] = value
        touch(key)
        while keys.count > capacity { values[keys.removeFirst()] = nil }
    }

    mutating func remove(_ key: String) {
        values[key] = nil
        keys.removeAll { $0 == key }
    }

    mutating func removeAll() {
        values.removeAll()
        keys.removeAll()
    }

    /// Replaces a held value without changing its recency; does nothing when it is not held.
    mutating func replaceIfPresent(_ value: Value, for key: String) {
        if values[key] != nil { values[key] = value }
    }

    private mutating func touch(_ key: String) {
        keys.removeAll { $0 == key }
        keys.append(key)
    }
}

/// FIFO with a single consumer that never drops or merges an element (each recording keeps
/// its own old value). Consumed elements are released at once; a backlog over `warnAfter`
/// is logged once per crossing.
///
/// Lock-protected (not an actor) so `push` stays synchronous and keeps call order exactly,
/// like the `AsyncStream` it replaces.
nonisolated final class HistoryJobQueue<Element: Sendable>: @unchecked Sendable {
    private let lock = NSLock()
    /// Consumed slots are set to nil so their plaintext items are released at once.
    private var buffer: [Element?] = []
    private var head = 0
    private var waiter: CheckedContinuation<Element?, Never>?
    private var finished = false
    private var warned = false
    private let warnAfter: Int
    private let logger = Logger(subsystem: "com.vaultpass", category: "ItemHistory")

    init(warnAfter: Int) {
        self.warnAfter = warnAfter
    }

    var pendingCount: Int { lock.withLock { buffer.count - head } }

    private nonisolated enum PushOutcome {
        case refused
        case handOver(CheckedContinuation<Element?, Never>)
        case queued(warnBacklog: Int?)
    }

    /// False once finished, or when `isStale` (evaluated under the lock) says so; the element
    /// was not queued. Checking under the lock orders the push against `removeAll(where:)`.
    @discardableResult
    func push(_ element: Element, unless isStale: () -> Bool = { false }) -> Bool {
        let outcome: PushOutcome = lock.withLock {
            if finished || isStale() { return .refused }
            if let waiter {
                self.waiter = nil
                return .handOver(waiter)
            }
            buffer.append(element)
            let backlog = buffer.count - head
            if backlog > warnAfter, !warned {
                warned = true
                return .queued(warnBacklog: backlog)
            }
            if backlog <= warnAfter / 2 { warned = false }
            return .queued(warnBacklog: nil)
        }
        switch outcome {
        case .refused: return false
        case .handOver(let waiter): waiter.resume(returning: element)
        case .queued(let backlog):
            if let backlog { logger.error("Item history backlog: \(backlog, privacy: .public) recordings pending") }
        }
        return true
    }

    /// The next element in order, or nil once finished and empty.
    func next() async -> Element? {
        await withCheckedContinuation { (continuation: CheckedContinuation<Element?, Never>) in
            let ready: Element?? = lock.withLock {
                if head < buffer.count {
                    let element = buffer[head]
                    buffer[head] = nil
                    head += 1
                    // Compact once the consumed prefix dominates, so the array does not grow forever.
                    if head > 64, head * 2 > buffer.count {
                        buffer.removeFirst(head)
                        head = 0
                    }
                    if buffer.count - head <= warnAfter / 2 { warned = false }
                    return .some(element)
                }
                if finished { return .some(nil) }
                waiter = continuation
                return nil
            }
            if let ready { continuation.resume(returning: ready) }
        }
    }

    /// Removes every queued element that matches, keeping the rest in order. The removed
    /// elements are released when this returns, outside the lock, so what they hold is freed
    /// now instead of when the consumer would have reached them.
    @discardableResult
    func removeAll(where shouldRemove: (Element) -> Bool) -> Int {
        var removed: [Element] = []
        lock.withLock {
            var kept: [Element?] = []
            kept.reserveCapacity(buffer.count - head)
            for case let element? in buffer[head...] {
                if shouldRemove(element) { removed.append(element) } else { kept.append(element) }
            }
            buffer = kept
            head = 0
            if buffer.count <= warnAfter / 2 { warned = false }
        }
        return removed.count
    }

    /// Queued elements that match.
    func count(where predicate: (Element) -> Bool) -> Int {
        lock.withLock {
            var matches = 0
            for case let element? in buffer[head...] where predicate(element) { matches += 1 }
            return matches
        }
    }

    func finish() {
        let waiter: CheckedContinuation<Element?, Never>? = lock.withLock {
            finished = true
            defer { self.waiter = nil }
            return self.waiter
        }
        waiter?.resume(returning: nil)
    }
}
