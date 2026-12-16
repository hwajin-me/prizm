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
                .appendingPathComponent("Prizm/ItemHistory", isDirectory: true)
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
///   (Encrypt-then-MAC, `PrizmCryptoService.encryptData`); the file key is stored wrapped as a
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
/// - Decrypted history lives in memory only while unlocked; `lock()` drops it.
/// - Intentionally NOT done: the history is never uploaded, and no value, item name or field
///   name is ever logged. A failure to record is logged and dropped; it never fails a save.
actor ItemHistoryRepositoryImpl: ItemHistoryRepository {

    nonisolated enum Limits {
        static let changesPerItem = 20
        static let maxAge: TimeInterval = 365 * 24 * 60 * 60
        /// Bound on the serialized history, so a vault of long notes cannot grow it without end.
        static let maxTotalBytes = 4 * 1024 * 1024
        /// Longer old values (large notes, keys) are cut and flagged `truncated`.
        static let maxValueCharacters = 8 * 1024
        static let keyFileName = "key.json"
        static let itemsDirectoryName = "items"
        static let itemFileExtension = "history"
        /// Version 1: the whole history in one file.
        static let legacyFileName = "history.json"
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

    private nonisolated struct Envelope: Codable {
        let version: Int
        let wrappedKey: String
        let payload: Data
    }

    private nonisolated enum Job: Sendable {
        case record(ItemHistoryTicket, [ItemRevisionPair], ItemFieldChange.Source, [OrgCollection], [String])
        case barrier(CheckedContinuation<Void, Never>)
    }

    private nonisolated struct Opened {
        let epoch: UInt64
        let accountID: String
        let cryptoGeneration: UInt64
        let fileKey: Data
        let wrappedKey: String
        let nameKey: Data
        var changes: [String: [ItemFieldChange]]
    }

    private let logger = Logger(subsystem: "com.prizm", category: "ItemHistory")
    private let crypto: any PrizmCryptoService
    private let location: any EncryptedVaultCacheLocation
    private let accountID: @MainActor @Sendable () throws -> String?
    private let now: @Sendable () -> Date
    /// Read without isolation so the vault can skip building comparisons when recording is off.
    nonisolated let recordingEnabled: @Sendable () -> Bool

    private var opened: Opened?
    /// Bumped by `invalidate()`, `lock()` and `clearAll()`; work from before is abandoned.
    private nonisolated let epoch = HistoryEpoch()
    /// Single consumer, so recordings are applied in the order they were enqueued.
    private nonisolated let jobs: AsyncStream<Job>.Continuation

    init(crypto: any PrizmCryptoService,
         location: any EncryptedVaultCacheLocation = ItemHistoryLocation(),
         accountID: @escaping @MainActor @Sendable () throws -> String?,
         recordingEnabled: @escaping @Sendable () -> Bool = { AppDefaults.itemHistoryEnabled },
         now: @escaping @Sendable () -> Date = { Date() }) {
        self.crypto = crypto
        self.location = location
        self.accountID = accountID
        self.recordingEnabled = recordingEnabled
        self.now = now
        let (stream, continuation) = AsyncStream<Job>.makeStream()
        self.jobs = continuation
        Task { [weak self] in
            for await job in stream {
                guard let self else { return }
                await self.run(job)
            }
        }
    }

    deinit { jobs.finish() }

    // MARK: - ItemHistoryRepository

    func changes(for itemID: String) async throws -> [ItemFieldChange] {
        guard try await open() else { throw ItemHistoryError.locked }
        return (opened?.changes[itemID] ?? []).sorted { $0.date > $1.date }
    }

    func clear(itemID: String) async throws {
        guard try await open() else { throw ItemHistoryError.locked }
        guard opened?.changes.removeValue(forKey: itemID) != nil else { return }
        try persist([itemID])
    }

    /// Deletes one account's history (its sign-out); other accounts keep theirs.
    func clear(accountID: String) async throws {
        let current = try? await self.accountID()
        let isCurrent = opened?.accountID == accountID || current == accountID
        if isCurrent {
            // Abandon queued work so nothing is written back into the deleted directory.
            epoch.bump()
            opened = nil
        }
        let directory = try location.directory
            .appendingPathComponent(Self.directoryName(for: accountID), isDirectory: true)
        if FileManager.default.fileExists(atPath: directory.path) {
            try FileManager.default.removeItem(at: directory)
        }
    }

    func clearAll() async throws {
        epoch.bump()
        opened = nil
        let directory = try location.directory
        if FileManager.default.fileExists(atPath: directory.path) {
            try FileManager.default.removeItem(at: directory)
        }
    }

    // MARK: - Recording (called by VaultRepositoryImpl)

    /// Drops the decrypted history. Called when the vault locks.
    func lock() {
        epoch.bump()
        opened = nil
    }

    /// Synchronous part of a lock: tickets taken before this call are refused from now on.
    nonisolated func invalidate() { epoch.bump() }

    /// A ticket for revision pairs made now.
    nonisolated func ticket() -> ItemHistoryTicket { epoch.ticket }

    /// Queues a recording without waiting. Applied strictly in call order.
    nonisolated func enqueue(_ pairs: [ItemRevisionPair], source: ItemFieldChange.Source, collections: [OrgCollection],
                             removedItemIDs: [String] = [], ticket: ItemHistoryTicket) {
        jobs.yield(.record(ticket, pairs, source, collections, removedItemIDs))
    }

    /// Returns once everything enqueued before this call has been applied.
    func flush() async {
        await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
            jobs.yield(.barrier(continuation))
        }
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
            guard try await open(), ticket.epoch == epoch.current, var state = opened, state.epoch == ticket.epoch,
                  ticket.account == nil || ticket.account == state.accountID else {
                logger.info("Item history not recorded: vault locked or session changed")
                return
            }
            var touched = Set<String>()
            for id in removedItemIDs where state.changes.removeValue(forKey: id) != nil {
                touched.insert(id)
            }
            for (id, list) in additions {
                state.changes[id, default: []].append(contentsOf: list)
                touched.insert(id)
            }
            guard !touched.isEmpty else { return }
            opened = state
            try persist(touched)
        } catch {
            logger.error("Item history not recorded: \(String(describing: type(of: error)), privacy: .public)")
        }
    }

    // MARK: - Storage

    /// Opens (or creates) the current account's history. False while locked or signed out.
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

        let root = try location.directory
        let directory = root.appendingPathComponent(Self.directoryName(for: account), isDirectory: true)
        // Other accounts' directories stay: several accounts can be signed in, and each
        // history is readable only with its own user key. History written before several
        // accounts were supported already lives in its account's directory, so nothing moves.
        let fileManager = FileManager.default
        let keyURL = directory.appendingPathComponent(Limits.keyFileName)
        let legacyURL = directory.appendingPathComponent(Limits.legacyFileName)
        let itemsURL = directory.appendingPathComponent(Limits.itemsDirectoryName, isDirectory: true)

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

        var changes: [String: [ItemFieldChange]] = [:]
        let writesKeyFile = keyInfo == nil
        if let keyInfo {
            changes = readItemFiles(in: itemsURL, account: account, fileKey: keyInfo.fileKey, nameKey: keyInfo.nameKey)
        } else {
            // Item files are only readable with the key file that named them.
            if fileManager.fileExists(atPath: itemsURL.path) { try fileManager.removeItem(at: itemsURL) }
            let fileKey = try legacyKey?.fileKey ?? crypto.generateAttachmentKey()
            let wrappedKey = try legacyKey?.wrappedKey ?? crypto.encryptAttachmentKey(fileKey, cipherKey: keys)
            let nameKey = try crypto.generateAttachmentKey()
            keyInfo = (fileKey, wrappedKey, nameKey)
        }
        guard let key = keyInfo else { return false }
        // Merge, not replace: a migration interrupted by a crash runs again over files it wrote.
        for (id, list) in legacy {
            let known = Set((changes[id] ?? []).map(\.id))
            changes[id, default: []].append(contentsOf: list.filter { !known.contains($0.id) })
        }

        let candidate = Opened(epoch: started, accountID: account, cryptoGeneration: generation, fileKey: key.fileKey,
                               wrappedKey: key.wrappedKey, nameKey: key.nameKey, changes: changes)
        // The key file names every item file; only once it is on disk may the history be used,
        // otherwise item files written now could never be read again. On failure `opened`
        // stays nil and the next call retries from the start.
        if writesKeyFile { try writeKeyFile(for: candidate) }
        opened = candidate
        epoch.bind(account, epoch: started)
        let pruned = pruneAll()
        try persist(pruned.union(legacy.keys))
        if fileManager.fileExists(atPath: legacyURL.path) { try fileManager.removeItem(at: legacyURL) }
        return true
    }

    /// Reads every item file; files that cannot be decrypted or do not belong here are deleted.
    private func readItemFiles(in itemsURL: URL, account: String, fileKey: Data,
                               nameKey: Data) -> [String: [ItemFieldChange]] {
        let fileManager = FileManager.default
        guard let files = try? fileManager.contentsOfDirectory(at: itemsURL, includingPropertiesForKeys: nil) else { return [:] }
        var changes: [String: [ItemFieldChange]] = [:]
        for file in files {
            do {
                let payload = try JSONDecoder().decode(ItemPayload.self,
                                                       from: crypto.decryptData(Data(contentsOf: file), attachmentKey: fileKey))
                guard payload.accountID == account,
                      file.lastPathComponent == Self.itemFileName(for: payload.itemID, nameKey: nameKey) else {
                    throw CocoaError(.fileReadCorruptFile)
                }
                changes[payload.itemID] = payload.changes
            } catch {
                logger.error("Item history file unreadable; removing it: \(String(describing: type(of: error)), privacy: .public)")
                do { try fileManager.removeItem(at: file) } catch {
                    logger.error("Unreadable item history file could not be removed: \(String(describing: type(of: error)), privacy: .public)")
                }
            }
        }
        return changes
    }

    /// Applies the per-item and age limits to every item. Returns the items that changed.
    private func pruneAll() -> Set<String> {
        guard var state = opened else { return [] }
        var changed = Set<String>()
        for (id, list) in state.changes {
            let kept = pruned(list)
            if kept.count != list.count {
                changed.insert(id)
                state.changes[id] = kept.isEmpty ? nil : kept
            }
        }
        opened = state
        return changed.union(enforceTotalSize())
    }

    private func pruned(_ list: [ItemFieldChange]) -> [ItemFieldChange] {
        let cutoff = now().addingTimeInterval(-Limits.maxAge)
        var kept = list.filter { $0.date >= cutoff }.sorted { $0.date < $1.date }
        if kept.count > Limits.changesPerItem { kept.removeFirst(kept.count - Limits.changesPerItem) }
        return kept
    }

    /// Drops the oldest changes across all items while the history is over `maxTotalBytes`.
    /// Returns the items that lost changes.
    private func enforceTotalSize() -> Set<String> {
        guard var state = opened else { return [] }
        var total = state.changes.values.reduce(0) { $0 + $1.reduce(0) { $0 + Self.estimatedSize($1) } }
        guard total > Limits.maxTotalBytes else { return [] }
        let oldestFirst = state.changes.values.flatMap { $0 }.sorted { $0.date < $1.date }
        var drop: Set<UUID> = []
        var affected = Set<String>()
        for change in oldestFirst where total > Limits.maxTotalBytes {
            drop.insert(change.id)
            affected.insert(change.itemID)
            total -= Self.estimatedSize(change)
        }
        for id in affected {
            let kept = (state.changes[id] ?? []).filter { !drop.contains($0.id) }
            state.changes[id] = kept.isEmpty ? nil : kept
        }
        opened = state
        return affected
    }

    nonisolated private static func estimatedSize(_ change: ItemFieldChange) -> Int {
        // JSON keys, UUID, dates and flags are roughly 200 bytes per change.
        200 + change.itemID.utf8.count + change.fieldKey.utf8.count + change.label.utf8.count
            + (change.oldValue?.utf8.count ?? 0)
    }

    private func accountDirectory(for state: Opened) throws -> URL {
        let directory = try location.directory
            .appendingPathComponent(Self.directoryName(for: state.accountID), isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true,
                                               attributes: [.posixPermissions: 0o700])
        return directory
    }

    private func writeKeyFile(for state: Opened) throws {
        let plaintext = try JSONEncoder().encode(KeyPayload(accountID: state.accountID, nameKey: state.nameKey))
        let envelope = Envelope(version: 2, wrappedKey: state.wrappedKey,
                                payload: try crypto.encryptData(plaintext, attachmentKey: state.fileKey))
        try Self.write(JSONEncoder().encode(envelope),
                       to: accountDirectory(for: state).appendingPathComponent(Limits.keyFileName))
    }

    /// Applies the limits to `itemIDs`, then rewrites only the item files that changed.
    private func persist(_ itemIDs: Set<String>) throws {
        guard !itemIDs.isEmpty, var state = opened else { return }
        for id in itemIDs {
            guard let list = state.changes[id] else { continue }
            let kept = pruned(list)
            state.changes[id] = kept.isEmpty ? nil : kept
        }
        opened = state
        let dirty = itemIDs.union(enforceTotalSize())
        guard let current = opened else { return }
        let items = try accountDirectory(for: current).appendingPathComponent(Limits.itemsDirectoryName, isDirectory: true)
        try FileManager.default.createDirectory(at: items, withIntermediateDirectories: true,
                                               attributes: [.posixPermissions: 0o700])
        for id in dirty {
            let url = items.appendingPathComponent(Self.itemFileName(for: id, nameKey: current.nameKey))
            guard let list = current.changes[id], !list.isEmpty else {
                if FileManager.default.fileExists(atPath: url.path) { try FileManager.default.removeItem(at: url) }
                continue
            }
            let plaintext = try JSONEncoder().encode(ItemPayload(accountID: current.accountID, itemID: id, changes: list))
            try Self.write(crypto.encryptData(plaintext, attachmentKey: current.fileKey), to: url)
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
