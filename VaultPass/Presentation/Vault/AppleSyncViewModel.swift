import Combine
import Foundation
import os
import SwiftUI

/// "Sync with Apple Passwords": one guided run of receive → review → save → send.
///
/// macOS lets neither direction happen without the user: Passwords starts the transfer to
/// VaultPass, and macOS asks for approval before VaultPass's items reach Passwords. This model does the
/// rest, and records each step before taking it, so a cancel, lock, quit or crash leaves a
/// state the next run explains and repeats safely:
///   - links are written only once each side holds the value: after a save for Passwords'
///     changes, and on the next receive for VaultPass's (a send is "sent, to be confirmed")
///   - a save goes ahead only while the VaultPass item still has the reviewed revision, and the
///     server refuses a stale revision as well
///   - nothing is deleted without a choice per item, and nothing is ever deleted in Passwords
@MainActor
final class AppleSyncViewModel: ObservableObject {
    private static let logger = Logger(subsystem: "com.vaultpass", category: "AppleSync")
    enum Step: Equatable { case overview, waiting, review, readyToSend, finished }
    enum Side: Hashable { case vaultpass, apple }
    /// Choices for rows that are not applied by selecting them.
    enum Resolution: Hashable {
        case linkTo(String), importAsNew, sendAgain, unlink, moveToTrash, recreate
    }

    @Published private(set) var step = Step.overview
    @Published private(set) var status: AppleSyncStatus?
    @Published private(set) var rows: [AppleSyncRow] = []
    @Published var selection: Set<String> = []
    @Published var resolutions: [String: Resolution] = [:]
    @Published private(set) var sides: [String: [AppleSyncFieldGroup: Side]] = [:]
    @Published private(set) var revealed: Set<String> = []
    @Published private(set) var busy = false
    @Published private(set) var completed = 0
    @Published private(set) var total = 0
    @Published private(set) var message: String?
    @Published private(set) var errorMessage: String?
    @Published private(set) var sourceName: String?
    @Published private(set) var sourceWarning: String?
    @Published var sourceConfirmed = true
    @Published private(set) var needsMasterPassword = false
    @Published private(set) var masterPasswordError: String?
    @Published private(set) var reminder = AppleSyncReminder.off
    @Published private(set) var reminderNotice: String?
    @Published private(set) var readOnly = false
    @Published private(set) var sendCount = 0
    /// The sync record cannot be used (damaged, or its key is gone); only Start Over helps.
    @Published private(set) var needsStartOver = false

    /// True while a transfer from Passwords belongs to this sync, also after a relaunch.
    var isWaitingForTransfer: Bool { step == .waiting || (step == .overview && persistedWaiting) }

    private let vault: any VaultRepository
    private let service: any CredentialExchangeService
    private let exporter: any ExportCredentialsUseCase
    private let create: any CreateVaultItemUseCase
    private let merger: (any CredentialImportPasskeyMerging)?
    private let store: any AppleSyncStateStore
    private let destination: @MainActor () -> CredentialExchangeDestination?
    private let verifyPassword: (@MainActor (Data) async throws -> Void)?
    private let reminders: (any AppleSyncReminderScheduling)?

    private enum Pending { case save, send, reveal(String) }
    private var afterVerification: Pending?
    private var repromptVerified = false
    private var persistedWaiting = false
    private var runToken = UUID()
    private var operation: Task<Void, Never>?
    private var attemptID = UUID()
    /// The account this run belongs to, captured when it starts; nil between runs.
    private var scope: String?
    private var generation: UInt64 = 0
    private var hasher: (any AppleSyncKeyedHasher)?
    private var receivedSource: CredentialExchangeSource?
    // In memory for one run only; cleared on finish, cancel and lock.
    private var incoming: [String: AppleSyncIncomingItem] = [:]
    private var drafts: [String: DraftVaultItem] = [:]
    private var vaultpassItems: [String: VaultItem] = [:]
    private var linkRefreshes: [AppleSyncLink] = []
    private var sendQueue: [String] = []
    private var collections: [OrgCollection] = []
    /// What each finished row wrote, so a save retried after a failure never writes it twice.
    private var outcomes: [String: RowOutcome] = [:]

    private struct RowOutcome {
        /// Item ID → new link; a nil value removes the link.
        var links: [String: AppleSyncLink?] = [:]
        var queue: [String] = []
        var saved = 0
    }

    /// A transfer is started in Passwords right after Start; an older wait is stale.
    private static let waitLifetime: TimeInterval = 60 * 60

    init(vault: any VaultRepository, service: any CredentialExchangeService, exporter: any ExportCredentialsUseCase,
         create: any CreateVaultItemUseCase, merger: (any CredentialImportPasskeyMerging)?, store: any AppleSyncStateStore,
         destination: @escaping @MainActor () -> CredentialExchangeDestination?,
         verifyPassword: (@MainActor (Data) async throws -> Void)? = nil,
         reminders: (any AppleSyncReminderScheduling)? = nil) {
        self.vault = vault
        self.service = service
        self.exporter = exporter
        self.create = create
        // The vault repository adds passkeys to existing logins when it can.
        self.merger = merger ?? (vault as? any CredentialImportPasskeyMerging)
        self.store = store
        self.destination = destination
        self.verifyPassword = verifyPassword
        self.reminders = reminders
    }

    // MARK: Status

    /// Reloads the status between syncs and reschedules the reminder. With `onlyIfUsed` (the
    /// default, run after every unlock and vault sync) an account that never synced costs one
    /// file-existence check: no decoding, no Keychain, no item scan.
    func refresh(onlyIfUsed: Bool = true) async {
        readOnly = await vault.isReadOnly()
        let current = destination()?.scope
        // Another account signed in: nothing of the previous account's run may continue.
        if let scope, scope != current { accountChanged() }
        guard let current else { status = nil; return }
        // `||` cannot take an async operand.
        let used = onlyIfUsed ? await store.exists(scope: current) : true
        guard used else {
            status = nil
            persistedWaiting = false
            return
        }
        do {
            let state = try await store.load(scope: current)
            reminder = state.reminder
            if let attempt = state.attempt, attempt.phase == .waitingForTransfer,
               Date().timeIntervalSince(attempt.updatedAt) < Self.waitLifetime, step == .overview {
                persistedWaiting = true
                attemptID = attempt.id
                scope = current
            } else if step == .overview {
                persistedWaiting = false
            }
            let hasher = try await store.hasher(scope: current)
            let items = try await vault.allItems()
            let collections = try await vault.collections()
            let computed = await Task.detached(priority: .utility) {
                AppleSyncPlanner.status(vaultpass: items, collections: collections, state: state, hasher: hasher)
            }.value
            status = computed
            needsStartOver = false
            await reschedule(state, waiting: computed.waitingToSend)
        } catch { show(error) }
    }

    /// Clears the unusable record (every account's, since they share the key) after the user
    /// chose to; the next sync rebuilds the links from equal items and asks about the rest.
    func startOver() {
        guard !busy else { return }
        run {
            try await self.store.clearAll()
            self.needsStartOver = false
            self.message = "The sync record was cleared. The next sync compares everything again."
            await self.refresh(onlyIfUsed: false)
        }
    }

    func setReminder(_ value: AppleSyncReminder) {
        guard !busy else { return }
        run {
            if value != .off, let reminders = self.reminders, !(await reminders.requestPermission()) {
                self.reminderNotice = "Notifications for VaultPass are off. Turn them on in System Settings › Notifications."
            } else {
                self.reminderNotice = nil
            }
            guard let scope = self.destination()?.scope else { throw CredentialExchangeError.unavailable }
            var state = try await self.store.load(scope: scope)
            state.reminder = value
            try await self.store.save(state, scope: scope)
            self.reminder = value
            await self.reschedule(state, waiting: self.status?.waitingToSend ?? 0)
        }
    }

    private func reschedule(_ state: AppleSyncState, waiting: Int) async {
        guard let reminders else { return }
        let date = state.reminder.nextDate(lastSync: state.lastSync, waiting: waiting, now: Date(), calendar: .current)
        if !(await reminders.schedule(at: date, waiting: waiting)) {
            reminderNotice = "VaultPass could not schedule the reminder. Allow notifications for VaultPass in System Settings › Notifications."
        }
    }

    // MARK: Steps

    func start() {
        guard !busy else { return }
        errorMessage = nil
        message = nil
        guard !readOnly else {
            errorMessage = "Unlock a writable, online vault to sync with Apple Passwords."
            return
        }
        guard let account = destination()?.scope else {
            errorMessage = CredentialExchangeError.unavailable.localizedDescription
            return
        }
        clearRun()
        scope = account
        attemptID = UUID()
        step = .waiting
        run {
            try await self.requireWritable()
            // A missing digest key shows now, before the user goes to Passwords.
            _ = try await self.store.hasher(scope: account)
            try await self.record(.waitingForTransfer)
        }
    }

    /// The transfer Passwords started; called instead of the plain import while waiting.
    func receive(token: UUID) {
        guard isWaitingForTransfer, !busy else { return }
        step = .waiting
        persistedWaiting = false
        run {
            // The run belongs to the account that started it.
            guard let scope = self.scope, self.destination()?.scope == scope else {
                self.accountChanged()
                throw CredentialExchangeError.destinationChanged
            }
            try await self.requireWritable()
            self.generation = await self.vault.sessionGeneration
            let batch = try await self.service.receive(token: token)
            try await self.record(.reviewing)
            let state = try await self.store.load(scope: scope)
            let hasher = try await self.store.hasher(scope: scope)
            let items = try await self.vault.allItems()
            let collections = try await self.vault.collections()
            try await self.checkSession()
            var incoming: [AppleSyncIncomingItem] = []
            for draft in batch.drafts {
                incoming.append(AppleSyncIncomingItem(id: draft.id, item: VaultItem(draft),
                                                      exchangeKey: batch.origins[draft.id]?.sourceKey))
                self.drafts[draft.id] = draft
            }
            let plan = await Task.detached(priority: .userInitiated) {
                AppleSyncPlanner.plan(vaultpass: items, collections: collections, incoming: incoming, state: state,
                                      hasher: hasher)
            }.value
            try Task.checkCancellation()
            self.hasher = hasher
            self.incoming = Dictionary(incoming.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
            self.vaultpassItems = Dictionary(items.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
            self.collections = collections
            self.linkRefreshes = plan.linkRefreshes
            self.rows = plan.rows.sorted { Self.order($0.kind) == Self.order($1.kind)
                ? $0.title.localizedStandardCompare($1.title) == .orderedAscending : Self.order($0.kind) < Self.order($1.kind) }
            self.selection = Set(self.rows.filter {
                [.newFromApple, .update, .newInVaultPass].contains($0.kind) && !$0.needsMasterPassword
            }.map(\.id))
            self.checkSource(batch.source, known: state.exporterIdentifier)
            if !batch.pending.isEmpty {
                self.message = "\(batch.pending.count) items from Passwords could not be read and are not part of this sync."
            }
            self.step = .review
        }
    }

    private func checkSource(_ source: CredentialExchangeSource, known: String?) {
        receivedSource = source
        sourceName = source.displayName
        if let known, !known.isEmpty, known != source.identifier {
            sourceWarning = "This transfer came from \(source.displayName), not the app of earlier syncs. Continue only if it is Apple Passwords."
        } else if (known ?? "").isEmpty, !source.displayName.localizedCaseInsensitiveContains("Passwords") {
            sourceWarning = "This transfer came from \(source.displayName). Continue only if it is Apple Passwords."
        } else {
            sourceWarning = nil
        }
        sourceConfirmed = sourceWarning == nil
    }

    private static func order(_ kind: AppleSyncRow.Kind) -> Int {
        switch kind {
        case .conflict: 0
        case .possibleDuplicate: 1
        case .missingInApple: 2
        case .missingInVaultPass: 3
        case .held: 4
        case .update: 5
        case .newFromApple: 6
        case .newInVaultPass: 7
        case .unchanged: 8
        }
    }

    // MARK: Review

    func choose(_ side: Side, for group: AppleSyncFieldGroup, in row: AppleSyncRow) {
        sides[row.id, default: [:]][group] = side
        if decided(row) { selection.insert(row.id) }
    }

    func side(for group: AppleSyncFieldGroup, in row: AppleSyncRow) -> Side? { sides[row.id]?[group] }

    /// Groups that need a side: a conflict's, or the differences of a pair linked by hand.
    func choiceGroups(_ row: AppleSyncRow) -> [AppleSyncFieldGroup] {
        if row.kind == .conflict { return row.conflicts }
        guard row.kind == .possibleDuplicate, case .linkTo(let id)? = resolutions[row.id],
              let vaultpass = vaultpassItems[id].flatMap(AppleSyncFields.init),
              let apple = row.incomingID.flatMap({ incoming[$0] }).flatMap({ AppleSyncFields($0.item) }) else { return [] }
        return AppleSyncPlanner.differences(vaultpass, apple)
    }

    private func decided(_ row: AppleSyncRow) -> Bool {
        choiceGroups(row).allSatisfy { sides[row.id]?[$0] != nil }
    }

    func candidateName(_ id: String) -> String { vaultpassItems[id]?.name ?? "VaultPass item" }

    /// A value for the side-by-side view; nil for a secret not revealed yet. A VaultPass secret the
    /// user's organization hides is never shown, whichever row asks for it.
    func value(row: AppleSyncRow, group: AppleSyncFieldGroup, side: Side) -> String? {
        if side == .vaultpass, group.isSecret, let item = item(row, .vaultpass), !item.canViewPassword(in: collections) {
            return "Hidden by your organization"
        }
        guard !group.isSecret || revealed.contains(Self.key(row, group, side)) else { return nil }
        guard let fields = item(row, side).flatMap(AppleSyncFields.init) else { return "" }
        switch group {
        case .sites: return fields[.sites].replacingOccurrences(of: "\n", with: ", ")
        case .passkeys:
            let count = fields[.passkeys].isEmpty ? 0 : fields[.passkeys].split(separator: "\n").count
            return count == 1 ? "1 passkey" : "\(count) passkeys"
        default: return fields[group]
        }
    }

    func reveal(row: AppleSyncRow, group: AppleSyncFieldGroup, side: Side) {
        let key = Self.key(row, group, side)
        guard side == .vaultpass, let item = item(row, .vaultpass) else {
            revealed.insert(key)
            return
        }
        guard item.canViewPassword(in: collections) else { return }
        if item.reprompt != 0, !repromptVerified { ask(.reveal(key)) } else { revealed.insert(key) }
    }

    func hide(row: AppleSyncRow, group: AppleSyncFieldGroup, side: Side) {
        revealed.remove(Self.key(row, group, side))
    }

    private func item(_ row: AppleSyncRow, _ side: Side) -> VaultItem? {
        switch side {
        case .apple: return row.incomingID.flatMap { incoming[$0]?.item }
        case .vaultpass:
            if case .linkTo(let id)? = resolutions[row.id] { return vaultpassItems[id] }
            return (row.itemID ?? row.candidates.first).flatMap { vaultpassItems[$0] }
        }
    }

    private static func key(_ row: AppleSyncRow, _ group: AppleSyncFieldGroup, _ side: Side) -> String {
        "\(row.id)|\(group.rawValue)|\(side == .vaultpass ? "p" : "a")"
    }

    // MARK: Save

    func save() {
        guard step == .review, !busy else { return }
        guard sourceConfirmed else {
            errorMessage = "Confirm that this transfer came from Apple Passwords."
            return
        }
        if !repromptVerified, rows.contains(where: { applies($0) && asksForPassword($0) }) {
            ask(.save)
            return
        }
        run { try await self.performSave() }
    }

    private func applies(_ row: AppleSyncRow) -> Bool {
        selection.contains(row.id) || resolutions[row.id] != nil
    }

    /// The row's own item, or the item the user links it to by hand, asks for the master password.
    private func asksForPassword(_ row: AppleSyncRow) -> Bool {
        row.needsMasterPassword || (item(row, .vaultpass)?.reprompt ?? 0) != 0 && resolutions[row.id] != nil
    }

    private struct ChangedDuringReview: Error {}

    private func performSave() async throws {
        guard let scope, let hasher, destination()?.scope == scope else { throw CredentialExchangeError.destinationChanged }
        try await checkSession()
        let collections = try await vault.collections()
        var state = try await store.load(scope: scope)
        var links = Dictionary(state.links.map { ($0.itemID, $0) }, uniquingKeysWith: { first, _ in first })
        for refreshed in linkRefreshes { links[refreshed.itemID] = refreshed }
        var queue: [String] = []
        var saved = 0
        // Rows finished by an earlier attempt of this save: their writes are done, only their
        // links and sends count again.
        for outcome in outcomes.values {
            for (id, link) in outcome.links { links[id] = link }
            queue += outcome.queue
            saved += outcome.saved
        }
        try await record(.saving, into: &state, links: links)
        var changed = 0, failed = 0, unresolved = 0, passkeysNotAdded = 0
        let work = rows.filter { outcomes[$0.id] == nil }
        total = work.count
        completed = 0
        var lastFlush = Date()
        do {
            for row in work {
                try await checkSession()
                var outcome = RowOutcome()
                var done = true
                do {
                    switch (row.kind, resolutions[row.id]) {
                    case (.newFromApple, _) where selection.contains(row.id),
                         (.possibleDuplicate, .importAsNew?):
                        let created = try await createFromApple(row)
                        outcome.links[created.id] = savedLink(created, row: row, sendGroups: [], previous: nil, hasher: hasher)
                        outcome.saved = 1
                    case (.update, _) where selection.contains(row.id),
                         (.conflict, _) where selection.contains(row.id) && decided(row):
                        let chosen = sides[row.id] ?? [:]
                        let toVaultPass = Set(row.toVaultPass + row.conflicts.filter { chosen[$0] == .apple })
                        let toApple = row.toApple + row.conflicts.filter { chosen[$0] == .vaultpass }
                        guard let itemID = row.itemID else { throw CredentialExchangeError.invalidData }
                        let (written, missing) = try await write(row, itemID: itemID, toVaultPass: toVaultPass, sends: !toApple.isEmpty,
                                                                 collections: collections)
                        passkeysNotAdded += missing
                        outcome.links[itemID] = savedLink(written, row: row, sendGroups: toApple, previous: links[itemID], hasher: hasher)
                        if !toApple.isEmpty { outcome.queue = [itemID] }
                        if !toVaultPass.isEmpty { outcome.saved = 1 }
                    case (.newInVaultPass, _) where selection.contains(row.id):
                        if let itemID = row.itemID { outcome.queue = [itemID] }
                    case (.possibleDuplicate, .linkTo(let itemID)?) where decided(row):
                        let chosen = sides[row.id] ?? [:]
                        let groups = choiceGroups(row)
                        var toVaultPass = Set(groups.filter { chosen[$0] == .apple })
                        var toApple = groups.filter { chosen[$0] == .vaultpass }
                        let (vaultpassKeys, appleKeys) = passkeySets(vaultpass: vaultpassItems[itemID], row: row)
                        if !appleKeys.subtracting(vaultpassKeys).isEmpty { toVaultPass.insert(.passkeys) }
                        if !vaultpassKeys.subtracting(appleKeys).isEmpty { toApple.append(.passkeys) }
                        // Checks permission and the reviewed revision before linking, even when
                        // nothing is written: linking decides what is sent later.
                        let (written, missing) = try await write(row, itemID: itemID, toVaultPass: toVaultPass, sends: !toApple.isEmpty,
                                                                 collections: collections)
                        passkeysNotAdded += missing
                        outcome.links[itemID] = savedLink(written, row: row, sendGroups: toApple, previous: nil, hasher: hasher)
                        if !toApple.isEmpty { outcome.queue = [itemID] }
                        outcome.saved = 1
                    case (.missingInApple, .sendAgain?):
                        if let itemID = row.itemID { outcome.queue = [itemID] }
                    case (.missingInApple, .unlink?), (.missingInVaultPass, .unlink?):
                        if let itemID = row.itemID { outcome.links.updateValue(nil, forKey: itemID) }
                    case (.missingInApple, .moveToTrash?):
                        guard let itemID = row.itemID else { throw CredentialExchangeError.invalidData }
                        // Never trash an item edited after the review.
                        let existing = try await vault.itemDetail(id: itemID)
                        guard existing.revisionDate == row.reviewedRevision, !existing.isDeleted else { throw ChangedDuringReview() }
                        try await vault.deleteItem(id: itemID)
                        outcome.links.updateValue(nil, forKey: itemID)
                    case (.missingInVaultPass, .recreate?):
                        let created = try await createFromApple(row)
                        if let old = row.itemID { outcome.links.updateValue(nil, forKey: old) }
                        outcome.links[created.id] = savedLink(created, row: row, sendGroups: [], previous: nil, hasher: hasher)
                        outcome.saved = 1
                    case (.held, _), (.conflict, _), (.possibleDuplicate, _), (.missingInApple, _), (.missingInVaultPass, _):
                        done = false
                        unresolved += 1
                    default:
                        done = false
                    }
                    if done {
                        outcomes[row.id] = outcome
                        for (id, link) in outcome.links { links[id] = link }
                        queue += outcome.queue
                        saved += outcome.saved
                    }
                } catch is ChangedDuringReview {
                    changed += 1
                    unresolved += 1
                } catch is CancellationError {
                    throw CancellationError()
                } catch {
                    // A lock or loss of write access stops the run; anything else fails this item only.
                    try await checkSession()
                    failed += 1
                    unresolved += 1
                }
                completed += 1
                // Bounded loss on a crash: at most a few seconds of saved items lack their link,
                // and the next run links them again by their now equal values. Time-based, so a
                // large vault is not rewritten after every few items.
                if Date().timeIntervalSince(lastFlush) > 2 {
                    try await flush(links, into: &state)
                    lastFlush = Date()
                }
            }
        } catch {
            // Keep the links of what was written before the stop. If even that fails, the
            // stop itself is what the user must learn; `outcomes` keeps a retry from writing again.
            do { try await flush(links, into: &state) } catch { Self.logger.error("Apple Passwords sync links could not be saved after a stop") }
            throw error
        }
        state.links = links.values.sorted { $0.itemID < $1.itemID }
        state.openReview = unresolved
        state.lastSync = Date()
        if (state.exporterIdentifier ?? "").isEmpty, let identifier = receivedSource?.identifier, !identifier.isEmpty {
            state.exporterIdentifier = identifier
        }
        try await record(queue.isEmpty ? .finished : .readyToSend, into: &state, links: links)
        sendQueue = queue
        sendCount = queue.count
        var parts = ["Saved \(saved) changes from Passwords."]
        if changed > 0 { parts.append("\(changed) items changed in VaultPass during the review and were not overwritten; sync again to review them.") }
        if failed > 0 { parts.append("\(failed) items could not be saved.") }
        if passkeysNotAdded > 0 { parts.append("\(passkeysNotAdded) passkeys could not be added.") }
        if unresolved > 0 { parts.append("\(unresolved) items are left for review.") }
        message = parts.joined(separator: " ")
        if queue.isEmpty {
            finishRun()
        } else {
            step = .readyToSend
        }
    }

    private func createFromApple(_ row: AppleSyncRow) async throws -> VaultItem {
        guard let id = row.incomingID, let draft = drafts[id] else { throw CredentialExchangeError.invalidData }
        return try await create.execute(draft: draft)
    }

    /// Writes Passwords' values for `toVaultPass` into the item, after checking it is unchanged and
    /// that the user may edit it (when writing) and see its password (when it will be sent).
    private func write(_ row: AppleSyncRow, itemID: String, toVaultPass: Set<AppleSyncFieldGroup>, sends: Bool,
                       collections: [OrgCollection]) async throws -> (VaultItem, Int) {
        let existing = try await vault.itemDetail(id: itemID)
        guard let reviewed = row.reviewedRevision ?? vaultpassItems[itemID]?.revisionDate,
              existing.revisionDate == reviewed, !existing.isDeleted else { throw ChangedDuringReview() }
        guard !sends || existing.canViewPassword(in: collections) else { throw VaultAccessError.readOnly }
        guard !toVaultPass.isEmpty else { return (existing, 0) }
        guard existing.canEdit(in: collections) else { throw VaultAccessError.readOnly }
        guard let apple = row.incomingID.flatMap({ incoming[$0]?.item }) else { throw CredentialExchangeError.invalidData }
        var result = existing
        let plain = toVaultPass.subtracting([.passkeys])
        if !plain.isEmpty {
            result = try await vault.update(DraftVaultItem(AppleSyncPlanner.applying(plain, from: apple, to: existing)))
        }
        guard toVaultPass.contains(.passkeys) else { return (result, 0) }
        guard let merger, let id = row.incomingID, let draft = drafts[id] else {
            return (result, apple.passkeyCount)
        }
        do {
            result = try await merger.mergeImportedPasskeys(from: draft, into: itemID)
            return (result, 0)
        } catch is CancellationError {
            throw CancellationError()
        } catch {
            // The other values are saved; only the passkeys are reported missing.
            try await checkSession()
            return (result, apple.passkeyCount)
        }
    }

    private func passkeySets(vaultpass: VaultItem?, row: AppleSyncRow) -> (Set<Substring>, Set<Substring>) {
        let vaultpassKeys = vaultpass.flatMap(AppleSyncFields.init).map { Set($0[.passkeys].split(separator: "\n")) } ?? []
        let appleKeys = row.incomingID.flatMap { incoming[$0] }.flatMap { AppleSyncFields($0.item) }
            .map { Set($0[.passkeys].split(separator: "\n")) } ?? []
        return (vaultpassKeys, appleKeys)
    }

    /// The link after a save: the agreed value as base, and for every group still to be sent
    /// the value Passwords has, so an unsent change is found again next time.
    private func savedLink(_ final: VaultItem, row: AppleSyncRow, sendGroups: [AppleSyncFieldGroup],
                           previous: AppleSyncLink?, hasher: any AppleSyncKeyedHasher) -> AppleSyncLink {
        let finalPrints = AppleSyncFields(final).map { AppleSyncPlanner.fingerprints($0, hasher: hasher) } ?? [:]
        var earlier = previous?.base ?? row.appleFingerprints
        for group in sendGroups { earlier[group.rawValue] = row.appleFingerprints[group.rawValue] }
        return AppleSyncLink(itemID: final.id, exchangeKey: row.exchangeKey ?? previous?.exchangeKey,
                             appleKeys: row.appleKeys.isEmpty ? previous?.appleKeys ?? [] : row.appleKeys,
                             base: AppleSyncPlanner.agreedBase(vaultpass: finalPrints, apple: row.appleFingerprints,
                                                               previous: earlier),
                             vaultpassRevision: final.revisionDate, syncedAt: Date(), pending: nil)
    }

    // MARK: Send

    func send() {
        guard step == .readyToSend, !busy, !sendQueue.isEmpty else { return }
        if !repromptVerified, sendQueue.contains(where: { (vaultpassItems[$0]?.reprompt ?? 0) != 0 }) {
            ask(.send)
            return
        }
        run { try await self.performSend() }
    }

    /// Skips the send; the changes stay waiting and are offered next time.
    func skipSend() {
        guard step == .readyToSend, !busy else { return }
        run {
            try await self.record(.finished)
            self.message = "\(self.sendCount) changes wait to be sent next time."
            self.finishRun()
        }
    }

    private func performSend() async throws {
        guard let scope, let hasher else { throw CredentialExchangeError.unavailable }
        try await checkSession()
        var state = try await store.load(scope: scope)
        let previous = Dictionary(state.links.map { ($0.itemID, $0) }, uniquingKeysWith: { first, _ in first })
        var links = previous
        let now = Date()
        for id in sendQueue {
            let item = try await vault.itemDetail(id: id)
            guard let fields = AppleSyncFields(item) else { continue }
            var link = links[id] ?? AppleSyncLink(itemID: id, exchangeKey: nil,
                appleKeys: fields.matchKeys.map { hasher.digest($0, domain: AppleSyncPlanner.matchDomain) },
                base: [:], vaultpassRevision: item.revisionDate, syncedAt: now)
            link.pending = AppleSyncPendingSend(fingerprints: AppleSyncPlanner.fingerprints(fields, hasher: hasher),
                                                attemptID: attemptID, sentAt: now, handedOff: false)
            links[id] = link
        }
        // Recorded before macOS is asked: if VaultPass stops during the hand-over, the next run
        // knows these may have arrived and confirms or offers them again, never assumes.
        try await record(.sending, into: &state, links: links)
        let ids = Set(sendQueue)
        do {
            let summary = try await exporter.execute(itemIDs: ids, repromptVerified: repromptVerified)
            for id in ids {
                if summary.exportedItemIDs.contains(id) { links[id]?.pending?.handedOff = true } else { links[id] = previous[id] }
            }
            state.lastSync = Date()
            try await record(.finished, into: &state, links: links)
            message = "Handed \(summary.exportedItems) items to macOS. If you chose Passwords, they are there now; the next sync confirms them. "
                + summary.lossDescription
            finishRun()
        } catch CredentialExchangeError.cancelled {
            try await record(.readyToSend, into: &state, links: previous)
            message = "Sending was cancelled. Nothing was sent."
        } catch CredentialExchangeError.resultUnknown {
            // Possibly sent: kept as unconfirmed, and never resent automatically.
            try await record(.finished, into: &state, links: links)
            message = "macOS did not confirm the transfer. The next sync shows what arrived in Passwords."
            finishRun()
        } catch {
            if (try? await checkSession()) != nil {
                try await record(.readyToSend, into: &state, links: previous)
            }
            throw error
        }
    }

    // MARK: Master password

    private func ask(_ action: Pending) {
        guard verifyPassword != nil else {
            errorMessage = CredentialExchangeError.reauthenticationRequired.localizedDescription
            return
        }
        afterVerification = action
        masterPasswordError = nil
        needsMasterPassword = true
    }

    /// Checks the master password once for this sync, then continues what asked for it.
    func verifyMasterPassword(_ password: Data) {
        guard let verifyPassword, !busy else { return }
        busy = true
        operation = Task {
            do {
                try await verifyPassword(password)
                busy = false
                repromptVerified = true
                needsMasterPassword = false
                let action = afterVerification
                afterVerification = nil
                switch action {
                case .save?: save()
                case .send?: send()
                case .reveal(let key)?: revealed.insert(key)
                case nil: break
                }
            } catch {
                guard !Task.isCancelled else { return }
                busy = false
                masterPasswordError = VaultBrowserViewModel.verificationMessage(for: error)
            }
        }
    }

    func cancelMasterPassword() {
        needsMasterPassword = false
        masterPasswordError = nil
        afterVerification = nil
    }

    // MARK: Ending

    /// Stops the run. Saved changes stay saved and the record says where it stopped, so a later
    /// transfer from Passwords goes to the ordinary import, not into this run.
    func cancel() {
        let runScope = scope
        let wasRunning = (step != .overview && step != .finished) || persistedWaiting
        stopRun()
        guard wasRunning, let runScope else { return }
        run { try await self.record(.stopped, scope: runScope) }
    }

    /// The window moved on: a review or a pending send ends (what was saved stays saved and
    /// unsent changes are offered next time); a sync waiting for Passwords keeps waiting.
    func leave() {
        switch step {
        case .review, .readyToSend: cancel()
        case .finished: step = .overview
        case .overview, .waiting: break
        }
    }

    /// The vault locked: drop every value held for the review at once.
    func locked() {
        endForSessionChange()
        readOnly = true
    }

    /// Another account signed in (or out): the run and its captured account end.
    func accountChanged() {
        endForSessionChange()
        status = nil
    }

    private func endForSessionChange() {
        let runScope = scope
        let wasRunning = (step != .overview && step != .finished) || persistedWaiting
        stopRun()
        guard wasRunning, let runScope else { return }
        Task {
            do {
                try await self.record(.stopped, scope: runScope)
            } catch {
                Self.logger.error("Apple Passwords sync stop could not be recorded")
                self.errorMessage = "The stopped sync could not be recorded. Open Sync with Apple Passwords and cancel it before importing."
            }
        }
    }

    private func stopRun() {
        runToken = UUID()
        operation?.cancel()
        operation = nil
        busy = false
        persistedWaiting = false
        clearRun()
        step = .overview
    }

    private func finishRun() {
        clearRun()
        step = .finished
        Task { await self.refresh() }
    }

    private func clearRun() {
        scope = nil
        hasher = nil
        collections = []
        outcomes = [:]
        receivedSource = nil
        sourceName = nil
        rows = []
        selection = []
        resolutions = [:]
        sides = [:]
        revealed = []
        incoming = [:]
        drafts = [:]
        vaultpassItems = [:]
        linkRefreshes = []
        sendQueue = []
        sendCount = 0
        repromptVerified = false
        afterVerification = nil
        needsMasterPassword = false
        masterPasswordError = nil
        sourceWarning = nil
        sourceConfirmed = true
        completed = 0
        total = 0
    }

    // MARK: Plumbing

    private func run(_ body: @escaping @MainActor () async throws -> Void) {
        let token = UUID()
        runToken = token
        operation?.cancel()
        busy = true
        errorMessage = nil
        operation = Task {
            do { try await body() } catch {
                guard runToken == token, !Task.isCancelled else { return }
                show(error)
            }
            guard runToken == token else { return }
            busy = false
        }
    }

    private func requireWritable() async throws {
        try Task.checkCancellation()
        readOnly = await vault.isReadOnly()
        guard !readOnly else { throw VaultAccessError.readOnly }
    }

    private func checkSession() async throws {
        try Task.checkCancellation()
        guard generation == (await vault.sessionGeneration) else { throw VaultError.vaultLocked }
        guard !(await vault.isReadOnly()) else { throw VaultAccessError.readOnly }
    }

    /// Records the run's phase for the account the run belongs to, never the current one by guess.
    private func record(_ phase: AppleSyncAttempt.Phase, scope runScope: String? = nil) async throws {
        guard let scope = runScope ?? scope else { throw CredentialExchangeError.unavailable }
        var state = try await store.load(scope: scope)
        stamp(phase, on: &state)
        try await store.save(state, scope: scope)
    }

    private func record(_ phase: AppleSyncAttempt.Phase, into state: inout AppleSyncState,
                        links: [String: AppleSyncLink]) async throws {
        guard let scope else { throw CredentialExchangeError.unavailable }
        state.links = links.values.sorted { $0.itemID < $1.itemID }
        stamp(phase, on: &state)
        try await store.save(state, scope: scope)
    }

    private func flush(_ links: [String: AppleSyncLink], into state: inout AppleSyncState) async throws {
        guard let scope else { return }
        state.links = links.values.sorted { $0.itemID < $1.itemID }
        try await store.save(state, scope: scope)
    }

    private func stamp(_ phase: AppleSyncAttempt.Phase, on state: inout AppleSyncState) {
        let now = Date()
        if var attempt = state.attempt, attempt.id == attemptID {
            attempt.phase = phase
            attempt.updatedAt = now
            state.attempt = attempt
        } else {
            state.attempt = AppleSyncAttempt(id: attemptID, phase: phase, startedAt: now, updatedAt: now)
        }
    }

    private func show(_ error: Error) {
        guard !(error is CancellationError) else { return }
        if let problem = error as? AppleSyncStoreError {
            needsStartOver = true
            errorMessage = problem.localizedDescription
        } else if error is VaultError {
            errorMessage = "Unlock your vault and try again. Changes saved before the lock stay saved."
        } else if let known = error as? LocalizedError, let text = known.errorDescription {
            errorMessage = text
        } else {
            errorMessage = "The sync stopped. Changes saved so far stay saved; start the sync again to continue."
        }
    }
}

private extension VaultItem {
    var passkeyCount: Int {
        guard case .login(let login) = content else { return 0 }
        return login.passkeys.count
    }
}
