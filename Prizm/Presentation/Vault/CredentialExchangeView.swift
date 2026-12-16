import Combine
import Foundation
import SwiftUI

/// Every import and export route behind one entry point: receiving through macOS from any
/// app (Apple Passwords today, 1Password when its Mac app offers it), a 1Password .1pux file,
/// Bitwarden and browser export files, sending to another app, exporting the vault to a file,
/// and the transfer history kept on this Mac.
@MainActor
final class CredentialExchangeViewModel: ObservableObject {
    enum Mode { case hub, importing, exporting, onePassword, history, appleSync, vaultFile, vaultExport }

    enum ExportFilter: String, CaseIterable, Identifiable {
        case all, changed, neverSent
        var id: String { rawValue }
        var title: String {
            switch self {
            case .all: "All items"
            case .changed: "Changed since last transfer"
            case .neverSent: "Never sent"
            }
        }
    }

    enum TagHandling: String, CaseIterable, Identifiable {
        case field, folder
        var id: String { rawValue }
        var title: String { self == .field ? "Keep as a Tags field" : "Use the first tag as folder" }
    }

    @Published var isPresented = false
    @Published private(set) var mode = Mode.hub
    @Published private(set) var preview: CredentialImportPreview? { didSet { updateReviewRows() } }
    @Published private(set) var reviewRows: [CredentialImportEntry] = []
    private var reviewSort = [ImportReviewComparator(key: .name)]
    fileprivate func sortReview(_ order: [ImportReviewComparator]) { reviewSort = order; updateReviewRows() }
    private func updateReviewRows() { reviewRows = (preview?.entries ?? []).sorted(using: reviewSort) }
    /// Chosen action per entry ID; see `options(for:)`.
    @Published var actions: [String: CredentialImportAction] = [:]
    @Published var recreateSourceFolders = false
    @Published var tagHandling = TagHandling.field
    @Published private(set) var destination: CredentialExchangeDestination?
    @Published var destinationConfirmed = false
    /// The unencrypted file just read (.1pux, plain JSON or CSV), so the user can be offered to
    /// move it to the Trash.
    @Published private(set) var importedFile: URL?
    @Published private(set) var fileTrashed = false
    /// Moves `importedFile` to the Trash through the use case that read it.
    private var trashImportedFile: (@MainActor (URL) async throws -> Void)?

    // Vault file import: a protected file asks for its password before the review.
    @Published private(set) var pendingVaultFile: URL?
    @Published private(set) var filePasswordNeeded = false
    @Published private(set) var filePasswordError: String?

    // Vault export: format, file password, warning for plain text, then the master password.
    @Published var vaultExportFormat = VaultExportFormat.passwordProtectedJSON {
        didSet {
            guard vaultExportFormat != oldValue else { return }
            plainExportConfirmed = false
            needsMasterPassword = false
            exportPasswordError = nil
            wipeExportPassword()
        }
    }
    @Published var confirmingPlainExport = false
    @Published private(set) var exportPasswordError: String?
    private var plainExportConfirmed = false
    /// The checked file password, held from the check until the export ends.
    private var exportFilePassword: Data?
    /// Shows the save panel. Set by the App layer, which owns AppKit; nil hides the export.
    var chooseExportDestination: (@MainActor (String) -> URL?)?
    /// Set when the selection adds passkeys to existing logins and the user has not confirmed.
    @Published var confirmingPasskeyMerge = false
    private var passkeyMergeConfirmed = false

    @Published private(set) var exportItems: [VaultItem] = []
    /// Shown when the selection contains master-password re-prompt items and the password has
    /// not been entered for this export.
    @Published private(set) var needsMasterPassword = false
    @Published private(set) var masterPasswordError: String?
    /// Valid for one export only; cleared when it ends or the sheet closes.
    private var repromptVerified = false
    @Published private(set) var exportStatus: [String: CredentialTransferStatus] = [:]
    @Published var exportFilter = ExportFilter.all { didSet { preselectForFilter() } }
    @Published var exportSearch = ""
    @Published private(set) var history: [CredentialTransferRecord] = []
    /// Shown when the history cannot be read or written; transfers still work without it.
    @Published private(set) var historyNotice: String?

    @Published private(set) var folders: [Folder] = []
    @Published var selection = Set<String>()
    @Published var folderID: String?
    @Published private(set) var organizations: [Organization] = []
    @Published private(set) var collections: [OrgCollection] = []
    @Published var organizationID: String?
    @Published var collectionIDs = Set<String>()
    @Published private(set) var busy = false
    @Published private(set) var completed = 0
    @Published private(set) var total = 0
    @Published private(set) var message: String?
    @Published private(set) var errorMessage: String?
    @Published private(set) var readOnly = true

    private let vault: any VaultRepository
    private let importer: any ImportCredentialsUseCase
    private let exporter: any ExportCredentialsUseCase
    private let create: any CreateVaultItemUseCase
    private let onePassword: (any ImportOnePasswordFileUseCase)?
    private let historyStore: (any CredentialTransferHistoryStore)?
    private let currentDestination: @MainActor () -> CredentialExchangeDestination?
    private let availability: @MainActor () -> String?
    private let merger: (any CredentialImportPasskeyMerging)?
    private let verifyPassword: (@MainActor (Data) async throws -> Void)?
    private let vaultFiles: (any ImportVaultFileUseCase)?
    private let vaultExport: (any ExportVaultFileUseCase)?
    private var operation: Task<Void, Never>?
    var onImportCompleted: (() -> Void)?
    /// The guided two-way sync; nil where it is not offered.
    let appleSync: AppleSyncViewModel?

    init(vault: any VaultRepository, importer: any ImportCredentialsUseCase,
         exporter: any ExportCredentialsUseCase, create: any CreateVaultItemUseCase,
         onePassword: (any ImportOnePasswordFileUseCase)? = nil,
         history: (any CredentialTransferHistoryStore)? = nil,
         destination: @escaping @MainActor () -> CredentialExchangeDestination? = { nil },
         availability: @escaping @MainActor () -> String? = { nil },
         merger: (any CredentialImportPasskeyMerging)? = nil,
         verifyPassword: (@MainActor (Data) async throws -> Void)? = nil,
         appleSync: AppleSyncViewModel? = nil,
         vaultFiles: (any ImportVaultFileUseCase)? = nil,
         vaultExport: (any ExportVaultFileUseCase)? = nil) {
        self.appleSync = appleSync
        self.vaultFiles = vaultFiles
        self.vaultExport = vaultExport
        self.vault = vault
        self.importer = importer
        self.exporter = exporter
        self.create = create
        self.onePassword = onePassword
        self.historyStore = history
        self.currentDestination = destination
        self.availability = availability
        // The vault repository adds passkeys to existing logins when it can.
        self.merger = merger ?? (vault as? any CredentialImportPasskeyMerging)
        self.verifyPassword = verifyPassword
    }

    var canReadOnePasswordFiles: Bool { onePassword != nil }
    var canImportVaultFiles: Bool { vaultFiles != nil }
    /// An export always re-checks the master password and needs a save panel.
    var canExportVault: Bool { vaultExport != nil && verifyPassword != nil && chooseExportDestination != nil }
    var keepsHistory: Bool { historyStore != nil }
    var canAddPasskeysToExisting: Bool { merger != nil }
    /// Nil when this build can take part in credential transfers. Checked once: it reads the
    /// app's own signature, which does not change while it runs.
    lazy var availabilityProblem: String? = availability()

    var canProceed: Bool {
        guard !busy, !readOnly, !selection.isEmpty else { return false }
        switch mode {
        case .exporting:
            return selection.count <= CredentialExchangeLimits.maximumExportItems
        case .importing:
            return preview != nil && (organizationID == nil || !collectionIDs.isEmpty)
                && (destination == nil || destinationConfirmed)
        case .hub, .onePassword, .history, .appleSync, .vaultFile, .vaultExport:
            return false
        }
    }

    // MARK: - Export review

    var exportSummary: String {
        Self.exportSummary(items: exportItems.filter { selection.contains($0.id) && !$0.isDeleted })
    }

    static func exportSummary(items: [VaultItem]) -> String {
        var logins = 0, cards = 0, notes = 0, identities = 0, keys = 0, passkeys = 0
        for item in items where !item.isDeleted {
            switch item.content {
            case .login(let login): logins += 1; passkeys += login.passkeys.count
            case .card: cards += 1
            case .secureNote: notes += 1
            case .identity: identities += 1
            case .sshKey: keys += 1
            }
        }
        let attachments = items.filter { !$0.isDeleted }.reduce(0) { $0 + $1.attachments.count }
        return "Exports: \(logins) logins, \(cards) cards, \(notes) secure notes, \(identities) identities, \(keys) SSH keys and \(passkeys) passkeys. Skips: \(attachments) attachments. Anything that cannot be converted is listed after the export."
    }

    /// National identification numbers (resident registration, My Number, a US SSN…) are sent
    /// like any other value, so the review says so before anything leaves Prizm.
    static func containsNationalNumber(_ item: VaultItem) -> Bool {
        let fields: [CustomField]
        switch item.content {
        case .identity(let identity):
            if identity.ssn?.isEmpty == false { return true }
            fields = identity.customFields
        case .login(let login): fields = login.customFields
        case .card(let card): fields = card.customFields
        case .secureNote(let note): fields = note.customFields
        case .sshKey(let key): fields = key.customFields
        }
        return fields.contains { ItemTemplate.isNationalNumberField($0.name) && $0.value?.isEmpty == false }
    }

    var nationalNumberNotice: String? {
        let count = exportItems.filter { selection.contains($0.id) && Self.containsNationalNumber($0) }.count
        guard count > 0 else { return nil }
        return "\(count) selected \(count == 1 ? "item includes" : "items include") a national identification number (for example a resident registration, My Number or Social Security number). It will be sent to the receiving app."
    }

    var visibleExportItems: [VaultItem] {
        let query = exportSearch.trimmingCharacters(in: .whitespacesAndNewlines)
        return exportItems.filter { item in
            guard query.isEmpty || item.name.localizedCaseInsensitiveContains(query) else { return false }
            switch exportFilter {
            case .all: return true
            case .changed: if case .changed = exportStatus[item.id] { return true }; return false
            case .neverSent: return exportStatus[item.id] == .neverSent || exportStatus[item.id] == nil
            }
        }
    }

    func statusLabel(_ item: VaultItem) -> String? {
        guard keepsHistory, let status = exportStatus[item.id] else { return nil }
        return status.label
    }

    var selectedRepromptCount: Int {
        exportItems.filter { selection.contains($0.id) && $0.reprompt != 0 }.count
    }

    /// Selects the visible items, up to the per-transfer limit. Items that ask for the master
    /// password are never selected automatically: the user ticks them deliberately.
    func selectVisible() {
        let visible = visibleExportItems.filter { $0.reprompt == 0 }.map(\.id)
        selection = Set(visible.prefix(CredentialExchangeLimits.maximumExportItems))
    }

    private func preselectForFilter() {
        guard mode == .exporting, exportFilter != .all else { return }
        selectVisible()
    }

    // MARK: - Import review

    /// The actions an entry offers: always a new item; an update when the same source item was
    /// received before into an item of the same kind; adding passkeys to a matching login.
    func options(for entry: CredentialImportEntry) -> [CredentialImportAction] {
        var result: [CredentialImportAction] = [.create]
        if let prior = entry.prior, prior.state != .missing,
           let existing = existingItems[prior.itemID],
           CredentialImportApplier.kind(existing.content) == CredentialImportApplier.kind(VaultItem(entry.draft).content) {
            result.append(.update(itemID: prior.itemID))
        }
        if canAddPasskeysToExisting, entry.origin.passkeyCount > 0, let target = entry.mergeTarget {
            result.append(.addPasskeys(itemID: target.itemID))
        }
        return result
    }

    func title(for action: CredentialImportAction, in entry: CredentialImportEntry) -> String {
        switch action {
        case .create: "Add as new item"
        case .update: "Update the item received before"
        case .addPasskeys: "Add passkey to “\(entry.mergeTarget?.name ?? "existing login")”"
        }
    }

    func status(for entry: CredentialImportEntry) -> String {
        if let prior = entry.prior {
            switch prior.state {
            case .unchanged where isUnchangedRepeat(entry): return "Unchanged since last transfer"
            case .unchanged: return "Received before; changed in source"
            case .changedInPrizm: return "Conflict: edited in Prizm since received"
            case .missing: return "Received before; deleted in Prizm"
            }
        }
        var parts: [String] = []
        if entry.isDuplicate { parts.append("Duplicate") }
        if entry.origin.isArchived { parts.append("Archived in source") }
        if entry.origin.passkeyCount > 0 { parts.append(entry.mergeTarget == nil ? "Has passkey" : "Passkey for an existing login") }
        return parts.isEmpty ? "New" : parts.joined(separator: " · ")
    }

    /// Items received before, by Prizm ID, for update and unchanged checks.
    private var existingItems: [String: VaultItem] = [:]

    private func isUnchangedRepeat(_ entry: CredentialImportEntry) -> Bool {
        guard let prior = entry.prior, let existing = existingItems[prior.itemID] else { return false }
        let received = VaultItem(entry.draft)
        return CredentialImportIdentity.signature(name: existing.name, content: existing.content)
            == CredentialImportIdentity.signature(name: received.name, content: received.content)
    }

    /// Default choice per entry. A repeat of an item left untouched in Prizm updates it; an
    /// edit made in Prizm since is a conflict and is skipped unless the user selects it;
    /// duplicates, archived and unchanged items start unselected.
    private func applyDefaults(_ preview: CredentialImportPreview) {
        var chosen: [String: CredentialImportAction] = [:]
        var selected = Set<String>()
        for entry in preview.entries {
            let offered = options(for: entry)
            if let prior = entry.prior, offered.contains(.update(itemID: prior.itemID)) {
                chosen[entry.id] = .update(itemID: prior.itemID)
                if prior.state == .unchanged, !isUnchangedRepeat(entry) { selected.insert(entry.id) }
            } else {
                chosen[entry.id] = .create
                if !entry.isDuplicate, !entry.origin.isArchived, entry.prior == nil { selected.insert(entry.id) }
                if entry.prior?.state == .missing, !entry.isDuplicate { selected.insert(entry.id) }
            }
        }
        actions = chosen
        selection = selected
    }

    // MARK: - Navigation

    func refreshAccess() async { readOnly = await vault.isReadOnly() }

    func open(_ mode: Mode) {
        guard !busy else { return }
        clear()
        self.mode = mode
        isPresented = true
        operation = Task {
            do {
                switch mode {
                case .hub, .onePassword, .vaultFile, .vaultExport:
                    await refreshAccess()
                case .appleSync:
                    await refreshAccess()
                    await appleSync?.refresh(onlyIfUsed: false)
                case .history:
                    await refreshAccess()
                    await loadHistory()
                case .importing:
                    try await requireAccess()
                    let loadedFolders = try await vault.folders()
                    try Task.checkCancellation()
                    folders = loadedFolders
                case .exporting:
                    try await requireAccess()
                    let loadedFolders = try await vault.folders()
                    let loadedCollections = try await vault.collections()
                    // The export use case takes a fresh bulk snapshot after selection. Items whose
                    // passwords an organization hides from this user cannot be sent at all.
                    let loadedItems = try await vault.allItems().filter { $0.canViewPassword(in: loadedCollections) }
                    try Task.checkCancellation()
                    folders = loadedFolders
                    exportItems = loadedItems
                    await loadExportStatus(loadedItems)
                }
            } catch { show(error) }
        }
    }

    func receive(token: UUID) {
        // A transfer Passwords started for a waiting sync belongs to the sync, not the import.
        if let appleSync, appleSync.isWaitingForTransfer {
            mode = .appleSync
            isPresented = true
            appleSync.receive(token: token)
            return
        }
        guard !busy else {
            errorMessage = "Finish the current transfer, then start it again in the sending app."
            return
        }
        startImport { [importer] in try await importer.execute(token: token) }
    }

    func importOnePasswordFile(_ url: URL) {
        guard let onePassword, !busy else { return }
        startImport(file: url, trash: { try await onePassword.moveToTrash(fileURL: $0) }) {
            try await onePassword.execute(fileURL: url)
        }
    }

    /// Reads a Bitwarden or browser export file. A protected file first asks for its password
    /// here; the review opens only once the file has been read.
    func importVaultFile(_ url: URL, password: Data? = nil) {
        guard let vaultFiles, !busy else { return }
        busy = true
        errorMessage = nil
        filePasswordError = nil
        pendingVaultFile = url
        operation = Task {
            do {
                try await requireAccess()
                let result = try await vaultFiles.execute(fileURL: url, password: password)
                try Task.checkCancellation()
                let preview = result.preview
                // Only a file that was not encrypted is worth offering for the Trash.
                let trash: (@MainActor (URL) async throws -> Void)?
                if result.fileIsEncrypted {
                    trash = nil
                } else {
                    trash = { try await vaultFiles.moveToTrash(fileURL: $0) }
                }
                busy = false
                startImport(file: result.fileIsEncrypted ? nil : url, trash: trash) { preview }
            } catch VaultFileImportError.passwordRequired {
                guard !Task.isCancelled else { return }
                busy = false
                filePasswordNeeded = true
            } catch VaultFileImportError.wrongPassword {
                guard !Task.isCancelled else { return }
                busy = false
                filePasswordNeeded = true
                filePasswordError = VaultFileImportError.wrongPassword.localizedDescription
            } catch {
                guard !Task.isCancelled else { return }
                busy = false
                show(error)
            }
        }
    }

    // MARK: - Vault export

    /// Checks the export choices, then asks for the master password. Plain text needs the
    /// warning confirmed first; an encrypted export needs a long enough, confirmed file password.
    func beginVaultExport(filePassword: Data, confirmation: Data) {
        guard !busy else { return }
        exportPasswordError = nil
        errorMessage = nil
        message = nil
        wipeExportPassword()
        switch vaultExportFormat {
        case .passwordProtectedJSON:
            do {
                try VaultFilePolicy.validateExportPassword(filePassword, confirmation: confirmation)
            } catch {
                exportPasswordError = (error as? LocalizedError)?.errorDescription
                    ?? VaultFileExportError.passwordRequired.localizedDescription
                return
            }
            exportFilePassword = filePassword
        case .plainJSON:
            guard plainExportConfirmed else {
                confirmingPlainExport = true
                return
            }
        }
        guard verifyPassword != nil else {
            errorMessage = VaultFileExportError.verificationUnavailable.localizedDescription
            return
        }
        masterPasswordError = nil
        needsMasterPassword = true
    }

    func confirmPlainExport() {
        confirmingPlainExport = false
        plainExportConfirmed = true
        beginVaultExport(filePassword: Data(), confirmation: Data())
    }

    /// Re-verifies the master password, then lets the user choose where the file goes and writes it.
    func verifyMasterPasswordAndExportVault(_ password: Data) {
        guard let verifyPassword, let vaultExport, needsMasterPassword, !busy else { return }
        let format = vaultExportFormat
        guard format == .plainJSON ? plainExportConfirmed : exportFilePassword != nil else { return }
        busy = true
        errorMessage = nil
        message = nil
        operation = Task {
            do {
                try await verifyPassword(password)
            } catch {
                guard !Task.isCancelled else { return }
                busy = false
                masterPasswordError = VaultBrowserViewModel.verificationMessage(for: error)
                return
            }
            guard !Task.isCancelled else { return }
            needsMasterPassword = false
            masterPasswordError = nil
            defer {
                wipeExportPassword()
                plainExportConfirmed = false
                if !Task.isCancelled { busy = false }
            }
            guard let chooseExportDestination else {
                errorMessage = VaultFileExportError.verificationUnavailable.localizedDescription
                return
            }
            guard let destination = chooseExportDestination(Self.suggestedExportName(format)) else {
                message = "Export cancelled. Nothing was written."
                return
            }
            do {
                let summary = try await vaultExport.execute(to: destination, format: format,
                    password: format == .passwordProtectedJSON ? exportFilePassword : nil)
                guard !Task.isCancelled else { return }
                var text = summary.description + " Saved as “\(destination.lastPathComponent)”."
                if format == .plainJSON {
                    text += " The file is not encrypted: keep it somewhere safe and delete it when you no longer need it."
                } else {
                    text += " Keep the file password: the file cannot be opened without it."
                }
                message = text
            } catch {
                show(error)
            }
        }
    }

    static func suggestedExportName(_ format: VaultExportFormat, date: Date = Date()) -> String {
        let day = date.formatted(.iso8601.year().month().day())
        return format == .plainJSON ? "prizm_export_\(day).json" : "prizm_encrypted_export_\(day).json"
    }

    private func wipeExportPassword() {
        exportFilePassword?.wipe()
        exportFilePassword = nil
    }

    func fileSelectionFailed() {
        errorMessage = OnePasswordImportError.unreadableFile.localizedDescription
    }

    func moveImportedFileToTrash() {
        guard let file = importedFile, let trashImportedFile, !busy else { return }
        busy = true
        operation = Task {
            defer { if !Task.isCancelled { busy = false } }
            do {
                try await trashImportedFile(file)
                fileTrashed = true
                importedFile = nil
            } catch { show(error) }
        }
    }

    private func startImport(file: URL? = nil, trash: (@MainActor (URL) async throws -> Void)? = nil,
                             load: @escaping @MainActor () async throws -> CredentialImportPreview) {
        clear()
        trashImportedFile = file == nil ? nil : trash
        mode = .importing
        isPresented = true
        busy = true
        operation = Task {
            defer { if !Task.isCancelled { busy = false } }
            do {
                try await requireAccess()
                destination = currentDestination()
                let loadedFolders = try await vault.folders()
                let loadedOrganizations = try await vault.organizations()
                let loadedCollections = try await vault.collections()
                try Task.checkCancellation()
                folders = loadedFolders
                organizations = loadedOrganizations
                // Items can only be added to collections the user may edit.
                collections = loadedCollections.filter { !$0.readOnly }
                var received = try await load()
                try Task.checkCancellation()
                importedFile = file
                await linkPriorTransfers(&received)
                try Task.checkCancellation()
                applyDefaults(received)
                preview = received
            } catch { show(error) }
        }
    }

    // MARK: - Perform

    /// Checks the master password once for this export, then continues it.
    func verifyMasterPasswordAndSend(_ password: Data) {
        guard let verifyPassword, !busy else { return }
        busy = true
        operation = Task {
            do {
                try await verifyPassword(password)
                busy = false
                repromptVerified = true
                needsMasterPassword = false
                perform()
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
        // A vault export cancelled here starts again from the file password.
        wipeExportPassword()
        plainExportConfirmed = false
    }

    func confirmPasskeyMerge() {
        passkeyMergeConfirmed = true
        perform()
    }

    func perform() {
        guard canProceed else { return }
        if mode == .exporting, !repromptVerified, selectedRepromptCount > 0 {
            guard verifyPassword != nil else {
                errorMessage = CredentialExchangeError.reauthenticationRequired.localizedDescription
                return
            }
            masterPasswordError = nil
            needsMasterPassword = true
            return
        }
        if mode == .importing, !passkeyMergeConfirmed,
           selection.contains(where: { if case .addPasskeys = actions[$0] { return true }; return false }) {
            confirmingPasskeyMerge = true
            return
        }
        busy = true
        errorMessage = nil
        operation = Task {
            defer { if !Task.isCancelled { busy = false } }
            do {
                try await requireAccess()
                if mode == .exporting { try await performExport() } else { try await performImport() }
            } catch {
                show(error)
            }
        }
    }

    private func performExport() async throws {
        let selected = selection
        let revisions = Dictionary(exportItems.map { ($0.id, $0.revisionDate) }, uniquingKeysWith: { first, _ in first })
        do {
            let verified = repromptVerified
            // One verification covers one export, whatever its outcome.
            repromptVerified = false
            let result = try await exporter.execute(itemIDs: selected, repromptVerified: verified)
            try Task.checkCancellation()
            await record(.sent, outcome: .handedOff, counterpart: "the app chosen in macOS",
                         marks: Self.marks(result.exportedItemIDs, revisions: revisions))
            message = "Handed \(result.exportedItems) items to macOS. " + result.lossDescription
            exportItems = []
            selection = []
        } catch CredentialExchangeError.resultUnknown {
            // Never resend automatically: the history marks these as possibly sent.
            await record(.sent, outcome: .resultUnknown, counterpart: "the app chosen in macOS",
                         marks: Self.marks(selected, revisions: revisions))
            throw CredentialExchangeError.resultUnknown
        }
    }

    private static func marks(_ ids: Set<String>, revisions: [String: Date]) -> [CredentialTransferRecord.Mark] {
        ids.sorted().compactMap { id in revisions[id].map { CredentialTransferRecord.Mark(itemID: id, revision: $0) } }
    }

    private func performImport() async throws {
        guard let preview else { return }
        if let destination, currentDestination()?.scope != destination.scope {
            throw CredentialExchangeError.destinationChanged
        }
        let work = preview.entries.filter { selection.contains($0.id) }
            .map { (entry: $0, action: actions[$0.id] ?? .create) }
        let start = completed
        total = start + work.count
        let generation = await vault.sessionGeneration
        let applier = CredentialImportApplier(vault: vault, create: create, merger: merger, folders: folders)
        let options = CredentialImportOptions(folderID: folderID, organizationID: organizationID,
            collectionIDs: organizationID == nil ? [] : collectionIDs.sorted(),
            recreateSourceFolders: recreateSourceFolders, tagsAsFolder: tagHandling == .folder)
        // One list rebuild for the whole import, however it ends.
        await vault.beginBulkChanges()
        var failure: Error?
        do {
            try await applier.apply(work, options: options, generation: generation) { applied in
                // Progress is published every 25 items so the sheet does not re-render 5,000 times.
                if applied % 25 == 0 { completed = start + applied }
            }
        } catch { failure = error }
        await vault.endBulkChanges()
        let result = applier.result
        completed = start + result.appliedCount
        passkeyMergeConfirmed = false
        let applied = result.appliedEntryIDs
        if !result.marks.isEmpty {
            await record(.received, outcome: failure == nil && result.failed.isEmpty ? .completed : .partial,
                         counterpart: preview.source.displayName, marks: result.marks, failed: result.failed.count)
        }
        if !applied.isEmpty || !result.changedDuringReview.isEmpty {
            // One preview update however the run ended (large imports re-render once).
            var remaining = preview
            remaining.entries.removeAll { applied.contains($0.id) }
            selection.subtract(applied)
            if !result.changedDuringReview.isEmpty {
                // Judge those items again against their current state; they start unselected.
                await linkPriorTransfers(&remaining)
                selection.subtract(result.changedDuringReview)
            }
            self.preview = remaining
            if !applied.isEmpty { onImportCompleted?() }
        }
        folders += applier.createdFolders
        if let failure {
            // What was written stays written; say how much before the error.
            if result.appliedCount > 0 { message = result.summary }
            throw failure
        }
        message = result.summary
    }

    // MARK: - History

    private func loadExportStatus(_ items: [VaultItem]) async {
        guard let historyStore, let scope = currentDestination()?.scope else { return }
        do {
            let records = try await historyStore.records(scope: scope)
            exportStatus = CredentialTransferPlanner.exportStatus(items: items, records: records)
        } catch {
            historyNotice = "The transfer history could not be read, so items sent before are not marked."
        }
    }

    private func linkPriorTransfers(_ preview: inout CredentialImportPreview) async {
        guard let historyStore, let scope = currentDestination()?.scope else { return }
        let keys = Set(preview.entries.compactMap(\.origin.sourceKey))
        guard !keys.isEmpty else { return }
        do {
            let records = try await historyStore.records(scope: scope)
            let items = try await vault.allItems()
            let links = CredentialTransferPlanner.links(sourceKeys: keys, records: records, items: items)
            guard !links.isEmpty else { return }
            let linkedIDs = Set(links.values.map(\.itemID))
            existingItems = Dictionary(items.filter { linkedIDs.contains($0.id) }.map { ($0.id, $0) },
                                       uniquingKeysWith: { first, _ in first })
            for index in preview.entries.indices {
                guard let key = preview.entries[index].origin.sourceKey else { continue }
                preview.entries[index].prior = links[key]
            }
        } catch {
            historyNotice = "The transfer history could not be read, so items received before are not recognised. Review duplicates before importing."
        }
    }

    func loadHistory() async {
        guard let historyStore, let scope = currentDestination()?.scope else { return }
        do {
            history = try await historyStore.records(scope: scope).sorted { $0.date > $1.date }
        } catch {
            historyNotice = "The transfer history could not be read. Clearing it starts a new one."
        }
    }

    func clearHistory() {
        guard let historyStore, let scope = currentDestination()?.scope, !busy else { return }
        busy = true
        operation = Task {
            defer { if !Task.isCancelled { busy = false } }
            do {
                try await historyStore.clear(scope: scope)
                history = []
                historyNotice = nil
            } catch {
                historyNotice = "The transfer history could not be cleared."
            }
        }
    }

    private func record(_ direction: CredentialTransferRecord.Direction, outcome: CredentialTransferRecord.Outcome,
                        counterpart: String, marks: [CredentialTransferRecord.Mark], failed: Int = 0) async {
        guard let historyStore, let scope = currentDestination()?.scope, !marks.isEmpty else { return }
        do {
            try await historyStore.append(.init(date: Date(), direction: direction, counterpart: counterpart,
                                                outcome: outcome, marks: marks, failed: failed), scope: scope)
        } catch {
            historyNotice = "This transfer could not be added to the history. A later transfer may not recognise these items."
        }
    }

    // MARK: - State

    func clear() {
        // Leaving the sync page drops a review held in memory; a sync waiting for Passwords stays.
        appleSync?.leave()
        operation?.cancel()
        operation = nil
        preview = nil
        actions = [:]
        existingItems = [:]
        recreateSourceFolders = false
        tagHandling = .field
        destination = nil
        destinationConfirmed = false
        importedFile = nil
        fileTrashed = false
        trashImportedFile = nil
        pendingVaultFile = nil
        filePasswordNeeded = false
        filePasswordError = nil
        vaultExportFormat = .passwordProtectedJSON
        confirmingPlainExport = false
        plainExportConfirmed = false
        exportPasswordError = nil
        wipeExportPassword()
        confirmingPasskeyMerge = false
        passkeyMergeConfirmed = false
        exportItems = []
        needsMasterPassword = false
        masterPasswordError = nil
        repromptVerified = false
        exportStatus = [:]
        exportFilter = .all
        exportSearch = ""
        history = []
        historyNotice = nil
        folders = []
        selection = []
        folderID = nil
        organizations = []
        collections = []
        organizationID = nil
        collectionIDs = []
        message = nil
        errorMessage = nil
        completed = 0
        total = 0
        busy = false
    }

    func invalidActivity() {
        open(.importing)
        errorMessage = CredentialExchangeError.unavailable.localizedDescription
    }

    func locked() {
        appleSync?.locked()
        clear()
        readOnly = true
        isPresented = false
    }

    private func requireAccess() async throws {
        try Task.checkCancellation()
        await refreshAccess()
        guard !readOnly else { throw VaultAccessError.readOnly }
    }

    private func show(_ error: Error) {
        guard !Task.isCancelled else { return }
        if let known = error as? LocalizedError, let text = known.errorDescription,
           error is CredentialExchangeError || error is VaultAccessError || error is OnePasswordImportError
            || error is VaultFileImportError || error is VaultFileExportError {
            errorMessage = text
        } else if error is VaultError {
            errorMessage = "Unlock your vault and try again."
        } else if mode == .exporting {
            errorMessage = "Credential export failed. Review the receiving app before retrying."
        } else if mode == .vaultExport {
            errorMessage = "The vault export failed. Nothing was saved; try again."
        } else {
            errorMessage = "Credential transfer failed. Some items may already have been imported; review your vault before retrying."
        }
    }
}

struct CredentialExchangeView: View {
    @ObservedObject var viewModel: CredentialExchangeViewModel
    @Environment(\.dismiss) private var dismiss
    @State private var sortOrder = [ImportReviewComparator(key: .name)]

    var body: some View {
        NavigationStack {
            VStack(alignment: .leading, spacing: Spacing.headerGap) {
                progress
                if let error = viewModel.errorMessage { InlineNotice(message: error, isError: true) }
                if let message = viewModel.message { Text(message).font(Typography.fieldValue) }
                if let notice = viewModel.historyNotice { InlineNotice(message: notice) }
                if viewModel.readOnly, viewModel.mode == .importing || viewModel.mode == .exporting {
                    // Says why the confirm button is disabled instead of leaving it dead.
                    InlineNotice(message: VaultAccessError.readOnly.localizedDescription)
                }
                switch viewModel.mode {
                case .hub: CredentialExchangeHubView(viewModel: viewModel)
                case .onePassword: OnePasswordImportGuideView(viewModel: viewModel)
                case .history: CredentialTransferHistoryView(viewModel: viewModel)
                case .vaultFile: VaultFileImportView(viewModel: viewModel)
                case .vaultExport: VaultExportView(viewModel: viewModel)
                case .appleSync:
                    if let appleSync = viewModel.appleSync {
                        AppleSyncView(viewModel: appleSync)
                    } else {
                        ContentUnavailableView("Apple Passwords Sync Unavailable", systemImage: "key.icloud",
                                               description: Text("Open Import & Export from the Prizm window to sync with Apple Passwords."))
                    }
                case .importing: importReview
                case .exporting: exportSelection
                }
            }
            .padding(Spacing.pageMargin)
            .navigationTitle(title)
            .toolbar { toolbar }
        }
        .frame(minWidth: ControlMetrics.exchangeMinWidth, minHeight: ControlMetrics.exchangeMinHeight)
        .interactiveDismissDisabled(viewModel.busy)
        .confirmationDialog("Add passkeys to existing logins?", isPresented: $viewModel.confirmingPasskeyMerge) {
            Button("Add Passkeys") { viewModel.confirmPasskeyMerge() }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("The selected passkeys are added to the logins named in the review. Those logins keep their own username, password and other values.")
        }
        .onChange(of: viewModel.errorMessage) { _, message in
            if let message { AccessibilityNotification.Announcement(message).post() }
        }
        .onChange(of: viewModel.message) { _, message in
            if let message { AccessibilityNotification.Announcement(message).post() }
        }
        .onDisappear { viewModel.clear() }
    }

    private var title: String {
        switch viewModel.mode {
        case .hub: "Import & Export"
        case .onePassword: "Import from 1Password"
        case .history: "Transfer History"
        case .vaultFile: "Import a File"
        case .vaultExport: "Export Vault"
        case .appleSync: "Sync with Apple Passwords"
        case .exporting: "Send to Another App"
        case .importing:
            viewModel.preview.map { "Import from \($0.source.displayName)" } ?? "Import"
        }
    }

    @ToolbarContentBuilder
    private var toolbar: some ToolbarContent {
        ToolbarItem(placement: .cancellationAction) {
            if viewModel.message != nil || viewModel.mode == .hub || viewModel.mode == .history || viewModel.mode == .vaultExport {
                Button("Done") { viewModel.clear(); dismiss() }.keyboardShortcut(.defaultAction)
            } else {
                Button("Cancel") { viewModel.clear(); dismiss() }.keyboardShortcut(.cancelAction)
            }
        }
        if viewModel.mode != .hub {
            ToolbarItem(placement: .navigation) {
                Button("All Import & Export Options", systemImage: "chevron.backward") { viewModel.open(.hub) }
                    .disabled(viewModel.busy)
                    .help("Back to all import and export options")
            }
        }
        if viewModel.mode == .importing || viewModel.mode == .exporting {
            ToolbarItem(placement: .confirmationAction) {
                Button(viewModel.mode == .importing ? "Import Selected" : "Send Selected…") { viewModel.perform() }
                    .disabled(!viewModel.canProceed)
                    .accessibilityLabel(viewModel.mode == .importing ? "Import selected credentials" : "Send selected credentials")
            }
        }
    }

    @ViewBuilder private var progress: some View {
        if viewModel.busy {
            if viewModel.total > 0 {
                ProgressView(value: Double(viewModel.completed), total: Double(viewModel.total))
                    .accessibilityLabel("Import progress")
            }
            ProgressView(viewModel.mode == .exporting ? "Waiting for macOS approval…" : "Working…")
                .accessibilityLabel("Credential transfer in progress")
            if viewModel.mode == .importing, viewModel.total > 0 {
                Text("Imported \(viewModel.completed) items").font(Typography.utility)
            }
        }
    }

    // MARK: Import review

    private var importReview: some View {
        Form {
            if let preview = viewModel.preview {
                destinationSection(preview)
                Section("Review items") {
                    if preview.entries.isEmpty {
                        ContentUnavailableView("Nothing Left to Import", systemImage: "key",
                            description: Text("Everything selected was imported, or nothing in this transfer could be."))
                    } else {
                        HStack {
                            Button("Select All") { viewModel.selection = Set(preview.entries.map(\.id)) }
                            Button("Deselect All") { viewModel.selection = [] }
                            Text("\(viewModel.selection.count) of \(preview.entries.count) selected").font(Typography.utility)
                        }
                        .disabled(viewModel.busy)
                        Table(viewModel.reviewRows, sortOrder: Binding(get: { sortOrder }, set: { sortOrder = $0; viewModel.sortReview($0) })) {
                            TableColumn("Import") { entry in
                                Toggle("Import \(entry.draft.name)", isOn: selected(entry.id))
                                    .labelsHidden().disabled(viewModel.busy)
                            }.width(ControlMetrics.checkColumnWidth)
                            TableColumn("Name", sortUsing: ImportReviewComparator(key: .name)) { Text($0.reviewName) }
                            TableColumn("Status", sortUsing: ImportReviewComparator(key: .duplicate)) { entry in
                                Text(viewModel.status(for: entry)).font(Typography.fieldLabel)
                            }
                            TableColumn("Action") { entry in actionPicker(entry) }
                        }
                        .frame(minHeight: ControlMetrics.reviewTableMinHeight)
                    }
                }
                if let kept = preview.notConvertedDescription {
                    Section("Kept as data") { Text(kept).font(Typography.fieldLabel) }
                }
                if preview.passkeysNeedingTransfer > 0 {
                    Section("Passkeys to move another way") {
                        Text("\(preview.passkeysNeedingTransfer) passkeys came without their private key, so Prizm did not create them. Move them from 1Password on iPhone or iPad to Apple Passwords, then send them from Passwords on this Mac to Prizm. Their logins are imported; the passkeys can then be added to them.")
                            .font(Typography.fieldLabel)
                    }
                }
                if preview.attachmentsNotImported > 0 {
                    Section("Attachments") {
                        Text("\(preview.attachmentsNotImported) attached files are not imported. Save them from the source app and add them to the items in Prizm.")
                            .font(Typography.fieldLabel)
                    }
                }
                if !preview.pending.isEmpty {
                    Section("Not imported, or imported without some parts") {
                        ForEach(preview.pending) { pending in
                            LabeledContent(pending.title, value: pending.reason)
                        }
                    }
                }
                if viewModel.importedFile != nil || viewModel.fileTrashed { fileSection }
            } else if !viewModel.busy {
                Section("Receive through macOS") {
                    Text("In Apple Passwords, or any app that offers to export to another app, choose the items and select Prizm. macOS hands them over directly; no file is created. Return here to review before anything is saved.")
                    if let problem = viewModel.availabilityProblem {
                        InlineNotice(message: problem, isError: true)
                    }
                }
            }
        }
        .formStyle(.grouped)
    }

    @ViewBuilder
    private func destinationSection(_ preview: CredentialImportPreview) -> some View {
        Section("Destination") {
            if let destination = viewModel.destination {
                LabeledContent("Server", value: destination.server)
                LabeledContent("Account", value: destination.account)
                Toggle("Import into this server and account", isOn: $viewModel.destinationConfirmed)
                    .disabled(viewModel.busy)
            }
            Picker("Folder", selection: $viewModel.folderID) {
                Text("No folder").tag(String?.none)
                ForEach(viewModel.folders) { folder in Text(folder.name).tag(Optional(folder.id)) }
            }
            .disabled(viewModel.busy)
            if !preview.sourceFolders.isEmpty {
                Toggle("Recreate the \(preview.sourceFolders.count) folders from \(preview.source.displayName) instead",
                       isOn: $viewModel.recreateSourceFolders)
                    .disabled(viewModel.busy)
                    .help(preview.sourceFolders.joined(separator: ", "))
            }
            if preview.hasTags {
                Picker("Tags", selection: $viewModel.tagHandling) {
                    ForEach(CredentialExchangeViewModel.TagHandling.allCases) { Text($0.title).tag($0) }
                }
                .disabled(viewModel.busy)
            }
            Picker("Vault", selection: $viewModel.organizationID) {
                Text("Personal vault").tag(String?.none)
                ForEach(viewModel.organizations) { organization in
                    Text(organization.name).tag(Optional(organization.id))
                }
            }
            .disabled(viewModel.busy)
            .onChange(of: viewModel.organizationID) { _, _ in viewModel.collectionIDs = [] }
            if let organizationID = viewModel.organizationID {
                Text("Select at least one destination collection.").font(Typography.fieldLabel)
                ForEach(viewModel.collections.filter { $0.organizationId == organizationID }) { collection in
                    Toggle(collection.name, isOn: Binding(
                        get: { viewModel.collectionIDs.contains(collection.id) },
                        set: { selected in
                            if selected { viewModel.collectionIDs.insert(collection.id) }
                            else { viewModel.collectionIDs.remove(collection.id) }
                        }
                    ))
                    .disabled(viewModel.busy)
                }
            }
        }
    }

    @ViewBuilder
    private func actionPicker(_ entry: CredentialImportEntry) -> some View {
        let offered = viewModel.options(for: entry)
        if offered.count > 1 {
            Picker("Action for \(entry.draft.name)", selection: Binding(
                get: { viewModel.actions[entry.id] ?? .create },
                set: { viewModel.actions[entry.id] = $0 })) {
                ForEach(offered, id: \.self) { action in Text(viewModel.title(for: action, in: entry)).tag(action) }
            }
            .labelsHidden()
            .disabled(viewModel.busy)
        } else {
            Text("Add as new item").font(Typography.fieldLabel).foregroundStyle(.secondary)
        }
    }

    private var fileSection: some View {
        Section("The export file") {
            if viewModel.fileTrashed {
                Label("Moved to the Trash. Empty the Trash to remove it completely.", systemImage: "trash")
            } else {
                InlineNotice(message: "The export file is not encrypted: anyone who opens it can read every password. Delete it once the import is done.", isError: true)
                Button("Move File to Trash") { viewModel.moveImportedFileToTrash() }
                    .disabled(viewModel.busy)
            }
        }
    }

    // MARK: Export

    private var exportSelection: some View {
        VStack(alignment: .leading, spacing: Spacing.headerGap) {
            Text("macOS asks you to approve the receiving app. Attachments are not sent; passkeys need a P-256 key and SSH keys an Ed25519 or ECDSA key, otherwise they are counted after the transfer. Prizm cannot keep Apple Passwords in sync in the background, because macOS offers no public way to do it: send changed items again instead.")
                .font(Typography.fieldLabel)
            if let problem = viewModel.availabilityProblem { InlineNotice(message: problem, isError: true) }
            Text(viewModel.exportSummary).accessibilityLabel("Export review: \(viewModel.exportSummary)")
            if let notice = viewModel.nationalNumberNotice { InlineNotice(message: notice, isError: true) }
            if viewModel.needsMasterPassword {
                MasterPasswordPrompt(count: viewModel.selectedRepromptCount, error: viewModel.masterPasswordError,
                                     busy: viewModel.busy, verify: { viewModel.verifyMasterPasswordAndSend($0) },
                                     cancel: { viewModel.cancelMasterPassword() })
            }
            HStack {
                TextField("Search", text: $viewModel.exportSearch).frame(maxWidth: Spacing.pickerWidth)
                if viewModel.keepsHistory {
                    Picker("Show", selection: $viewModel.exportFilter) {
                        ForEach(CredentialExchangeViewModel.ExportFilter.allCases) { Text($0.title).tag($0) }
                    }
                    .fixedSize()
                }
            }
            HStack {
                Button("Select Shown") { viewModel.selectVisible() }
                Button("Deselect All") { viewModel.selection = [] }
                Text("\(viewModel.selection.count) selected, up to \(CredentialExchangeLimits.maximumExportItems.formatted()) per transfer")
                    .font(Typography.utility)
            }
            .disabled(viewModel.busy)
            List(viewModel.visibleExportItems) { item in
                HStack {
                    Toggle(item.name, isOn: selected(item.id))
                        .accessibilityLabel("Send \(item.name)")
                        .disabled(viewModel.busy)
                    Spacer()
                    if item.reprompt != 0 {
                        Label("Asks for master password", systemImage: "lock").font(Typography.utility)
                            .foregroundStyle(.secondary)
                    }
                    if CredentialExchangeViewModel.containsNationalNumber(item) {
                        Text("National ID number").font(Typography.utility).foregroundStyle(.orange)
                    }
                    if let status = viewModel.statusLabel(item) {
                        Text(status).font(Typography.utility).foregroundStyle(.secondary)
                    }
                }
            }
            .accessibilityLabel("Credentials available to send")
        }
    }

    private func selected(_ id: String) -> Binding<Bool> {
        Binding(get: { viewModel.selection.contains(id) }, set: { selected in
            if selected { viewModel.selection.insert(id) } else { viewModel.selection.remove(id) }
        })
    }
}

/// Asks once per export for the master password when re-prompt items are selected.
/// Asks for the master password once for an action on re-prompt items. Shared by export and
/// the Apple Passwords sync.
struct MasterPasswordPrompt: View {
    let count: Int
    let error: String?
    let busy: Bool
    let verify: (Data) -> Void
    let cancel: () -> Void
    var text: String? = nil
    var actionTitle = "Verify and Send"
    @State private var password = ""
    @FocusState private var focused: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: Spacing.headerGap) {
            Label(text ?? "\(count) selected \(count == 1 ? "item asks" : "items ask") for your master password before it is shared.",
                  systemImage: "lock")
                .font(Typography.fieldLabel)
            HStack {
                SecureField("Master password", text: $password)
                    .focused($focused)
                    .onSubmit(submit)
                    .disabled(busy)
                    .frame(maxWidth: Spacing.pickerWidth)
                Button(actionTitle, action: submit).disabled(busy || password.isEmpty)
                Button("Cancel") { password = ""; cancel() }
            }
            if let error { InlineNotice(message: error, isError: true) }
        }
        .onAppear { focused = true }
        .onDisappear { password = "" }
    }

    private func submit() {
        guard !password.isEmpty, !busy else { return }
        var bytes = Data(password.utf8)
        password = ""
        verify(bytes)
        bytes.wipe()
    }
}

struct CredentialExchangePresentation: ViewModifier {
    @ObservedObject var viewModel: CredentialExchangeViewModel
    func body(content: Content) -> some View {
        content
            .sheet(isPresented: $viewModel.isPresented) { CredentialExchangeView(viewModel: viewModel) }
            .onReceive(NotificationCenter.default.publisher(for: .vaultDidLock)) { _ in viewModel.locked() }
    }
}

nonisolated private extension CredentialImportEntry {
    var reviewName: String { draft.name }
    var sortStatus: String {
        prior != nil ? "0" : isDuplicate ? "2" : origin.isArchived ? "3" : "1"
    }
}

nonisolated fileprivate struct ImportReviewComparator: SortComparator {
    enum Key { case name, duplicate }
    let key: Key
    var order: SortOrder = .forward
    func compare(_ lhs: CredentialImportEntry, _ rhs: CredentialImportEntry) -> ComparisonResult {
        let result = (key == .name ? lhs.reviewName : lhs.sortStatus)
            .localizedStandardCompare(key == .name ? rhs.reviewName : rhs.sortStatus)
        guard order == .reverse else { return result }
        return result == .orderedAscending ? .orderedDescending : result == .orderedDescending ? .orderedAscending : .orderedSame
    }
}
