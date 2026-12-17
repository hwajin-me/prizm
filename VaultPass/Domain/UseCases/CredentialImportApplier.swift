import Foundation

/// What to do with one reviewed entry.
nonisolated enum CredentialImportAction: Hashable, Sendable {
    /// A new item.
    case create
    /// Overwrite the item this source item went into last time (same source, same item ID).
    case update(itemID: String)
    /// Add the received passkeys to an existing login, after the user confirmed it.
    case addPasskeys(itemID: String)
}

/// Where imported items go, chosen in the review step.
nonisolated struct CredentialImportOptions: Equatable, Sendable {
    var folderID: String?
    var organizationID: String?
    var collectionIDs: [String] = []
    /// Put each item in a folder named after its source folder (created when missing).
    var recreateSourceFolders = false
    /// Use an item's first tag as its folder; otherwise tags become a "Tags" text field.
    var tagsAsFolder = false
}

/// The outcome of one apply run, including a run that stopped part-way: everything listed
/// here was written to the vault and stays there.
nonisolated struct CredentialImportResult: Equatable, Sendable {
    var created: [String] = []
    var updated: [String] = []
    var passkeysAdded: [String] = []
    var failed: [String] = []
    /// Updates not made because the VaultPass item changed after the review; they need a new look.
    var changedDuringReview: [String] = []
    var foldersCreated = 0
    /// Passkeys of updated items that could not be added.
    var passkeysNotAdded = 0
    var marks: [CredentialTransferRecord.Mark] = []
    var appliedEntryIDs: Set<String> { Set(created + updated + passkeysAdded) }
    var appliedCount: Int { created.count + updated.count + passkeysAdded.count }

    var summary: String {
        var parts = ["Imported \(created.count) new"]
        if !updated.isEmpty { parts.append("updated \(updated.count) received before") }
        if !passkeysAdded.isEmpty { parts.append("added passkeys to \(passkeysAdded.count) existing") }
        if foldersCreated > 0 { parts.append("created \(foldersCreated) folders") }
        var text = parts.joined(separator: ", ") + "."
        if passkeysNotAdded > 0 { text += " \(passkeysNotAdded) passkeys of updated items could not be added." }
        if !changedDuringReview.isEmpty {
            text += " \(changedDuringReview.count) items were edited in VaultPass during the review and were not overwritten; review them again."
        }
        if !failed.isEmpty { text += " \(failed.count) failed; failed items remain selected for retry." }
        return text
    }
}

/// Writes reviewed entries into the vault one at a time.
///
/// One failing item never stops the rest. A lock, a switch to read-only, or cancellation stops
/// the run at once; whatever was written before stays written and is listed in `result`, so
/// the caller can report it and record it in the history.
@MainActor
final class CredentialImportApplier {
    private let vault: any VaultRepository
    private let create: any CreateVaultItemUseCase
    private let merger: (any CredentialImportPasskeyMerging)?
    private(set) var result = CredentialImportResult()
    /// Folders made during this run, so the caller's folder list stays current.
    private(set) var createdFolders: [Folder] = []
    /// Folder IDs by lowercased name, filled from the vault and from folders made in this run.
    private var folderIDs: [String: String] = [:]

    init(vault: any VaultRepository, create: any CreateVaultItemUseCase,
         merger: (any CredentialImportPasskeyMerging)?, folders: [Folder]) {
        self.vault = vault
        self.create = create
        self.merger = merger
        for folder in folders where folderIDs[folder.name.lowercased()] == nil {
            folderIDs[folder.name.lowercased()] = folder.id
        }
    }

    func apply(_ work: [(entry: CredentialImportEntry, action: CredentialImportAction)],
               options: CredentialImportOptions, generation: UInt64,
               progress: (Int) -> Void) async throws {
        // Checked once up front: with "Remove individual vault" in force an import into the
        // personal vault would fail item by item; refuse it before anything is written.
        if work.contains(where: { $0.action == .create }),
           let refusal = PolicyEvaluator.creationRefusal(organizationId: options.organizationID,
                                                         policies: try await vault.effectivePolicies()) {
            throw VaultError.policyForbids(refusal)
        }
        for (entry, action) in work {
            try await checkSession(generation)
            do {
                var item: VaultItem
                switch action {
                case .create:
                    item = try await create.execute(draft: try await prepared(entry, options: options))
                    result.created.append(entry.id)
                case .update(let itemID):
                    let existing = try await vault.itemDetail(id: itemID)
                    // The review judged the item at one revision; anything newer is an edit made
                    // since, which this update must not overwrite.
                    guard let reviewed = entry.prior?.reviewedRevision, existing.revisionDate == reviewed,
                          !existing.isDeleted else {
                        result.changedDuringReview.append(entry.id)
                        progress(result.appliedCount)
                        continue
                    }
                    guard let replaced = Self.replacing(existing, with: entry.draft) else {
                        throw CredentialExchangeError.invalidData
                    }
                    item = try await vault.update(DraftVaultItem(replaced))
                    result.updated.append(entry.id)
                    // Received passkeys ride in the draft's own context, which an update replaces.
                    if entry.origin.passkeyCount > 0 {
                        do {
                            guard let merger else { throw CredentialExchangeError.unavailable }
                            // Record the item as it ends up, so the next transfer sees no false conflict.
                            item = try await merger.mergeImportedPasskeys(from: entry.draft, into: itemID)
                        } catch is CancellationError {
                            throw CancellationError()
                        } catch {
                            // The update itself stands; only its passkeys are reported missing.
                            try await checkSession(generation)
                            result.passkeysNotAdded += entry.origin.passkeyCount
                        }
                    }
                case .addPasskeys(let itemID):
                    guard let merger else { throw CredentialExchangeError.unavailable }
                    item = try await merger.mergeImportedPasskeys(from: entry.draft, into: itemID)
                    result.passkeysAdded.append(entry.id)
                }
                result.marks.append(.init(itemID: item.id, revision: item.revisionDate, sourceKey: entry.origin.sourceKey))
            } catch is CancellationError {
                throw CancellationError()
            } catch {
                // A lock or loss of write access is not this item's fault: stop the run.
                try await checkSession(generation)
                result.failed.append(entry.id)
            }
            progress(result.appliedCount)
        }
    }

    private func checkSession(_ generation: UInt64) async throws {
        try Task.checkCancellation()
        guard generation == (await vault.sessionGeneration) else { throw VaultError.vaultLocked }
        guard !(await vault.isReadOnly()) else { throw VaultAccessError.readOnly }
    }

    private func prepared(_ entry: CredentialImportEntry, options: CredentialImportOptions) async throws -> DraftVaultItem {
        var draft = entry.draft
        draft.organizationId = options.organizationID
        draft.collectionIds = options.organizationID == nil ? [] : options.collectionIDs
        draft.folderId = options.folderID
        if options.tagsAsFolder, let tag = entry.origin.tags.first {
            draft.folderId = try await folder(named: tag)
        } else if options.recreateSourceFolders, let path = entry.origin.folderPath {
            draft.folderId = try await folder(named: path)
        }
        if !options.tagsAsFolder, !entry.origin.tags.isEmpty {
            let tags = DraftCustomField(CustomField(name: "Tags", value: entry.origin.tags.joined(separator: ", "),
                                                    type: .text, linkedId: nil))
            switch draft.content {
            case .login(var content): content.customFields.append(tags); draft.content = .login(content)
            case .card(var content): content.customFields.append(tags); draft.content = .card(content)
            case .identity(var content): content.customFields.append(tags); draft.content = .identity(content)
            case .secureNote(var content): content.customFields.append(tags); draft.content = .secureNote(content)
            case .sshKey(var content): content.customFields.append(tags); draft.content = .sshKey(content)
            }
        }
        return draft
    }

    /// Bitwarden nests folders by "/" in the name, so a path needs only one folder.
    private func folder(named raw: String) async throws -> String {
        let name = String(raw.trimmingCharacters(in: .whitespacesAndNewlines).prefix(256))
        if let id = folderIDs[name.lowercased()] { return id }
        let folder = try await vault.createFolder(name: name)
        folderIDs[name.lowercased()] = folder.id
        createdFolders.append(folder)
        result.foldersCreated += 1
        return folder.id
    }

    /// The existing item with the received values: same ID, folder, organization, favourite
    /// and server state (attachments, passkeys, history ride in the update context). Nil when
    /// the kinds differ, which the review never offers as an update.
    static func replacing(_ existing: VaultItem, with draft: DraftVaultItem) -> VaultItem? {
        let received = VaultItem(draft)
        guard kind(existing.content) == kind(received.content) else { return nil }
        var content = received.content
        if case .login(let login) = content, case .login(let current) = existing.content {
            content = .login(LoginContent(username: login.username, password: login.password, uris: login.uris,
                totp: login.totp, notes: login.notes, customFields: login.customFields, passkeys: current.passkeys))
        }
        content.updateContext = existing.content.updateContext
        return VaultItem(id: existing.id, name: received.name, isFavorite: existing.isFavorite || received.isFavorite,
            isDeleted: existing.isDeleted, creationDate: existing.creationDate, revisionDate: existing.revisionDate,
            content: content, reprompt: existing.reprompt, attachments: existing.attachments,
            folderId: existing.folderId, organizationId: existing.organizationId,
            collectionIds: existing.collectionIds, access: existing.access)
    }

    static func kind(_ content: ItemContent) -> ItemType {
        switch content {
        case .login: .login
        case .card: .card
        case .identity: .identity
        case .secureNote: .secureNote
        case .sshKey: .sshKey
        }
    }
}
