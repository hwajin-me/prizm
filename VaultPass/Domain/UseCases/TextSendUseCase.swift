import Foundation

nonisolated enum SharingError: Error, Equatable, LocalizedError {
    case sharedButRefreshNeeded(String)
    case legacyAttachmentsRequireReupload(Int)
    case updatedButCollectionsFailed(String)
    case collectionRequired
    case collectionPermissionDenied
    case personalItemRequired
    case invalidSendKey
    case invalidSendOptions

    var errorDescription: String? {
        switch self {
        case .sharedButRefreshNeeded: "Item shared. Sync your vault to refresh it."
        case .legacyAttachmentsRequireReupload(let count):
            "\(count) attachment(s) were added by an older app and are locked to your personal key, so they cannot move with the item. Save each file to disk, delete it from the item, share the item, then attach the files again."
        case .updatedButCollectionsFailed: "Item updated, but collections could not be saved. Sync your vault before retrying."
        case .collectionRequired: "Select at least one collection in the organization."
        case .collectionPermissionDenied: "Your organization role cannot manage collections."
        case .personalItemRequired: "Only personal items can be shared to an organization."
        case .invalidSendKey: "The Send key is invalid."
        case .invalidSendOptions: "Check the Send dates and maximum access count."
        }
    }
}

/// Send-specific failures. Messages are shown inside the Send sheets.
nonisolated enum SendError: Error, Equatable, LocalizedError {
    /// The file exceeds the Bitwarden file Send limit.
    case fileTooLarge(limitBytes: Int)
    /// The file is empty; the server rejects zero-length file Sends.
    case emptyFile
    /// The Send has a password and none, or a wrong one, was entered for download.
    case passwordRequired
    /// The upload failed and the half-created Send was deleted again.
    case uploadFailedRolledBack
    /// The upload failed and removing the half-created Send also failed.
    case uploadFailedNeedsCleanup
    /// The operation is not valid for this kind of Send.
    case wrongKind
    /// The Send carries an access rule or field VaultPass cannot write back unchanged, so editing
    /// it could weaken who may open it. Copying the link and deleting still work.
    case editingUnsupported(String)
    /// The Send is limited to specific email addresses; a password cannot be added or removed.
    case accessLimitedToEmails
    /// Every allowed access has been used; downloading would be refused by the server.
    case noAccessesLeft
    /// The download would use the Send's last access and the user has not confirmed that.
    case lastAccessNeedsConfirmation

    var errorDescription: String? {
        switch self {
        case .fileTooLarge(let limit):
            "The file is larger than \(ByteCountFormatter.string(fromByteCount: Int64(limit), countStyle: .file)), the largest file a Send can hold."
        case .emptyFile: "The file is empty."
        case .passwordRequired: "Enter this Send's password to download its file."
        case .uploadFailedRolledBack: "The file could not be uploaded. Nothing was created."
        case .uploadFailedNeedsCleanup: "The file could not be uploaded. Delete the unfinished Send from the list."
        case .wrongKind: "This action is not available for this Send."
        case .editingUnsupported(let reason): reason
        case .accessLimitedToEmails:
            "This Send is limited to specific email addresses, so its password cannot be changed in VaultPass."
        case .noAccessesLeft: "This Send has no accesses left, so its file cannot be downloaded."
        case .lastAccessNeedsConfirmation:
            "Downloading uses this Send's last access. Confirm the download to continue."
        }
    }
}

nonisolated enum SendLimits {
    /// Bitwarden's file Send limit (500 MB), checked before a file is read.
    static let maximumFileBytes = 500 * 1024 * 1024
}

nonisolated enum SendKind: Int, Sendable, Equatable {
    case text = 0
    case file = 1
}

/// Who may open a Send, as reported by the server.
nonisolated enum SendAccess: Sendable, Equatable {
    case anyone
    case password
    /// Only people who verify one of these email addresses.
    case emails([String])
}

/// What the user agreed to before a file Send download, which counts as one access.
/// `remainingAccesses` is the number shown in the confirmation (nil: no access limit).
nonisolated struct SendDownloadConsent: Sendable, Equatable {
    let remainingAccesses: Int?
}

/// A decrypted file in VaultPass's private temporary folder. The receiver owns it and must move
/// it or delete it (`TransferScratch.shred`); every leftover is removed on lock and launch.
nonisolated struct DecryptedFile: Sendable, Equatable {
    let url: URL
    let byteCount: Int
}

/// A Send the user owns, decrypted for display. Text content is not kept here; the editor
/// fetches and decrypts it on demand with `details(id:)`.
nonisolated struct TextSend: Identifiable, Sendable, Equatable {
    let id: String
    let name: String
    let link: URL
    var kind: SendKind = .text
    var fileName: String? = nil
    /// Human-readable size from the server, e.g. "1.2 MB".
    var fileSize: String? = nil
    var deletionDate: Date? = nil
    var expirationDate: Date? = nil
    var maxAccessCount: Int? = nil
    var accessCount: Int = 0
    var hasPassword = false
    var disabled = false
    var hideText = false
    var access: SendAccess = .anyone
    /// Set when VaultPass cannot edit this Send without risking its access rules; the text is
    /// shown in the editor, which then offers only Copy Link, Download and Delete.
    var editBlockedReason: String? = nil

    /// Accesses left before the server stops serving the Send; nil without a limit.
    var remainingAccesses: Int? {
        maxAccessCount.map { max(0, $0 - accessCount) }
    }
}

/// The list plus the number of Sends that could not be decrypted (wrong key, damaged data).
nonisolated struct SendList: Sendable, Equatable {
    var sends: [TextSend]
    var unreadableCount: Int
}

/// Editable values of an existing Send. `text` is nil for file Sends.
nonisolated struct SendDetails: Sendable {
    let send: TextSend
    var text: String?
}

nonisolated struct TextSendDraft: Sendable {
    var name: String
    var text: String
    var expirationDate: Date?
    // Bitwarden requires a deletion date (at most 31 days after creation).
    var deletionDate: Date = Date().addingTimeInterval(7 * 24 * 60 * 60)
    var maxAccessCount: Int?
    /// Create: the optional password. Edit: nil keeps the current password, a value replaces it.
    var password: String?
    var hideText = false
    var disabled = false
    /// Edit only: remove the current password. Ignored when `password` holds a new value.
    var removePassword = false

    /// Bitwarden server rules (`SendRequestModel.ValidateCreation/ValidateEdit`): the deletion
    /// date lies in the future and at most 31 days ahead; expiration, if set, lies in the future
    /// and not after deletion; an access limit is positive.
    func validationMessage(now: Date = Date()) -> String? {
        if name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty { return "Enter a name." }
        if deletionDate <= now { return "The deletion date must be in the future." }
        if deletionDate > now.addingTimeInterval(TextSendDraft.maximumLifetime) {
            return "The deletion date must be within 31 days."
        }
        if let expirationDate, expirationDate <= now { return "The expiration date must be in the future." }
        if let expirationDate, expirationDate > deletionDate {
            return "The expiration date must not be after the deletion date."
        }
        if let maxAccessCount, maxAccessCount < 1 { return "The access limit must be at least 1." }
        return nil
    }

    static let maximumLifetime: TimeInterval = 31 * 24 * 60 * 60
}

protocol TextSendUseCase: Sendable {
    /// Text and file Sends that could be decrypted; unreadable ones are dropped.
    func list() async throws -> [TextSend]
    /// Like `list()`, and also counts the Sends that could not be decrypted.
    func listReport() async throws -> SendList
    func create(_ draft: TextSendDraft) async throws -> TextSend
    /// Creates a file Send from a local file. `progress` receives the uploaded fraction (0...1)
    /// and may be called off the main actor. Cancelling the task stops and rolls back the upload.
    func createFile(_ draft: TextSendDraft, fileURL: URL,
                    progress: (@Sendable (Double) -> Void)?) async throws -> TextSend
    /// Fetches and decrypts the current values of a Send for editing.
    func details(id: String) async throws -> SendDetails
    /// Saves edits. `draft.text` is ignored for file Sends.
    func update(id: String, _ draft: TextSendDraft) async throws -> TextSend
    func delete(id: String) async throws
    /// Downloads and decrypts a file Send's contents through its public access endpoint,
    /// which counts as one access: Bitwarden has no owner download that skips the count.
    /// Refuses with `SendError.lastAccessNeedsConfirmation` when the download would use the
    /// last access and `consent` was not given for exactly that. Returns the decrypted file
    /// name and a private plaintext file that the caller must remove.
    func downloadFile(id: String, password: String?, consent: SendDownloadConsent,
                      progress: (@Sendable (Double) -> Void)?) async throws -> (fileName: String, file: DecryptedFile)
}
