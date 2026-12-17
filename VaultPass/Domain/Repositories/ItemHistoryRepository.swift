import Foundation

/// One field's earlier value, recorded on this Mac when an item changed.
///
/// The server keeps only the last five passwords. This local record covers every field the
/// user can see, so an overwritten note, username or custom field can be recovered.
nonisolated struct ItemFieldChange: Identifiable, Equatable, Hashable, Sendable, Codable {
    /// Where the change was made.
    nonisolated enum Source: String, Equatable, Hashable, Sendable, Codable {
        /// Saved by this Mac.
        case thisMac
        /// Arrived in a sync: made on another device, the web vault or another client.
        case otherDevice
    }

    nonisolated enum Change: String, Equatable, Hashable, Sendable, Codable {
        /// The field had `oldValue` and now holds something else.
        case changed
        /// The field did not exist before; `oldValue` is nil.
        case added
        /// The field held `oldValue` and was removed or emptied.
        case removed
    }

    let id: UUID
    let itemID: String
    /// Stable identifier of the field, e.g. `login.password`, `uri.0`, `field:PIN#0`, `notes`.
    let fieldKey: String
    /// The field's name as the user knows it ("Password", "Website 2", a custom field's name).
    let label: String
    /// The value before the change. Nil for `.added`.
    let oldValue: String?
    let change: Change
    /// Passwords, codes, card numbers, hidden custom fields and national numbers. The UI
    /// masks these until the user reveals them.
    let concealed: Bool
    /// When this Mac learned of the change: the save time, or the sync that brought it.
    let date: Date
    let source: Source
    /// True when `oldValue` was cut to the stored length limit.
    let truncated: Bool
}

/// How long and how much local Change History is kept. Shared by the store, which enforces
/// it, and the history window, which states it.
nonisolated enum ItemHistoryRetention {
    static let days = 365
    static let changesPerItem = 20
    static var maxAge: TimeInterval { TimeInterval(days) * 24 * 60 * 60 }
}

nonisolated enum ItemHistoryError: Error, LocalizedError, Equatable {
    case locked

    var errorDescription: String? {
        switch self {
        case .locked: "Unlock VaultPass to see this item's history."
        }
    }
}

/// Local, per-account history of field changes. Stored encrypted on this Mac only and never
/// synced; readable only while the vault is unlocked.
protocol ItemHistoryRepository: AnyObject, Sendable {
    /// Changes to one item, newest first. Throws `ItemHistoryError.locked` while locked.
    func changes(for itemID: String) async throws -> [ItemFieldChange]
    /// Forgets one item's history.
    func clear(itemID: String) async throws
    /// Deletes one account's history; other accounts on this Mac keep theirs.
    func clear(accountID: String) async throws
    /// Deletes all history on this Mac, for every account.
    func clearAll() async throws
}
