import Foundation

/// The server and account a transfer reads from or writes into, as the user sees it.
nonisolated struct CredentialExchangeDestination: Equatable, Sendable {
    /// Host of the server, for display.
    let server: String
    /// Account email, for display.
    let account: String
    /// Stable identity of this server and account. The history store keeps only a digest of
    /// it, so the file on disk names neither the server nor the email.
    let scope: String
}

/// One transfer, as kept on this Mac only. Records item IDs and dates, never names, URLs,
/// usernames or secrets: enough to answer "was this sent or received before, and has it
/// changed since?", nothing that would help someone reading the file.
nonisolated struct CredentialTransferRecord: Codable, Equatable, Identifiable, Sendable {
    nonisolated enum Direction: String, Codable, Sendable { case sent, received }
    nonisolated enum Outcome: String, Codable, Sendable {
        /// macOS accepted the export. Whether the receiver stored it is not known to VaultPass.
        case handedOff
        /// The export started but macOS did not confirm it; it may or may not have arrived.
        case resultUnknown
        /// Every selected item was imported.
        case completed
        /// Some items were imported before a failure, lock or cancel; those remain imported.
        case partial
    }
    nonisolated struct Mark: Codable, Equatable, Sendable {
        /// The VaultPass item.
        let itemID: String
        /// The VaultPass item's revision date at the time of the transfer.
        let revision: Date
        /// For received items: the opaque source key (see `CredentialImportOrigin.sourceKey`).
        var sourceKey: String? = nil
    }

    var id = UUID()
    let date: Date
    let direction: Direction
    /// "Passwords", "1Password export file", or for exports "the app chosen in macOS".
    let counterpart: String
    var outcome: Outcome
    var marks: [Mark]
    var failed = 0
}

/// Kept only on this Mac, per server and account.
nonisolated protocol CredentialTransferHistoryStore: Sendable {
    func records(scope: String) async throws -> [CredentialTransferRecord]
    func append(_ record: CredentialTransferRecord, scope: String) async throws
    func clear(scope: String) async throws
}

/// Whether an item was sent before, judged against the history.
nonisolated enum CredentialTransferStatus: Equatable, Sendable {
    case neverSent
    /// Sent (or possibly sent) and not edited since.
    case unchanged(since: Date, outcome: CredentialTransferRecord.Outcome)
    /// Sent before, edited since: a candidate to send again.
    case changed(since: Date)

    var label: String {
        switch self {
        case .neverSent: "Not sent before"
        case .unchanged(let date, .resultUnknown): "Sent \(date.formatted(date: .abbreviated, time: .omitted)), result unknown"
        case .unchanged(let date, _): "Sent \(date.formatted(date: .abbreviated, time: .omitted)), unchanged"
        case .changed(let date): "Changed since sent \(date.formatted(date: .abbreviated, time: .omitted))"
        }
    }
}

/// A received item whose source item was received before into `itemID`.
nonisolated struct CredentialTransferLink: Equatable, Sendable {
    nonisolated enum State: Equatable, Sendable {
        /// The VaultPass item still has the revision the last transfer left: safe to update.
        case unchanged
        /// Edited in VaultPass since then: updating would overwrite that edit, so it is a conflict.
        case changedInVaultPass
        /// The VaultPass item is gone (deleted permanently or not visible).
        case missing
    }
    let itemID: String
    let receivedAt: Date
    let state: State
    /// The VaultPass item's revision when the review was built. An update goes ahead only while
    /// the item still has it, so an edit made during the review is never overwritten.
    var reviewedRevision: Date? = nil
}

/// Repeat-transfer logic over the history. Pure functions, no storage.
nonisolated enum CredentialTransferPlanner {
    /// Latest send of each item. Cancelled or failed attempts are never recorded, so only a
    /// hand-over (or an unconfirmed one) counts as sent.
    static func exportStatus(items: [VaultItem], records: [CredentialTransferRecord]) -> [String: CredentialTransferStatus] {
        var latest: [String: (date: Date, revision: Date, outcome: CredentialTransferRecord.Outcome)] = [:]
        for record in records where record.direction == .sent {
            for mark in record.marks where (latest[mark.itemID]?.date ?? .distantPast) <= record.date {
                latest[mark.itemID] = (record.date, mark.revision, record.outcome)
            }
        }
        var result: [String: CredentialTransferStatus] = [:]
        for item in items {
            guard let sent = latest[item.id] else { result[item.id] = .neverSent; continue }
            result[item.id] = item.revisionDate == sent.revision
                ? .unchanged(since: sent.date, outcome: sent.outcome) : .changed(since: sent.date)
        }
        return result
    }

    /// For each source key received before, the VaultPass item it went into and whether that item
    /// was edited since. Trash counts as missing: updating a deleted item would revive it.
    static func links(sourceKeys: Set<String>, records: [CredentialTransferRecord],
                      items: [VaultItem]) -> [String: CredentialTransferLink] {
        var latest: [String: (date: Date, mark: CredentialTransferRecord.Mark)] = [:]
        for record in records where record.direction == .received {
            for mark in record.marks {
                guard let key = mark.sourceKey, sourceKeys.contains(key),
                      (latest[key]?.date ?? .distantPast) <= record.date else { continue }
                latest[key] = (record.date, mark)
            }
        }
        let indexed = Dictionary(items.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        return latest.mapValues { entry in
            let state: CredentialTransferLink.State
            let item = indexed[entry.mark.itemID].flatMap { $0.isDeleted ? nil : $0 }
            if let item {
                state = item.revisionDate == entry.mark.revision ? .unchanged : .changedInVaultPass
            } else {
                state = .missing
            }
            return CredentialTransferLink(itemID: entry.mark.itemID, receivedAt: entry.date, state: state,
                                          reviewedRevision: item?.revisionDate)
        }
    }
}
