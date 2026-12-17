import Foundation
import Observation
import os

/// The popover's per-row actions for logins: show the password, and copy the user name, the
/// password or the current verification code.
///
/// Security: every value comes from the app, which checks the row's listing grant, the item's
/// reprompt and its collection's password visibility (`SafariRowAccess`). Copies happen in the
/// app, through its `SecretClipboard` (concealed, this Mac only, auto-cleared, cleared on lock),
/// so a copied value never enters this process. A shown password lives here only while it is
/// shown: it is dropped after `revealDuration`, when the popover closes and on the vault signal.
/// Nothing here writes to the page, and no value is logged.
@MainActor
@Observable
final class SafariRowActions {
    typealias Row = SafariPopoverModel.Row

    enum Field: String, CaseIterable, Sendable {
        case username, password, code

        var copyTitle: String {
            switch self {
            case .username: "Copy User Name"
            case .password: "Copy Password"
            case .code: "Copy Verification Code"
            }
        }
        var copiedText: String {
            switch self {
            case .username: "User name copied"
            case .password: "Password copied"
            case .code: "Verification code copied"
            }
        }
        var missingText: String {
            switch self {
            case .username: "This login has no user name."
            case .password: "This login has no password."
            case .code: "This login has no verification code."
            }
        }
    }

    struct Notice: Equatable {
        let rowID: String
        let text: String
        let isError: Bool
    }

    struct Dependencies {
        /// The app request for a row action, or nil when the row cannot ask
        /// (`SafariPopoverModel.rowActionRequest`).
        var message: @MainActor (_ row: Row, _ action: String, _ field: String) -> [String: SafariJSON]?
        var request: @MainActor ([String: SafariJSON]) async throws -> [String: SafariJSON]
        var revealDuration: Duration = .seconds(SecretDisplay.revealTimeoutSeconds)
        var noticeDuration: Duration = .seconds(3)
    }

    /// Shown passwords by row id.
    private(set) var revealed: [String: String] = [:]
    private(set) var notice: Notice?

    private let dependencies: Dependencies
    /// Rows whose password the user still wants shown: a hold released before the app answered
    /// must not leave the password on screen.
    @ObservationIgnored private var wanted: Set<String> = []
    @ObservationIgnored private var hiding: [String: Task<Void, Never>] = [:]
    @ObservationIgnored private var noticeTask: Task<Void, Never>?
    /// Changed by `clear()`: an answer to a request sent before is dropped.
    @ObservationIgnored private var session: UInt64 = 0
    private let log = Logger(subsystem: "com.vaultpass", category: "safari-row-actions")

    init(_ dependencies: Dependencies) {
        self.dependencies = dependencies
    }

    func isRevealed(_ row: Row) -> Bool { revealed[row.id] != nil }

    func reveal(_ row: Row) async {
        guard revealed[row.id] == nil, !wanted.contains(row.id) else { return }
        wanted.insert(row.id)
        guard let reply = await ask(row, action: "reveal", field: .password) else {
            wanted.remove(row.id)
            return
        }
        guard wanted.contains(row.id) else { return }
        guard let value = reply["value"]?.string, !value.isEmpty else {
            wanted.remove(row.id)
            show(row, Self.outOfDate, isError: true)
            return
        }
        revealed[row.id] = value
        let id = row.id, duration = dependencies.revealDuration
        hiding[id]?.cancel()
        hiding[id] = Task { [weak self] in
            try? await Task.sleep(for: duration)
            guard !Task.isCancelled else { return }
            self?.conceal(id: id)
        }
    }

    func conceal(_ row: Row) { conceal(id: row.id) }

    func toggle(_ row: Row) async {
        if isRevealed(row) { conceal(row) } else { await reveal(row) }
    }

    func copy(_ row: Row, _ field: Field) async {
        guard await ask(row, action: "copy", field: field) != nil else { return }
        show(row, field.copiedText, isError: false)
    }

    /// The popover closed, or the vault locked, unlocked or switched accounts.
    func clear() {
        session &+= 1
        revealed.removeAll()
        wanted.removeAll()
        hiding.values.forEach { $0.cancel() }
        hiding.removeAll()
        noticeTask?.cancel()
        notice = nil
    }

    private func conceal(id: String) {
        wanted.remove(id)
        revealed[id] = nil
        hiding.removeValue(forKey: id)?.cancel()
    }

    /// The app's "ok" reply, or nil after showing why not.
    private func ask(_ row: Row, action: String, field: Field) async -> [String: SafariJSON]? {
        let start = session
        guard let message = dependencies.message(row, action, field.rawValue) else {
            show(row, Self.outOfDate, isError: true)
            return nil
        }
        do {
            let reply = try await dependencies.request(message)
            guard session == start else { return nil }
            let status = reply["status"]?.string ?? ""
            guard status == "ok" else {
                show(row, Self.text(status, field: field), isError: true)
                return nil
            }
            return reply
        } catch {
            guard session == start else { return nil }
            log.error("Row action failed: \(String(describing: type(of: error)), privacy: .public)")
            show(row, "VaultPass is not available. Open VaultPass and try again.", isError: true)
            return nil
        }
    }

    private func show(_ row: Row, _ text: String, isError: Bool) {
        notice = Notice(rowID: row.id, text: text, isError: isError)
        noticeTask?.cancel()
        let duration = dependencies.noticeDuration, shown = notice
        noticeTask = Task { [weak self] in
            try? await Task.sleep(for: duration)
            guard !Task.isCancelled, let self, self.notice == shown else { return }
            self.notice = nil
        }
    }

    static let outOfDate = "This list is out of date. Refresh it and try again."

    /// Plain words for the app's statuses (`SafariRowAccess.Refusal`, `SafariSaveReply`).
    static func text(_ status: String, field: Field) -> String {
        switch status {
        case "locked": "VaultPass is locked. Unlock it, then try again."
        case "hidden": "This item’s collection does not allow viewing its password."
        case "reprompt": "This item asks for your master password. Open it in VaultPass."
        case "empty": field.missingText
        case "noMatch": "This login is no longer saved for this page. Refresh the list."
        default: outOfDate
        }
    }
}

/// Mouse use of the reveal control: a click toggles, a press held past `holdThreshold` shows
/// the password only while held.
nonisolated enum SafariRevealPress {
    static let holdThreshold: Duration = .milliseconds(400)

    /// After the press ends: whether the password stays shown.
    static func staysRevealed(wasRevealed: Bool, held: Duration) -> Bool {
        held >= holdThreshold ? false : !wasRevealed
    }
}
