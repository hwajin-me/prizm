import Foundation

/// Decides which value of a listed login the Safari popover's row actions may use.
///
/// Security goal: a row action must not show or copy more than the app itself would. The
/// popover runs in Safari's extension process, so the app decides here, from the item it
/// read itself, never from what the extension claims about it:
/// - Reprompt items need the master password for every secret; Safari cannot ask for it, so
///   they get nothing at all (the popover's list leaves them out already).
/// - A collection that hides passwords (`OrgCollection.hidePasswords`) also hides their codes,
///   as in the app and in `AutofillCodeCopy`.
/// - Reveal is for the password only; the user name is already on the row, and a code is
///   copied, never shown, so it stays off the screen of a shared desk.
/// What is intentionally NOT done: no master-password prompt from Safari (the app's own window
/// is the place for that), and no TOTP seed ever leaves the app; only the current code does.
nonisolated enum SafariRowAccess {
    nonisolated enum Field: String, Sendable { case username, password, code }
    nonisolated enum Action: String, Sendable { case copy, reveal }

    /// Statuses the popover explains; none names the item or carries a value.
    nonisolated enum Refusal: String, Error, Equatable {
        case reprompt
        case hidden
        case empty
        case invalid = "rejected"
    }

    /// The value itself, or the seed the app makes the current code from.
    nonisolated enum Source: Equatable, Sendable {
        case value(String)
        case seed(String)
    }

    static func source(_ item: VaultItem, field: Field, action: Action, canViewPassword: Bool) throws -> Source {
        guard !item.isDeleted, case .login(let login) = item.content else { throw Refusal.invalid }
        guard item.reprompt == 0 else { throw Refusal.reprompt }
        guard action == .copy || field == .password else { throw Refusal.invalid }
        switch field {
        case .username:
            guard let username = login.username, !username.isEmpty else { throw Refusal.empty }
            return .value(username)
        case .password:
            guard canViewPassword else { throw Refusal.hidden }
            guard let password = login.password, !password.isEmpty else { throw Refusal.empty }
            return .value(password)
        case .code:
            guard canViewPassword else { throw Refusal.hidden }
            guard let seed = login.totp, !seed.isEmpty else { throw Refusal.empty }
            return .seed(seed)
        }
    }
}
