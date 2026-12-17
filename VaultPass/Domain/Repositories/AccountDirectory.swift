import Foundation

/// One account signed in on this Mac, as the account switcher shows it. Holds no secrets.
nonisolated struct AccountSummary: Identifiable, Equatable, Hashable, Sendable {
    /// The Bitwarden user ID.
    let id: String
    let email: String
    let name: String?
    /// Host of the account's server, e.g. `vault.example.com`.
    let serverHost: String
    /// The server's avatar color (`#rrggbb`), when the profile provides one.
    var avatarColor: String? = nil

    var localDisplayName: String? = nil
    var localServerName: String? = nil

    var serverDisplayName: String { localServerName ?? serverHost }

    var displayName: String {
        if let localDisplayName { return localDisplayName }
        let trimmed = name?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        return trimmed.isEmpty ? email : trimmed
    }

    /// Up to two letters: the first letters of the first and last word of the name, or the
    /// first letter of the email when there is no name.
    var initials: String {
        let words = (localDisplayName ?? name ?? "").split(whereSeparator: { $0.isWhitespace }).filter { $0.first?.isLetter == true }
        let letters: [Character]
        if let first = words.first?.first {
            letters = words.count > 1 ? [first, words[words.count - 1].first!] : [first]
        } else {
            letters = email.first.map { [$0] } ?? []
        }
        return String(letters).uppercased()
    }
}

/// The accounts signed in on this Mac and which one is active.
///
/// Only one vault is decrypted at a time: switching locks the active vault (its keys and
/// decrypted items are cleared) before another account becomes active, and that account
/// then needs its own unlock. Keeping several vaults decrypted would multiply the plaintext
/// held in memory for little benefit.
protocol AccountDirectory: AnyObject {
    /// Signed-in accounts in the order they were added.
    func accounts() -> [AccountSummary]
    /// The account whose vault the app shows (locked or unlocked).
    var activeAccountID: String? { get }
    /// True between `beginAddingAccount()` and a finished sign-in or `cancelAddingAccount()`.
    var isAddingAccount: Bool { get }

    /// Locks the active vault and makes `id` the active account. The caller shows its unlock screen.
    func switchAccount(to id: String) async throws
    /// Locks the active vault before another account signs in; the active account stays the
    /// fallback until that sign-in succeeds.
    func beginAddingAccount() async
    /// Ends an unfinished "Add Account" and returns to the previous account (still locked).
    func cancelAddingAccount() async
    /// Signs out one account that is not active: removes its tokens and keys from this Mac.
    /// Signing out the active account goes through `AuthRepository.signOut()`.
    func signOut(accountID: String) async throws
}

nonisolated enum AccountError: Error, LocalizedError, Equatable {
    case unknownAccount
    /// The keychain refused to read the saved accounts (locked, denied or damaged). Nothing
    /// was changed; trying again after the keychain is available works.
    case storageUnavailable

    var errorDescription: String? {
        switch self {
        case .unknownAccount: "This account is no longer signed in on this device."
        case .storageUnavailable: "VaultPass could not read its saved accounts from the keychain. Nothing was changed. Try again."
        }
    }
}
