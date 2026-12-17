import Foundation
import Observation
import SwiftUI

/// The signed-in accounts for the sidebar footer, the unlock screen and Settings > Accounts.
///
/// `RootViewModel` owns it and performs the actions; views only read it and call the
/// action closures, so the views stay free of session logic.
@MainActor
@Observable
final class AccountSwitcherModel {
    private(set) var accounts: [AccountSummary] = []
    private(set) var activeID: String?
    /// True while the login screen adds another account (it then offers Cancel).
    private(set) var isAddingAccount = false
    /// The last account action that failed, shown until dismissed.
    var errorMessage: String?

    @ObservationIgnored var onSwitch: (String) -> Void = { _ in }
    @ObservationIgnored var onAdd: () -> Void = {}
    @ObservationIgnored var onCancelAdd: () -> Void = {}
    @ObservationIgnored var onLock: () -> Void = {}
    /// Signs out one account; the caller has already asked for confirmation.
    @ObservationIgnored var onSignOut: (String) -> Void = { _ in }
    /// Opens Settings on the Accounts pane (set by the app scene, which can open Settings).
    @ObservationIgnored var onOpenSettings: () -> Void = {}

    var active: AccountSummary? { accounts.first { $0.id == activeID } }
    var others: [AccountSummary] { accounts.filter { $0.id != activeID } }

    func update(accounts: [AccountSummary], activeID: String?, isAddingAccount: Bool) {
        if self.accounts != accounts { self.accounts = accounts }
        if self.activeID != activeID { self.activeID = activeID }
        if self.isAddingAccount != isAddingAccount { self.isAddingAccount = isAddingAccount }
    }

    /// The fill behind an account's initials: the server's avatar color when the profile has
    /// one, otherwise a stable system color picked from the account ID.
    static func avatarColor(for account: AccountSummary) -> Color {
        if let hex = account.avatarColor, let color = color(hex: hex) { return color }
        let palette: [Color] = [.blue, .purple, .indigo, .teal, .green, .orange, .pink]
        let index = account.id.unicodeScalars.reduce(0) { ($0 &* 31 &+ Int($1.value)) & 0xFFFF } % palette.count
        return palette[index]
    }

    static func color(hex: String) -> Color? {
        guard hex.count == 7, hex.first == "#", let value = UInt32(hex.dropFirst(), radix: 16) else { return nil }
        return Color(red: Double((value >> 16) & 0xFF) / 255, green: Double((value >> 8) & 0xFF) / 255,
                     blue: Double(value & 0xFF) / 255)
    }
}

/// Initials on a tinted circle. Decorative: the surrounding control names the account.
struct AccountAvatar: View {
    let account: AccountSummary
    let size: CGFloat

    var body: some View {
        Circle()
            .fill(AccountSwitcherModel.avatarColor(for: account))
            .frame(width: size, height: size)
            .overlay {
                Text(account.initials)
                    .font(Typography.avatarInitials(diameter: size))
                    .foregroundStyle(.white)
                    .minimumScaleFactor(0.5)
                    .lineLimit(1)
            }
            .accessibilityHidden(true)
    }
}

/// Spoken description of an account, shared by the footer, unlock screen and Settings.
extension AccountSummary {
    /// "name@example.com on vault.example.com": the email alone does not identify an account,
    /// since one email can be signed in on two servers.
    var emailAndServer: String { "\(email) on \(serverHost)" }
    var switchActionLabel: String { "Switch to \(emailAndServer)" }
    var signOutActionLabel: String { "Sign out of \(emailAndServer)" }

    var accessibilityDescription: String {
        name.map { "\($0), \(email), \(serverHost)" } ?? "\(email), \(serverHost)"
    }
}
