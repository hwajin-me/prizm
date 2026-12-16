import SwiftUI

/// Settings > Accounts: every account signed in on this Mac, switching, adding and signing out.
struct AccountsSettingsView: View {
    @Environment(AccountSwitcherModel.self) private var model: AccountSwitcherModel?
    @State private var confirmingSignOut: AccountSummary?

    var body: some View {
        if let model {
            Form {
                if let message = model.errorMessage {
                    Section {
                        InlineNotice(message: message, isError: true)
                        Button("Dismiss") { model.errorMessage = nil }
                    }
                }
                Section {
                    if model.accounts.isEmpty {
                        Text("No account is signed in.")
                            .foregroundStyle(.secondary)
                    }
                    ForEach(model.accounts) { account in
                        HStack(spacing: Spacing.headerGap) {
                            AccountRow(account: account)
                                .accessibilityElement(children: .ignore)
                                .accessibilityLabel(account.accessibilityDescription)
                            if account.id == model.activeID {
                                Text("Current")
                                    .font(Typography.utility)
                                    .foregroundStyle(.secondary)
                            } else {
                                Button("Switch") { model.onSwitch(account.id) }
                                    .accessibilityLabel("Switch to \(account.email)")
                            }
                            Button("Sign Out…") { confirmingSignOut = account }
                                .accessibilityLabel("Sign out of \(account.email)")
                        }
                        .padding(.vertical, Spacing.compact)
                    }
                } header: {
                    Text("Signed-In Accounts")
                } footer: {
                    Text("Only one vault is unlocked at a time. Switching locks the current vault, and the other account asks for its own master password or Touch ID.")
                        .font(Typography.utility)
                        .foregroundStyle(.secondary)
                }
                Section {
                    Button("Add Account…") { model.onAdd() }
                        .disabled(model.isAddingAccount)
                }
            }
            .formStyle(.grouped)
            .modifier(SignOutConfirmation(account: $confirmingSignOut, signOut: model.onSignOut))
        } else {
            ContentUnavailableView("Accounts Unavailable", systemImage: "person.crop.circle",
                                   description: Text("Open the Prizm window to manage accounts."))
        }
    }
}
