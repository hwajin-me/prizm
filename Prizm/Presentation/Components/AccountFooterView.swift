import SwiftUI

/// The signed-in account at the bottom of the sidebar. Clicking it opens the account menu:
/// the accounts (a check marks the active one), Add Account, Lock, Sign Out and Settings.
///
/// Shown inside the sidebar's floating glass footer, so it draws no surface of its own; only
/// the pointer-hover highlight, in a system fill that sits on glass without an opaque patch.
struct AccountFooterView: View {
    @Environment(AccountSwitcherModel.self) private var model: AccountSwitcherModel?
    @State private var confirmingSignOut: AccountSummary?
    @State private var isHovering = false

    var body: some View {
        if let model, let account = model.active {
            Menu {
                if model.accounts.count > 1 {
                    Picker("Accounts", selection: Binding(
                        get: { model.activeID ?? "" },
                        set: { id in if id != model.activeID { model.onSwitch(id) } }
                    )) {
                        ForEach(model.accounts) { entry in
                            Text("\(entry.displayName) — \(entry.serverHost)").tag(entry.id)
                                .accessibilityLabel(entry.accessibilityDescription)
                        }
                    }
                    .pickerStyle(.inline)
                    Divider()
                }
                Button("Add Account…", systemImage: "person.badge.plus") { model.onAdd() }
                Button("Lock", systemImage: "lock") { model.onLock() }
                Divider()
                Button("Sign Out of \(account.email)…", systemImage: "rectangle.portrait.and.arrow.right") {
                    confirmingSignOut = account
                }
                .accessibilityLabel(account.signOutActionLabel)
                Button("Account Settings…", systemImage: "gearshape") { model.onOpenSettings() }
            } label: {
                // The up-down chevron says the row opens a menu, as the account switcher
                // in other macOS sidebars does; the hover fill shows it is clickable.
                HStack(spacing: Spacing.headerGap) {
                    AccountRow(account: account)
                    Image(systemName: "chevron.up.chevron.down")
                        .imageScale(.small)
                        .foregroundStyle(.secondary)
                        .accessibilityHidden(true)
                }
                .padding(.vertical, Spacing.compact)
                .padding(.horizontal, Spacing.authHeaderGap)
                .background(isHovering ? AnyShapeStyle(HierarchicalShapeStyle.quaternary) : AnyShapeStyle(Color.clear),
                            in: RoundedRectangle(cornerRadius: Spacing.lockGroupCornerRadius))
                .contentShape(Rectangle())
            }
            .menuStyle(.button)
            .buttonStyle(.plain)
            .menuIndicator(.hidden)
            .fixedSize(horizontal: false, vertical: true)
            .onHover { isHovering = $0 }
            // Pulls the row back by its hover padding so the avatar lines up with the list.
            .padding(.horizontal, -Spacing.authHeaderGap)
            .accessibilityLabel("Account: \(account.accessibilityDescription)")
            .accessibilityHint("Shows your accounts and account actions.")
            .help("\(account.email) on \(account.serverHost)")
            .modifier(SignOutConfirmation(account: $confirmingSignOut, signOut: model.onSignOut))
            .alert("Account", isPresented: Binding(
                get: { model.errorMessage != nil },
                set: { if !$0 { model.errorMessage = nil } }
            )) {
                Button("OK") { model.errorMessage = nil }
            } message: {
                Text(model.errorMessage ?? "")
            }
        }
    }
}

/// Avatar, name, email and server host, as the footer and Settings list show an account.
struct AccountRow: View {
    let account: AccountSummary

    var body: some View {
        HStack(spacing: Spacing.headerGap) {
            AccountAvatar(account: account, size: Spacing.itemRowIconSize)
            VStack(alignment: .leading, spacing: Spacing.compact) {
                Text(account.displayName)
                    .font(Typography.listTitle)
                    .lineLimit(1)
                Text(account.name == nil ? account.serverHost : "\(account.email) · \(account.serverHost)")
                    .font(Typography.listSubtitle)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .truncationMode(.middle)
            }
            Spacer(minLength: 0)
        }
        .contentShape(Rectangle())
    }
}

/// Asks before signing an account out of this Mac.
struct SignOutConfirmation: ViewModifier {
    @Binding var account: AccountSummary?
    let signOut: (String) -> Void

    func body(content: Content) -> some View {
        content.confirmationDialog(
            // The server is named too: one email can be signed in on two servers.
            "Sign out of \(account?.emailAndServer ?? "this account")?",
            isPresented: Binding(get: { account != nil }, set: { if !$0 { account = nil } }),
            presenting: account
        ) { entry in
            Button("Sign Out", role: .destructive) { signOut(entry.id) }
            Button("Cancel", role: .cancel) {}
        } message: { entry in
            Text("The sign-in, keys and local copy of \(entry.email) on \(entry.serverHost) are removed from this Mac. Other accounts stay signed in.")
        }
    }
}
