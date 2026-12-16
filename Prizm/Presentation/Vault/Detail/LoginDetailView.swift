import SwiftUI

// MARK: - LoginDetailView

/// Detail view for Login items (FR-025, FR-029).
///
/// Fields are grouped into labelled card sections to reduce cognitive load
/// when scanning items with multiple URIs, notes, and custom fields.
/// Sections are hidden entirely when their content is nil/empty.
struct LoginDetailView: View {

    let item:  VaultItem
    let login: LoginContent
    let onCopy: (String) -> Void
    /// Creates the tracker for the Verification Code card; nil hides the card (e.g. previews).
    var makeCodesViewModel: (() -> TOTPCodesViewModel)? = nil

    var removePasskey: ((Data) async throws -> Void)? = nil
    /// Opens the editor with an earlier password filled in; nil hides Restore.
    var onRestorePassword: ((String) -> Void)? = nil
    @Environment(\.vaultReadOnly) private var readOnly
    @Environment(\.itemEditBlockedReason) private var editBlockedReason
    @Environment(\.secretGate) private var gate
    @State private var showsHistory = false
    @State private var pendingRestore: String?
    @Environment(\.openURL) private var openURL
    @State private var pendingRemoval: Data?
    @State private var removalError: String?
    @State private var removing = false

    // A Credentials card is only meaningful when at least one credential field is present.
    private var hasCredentials: Bool {
        login.username?.isEmpty == false || login.password?.isEmpty == false
    }

    var body: some View {
        Group {

                if hasCredentials || login.passkeys.isEmpty {
                    NativeDetailSection("Credentials") {
                        if let username = login.username, !username.isEmpty {
                            FieldRowView(
                                label:  "Username",
                                value:  username,
                                itemId: item.id,
                                onCopy: onCopy
                            )
                        }
                        if let password = login.password, !password.isEmpty {
                            FieldRowView(
                                label:    "Password",
                                value:    password,
                                itemId:   item.id,
                                isMasked: true,
                                onCopy:   onCopy
                            )
                        }
                        if login.passkeys.isEmpty { passkeySetupRow }
                    }
                }

                if !login.passkeys.isEmpty {
                    NativeDetailSection("Passkey") {
                        ForEach(login.passkeys.indices, id: \.self) { index in
                            let passkey = login.passkeys[index]
                            passkeyRow(passkey)
                        }
                    }
                }

                if let removalError { InlineNotice(message: removalError, isError: true) }

                if item.hasTOTPSeed, let makeCodesViewModel {
                    VerificationCodeCard(item: item, makeViewModel: makeCodesViewModel, onCopy: onCopy)
                }

                if !login.uris.isEmpty {
                    NativeDetailSection("Websites") {
                        ForEach(login.uris.indices, id: \.self) { index in
                            let uri = login.uris[index]
                            URIRowView(uri: uri.uri, itemId: item.id, onCopy: onCopy)
                        }
                    }
                }

                if let notes = login.notes, !notes.isEmpty {
                    NativeDetailSection("Notes") {
                        FieldRowView(label: "Notes", value: notes, itemId: item.id, isMultiLine: true, showsLabel: false, isSecret: true, onCopy: onCopy)
                    }
                }

                // Ungrouped fields, then one section per custom field section.
                CustomFieldGroupSections(fields: login.customFields, itemId: item.id, content: item.content, onCopy: onCopy)

                if !login.passwordHistory.isEmpty {
                    NativeDetailSection("Password History") { passwordHistoryRow }
                }
            }
        .id(item.id)
        .sheet(isPresented: $showsHistory, onDismiss: {
            guard let password = pendingRestore else { return }
            pendingRestore = nil
            onRestorePassword?(password)
        }) {
            PasswordHistoryView(item: item, entries: login.passwordHistory, onCopy: onCopy,
                                onRestore: canRestorePassword ? { pendingRestore = $0 } : nil)
                .environment(\.secretGate, gate)
                .environment(\.vaultReadOnly, readOnly)
                .environment(\.itemEditBlockedReason, editBlockedReason)
                .prizmWindowChrome()
        }
        .confirmationDialog("Remove this passkey?", isPresented: Binding(get: { pendingRemoval != nil }, set: { if !$0 { pendingRemoval = nil } })) {
            Button("Remove Passkey", role: .destructive) {
                guard let id = pendingRemoval, !readOnly, !gate.isLocked, editBlockedReason == nil else { return }
                pendingRemoval = nil
                removing = true
                Task { @MainActor in
                    defer { removing = false }
                    do { try await removePasskey?(id) }
                    catch { removalError = error.localizedDescription }
                }
            }
            Button("Cancel", role: .cancel) { pendingRemoval = nil }
        }

    }

    /// One passkey as a row: a tile, the site and account, and an actions menu at the trailing
    /// edge, so Remove is a deliberate second step instead of a bare red button under the text.
    private func passkeyRow(_ passkey: PasskeySummary) -> some View {
        HStack(spacing: Spacing.itemRowGap) {
            SymbolTile(symbol: "person.badge.key.fill", size: Spacing.itemRowIconSize)
            VStack(alignment: .leading, spacing: Spacing.itemRowTextGap) {
                Text(passkey.rpId ?? "Unknown website")
                    .font(Typography.fieldValue)
                Text([passkey.userName,
                      passkey.creationDate.map { "Created \($0.formatted(date: .abbreviated, time: .omitted))" }]
                    .compactMap { $0 }.joined(separator: " · "))
                    .font(Typography.listSubtitle)
                    .foregroundStyle(.secondary)
            }
            Spacer(minLength: Spacing.headerGap)
            if removing { ProgressView().controlSize(.small) }
            if let credentialID = passkey.credentialId, removePasskey != nil {
                Menu {
                    Button("Remove Passkey…", systemImage: "trash", role: .destructive) {
                        // A write outside the editor: re-prompt items verify first.
                        if gate.isLocked { gate.unlock? { pendingRemoval = credentialID } }
                        else { pendingRemoval = credentialID }
                    }
                    .vaultMutationControl()
                } label: {
                    Image(systemName: "ellipsis.circle")
                }
                .menuStyle(.borderlessButton)
                .menuIndicator(.hidden)
                .fixedSize()
                .disabled(removing)
                .help("Passkey actions")
                .accessibilityLabel("Actions for the passkey for \(passkey.rpId ?? "website")")
            }
        }
        .padding(.vertical, Spacing.formRowVertical)
        .accessibilityElement(children: .contain)
        .accessibilityLabel("Passkey for \(passkey.rpId ?? "unknown website")")
    }

    /// A website creates the passkey; this opens the setting that lets Prizm store it.
    private var passkeySetupRow: some View {
        Button {
            if let url = URL(string: "x-apple.systempreferences:com.apple.Passwords-Settings.extension") { openURL(url) }
        } label: {
            Label("Set Up Passkey…", systemImage: "person.badge.key")
                .frame(maxWidth: .infinity, alignment: .leading)
        }
        .accentLinkButton()
        .help("Turn on Prizm in AutoFill & Passwords settings, then create the passkey on the website")
        .accessibilityLabel("Set up a passkey in AutoFill & Passwords settings")
        .font(Typography.fieldValue)
        .padding(.vertical, Spacing.formRowVertical)
    }

    private var canRestorePassword: Bool {
        onRestorePassword != nil && !readOnly && editBlockedReason == nil
    }

    /// Opens the history sheet. Re-prompt items verify first so the sheet never has to present
    /// the verification sheet on top of itself.
    @ViewBuilder
    private var passwordHistoryRow: some View {
        let summary = PasswordHistoryList.summary(count: login.passwordHistory.count)
        if let reason = gate.hiddenReason {
            LabeledContent(summary) {
                Label(reason, systemImage: "eye.slash").labelStyle(.iconOnly).help(reason)
            }
            .padding(.vertical, Spacing.formRowVertical)
            .accessibilityElement(children: .combine)
            .accessibilityValue(reason)
        } else {
            LabeledContent(summary) {
                Button("Show History…") {
                    if gate.isLocked { gate.unlock? { showsHistory = true } } else { showsHistory = true }
                }
                .help(gate.isLocked ? "Verify your master password to see earlier passwords" : "Show earlier passwords")
            }
            .padding(.vertical, Spacing.formRowVertical)
        }
    }
}
