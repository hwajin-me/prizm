import SwiftUI

/// The send list of `CredentialExchangeView`: items to hand to another app through macOS.
extension CredentialExchangeView {
    // MARK: Export

    var exportSelection: some View {
        VStack(alignment: .leading, spacing: Spacing.headerGap) {
            Text("macOS asks you to approve the receiving app. Attachments are not sent; passkeys need a P-256 key and SSH keys an Ed25519 or ECDSA key, otherwise they are counted after the transfer. VaultPass cannot keep Apple Passwords in sync in the background, because macOS offers no public way to do it: send changed items again instead.")
                .font(Typography.fieldLabel)
            if let problem = viewModel.availabilityProblem { InlineNotice(message: problem, isError: true) }
            Text(viewModel.exportSummary).accessibilityLabel("Export review: \(viewModel.exportSummary)")
            if let notice = viewModel.nationalNumberNotice { InlineNotice(message: notice, isError: true) }
            if viewModel.needsMasterPassword {
                MasterPasswordPrompt(count: viewModel.selectedRepromptCount, error: viewModel.masterPasswordError,
                                     busy: viewModel.busy, verify: { viewModel.verifyMasterPasswordAndSend($0) },
                                     cancel: { viewModel.cancelMasterPassword() })
            }
            HStack {
                TextField("Search", text: $viewModel.exportSearch).frame(maxWidth: Spacing.pickerWidth)
                if viewModel.keepsHistory {
                    Picker("Show", selection: $viewModel.exportFilter) {
                        ForEach(CredentialExchangeViewModel.ExportFilter.allCases) { Text($0.title).tag($0) }
                    }
                    .fixedSize()
                }
            }
            HStack {
                Button("Select Shown") { viewModel.selectVisible() }
                Button("Deselect All") { viewModel.selection = [] }
                Text("\(viewModel.selection.count) selected, up to \(CredentialExchangeLimits.maximumExportItems.formatted()) per transfer")
                    .font(Typography.utility)
            }
            .disabled(viewModel.busy)
            List(viewModel.visibleExportItems) { item in
                HStack {
                    Toggle(item.name, isOn: selected(item.id))
                        .accessibilityLabel("Send \(item.name)")
                        .disabled(viewModel.busy)
                    Spacer()
                    if item.reprompt != 0 {
                        Label("Asks for master password", systemImage: "lock").font(Typography.utility)
                            .foregroundStyle(.secondary)
                    }
                    if CredentialExchangeViewModel.containsNationalNumber(item) {
                        Text("National ID number").font(Typography.utility).foregroundStyle(.orange)
                    }
                    if let status = viewModel.statusLabel(item) {
                        Text(status).font(Typography.utility).foregroundStyle(.secondary)
                    }
                }
            }
            .accessibilityLabel("Credentials available to send")
        }
    }
}
