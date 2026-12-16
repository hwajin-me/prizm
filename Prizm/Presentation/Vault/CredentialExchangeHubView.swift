import SwiftUI
import UniformTypeIdentifiers

/// The single Import & Export entry: every route, what each one carries, and what no route can.
struct CredentialExchangeHubView: View {
    @ObservedObject var viewModel: CredentialExchangeViewModel

    var body: some View {
        Form {
            Section {
                Text("In Apple Passwords, or any password manager that can export to another app, choose the items, then choose Prizm. macOS passes them over directly: passwords, verification codes, notes, cards, identities, SSH keys and passkeys. No file is created, and you review everything here before it is saved.")
                if let problem = viewModel.availabilityProblem {
                    InlineNotice(message: problem, isError: true)
                }
            } header: {
                Text("Receive from another app")
            }
            if viewModel.appleSync != nil {
                Section {
                    Button("Sync with Apple Passwords…") { viewModel.open(.appleSync) }
                    Text("Compares both sides, saves Passwords' changes here and sends Prizm's back. macOS asks for your approval every time.")
                        .font(Typography.fieldLabel).foregroundStyle(.secondary)
                } header: {
                    Text("Two-way sync")
                }
            }
            Section("Import from a file") {
                Button("Import from 1Password…") { viewModel.open(.onePassword) }
                Text("Includes the way to bring passkeys over from 1Password.")
                    .font(Typography.fieldLabel).foregroundStyle(.secondary)
            }
            Section {
                Button("Send Items to Another App…") { viewModel.open(.exporting) }
                if viewModel.keepsHistory {
                    Button("Transfer History") { viewModel.open(.history) }
                }
            } header: {
                Text("Send")
            } footer: {
                Text("Transfers happen only when you start them. Prizm cannot keep Apple Passwords in sync in the background, because macOS offers no public way to do that. To bring Passwords up to date, send again and show “Changed since last transfer”.")
            }
        }
        .formStyle(.grouped)
        .disabled(viewModel.readOnly)
        .overlay(alignment: .bottom) {
            if viewModel.readOnly {
                InlineNotice(message: "Unlock a writable, online vault to import or send credentials.")
            }
        }
    }
}

/// Honest guide for 1Password: what each route carries, the one that moves passkeys today,
/// and the .1pux file for everything else.
struct OnePasswordImportGuideView: View {
    @ObservedObject var viewModel: CredentialExchangeViewModel
    @State private var choosingFile = false

    /// 1Password's unencrypted export format, a ZIP archive.
    private static let onePux = UTType(filenameExtension: "1pux", conformingTo: .zip) ?? .zip

    var body: some View {
        Form {
            Section {
                Text("1Password puts passkeys only into a direct app-to-app transfer, and today only 1Password on iPhone, iPad and Android offers it. 1Password for Mac cannot send them yet, and its export files leave passkeys out.")
            } header: {
                Text("Passkeys")
            }
            Section("Route 1: everything including passkeys") {
                LabeledContent("1.", value: "On iPhone or iPad, in 1Password, export your items to another app and choose Passwords.")
                LabeledContent("2.", value: "Wait for iCloud Keychain to bring them to this Mac.")
                LabeledContent("3.", value: "In Passwords on this Mac, export the items to an app and choose Prizm. Review them here.")
                Text("Logins you already imported from a 1Password file are recognised: Prizm offers to add each passkey to its login instead of making a second item. When 1Password for Mac offers the same transfer, choose Prizm there directly.")
                    .font(Typography.fieldLabel).foregroundStyle(.secondary)
            }
            if viewModel.canReadOnePasswordFiles {
                Section {
                    Text("In 1Password for Mac, choose File › Export, pick the account and the 1PUX format. Logins, cards, notes, identities, documents, sections and custom fields, verification codes, several website addresses, tags, favourites, archived items and previous passwords are read. Attached files and passkeys are listed but not imported.")
                    InlineNotice(message: "The export file is not encrypted. Prizm reads it in memory and never copies it, but anyone with the file can read every password. Delete it after the import; Prizm offers to move it to the Trash.", isError: true)
                    Button("Choose .1pux File…") { choosingFile = true }
                        .disabled(viewModel.busy || viewModel.readOnly)
                } header: {
                    Text("Route 2: a 1Password export file, without passkeys")
                }
            }
        }
        .formStyle(.grouped)
        .fileImporter(isPresented: $choosingFile, allowedContentTypes: [Self.onePux], allowsMultipleSelection: false) { result in
            switch result {
            case .success(let urls): if let url = urls.first { viewModel.importOnePasswordFile(url) }
            case .failure: viewModel.fileSelectionFailed()
            }
        }
    }
}

/// What was sent and received, kept only on this Mac.
struct CredentialTransferHistoryView: View {
    @ObservedObject var viewModel: CredentialExchangeViewModel
    @State private var confirmingClear = false

    var body: some View {
        VStack(alignment: .leading, spacing: Spacing.headerGap) {
            Text("Kept only on this Mac, for the signed-in account. It holds item IDs and dates, no names, addresses or secrets, and is used to spot items sent or received before.")
                .font(Typography.fieldLabel)
            if viewModel.history.isEmpty {
                ContentUnavailableView("No Transfers Yet", systemImage: "arrow.left.arrow.right",
                                       description: Text("Transfers you make appear here."))
            } else {
                List(viewModel.history) { record in
                    VStack(alignment: .leading, spacing: Spacing.itemRowTextGap) {
                        Text(Self.headline(record)).font(Typography.listTitle)
                        Text(Self.detail(record)).font(Typography.listSubtitle).foregroundStyle(.secondary)
                    }
                    .accessibilityElement(children: .combine)
                }
            }
            Button("Clear History…", role: .destructive) { confirmingClear = true }
                .disabled(viewModel.busy || viewModel.history.isEmpty && viewModel.historyNotice == nil)
        }
        .confirmationDialog("Clear the transfer history for this account?", isPresented: $confirmingClear) {
            Button("Clear History", role: .destructive) { viewModel.clearHistory() }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("Items stay in your vault. Later transfers will no longer recognise items sent or received before.")
        }
    }

    static func headline(_ record: CredentialTransferRecord) -> String {
        let count = record.marks.count
        return record.direction == .sent
            ? "Sent \(count) items to \(record.counterpart)" : "Received \(count) items from \(record.counterpart)"
    }

    static func detail(_ record: CredentialTransferRecord) -> String {
        let outcome: String
        switch record.outcome {
        case .handedOff: outcome = "Handed to macOS; the receiving app decides what it keeps"
        case .resultUnknown: outcome = "macOS did not confirm; check the receiving app before sending again"
        case .completed: outcome = "Completed"
        case .partial: outcome = record.failed > 0 ? "Partly completed, \(record.failed) failed" : "Stopped part-way; imported items were kept"
        }
        return record.date.formatted(date: .abbreviated, time: .shortened) + " · " + outcome
    }
}
