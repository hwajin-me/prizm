import SwiftUI

struct MergeItemsSheet: View {
    @ObservedObject var model: VaultBrowserViewModel
    let items: [VaultItem]
    @Environment(\.dismiss) private var dismiss
    @State private var keeper = ""
    @State private var saving = false

    private var keptID: String { keeper.isEmpty ? ItemMerge.defaultKeeper(items) ?? "" : keeper }
    private var reason: String? { model.mergeReason(items, keeping: keptID) }

    @ViewBuilder private var preview: some View {
        switch previewResult {
        case .success(let draft):
            Text(draft.name)
            ForEach(Array(draft.metadataFields.enumerated()), id: \.offset) { _, field in
                Label(field.name, systemImage: field.type == .hidden ? "lock" : "text.alignleft")
            }
            if case .login(let login) = draft.content {
                Text("\(login.uris.count) websites")
            }
            Text("Secrets remain hidden in this preview.").foregroundStyle(.secondary)
        case .failure(let error): Text(error.localizedDescription).foregroundStyle(.secondary)
        }
    }

    private var previewResult: Result<DraftVaultItem, Error> {
        Result { try ItemMerge.merge(items, keeping: keptID) }
    }

    var body: some View {
        NavigationStack {
            Form {
                Picker("Item to keep", selection: Binding(get: { keptID }, set: { keeper = $0 })) {
                    ForEach(items) { item in Text(item.name).tag(item.id) }
                }
                Text("The selected item keeps its identity, folder, collections, favorite status, attachments, passkeys and history.")
                Text("Websites, fields, tags and notes are combined. Conflicting credentials become custom fields.")
                Section("Merged preview") {
                    preview
                }
                Section("Move to Trash after saving") {
                    ForEach(items.filter { $0.id != keptID }) { item in Text(item.name) }
                    Text("These items remain recoverable in Trash.")
                }
                if let reason { Text(reason).foregroundStyle(.secondary) }
                if let error = model.actionError { Text(error).accessibilityLabel("Merge error: \(error)") }
            }
            .navigationTitle("Merge Items")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }.disabled(saving)
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button(saving ? "Merging…" : "Merge") {
                        saving = true
                        Task {
                            if await model.mergeItems(ids: items.map(\.id), keeping: keptID) { dismiss() }
                            saving = false
                        }
                    }.disabled(saving || reason != nil)
                }
            }
        }
        .interactiveDismissDisabled(saving)
    }
}
