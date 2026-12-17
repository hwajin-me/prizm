import SwiftUI

// MARK: - SecureNoteDetailView

/// Detail view for Secure Note items.
///
/// Displays the note body in a "Note" card and any custom fields in a
/// "Custom Fields" card. Both sections are hidden when their content is empty.
struct SecureNoteDetailView: View {

    let item:       VaultItem
    let secureNote: SecureNoteContent
    let onCopy:     (String) -> Void

    var body: some View {
        Group {

                if let template = item.template {
                    TemplateDetailSection(template: template, fields: secureNote.customFields, itemID: item.id, onCopy: onCopy)
                }
                if item.template != .router,
                   let network = WiFiNetwork(customFields: secureNote.customFields, itemName: item.name, isSecureNote: true) {
                    WiFiNetworkSection(network: network, itemID: item.id)
                }
                if let notes = secureNote.notes, !notes.isEmpty {
                    ItemDetailSection("Note") {
                        FieldRowView(label: "Note", value: notes, itemId: item.id, isMultiLine: true, showsLabel: false, isSecret: true, onCopy: onCopy)
                    }
                }

                // Ungrouped fields, then one section per custom field section.
                CustomFieldGroupSections(fields: secureNote.customFields, itemId: item.id, content: item.content, onCopy: onCopy)
            }
    }
}
