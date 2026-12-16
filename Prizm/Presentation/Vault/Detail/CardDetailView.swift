import SwiftUI

// MARK: - CardDetailView

/// Detail view for Card items.
///
/// Payment card fields are grouped into a "Card Details" section.
/// Notes and Custom Fields sections are hidden when empty.
struct CardDetailView: View {

    let item:   VaultItem
    let card:   CardContent
    let onCopy: (String) -> Void

    var body: some View {
        Group {

                NativeDetailSection("Card Details") {
                    if let name = card.cardholderName {
                        FieldRowView(label: "Cardholder Name", value: name, itemId: item.id, onCopy: onCopy)
                    }
                    if let brand = card.brand {
                        FieldRowView(label: "Brand", value: brand, itemId: item.id, onCopy: onCopy)
                    }
                    if let number = card.number {
                        FieldRowView(
                            label: "Card Number", value: number,
                            itemId: item.id, isMasked: true, onCopy: onCopy
                        )
                    }
                    if card.expMonth != nil || card.expYear != nil {
                        let expiry = [card.expMonth, card.expYear]
                            .compactMap { $0 }
                            .joined(separator: "/")
                        FieldRowView(label: "Expiration", value: expiry, itemId: item.id, onCopy: onCopy)
                    }
                    if let code = card.code {
                        FieldRowView(
                            label: "Security Code", value: code,
                            itemId: item.id, isMasked: true, onCopy: onCopy
                        )
                    }
                }

                if let notes = card.notes, !notes.isEmpty {
                    NativeDetailSection("Notes") {
                        FieldRowView(label: "Notes", value: notes, itemId: item.id, isMultiLine: true, showsLabel: false, isSecret: true, onCopy: onCopy)
                    }
                }

                if !CustomFieldsSection.visibleFields(card.customFields).isEmpty {
                    NativeDetailSection("Custom Fields") {
                        CustomFieldsSection(fields: card.customFields, itemId: item.id, content: item.content, onCopy: onCopy)
                    }
                }
            }
    }
}
