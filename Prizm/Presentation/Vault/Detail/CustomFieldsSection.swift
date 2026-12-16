import SwiftUI

// MARK: - CustomFieldsSection

/// Renders a list of custom fields for any item type (FR-029).
///
/// - `text` fields: visible, copyable.
/// - `hidden` fields: masked, revealable.
/// - `boolean` fields: checkbox icon (read-only in v1).
/// - `linked` fields: show the value of the item field they point to, masked and gated like
///   that field (re-prompt, "hide passwords" collections).
struct CustomFieldsSection: View {

    let fields: [CustomField]
    let itemId: String
    /// The item's content, to resolve linked fields. Nil shows only the link target's name.
    var content: ItemContent? = nil
    let onCopy: (String) -> Void

    /// Fields the custom field list shows: not read by an enabled feature (Settings > Custom
    /// Fields) and not shown by the item's template section. Parses once, not per field.
    static func visibleFields(_ fields: [CustomField],
                              configuration: FieldIntegrationSettings = FieldIntegrations.current) -> [CustomField] {
        let template = ItemTemplate.parse(fields, configuration: configuration)
        return ItemMetadata.unreservedFields(fields, configuration: configuration).filter {
            !(template?.hides($0.name, configuration: configuration) ?? false)
        }
    }

    var body: some View {
        let visibleFields = Self.visibleFields(fields)
        if !visibleFields.isEmpty {
            ForEach(visibleFields.indices, id: \.self) { index in
                let field = visibleFields[index]
                customFieldRow(field)
            }
        }
    }

    @ViewBuilder
    private func customFieldRow(_ field: CustomField) -> some View {
        switch field.type {
        case .text:
            FieldRowView(
                label:  field.name,
                value:  field.value,
                itemId: itemId,
                onCopy: onCopy
            )

        case .hidden:
            FieldRowView(
                label:    field.name,
                value:    field.value,
                itemId:   itemId,
                isMasked: true,
                onCopy:   onCopy
            )

        case .boolean:
            // Read-only: a value with a symbol, not a control that does nothing when clicked.
            LabeledContent(field.name) {
                Label(field.value == "true" ? "Yes" : "No",
                      systemImage: field.value == "true" ? "checkmark.square.fill" : "square")
            }
            .font(Typography.fieldValue)
            .padding(.vertical, Spacing.rowVertical)

        case .linked:
            if let content, let linked = field.linkedId {
                // FieldRowView applies the secret gate: a concealed target is masked, hidden
                // by a "hide passwords" collection and locked behind re-prompt.
                FieldRowView(label: field.name, value: LinkedFieldValue.value(linked, in: content), itemId: itemId,
                             isMasked: LinkedFieldValue.isConcealed(linked), onCopy: onCopy)
                    .help("Linked to \(linked.displayName)")
                    .accessibilityHint("Linked to \(linked.displayName)")
            } else {
                linkedPlaceholder(field)
            }
        }
    }

    private func linkedPlaceholder(_ field: CustomField) -> some View {
        HStack {
            VStack(alignment: .leading, spacing: Spacing.compact) {
                Text(field.name)
                    .font(Typography.fieldLabel)
                    .foregroundStyle(.secondary)
                Text("→ \(field.linkedId?.displayName ?? "Unknown Field")")
                    .font(Typography.fieldValue)
                    .foregroundStyle(.secondary)
            }
            Spacer()
        }
        .padding(.vertical, Spacing.rowVertical)
    }
}

/// The value a linked custom field shows: the item's own field it points to.
nonisolated enum LinkedFieldValue {
    static func value(_ id: LinkedFieldId, in content: ItemContent) -> String? {
        switch (content, id) {
        case (.login(let login), .loginUsername): login.username
        case (.login(let login), .loginPassword): login.password
        case (.card(let card), .cardCardholderName): card.cardholderName
        case (.card(let card), .cardExpMonth): card.expMonth
        case (.card(let card), .cardExpYear): card.expYear
        case (.card(let card), .cardCode): card.code
        case (.card(let card), .cardBrand): card.brand
        case (.card(let card), .cardNumber): card.number
        case (.identity(let identity), _): identityValue(id, identity)
        default: nil
        }
    }

    /// Targets that are secrets wherever they are shown.
    static func isConcealed(_ id: LinkedFieldId) -> Bool {
        [.loginPassword, .cardCode, .cardNumber, .identitySsn, .identityPassportNumber, .identityLicenseNumber].contains(id)
    }

    private static func identityValue(_ id: LinkedFieldId, _ identity: IdentityContent) -> String? {
        switch id {
        case .identityTitle: identity.title
        case .identityFirstName: identity.firstName
        case .identityMiddleName: identity.middleName
        case .identityLastName: identity.lastName
        case .identityFullName:
            [identity.firstName, identity.middleName, identity.lastName].compactMap { $0 }.filter { !$0.isEmpty }
                .joined(separator: " ").nilIfEmpty
        case .identityAddress1: identity.address1
        case .identityAddress2: identity.address2
        case .identityAddress3: identity.address3
        case .identityCity: identity.city
        case .identityState: identity.state
        case .identityPostalCode: identity.postalCode
        case .identityCountry: identity.country
        case .identityCompany: identity.company
        case .identityEmail: identity.email
        case .identityPhone: identity.phone
        case .identitySsn: identity.ssn
        case .identityUsername: identity.username
        case .identityPassportNumber: identity.passportNumber
        case .identityLicenseNumber: identity.licenseNumber
        default: nil
        }
    }
}

nonisolated private extension String {
    var nilIfEmpty: String? { isEmpty ? nil : self }
}
