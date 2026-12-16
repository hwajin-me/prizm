import SwiftUI
import os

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
    /// The fields to render (one section's); nil renders every visible field of `fields`.
    var shown: [CustomField]? = nil
    let onCopy: (String) -> Void

    /// Positions of the fields the custom field list shows: not read by an enabled feature
    /// (Settings > Custom Fields), not the sections field, and not shown by the item's
    /// template section. Parses once, not per field.
    static func visibleIndices(_ fields: [CustomField],
                               configuration: FieldIntegrationSettings = FieldIntegrations.current) -> [Int] {
        let template = ItemTemplate.parse(fields, configuration: configuration)
        let reserved = ItemMetadata.reservedIndices(in: fields, configuration: configuration)
        return fields.indices.filter {
            // Tags show as labels in the header, not as a field.
            !reserved.contains($0) && !ItemTags.isTagField(fields[$0])
                && !(template?.hides(fields[$0].name, configuration: configuration) ?? false)
        }
    }

    static func visibleFields(_ fields: [CustomField],
                              configuration: FieldIntegrationSettings = FieldIntegrations.current) -> [CustomField] {
        visibleIndices(fields, configuration: configuration).map { fields[$0] }
    }

    /// One detail section of custom fields.
    struct FieldGroup: Identifiable, Equatable {
        /// Nil for the ungrouped "Custom Fields" section, else the section's saved position.
        let section: Int?
        let title: String
        let fields: [CustomField]
        var id: String { section.map { "section-\($0)" } ?? "ungrouped" }
    }

    /// Ungrouped fields under "Custom Fields" first, then each section that has a visible
    /// field, in saved order (`CustomFieldSections`). Unreadable sections leave every field
    /// ungrouped; `problem` says why.
    static func groups(_ fields: [CustomField], configuration: FieldIntegrationSettings = FieldIntegrations.current)
        -> (groups: [FieldGroup], problem: CustomFieldSections.ReadProblem?) {
        let visible = visibleIndices(fields, configuration: configuration)
        let layout = CustomFieldSections.layout(fields)
        var result: [FieldGroup] = []
        let ungrouped = layout.positions(in: nil, among: visible)
        if !ungrouped.isEmpty { result.append(FieldGroup(section: nil, title: "Custom Fields", fields: ungrouped.map { fields[$0] })) }
        for (index, name) in layout.names.enumerated() {
            let members = layout.positions(in: index, among: visible)
            guard !members.isEmpty else { continue }
            let title = name.trimmingCharacters(in: .whitespacesAndNewlines)
            result.append(FieldGroup(section: index, title: title.isEmpty ? CustomFieldSections.untitledName : title,
                                fields: members.map { fields[$0] }))
        }
        return (result, layout.problem)
    }

    var body: some View {
        let visibleFields = shown ?? Self.visibleFields(fields)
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
            // Label above the value, as `FieldRowView` lays out every other row.
            HStack {
                VStack(alignment: .leading, spacing: Spacing.compact) {
                    Text(field.name)
                        .font(Typography.fieldLabel)
                        .foregroundStyle(.secondary)
                    Label(field.value == "true" ? "Yes" : "No",
                          systemImage: field.value == "true" ? "checkmark.square.fill" : "square")
                        .font(Typography.fieldValue)
                }
                Spacer()
            }
            .padding(.vertical, Spacing.formRowVertical)
            .accessibilityElement(children: .combine)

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
        .padding(.vertical, Spacing.formRowVertical)
    }
}

/// The item's custom fields as detail sections: "Custom Fields" for the ungrouped ones, then
/// one section per custom field section, titled with its name, in saved order. Emits nothing
/// when no custom field is visible.
struct CustomFieldGroupSections: View {
    let fields: [CustomField]
    let itemId: String
    var content: ItemContent? = nil
    let onCopy: (String) -> Void

    private static let logger = Logger(subsystem: "com.prizm", category: "CustomFieldSections")
    /// Items whose unreadable sections were already logged in this run (no log per render).
    @MainActor private static var reported: Set<String> = []

    var body: some View {
        let grouped = CustomFieldsSection.groups(fields)
        ForEach(grouped.groups) { group in
            NativeDetailSection(group.title) {
                CustomFieldsSection(fields: fields, itemId: itemId, content: content, shown: group.fields, onCopy: onCopy)
            }
        }
        .onAppear { Self.report(grouped.problem, itemId: itemId) }
    }

    private static func report(_ problem: CustomFieldSections.ReadProblem?, itemId: String) {
        guard let problem else { return }
        if reported.count > 500 { reported.removeAll() }
        guard reported.insert(itemId).inserted else { return }
        // The reason only: neither the field's value nor the item's name is logged.
        logger.error("Custom field sections unreadable, showing fields ungrouped: \(String(describing: problem), privacy: .public)")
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
