import SwiftUI

/// User-defined fields as one native row each: name, value, a section menu and a remove
/// button, under "Custom Fields" (ungrouped) and one form section per custom field section
/// (`CustomFieldSections`). Order changes through the row's context menu or the VoiceOver
/// actions (Move Up/Down); sections are added, renamed, reordered (menu, VoiceOver actions or
/// drag and drop of the section header) and deleted here. Reserved metadata, template fields
/// and the Tags field (edited in Item Metadata) are never shown or moved.
struct CustomFieldsEditSection: View {
    @Binding var fields: [DraftCustomField]
    @State private var pendingDeletion: Int?
    /// Why the last change was refused (the layout would be too large to read back).
    @State private var refusal: String?
    @FocusState private var focusedSection: Int?

    private var visibleIndices: [Int] {
        // One read per render: the configuration sits behind a lock.
        let configuration = FieldIntegrations.current
        let template = ItemTemplate.parse(fields.map(\.customField), configuration: configuration)
        // Only the field each feature reads is hidden; a hidden, Boolean or linked field, or a
        // second copy under an earlier name, is not read and stays visible and editable.
        let reserved = ItemMetadata.reservedIndices(in: fields, configuration: configuration)
            .union(Self.tagIndices(fields))
        return fields.indices.filter {
            !reserved.contains($0)
                && !(template?.hides(fields[$0].name, configuration: configuration) ?? false)
        }
    }

    /// Positions of the fields `ItemTags` stores tags in; the tags edit in Item Metadata.
    static func tagIndices(_ fields: [DraftCustomField]) -> Set<Int> {
        Set(fields.indices.filter { ItemTags.isTagField(fields[$0].customField) })
    }

    var body: some View {
        let indices = visibleIndices
        let draft = CustomFieldSectionDraft(fields)
        Group {
            Section {
                rows(nil, draft: draft, indices: indices)
                HStack(spacing: Spacing.headerGap) {
                    addFieldMenu(section: nil)
                    Button("Add Section", systemImage: "rectangle.stack.badge.plus") { addSection() }
                        .buttonStyle(.borderless)
                        .disabled(draft.sections.count >= CustomFieldSections.maximumSections)
                        .help("Group custom fields under a name of your own")
                }
                if let refusal {
                    InlineNotice(message: refusal, isError: true)
                }
                if draft.problem != nil {
                    InlineNotice(message: "Prizm could not read this item’s sections, so every field shows here. Adding or changing a section replaces them.",
                                 isError: true)
                }
            } header: {
                NativeSectionHeader(title: "Custom Fields")
            }
            ForEach(draft.sections.indices, id: \.self) { section in
                Section {
                    rows(section, draft: draft, indices: indices)
                    addFieldMenu(section: section)
                } header: {
                    sectionHeader(section, draft: draft)
                }
            }
        }
        .confirmationDialog(deletionTitle(draft), isPresented: Binding(get: { pendingDeletion != nil },
                                                                       set: { if !$0 { pendingDeletion = nil } })) {
            Button("Delete Section", role: .destructive) {
                if let section = pendingDeletion { edit { $0.deleteSection(section) } }
                pendingDeletion = nil
            }
            Button("Cancel", role: .cancel) { pendingDeletion = nil }
        } message: {
            Text("Its fields are kept and move to Custom Fields.")
        }
    }

    // MARK: Rows

    @ViewBuilder
    private func rows(_ section: Int?, draft: CustomFieldSectionDraft, indices: [Int]) -> some View {
        let positions = indices.filter { draft.section(of: $0) == section }
        ForEach(Array(positions.enumerated()), id: \.element) { position, index in
            CustomFieldEditRow(field: fieldBinding(index),
                               position: position + 1,
                               canMoveUp: position > 0, canMoveDown: position < positions.count - 1,
                               sections: draft.sections, section: section,
                               move: { offset in
                                   let target = position + offset
                                   guard positions.indices.contains(target) else { return }
                                   edit { $0.swapFields(index, positions[target]) }
                               },
                               assign: { target in edit { $0.assign(index, to: target) } },
                               assignToNewSection: {
                                   var added: Int?
                                   edit { draft in
                                       added = draft.addSection()
                                       if let added { draft.assign(index, to: added) }
                                   }
                                   focusedSection = added
                               },
                               remove: { edit { $0.removeField(index) } })
        }
    }

    /// Name changes go through the sections draft, so the field keeps its section; value
    /// changes write the field directly.
    private func fieldBinding(_ index: Int) -> Binding<DraftCustomField> {
        let fallback = DraftCustomField(name: "", type: .text)
        return Binding(
            get: { fields.indices.contains(index) ? fields[index] : fallback },
            set: { updated in
                guard fields.indices.contains(index) else { return }
                if updated.name == fields[index].name { fields[index] = updated } else { edit { $0.setField(index, updated) } }
            })
    }

    private func addFieldMenu(section: Int?) -> some View {
        Menu("Add Field", systemImage: "plus") {
            Button("Text", systemImage: "textformat") { add(.text, section: section) }
            Button("Hidden", systemImage: "eye.slash") { add(.hidden, section: section) }
            Button("Checkbox", systemImage: "checkmark.square") { add(.boolean, section: section) }
        }
        .menuStyle(.borderlessButton)
        .fixedSize()
        .accessibilityLabel(section == nil ? "Add Field" : "Add Field to this section")
    }

    private func add(_ type: CustomFieldType, section: Int?) {
        let field = DraftCustomField(name: CustomFieldNaming.nextName(for: type, existing: fields.map(\.name)), type: type)
        edit { $0.appendField(field, section: section) }
    }

    // MARK: Sections

    private func sectionHeader(_ section: Int, draft: CustomFieldSectionDraft) -> some View {
        let name = draft.sections.indices.contains(section) ? draft.sections[section] : ""
        let title = Self.title(name)
        let count = draft.sections.count
        return HStack(spacing: Spacing.headerGap) {
            Image(systemName: "line.3.horizontal")
                .foregroundStyle(.secondary)
                .help("Drag to reorder sections")
                .accessibilityHidden(true)
            TextField("Section name", text: Binding(get: { name }, set: { new in edit { $0.renameSection(section, to: new) } }),
                      prompt: Text(CustomFieldSections.untitledName))
                .textFieldStyle(.plain)
                .font(Typography.sectionHeader)
                .labelsHidden()
                .focused($focusedSection, equals: section)
                .accessibilityLabel("Name of section \(section + 1)")
            Spacer()
            Menu {
                Button("Move Up", systemImage: "arrow.up") { moveSection(section, by: -1) }.disabled(section == 0)
                Button("Move Down", systemImage: "arrow.down") { moveSection(section, by: 1) }.disabled(section >= count - 1)
                Divider()
                Button("Delete Section…", systemImage: "trash", role: .destructive) { pendingDeletion = section }
            } label: {
                Image(systemName: "ellipsis.circle")
            }
            .menuStyle(.borderlessButton)
            .menuIndicator(.hidden)
            .fixedSize()
            .help("Actions for \(title)")
            .accessibilityLabel("Actions for section \(title)")
        }
        .contentShape(Rectangle())
        .draggable(Self.dragPrefix + String(section))
        .dropDestination(for: String.self) { items, _ in
            guard let from = items.first.flatMap(Self.draggedSection), from != section else { return false }
            edit { $0.moveSection(from, to: section) }
            return true
        }
        .accessibilityAction(named: "Move Section Up") { moveSection(section, by: -1) }
        .accessibilityAction(named: "Move Section Down") { moveSection(section, by: 1) }
        .accessibilityAction(named: "Delete Section") { pendingDeletion = section }
    }

    /// Drag payload of a section header: its position, as text, behind a fixed prefix.
    private static let dragPrefix = "prizm-custom-field-section:"

    static func draggedSection(_ payload: String) -> Int? {
        guard payload.hasPrefix(dragPrefix) else { return nil }
        return Int(payload.dropFirst(dragPrefix.count))
    }

    static func title(_ name: String) -> String {
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? CustomFieldSections.untitledName : trimmed
    }

    private func deletionTitle(_ draft: CustomFieldSectionDraft) -> String {
        guard let section = pendingDeletion, draft.sections.indices.contains(section) else { return "Delete Section?" }
        return "Delete the section “\(Self.title(draft.sections[section]))”?"
    }

    private func addSection() {
        var added: Int?
        edit { added = $0.addSection() }
        focusedSection = added
    }

    private func moveSection(_ section: Int, by offset: Int) {
        edit { $0.moveSection(section, to: section + offset) }
        focusedSection = nil
    }

    /// Every change that can affect sections: read, change, write the fields back.
    private func edit(_ change: (inout CustomFieldSectionDraft) -> Void) {
        var draft = CustomFieldSectionDraft(fields)
        change(&draft)
        // Refused, not saved: a layout over the limit would reopen with every field ungrouped.
        guard draft.fitsStorage else {
            refusal = "This change was not made: the sections would be too large to save. Use fewer or shorter section and field names."
            return
        }
        refusal = nil
        let updated = draft.fields()
        if updated != fields { fields = updated }
    }
}

/// One custom field. The name is an inline text field in the label position, so it is never
/// repeated as a second label beside the value.
private struct CustomFieldEditRow: View {
    @Binding var field: DraftCustomField
    let position: Int
    let canMoveUp: Bool
    let canMoveDown: Bool
    /// Every section's name, and the one this field is in (nil: ungrouped).
    let sections: [String]
    let section: Int?
    let move: (Int) -> Void
    let assign: (Int?) -> Void
    let assignToNewSection: () -> Void
    let remove: () -> Void

    private var displayName: String { field.name.isEmpty ? "Field \(position)" : field.name }

    var body: some View {
        LabeledContent {
            HStack(spacing: Spacing.headerGap) {
                value
                Menu {
                    sectionChoices
                } label: {
                    Image(systemName: "rectangle.stack")
                }
                .menuStyle(.borderlessButton)
                .menuIndicator(.hidden)
                .fixedSize()
                .help("Move \(displayName) to a section")
                .accessibilityLabel("Section for \(displayName)")
                Button(role: .destructive, action: remove) {
                    Image(systemName: "minus.circle.fill").foregroundStyle(.red)
                }
                .buttonStyle(.borderless)
                .help("Remove \(displayName)")
                .accessibilityLabel("Remove \(displayName)")
            }
        } label: {
            TextField("Name", text: $field.name, prompt: Text("Field name"))
                .labelsHidden()
                .accessibilityLabel("Name of custom field \(position)")
        }
        .contextMenu {
            Button("Move Up", systemImage: "arrow.up") { move(-1) }.disabled(!canMoveUp)
            Button("Move Down", systemImage: "arrow.down") { move(1) }.disabled(!canMoveDown)
            Menu("Move to Section") { sectionChoices }
            Divider()
            Button("Remove Field", systemImage: "trash", role: .destructive, action: remove)
        }
        .accessibilityAction(named: "Move Up") { if canMoveUp { move(-1) } }
        .accessibilityAction(named: "Move Down") { if canMoveDown { move(1) } }
    }

    @ViewBuilder
    private var sectionChoices: some View {
        Picker("Section", selection: Binding(get: { section }, set: { assign($0) })) {
            Text("Custom Fields").tag(Int?.none)
            ForEach(sections.indices, id: \.self) { index in
                Text(CustomFieldsEditSection.title(sections[index])).tag(Optional(index))
            }
        }
        .pickerStyle(.inline)
        Divider()
        Button("New Section", systemImage: "rectangle.stack.badge.plus", action: assignToNewSection)
            .disabled(sections.count >= CustomFieldSections.maximumSections)
    }

    @ViewBuilder
    private var value: some View {
        switch field.type {
        case .hidden:
            ConcealedValueField(label: displayName, value: $field.value)
        case .boolean:
            Toggle(displayName, isOn: Binding(
                get: { field.value == "true" },
                set: { field.value = $0 ? "true" : "false" }
            ))
            .toggleStyle(.checkbox)
            .labelsHidden()
        case .linked:
            Text(field.value ?? "Linked field")
                .foregroundStyle(.secondary)
                .accessibilityLabel("\(displayName), linked field")
        default:
            TextField(displayName, text: Binding(get: { field.value ?? "" }, set: { field.value = $0.isEmpty ? nil : $0 }),
                      prompt: Text("Value"))
                .labelsHidden()
                .accessibilityLabel("Value of \(displayName)")
        }
    }
}

/// Secure text with a reveal toggle and no label of its own (the row supplies it).
private struct ConcealedValueField: View {
    let label: String
    @Binding var value: String?
    @State private var revealed = SecretVisibility.initiallyRevealed(
        visibleByDefault: AppDefaults.store.bool(forKey: SecretVisibility.defaultsKey))
    @Environment(\.scenePhase) private var phase
    @AppStorage("secretRevealTimeoutSeconds", store: AppDefaults.store) private var timeout = SecretDisplay.revealTimeoutSeconds
    @AppStorage(SecretVisibility.defaultsKey, store: AppDefaults.store) private var visibleByDefault = false

    var body: some View {
        let text = Binding(get: { value ?? "" }, set: { value = $0.isEmpty ? nil : $0 })
        HStack(spacing: Spacing.headerGap) {
            Group {
                if revealed { TextField(label, text: text, prompt: Text("Value")) }
                else { SecureField(label, text: text, prompt: Text("Value")) }
            }
            .labelsHidden()
            .font(Typography.fieldValue.monospaced())
            .accessibilityLabel("Value of \(label)")
            Button { revealed.toggle() } label: { Image(systemName: revealed ? "eye.slash" : "eye") }
                .buttonStyle(.borderless)
                .help(revealed ? "Hide" : "Reveal")
                .accessibilityLabel(ControlLabels.action(revealed ? "Hide" : "Reveal", field: label))
        }
        .task(id: revealed) {
            guard revealed, let delay = SecretVisibility.autoHideDelay(visibleByDefault: visibleByDefault, timeout: timeout) else { return }
            do { try await Task.sleep(for: .seconds(delay)) } catch { return }
            revealed = false
        }
        .onChange(of: phase) { if phase != .active { revealed = SecretVisibility.initiallyRevealed(visibleByDefault: visibleByDefault) } }
        .onChange(of: visibleByDefault) { revealed = SecretVisibility.initiallyRevealed(visibleByDefault: visibleByDefault) }
        .onReceive(NotificationCenter.default.publisher(for: .vaultDidLock)) { _ in revealed = false }
        .onDisappear { revealed = false }
    }
}

extension Binding {
    /// A row's text field can still read or commit its binding after the row is removed, and
    /// `$array[index]` traps then. Reads fall back and late writes are dropped.
    func element<Element>(_ index: Int, fallback: Element) -> Binding<Element>
    where Value == [Element], Value: Sendable, Element: Sendable {
        Binding<Element>(
            get: { wrappedValue.indices.contains(index) ? wrappedValue[index] : fallback },
            set: { if wrappedValue.indices.contains(index) { wrappedValue[index] = $0 } })
    }
}
