import SwiftUI

/// User-defined fields as one native row each: name, value, and a remove button.
/// Order changes through the row's context menu or the VoiceOver actions (Move Up/Down);
/// reserved metadata and template fields are never shown or moved.
struct CustomFieldsEditSection: View {
    @Binding var fields: [DraftCustomField]

    private var visibleIndices: [Int] {
        // One read per render: the configuration sits behind a lock.
        let configuration = FieldIntegrations.current
        let template = ItemTemplate.parse(fields.map { CustomField(name: $0.name, value: $0.value, type: $0.type, linkedId: $0.linkedId) },
                                          configuration: configuration)
        // Only the field each feature reads is hidden; a hidden, Boolean or linked field, or a
        // second copy under an earlier name, is not read and stays visible and editable.
        let reserved = ItemMetadata.reservedIndices(in: fields, configuration: configuration)
        return fields.indices.filter {
            !reserved.contains($0)
                && !(template?.hides(fields[$0].name, configuration: configuration) ?? false)
        }
    }

    var body: some View {
        let indices = visibleIndices
        Section {
            ForEach(Array(indices.enumerated()), id: \.element) { position, index in
                CustomFieldEditRow(field: $fields.element(index, fallback: DraftCustomField(name: "", type: .text)),
                                   position: position + 1,
                                   canMoveUp: position > 0, canMoveDown: position < indices.count - 1,
                                   move: { offset in CustomFieldNaming.move(&fields, visible: indices, position: position, by: offset) },
                                   remove: { if fields.indices.contains(index) { fields.remove(at: index) } })
            }
            Menu("Add Field", systemImage: "plus") {
                Button("Text", systemImage: "textformat") { add(.text) }
                Button("Hidden", systemImage: "eye.slash") { add(.hidden) }
                Button("Checkbox", systemImage: "checkmark.square") { add(.boolean) }
            }
            .menuStyle(.borderlessButton)
            .fixedSize()
        } header: {
            NativeSectionHeader(title: "Custom Fields")
        }
    }

    private func add(_ type: CustomFieldType) {
        fields.append(DraftCustomField(name: CustomFieldNaming.nextName(for: type, existing: fields.map(\.name)), type: type))
    }
}

/// One custom field. The name is an inline text field in the label position, so it is never
/// repeated as a second label beside the value.
private struct CustomFieldEditRow: View {
    @Binding var field: DraftCustomField
    let position: Int
    let canMoveUp: Bool
    let canMoveDown: Bool
    let move: (Int) -> Void
    let remove: () -> Void

    private var displayName: String { field.name.isEmpty ? "Field \(position)" : field.name }

    var body: some View {
        LabeledContent {
            HStack(spacing: Spacing.headerGap) {
                value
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
            Divider()
            Button("Remove Field", systemImage: "trash", role: .destructive, action: remove)
        }
        .accessibilityAction(named: "Move Up") { if canMoveUp { move(-1) } }
        .accessibilityAction(named: "Move Down") { if canMoveDown { move(1) } }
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
