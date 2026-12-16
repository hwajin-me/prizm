import SwiftUI
import AppKit

// MARK: - EditFieldRow

/// A single labeled editable text field row, styled consistently with the read-only
/// `FieldRowView` to keep the edit and detail UIs visually aligned.
///
/// Usage:
/// ```swift
/// EditFieldRow(label: "Username", text: $draft.username)
/// EditFieldRow(label: "Notes", text: $draft.notes, isMultiline: true)
/// ```
struct EditFieldRow: View {

    let label:       String
    @Binding var text: String
    /// When `true` the value field expands to a multiline `TextEditor`.
    var isMultiline: Bool = false

    private var example: String {
        switch label {
        case "Username": "name@example.com"
        case "Website or App": "https://example.com"
        case "Cardholder Name", "First Name": "Alex"
        case "Email": "name@example.com"
        default: ""
        }
    }

    var body: some View {
        Group {
            if isMultiline {
                NotesInput(title: label, text: $text)
            } else {
                LabeledTextInput(title: label, text: $text, example: example)
            }
        }
    }
}

// MARK: - OptionalEditFieldRow

/// Like `EditFieldRow` but binds to an `Optional<String>`, treating nil as empty.
struct OptionalEditFieldRow: View {

    let label: String
    @Binding var value: String?

    var body: some View {
        EditFieldRow(
            label: label,
            text: Binding(
                get:  { value ?? "" },
                set:  { value = $0.isEmpty ? nil : $0 }
            ), isMultiline: label == "Notes" || label == "Note"
        )
    }
}

// MARK: - MaskedEditFieldRow

/// An editable field that masks its content by default with a reveal toggle.
///
/// Used for the Login password and SSH Key private key fields, consistent with
/// the app-wide treatment of sensitive values (spec §4.9, Constitution §III).
struct MaskedEditFieldRow: View {

    let label: String
    @Binding var value: String?
    /// When non-nil, a generator wand button is shown that opens the password generator popover.
    /// The binding receives the generated value when the user taps "Use".
    var generatorBinding: Binding<String?>?

    @State private var isRevealed = SecretVisibility.initiallyRevealed(
        visibleByDefault: AppDefaults.store.bool(forKey: SecretVisibility.defaultsKey))
    @AppStorage(SecretVisibility.defaultsKey, store: AppDefaults.store) private var visibleByDefault = false
    /// Background task that auto-masks after the sensitive-field timeout.
    @State private var maskTask: Task<Void, Never>?
    @State private var showGenerator = false
    @State private var generatorVM: PasswordGeneratorViewModel?
    @Environment(\.randomnessProvider) private var randomness

    @AppStorage("secretRevealTimeoutSeconds", store: AppDefaults.store) private var revealTimeoutSeconds = SecretDisplay.revealTimeoutSeconds

    var body: some View {
        LabeledContent(label) {
            HStack(spacing: Spacing.headerGap) {
                Group {
                if isRevealed {
                    // The row's LabeledContent already shows the label; inside a macOS Form a field's
                    // own title is drawn as a second label beside the value, so it is hidden here.
                    TextField(
                        text: Binding(
                            get:  { value ?? "" },
                            set:  { value = $0.isEmpty ? nil : $0 }
                        ),
                        prompt: Text(verbatim: "")
                    ) { Text(label) }
                    .labelsHidden()
                    .accessibilityLabel(label)
                    .font(Typography.fieldValue.monospaced())
                    .textFieldStyle(.plain)
                } else {
                    // The row's LabeledContent already shows the label; inside a macOS Form a field's
                    // own title is drawn as a second label beside the value, so it is hidden here.
                    SecureField(
                        text: Binding(
                            get:  { value ?? "" },
                            set:  { value = $0.isEmpty ? nil : $0 }
                        ),
                        prompt: Text(verbatim: "")
                    ) { Text(label) }
                    .labelsHidden()
                    .accessibilityLabel(label)
                    .font(Typography.fieldValue.monospaced())
                    .textFieldStyle(.plain)
                }
                }
                .multilineTextAlignment(.trailing)

            if generatorBinding != nil, let randomness {
                Button {
                    if generatorVM == nil {
                        generatorVM = PasswordGeneratorViewModel(provider: randomness)
                    }
                    showGenerator.toggle()
                } label: {
                    Image(systemName: "wand.and.stars")
                        .imageScale(.small)
                }
                .buttonStyle(.borderless)
                .help("Generate password")
                .accessibilityLabel("Generate password")
                .accessibilityIdentifier(AccessibilityID.Generator.triggerButton)
                .popover(isPresented: $showGenerator) {
                    if let vm = generatorVM {
                        PasswordGeneratorView(
                            viewModel: vm,
                            targetValue: generatorBinding ?? $value
                        )
                    }
                }
            }

            Button {
                if isRevealed {
                    maskNow()
                } else {
                    reveal()
                }
            } label: {
                Image(systemName: isRevealed ? "eye.slash" : "eye")
                    .imageScale(.small)
            }
            .buttonStyle(.borderless)
            .help(isRevealed ? "Hide" : "Reveal")
            .accessibilityLabel(isRevealed ? "Hide \(label)" : "Reveal \(label)")
            }
        }
        .onDisappear { maskNow() }
        .onReceive(NotificationCenter.default.publisher(for: .vaultDidLock)) { _ in maskNow() }
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didResignActiveNotification)) { _ in resetToDefault() }
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didHideNotification)) { _ in resetToDefault() }
        .onReceive(NotificationCenter.default.publisher(for: NSWindow.didResignKeyNotification)) { _ in resetToDefault() }
        .onChange(of: visibleByDefault) { resetToDefault() }
    }

    private func reveal() {
        isRevealed = true
        // Cancel any outstanding mask task before scheduling a new one.
        maskTask?.cancel()
        guard let delay = SecretVisibility.autoHideDelay(visibleByDefault: visibleByDefault,
                                                         timeout: revealTimeoutSeconds) else { return }
        maskTask = Task { @MainActor in
            do {
                try await Task.sleep(for: .seconds(delay))
                maskNow()
            } catch {
                // Task cancelled (e.g., user manually re-hid) — do nothing.
            }
        }
    }

    /// Back to the user's default: hidden, or shown when secrets are visible by default.
    private func resetToDefault() {
        maskNow()
        isRevealed = SecretVisibility.initiallyRevealed(visibleByDefault: visibleByDefault)
    }

    private func maskNow() {
        isRevealed = false
        maskTask?.cancel()
        maskTask = nil
    }
}
