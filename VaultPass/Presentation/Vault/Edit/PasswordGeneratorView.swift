import SwiftUI

/// Password/passphrase generator popover.
/// Receives a binding to write the generated value into the target field.
struct PasswordGeneratorView: View {

    @ObservedObject var viewModel: PasswordGeneratorViewModel
    @Binding var targetValue: String?
    /// False where there is no field to fill (the iOS generator screen): only Copy is offered.
    var showsUseButton = true
    @Environment(\.dismiss) private var dismiss

    @AppStorage("secretRevealTimeoutSeconds", store: AppDefaults.store) private var revealTimeout = SecretDisplay.revealTimeoutSeconds
    @AppStorage(SecretVisibility.defaultsKey, store: AppDefaults.store) private var visibleByDefault = false
    @Environment(\.scenePhase) private var scenePhase
    /// Follows Settings > Security like every other secret: starts revealed only when secrets
    /// are visible by default, hides again after the reveal timeout, and returns to the
    /// default whenever the app stops being active.
    @State private var revealed = SecretVisibility.initiallyRevealed(
        visibleByDefault: AppDefaults.store.bool(forKey: SecretVisibility.defaultsKey))

    var body: some View {
        VStack(alignment: .leading, spacing: Spacing.rowHorizontal) {

            // Mode picker
            Picker("Mode", selection: $viewModel.mode) {
                Text("Password").tag(PasswordGeneratorConfig.Mode.password)
                Text("Passphrase").tag(PasswordGeneratorConfig.Mode.passphrase)
            }
            .pickerStyle(.radioGroup)
            .accessibilityIdentifier(AccessibilityID.Generator.modePicker)
            // Says why some controls cannot go lower or be turned off.
            if let notice = viewModel.policyNotice {
                InlineNotice(message: notice)
            }

            Divider()

            // Mode-specific controls
            switch viewModel.mode {
            case .password:
                passwordControls
            case .passphrase:
                passphraseControls
            }

            Divider()

            // Preview area
            previewArea
            LabeledContent("Strength estimate", value: viewModel.strengthLabel)
            ProgressView(value: viewModel.strengthFraction)
                .accessibilityLabel("Estimated strength")
                .accessibilityValue(viewModel.strengthLabel)

            Divider()

            // Action row
            actionRow
        }
        .onExitCommand { dismiss() }
        .task(id: revealed) {
            guard revealed,
                  let delay = SecretVisibility.autoHideDelay(visibleByDefault: visibleByDefault, timeout: revealTimeout)
            else { return }
            do { try await Task.sleep(for: .seconds(delay)); revealed = false }
            catch { /* Concealment timer cancelled when visibility changes. */ }
        }
        .onChange(of: scenePhase) { _, phase in
            if phase != .active { revealed = SecretVisibility.initiallyRevealed(visibleByDefault: visibleByDefault) }
        }
        .padding()
        .frame(minWidth: ControlMetrics.compactSheetWidth, idealWidth: ControlMetrics.codesColumnIdeal)
    }

    // MARK: - Password controls

    @ViewBuilder
    private var passwordControls: some View {
        VStack(alignment: .leading, spacing: Spacing.headerGap) {
            Slider(
                value: Binding(
                    get: { Double(viewModel.length) },
                    set: { viewModel.length = Int($0) }
                ),
                in: Double(viewModel.minimumLength)...Double(PasswordGenerator.lengthRange.upperBound),
                step: 1
            )
            .accessibilityLabel("Password length")
            .accessibilityValue("\(viewModel.length) characters")
            .accessibilityIdentifier(AccessibilityID.Generator.lengthSlider)
            Stepper("Length: \(viewModel.length) characters", value: $viewModel.length,
                    in: viewModel.minimumLength...PasswordGenerator.lengthRange.upperBound)

            NativeToggle(title: "Uppercase (A–Z)", isOn: $viewModel.includeUppercase)
                .disabled(isLastEnabledSet(\.includeUppercase) || viewModel.policy?.useUppercase == true)
                .accessibilityIdentifier(AccessibilityID.Generator.uppercaseToggle)
            NativeToggle(title: "Lowercase (a–z)", isOn: $viewModel.includeLowercase)
                .disabled(isLastEnabledSet(\.includeLowercase) || viewModel.policy?.useLowercase == true)
                .accessibilityIdentifier(AccessibilityID.Generator.lowercaseToggle)
            NativeToggle(title: "Digits (0–9)", isOn: $viewModel.includeDigits)
                .disabled(isLastEnabledSet(\.includeDigits)
                          || viewModel.policy.map { $0.useNumbers || $0.minNumbers > 0 } == true)
                .accessibilityIdentifier(AccessibilityID.Generator.digitsToggle)
            NativeToggle(title: "Symbols (!@#$…)", isOn: $viewModel.includeSymbols)
                .disabled(isLastEnabledSet(\.includeSymbols)
                          || viewModel.policy.map { $0.useSpecial || $0.minSpecial > 0 } == true)
                .accessibilityIdentifier(AccessibilityID.Generator.symbolsToggle)
            NativeToggle(title: "Avoid ambiguous characters", isOn: $viewModel.avoidAmbiguous)
                .accessibilityIdentifier(AccessibilityID.Generator.avoidAmbiguousToggle)
        }
    }

    // MARK: - Passphrase controls

    @ViewBuilder
    private var passphraseControls: some View {
        VStack(alignment: .leading, spacing: Spacing.headerGap) {
            Stepper("Words: \(viewModel.wordCount)", value: $viewModel.wordCount,
                    in: viewModel.minimumWordCount...PasswordGenerator.wordCountRange.upperBound)
                .accessibilityIdentifier(AccessibilityID.Generator.wordCountStepper)
            LabeledContent("Separator") {
                TextField("Separator", text: $viewModel.separator, prompt: Text("-"))
                    .labelsHidden()
                    .textFieldStyle(.roundedBorder)
                    .frame(width: ControlMetrics.shortFieldWidth)
                    .accessibilityIdentifier(AccessibilityID.Generator.separatorField)
            }
            NativeToggle(title: "Capitalize each word", isOn: $viewModel.capitalize)
                .disabled(viewModel.policy?.capitalize == true)
                .accessibilityIdentifier(AccessibilityID.Generator.capitalizeToggle)
            NativeToggle(title: "Include number", isOn: $viewModel.includeNumber)
                .disabled(viewModel.policy?.includeNumber == true)
                .accessibilityIdentifier(AccessibilityID.Generator.includeNumberToggle)
        }
    }

    // MARK: - Preview

    @ViewBuilder
    private var previewArea: some View {
        HStack {
            if let error = viewModel.errorMessage {
                InlineNotice(message: error, isError: true)
            } else {
                Text(revealed ? viewModel.generatedValue : "••••••••••••")
                    .font(Typography.fieldValue.monospaced())
                    .lineLimit(3)
                    .privacySensitive()
                    .accessibilityIdentifier(AccessibilityID.Generator.preview)
            }
            Spacer()
            Toggle("Reveal generated value", systemImage: revealed ? "eye.slash" : "eye", isOn: $revealed)
                .toggleStyle(.button)
                #if os(macOS)
                .labelStyle(.titleOnly)
                #else
                .labelStyle(.iconOnly)
                #endif
            Button {
                viewModel.generate()
            } label: {
                Image(systemName: "arrow.clockwise")
            }
            .buttonStyle(.bordered)
            .help("Generate new")
            .accessibilityLabel("Generate new password")
            .accessibilityIdentifier(AccessibilityID.Generator.refreshButton)
        }
        .frame(minHeight: ControlMetrics.generatorPreviewMinHeight)
    }

    // MARK: - Actions

    @ViewBuilder
    private var actionRow: some View {
        Group {
            // Touch targets of at least 44 points on iOS.
            HStack {
                Button("Copy") {
                    viewModel.copyToClipboard()
                }
                .disabled(viewModel.errorMessage != nil)
                .accessibilityHint("Copies to clipboard")
                .buttonStyle(.bordered)
                .accessibilityIdentifier(AccessibilityID.Generator.copyButton)

                Spacer()

                if showsUseButton {
                    Button(viewModel.mode == .password ? "Use Password" : "Use Passphrase") {
                        targetValue = viewModel.generatedValue
                        dismiss()
                    }
                    .disabled(viewModel.errorMessage != nil)
                    .buttonStyle(.borderedProminent)
                    .keyboardShortcut(.defaultAction)
                    .accessibilityIdentifier(AccessibilityID.Generator.useButton)
                }
            }
        }
        #if os(iOS)
        .controlSize(.large)
        #endif
    }

    // MARK: - Helpers

    /// Returns `true` if the given toggle is the last enabled character set.
    private func isLastEnabledSet(_ keyPath: KeyPath<PasswordGeneratorViewModel, Bool>) -> Bool {
        let enabled = [
            viewModel.includeUppercase,
            viewModel.includeLowercase,
            viewModel.includeDigits,
            viewModel.includeSymbols
        ].filter { $0 }.count
        return enabled == 1 && viewModel[keyPath: keyPath]
    }
}

// MARK: - Randomness injection

/// The CSPRNG behind the generator, injected by the App layer so Presentation never names the
/// Data-layer type. Nil (previews, tests without one) hides the generator buttons rather than
/// falling back to a weaker source.
nonisolated private struct RandomnessProviderKey: EnvironmentKey {
    // Computed, so no shared stored default has to be Sendable.
    static var defaultValue: (any RandomnessProvider)? { nil }
}

extension EnvironmentValues {
    var randomnessProvider: (any RandomnessProvider)? {
        get { self[RandomnessProviderKey.self] }
        set { self[RandomnessProviderKey.self] = newValue }
    }
}
