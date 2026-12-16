import SwiftUI

// MARK: - LoginEditForm

/// Edit form for Login vault items.
///
/// Mirrors the layout of `LoginDetailView`: Credentials card, Websites card,
/// Notes card, Custom Fields card. URIs can be added, removed, and reordered.
/// Password is masked by default.
struct LoginEditForm: View {

    @Binding var draft: DraftLoginContent
    /// The item name, filled from a scanned QR code's issuer only when empty.
    var name: Binding<String>? = nil
    /// New logins offer a generated password, like a browser's strong password suggestion.
    var isCreating = false
    @Environment(\.oneTimeCodeQRDetector) private var qrDetector
    @Environment(\.randomnessProvider) private var randomness

    var body: some View {
        Group {
            Group {

                Section("Credentials") {
                    OptionalEditFieldRow(label: "Username", value: $draft.username)

                    MaskedEditFieldRow(label: "Password", value: $draft.password, generatorBinding: $draft.password)
                    if isCreating, (draft.password ?? "").isEmpty, randomness != nil {
                        Button("Use Strong Password", systemImage: "key.viewfinder", action: suggestPassword)
                            .buttonStyle(.borderless)
                            .help("Fill in a password made with your generator settings")
                    }
                }

                Section("Verification Code") {
                    MaskedEditFieldRow(label: "Setup Key or otpauth URI", value: $draft.totp)
                    if let qrDetector {
                        OneTimeCodeScanControls(detector: qrDetector) { setup in
                            // Local copies: two inout accesses to the binding would overlap.
                            var login = draft
                            var name = self.name?.wrappedValue ?? ""
                            OneTimeCodeFill.apply(setup, totp: &login.totp, username: &login.username, name: &name)
                            draft = login
                            self.name?.wrappedValue = name
                        }
                    }
                    if draft.totp?.isEmpty == false {
                        Button("Remove TOTP Secret", role: .destructive) { draft.totp = nil }
                    }
                }

                Section("Websites & Apps") {
                    ForEach(draft.uris) { uri in
                        if let index = draft.uris.firstIndex(where: { $0.id == uri.id }) {
                            if index > 0 { Divider() }
                            URIEditRow(
                                uri: $draft.uris.element(index, fallback: uri),
                                canMoveUp: index > 0,
                                canMoveDown: index < draft.uris.count - 1,
                                showReorderButtons: draft.uris.count > 1,
                                onMoveUp: {
                                    guard let i = draft.uris.firstIndex(where: { $0.id == uri.id }), i > 0 else { return }
                                    draft.uris.swapAt(i, i - 1)
                                },
                                onMoveDown: {
                                    guard let i = draft.uris.firstIndex(where: { $0.id == uri.id }), i < draft.uris.count - 1 else { return }
                                    draft.uris.swapAt(i, i + 1)
                                },
                                onRemove: {
                                    guard let i = draft.uris.firstIndex(where: { $0.id == uri.id }) else { return }
                                    draft.uris.remove(at: i)
                                }
                            )
                        }
                    }
                    if !draft.uris.isEmpty { Divider() }
                    Button {
                        draft.uris.append(DraftLoginURI())
                    } label: {
                        Label("Add Website or App", systemImage: "plus")
                            .font(Typography.fieldValue)
                            .foregroundStyle(AccentStyle.text)
                    }
                    .buttonStyle(.borderless)
                    if let preferred = LoginPreference.binding(for: $draft.customFields, configuration: FieldIntegrations.current) {
                        Divider()
                        Toggle("Prefer on this site", isOn: preferred)
                            .font(Typography.fieldValue)
                            .help(LoginPreference.help)
                            .accessibilityHint(LoginPreference.help)
                    }
                }

                Section("Notes") {
                    OptionalEditFieldRow(label: "Notes", value: $draft.notes)
                }

                CustomFieldsEditSection(fields: $draft.customFields)
            }
        }

    }

    /// Uses the saved generator settings and the system CSPRNG. Nothing is logged.
    private func suggestPassword() {
        guard let randomness else { return }
        let generator = PasswordGeneratorViewModel(provider: randomness)
        generator.generate()
        guard !generator.generatedValue.isEmpty else { return }
        draft.password = generator.generatedValue
    }
}

// MARK: - URIEditRow

/// An editable row for a single LoginURI, with match-type picker, reorder, and remove controls.
private struct URIEditRow: View {

    @Binding var uri: DraftLoginURI
    let canMoveUp: Bool
    let canMoveDown: Bool
    let showReorderButtons: Bool
    let onMoveUp: () -> Void
    let onMoveDown: () -> Void
    let onRemove: () -> Void

    @State private var showMatchType = false

    var body: some View {
        VStack(alignment: .leading, spacing: Spacing.compactControlGap) {
            HStack {
                if showReorderButtons {
                    VStack(spacing: Spacing.compactControlGap) {
                        Button(action: onMoveUp) {
                            Image(systemName: "chevron.up")
                                .font(Typography.utility)
                        }
                        .buttonStyle(.borderless)
                        .accessibilityLabel("Move up")
                        .disabled(!canMoveUp)

                        Button(action: onMoveDown) {
                            Image(systemName: "chevron.down")
                                .font(Typography.utility)
                        }
                        .buttonStyle(.borderless)
                        .accessibilityLabel("Move down")
                        .disabled(!canMoveDown)
                    }
                }

                EditFieldRow(label: "Website or App", text: $uri.uri)
                    .accessibilityHint(!uri.uri.isEmpty && LoginLink.classify(uri.uri) == .rejected
                        ? "Invalid link. Enter a supported website or app link." : "Enter a website or app link.")

                Button {
                    optionalAnimation(.easeInOut(duration: 0.2)) {
                        showMatchType.toggle()
                    }
                } label: {
                    Image(systemName: "gearshape")
                        .foregroundStyle(showMatchType ? Color.accentColor : Color.secondary)
                }
                .buttonStyle(.borderless)
                .accessibilityLabel("Match type settings")

                Button(action: onRemove) {
                    Image(systemName: "minus.circle.fill")
                        .foregroundStyle(.red)
                }
                .buttonStyle(.borderless)
                .accessibilityLabel("Remove website")
            }
            if !uri.uri.isEmpty && LoginLink.classify(uri.uri) == .rejected {
                InlineNotice(message: "Enter a valid website or app link with a supported scheme.", isError: true)
            }
            if showMatchType {

                HStack {
                    Text("Match Type")
                        .font(Typography.fieldLabel)
                        .foregroundStyle(.secondary)
                    Spacer()
                    Picker("Match Type", selection: $uri.matchType) {
                        Text("Default").tag(URIMatchType?.none)
                        ForEach(URIMatchType.allCases, id: \.self) { type in
                            Text(type.displayName).tag(URIMatchType?.some(type))
                        }
                    }
                    .labelsHidden()
                }
                .transition(.opacity.combined(with: .move(edge: .top)))
            }
        }
    }
}

// MARK: - URIMatchType + Helpers

private extension URIMatchType {
    static var allCases: [URIMatchType] {
        [.domain, .host, .startsWith, .exact, .regularExpression, .never]
    }

    var displayName: String {
        switch self {
        case .domain:            return "Domain"
        case .host:              return "Host"
        case .startsWith:        return "Starts With"
        case .exact:             return "Exact"
        case .regularExpression: return "Regular Expression"
        case .never:             return "Never"
        }
    }
}

// MARK: - LoginPreference

/// "Prefer on this site": the login's ranking priority (Settings > Custom Fields > Priority),
/// stored as an ordinary text field so other Bitwarden clients keep it. Read like
/// `LoginMatchRanking.priority`: the first whole number under the configured, earlier or
/// default name. On writes `1` (a positive number set by hand is kept); off removes every
/// text priority field, so no fallback name can keep the login preferred.
enum LoginPreference {
    static let help = "Suggest this login first when several logins match the same website."

    static func priority(_ fields: [DraftCustomField], configuration: FieldIntegrationSettings) -> Int {
        for name in configuration.readNames(.priority) {
            if let value = fields.lazy.filter({ $0.name == name && $0.type == .text })
                .compactMap({ $0.value.flatMap { Int($0.trimmingCharacters(in: .whitespaces)) } }).first {
                return value
            }
        }
        return 0
    }

    static func isPreferred(_ fields: [DraftCustomField], configuration: FieldIntegrationSettings) -> Bool {
        priority(fields, configuration: configuration) > 0
    }

    static func setPreferred(_ preferred: Bool, in fields: inout [DraftCustomField],
                             configuration: FieldIntegrationSettings) {
        guard preferred != isPreferred(fields, configuration: configuration) else { return }
        if preferred {
            // Writes the field ranking reads first, moving it to the configured name.
            ItemMetadata.set(configuration.priority.fieldName, value: "1", in: &fields, configuration: configuration)
        } else {
            // Off wins: any alias left holding a positive number would be read next.
            let names = Set(configuration.ownedNames(.priority))
            fields.removeAll { $0.type == .text && names.contains($0.name) }
        }
    }

    /// Nil when the priority feature is switched off: the control is not shown.
    static func binding(for fields: Binding<[DraftCustomField]>,
                        configuration: FieldIntegrationSettings) -> Binding<Bool>? {
        guard configuration.priority.isEnabled else { return nil }
        return Binding(get: { isPreferred(fields.wrappedValue, configuration: configuration) },
                       set: { setPreferred($0, in: &fields.wrappedValue, configuration: configuration) })
    }
}
