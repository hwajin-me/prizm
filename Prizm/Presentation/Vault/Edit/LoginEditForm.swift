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
    @Environment(\.oneTimeCodeGenerator) private var codeGenerator
    @Environment(\.randomnessProvider) private var randomness
    /// The website row to focus once it exists ("Add Website" creates it first).
    @FocusState private var focusedURI: UUID?

    var body: some View {
        Group {
            Group {

                Section("Credentials") {
                    UsernameEditFieldRow(value: $draft.username, website: websiteHost)

                    MaskedEditFieldRow(label: "Password", value: $draft.password, generatorBinding: $draft.password,
                                       copyable: true)
                    // Under the password, updated as it is typed: a weak one is pointed out
                    // before it is saved, not later in Security Check.
                    PasswordStrengthMeter(password: draft.password ?? "")
                    if isCreating, (draft.password ?? "").isEmpty, randomness != nil {
                        Button("Use Strong Password", systemImage: "key.viewfinder", action: suggestPassword)
                            .buttonStyle(.borderless)
                            .help("Fill in a password made with your generator settings")
                    }
                }

                Section("Verification Code") {
                    MaskedEditFieldRow(label: "Setup Key or otpauth URI", value: $draft.totp,
                                       onRemove: { draft.totp = nil })
                    // Said where the key is typed, as it is typed, instead of only when saving.
                    if let error = SetupKeyValidation.error(draft.totp) {
                        InlineNotice(message: error, isError: true)
                    } else if let seed = draft.totp, !seed.isEmpty, let codeGenerator {
                        OneTimeCodePreview(seed: seed, generator: codeGenerator)
                    }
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
                }

                // Form rows draw their own separators; an explicit Divider() here renders as an empty row.
                Section("Websites & Apps") {
                    ForEach(draft.uris) { uri in
                        if let index = draft.uris.firstIndex(where: { $0.id == uri.id }) {
                            URIEditRow(
                                uri: $draft.uris.element(index, fallback: uri),
                                focus: $focusedURI,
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
                    Button(action: addWebsite) {
                        Label("Add Website or App", systemImage: "plus")
                            .font(Typography.fieldValue)
                            .foregroundStyle(AccentStyle.text)
                    }
                    .buttonStyle(.borderless)
                    if let preferred = LoginPreference.binding(for: $draft.customFields, configuration: FieldIntegrations.current) {
                        Toggle("Prefer on this site", isOn: preferred)
                            .font(Typography.fieldValue)
                            .help(LoginPreference.help)
                            .accessibilityHint(LoginPreference.help)
                    }
                }

                Section("Notes") {
                    OptionalEditFieldRow(label: "Notes", value: $draft.notes)
                }

                CustomFieldsEditSection(fields: $draft.customFields, linkTargets: LinkedFieldChoices.targets(for: .login))
            }
        }

    }

    /// The first website's host, recorded by forwarding services with a new alias.
    private var websiteHost: String? {
        draft.uris.lazy.compactMap { URL(string: $0.uri.trimmingCharacters(in: .whitespaces))?.host() }.first
    }

    /// Starts the new row with "https://" and puts the cursor after it, so typing the domain
    /// is all that is left. An untouched "https://" counts as empty (`LoginURIPrefill`).
    private func addWebsite() {
        let uri = DraftLoginURI(uri: LoginURIPrefill.scheme)
        draft.uris.append(uri)
        // The row does not exist until the next update; focus it once it does.
        Task { @MainActor in
            await Task.yield()
            focusedURI = uri.id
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

/// An editable row for a single LoginURI: the address, a compact match-type menu, reorder
/// and remove controls.
private struct URIEditRow: View {

    @Binding var uri: DraftLoginURI
    var focus: FocusState<UUID?>.Binding
    let canMoveUp: Bool
    let canMoveDown: Bool
    let showReorderButtons: Bool
    let onMoveUp: () -> Void
    let onMoveDown: () -> Void
    let onRemove: () -> Void

    @State private var isHovered = false
    /// Cursor position, set after a prefilled "https://" so focusing the row does not select
    /// the prefix (typing would replace it).
    @State private var selection: TextSelection?

    private var isInvalid: Bool {
        !uri.uri.isEmpty && !LoginURIPrefill.isUntouched(uri.uri) && LoginLink.classify(uri.uri) == .rejected
    }

    var body: some View {
        VStack(alignment: .leading, spacing: Spacing.compactControlGap) {
            HStack(spacing: Spacing.headerGap) {
                if showReorderButtons {
                    VStack(spacing: Spacing.compactControlGap) {
                        Button(action: onMoveUp) {
                            Image(systemName: "chevron.up")
                                .font(Typography.utility)
                        }
                        .buttonStyle(.borderless)
                        .help("Move up")
                        .accessibilityLabel("Move up")
                        .disabled(!canMoveUp)

                        Button(action: onMoveDown) {
                            Image(systemName: "chevron.down")
                                .font(Typography.utility)
                        }
                        .buttonStyle(.borderless)
                        .help("Move down")
                        .accessibilityLabel("Move down")
                        .disabled(!canMoveDown)
                    }
                }

                TextField("Website or App", text: $uri.uri, selection: $selection,
                          prompt: Text(verbatim: "https://example.com"))
                    .labelsHidden()
                    .textFieldStyle(.plain)
                    .focused(focus, equals: uri.id)
                    .accessibilityLabel("Website or App")
                    .accessibilityHint(isInvalid
                        ? "Invalid link. Enter a supported website or app link." : "Enter a website or app link.")

                matchTypeMenu

                RowActionButton(symbol: "minus.circle", label: "Remove website", emphasized: isHovered,
                                action: onRemove)
                    .foregroundStyle(.red)
            }
            if isInvalid {
                InlineNotice(message: "Enter a valid website or app link with a supported scheme.", isError: true)
            }
        }
        .onHover { isHovered = $0 }
        .onChange(of: focus.wrappedValue == uri.id) { _, focused in
            if focused && LoginURIPrefill.isUntouched(uri.uri) {
                selection = TextSelection(insertionPoint: uri.uri.endIndex)
            }
        }
    }

    /// The current rule as a short borderless menu title ("Default", "Host"…), always in view
    /// instead of behind a disclosure, and one click to change.
    private var matchTypeMenu: some View {
        let current = uri.matchType?.displayName ?? "Default"
        return Menu {
            Picker("Match Type", selection: $uri.matchType) {
                Text("Default").tag(URIMatchType?.none)
                ForEach(URIMatchType.allCases, id: \.self) { type in
                    Text(type.displayName).tag(URIMatchType?.some(type))
                }
            }
            .pickerStyle(.inline)
        } label: {
            Text(current)
                .font(Typography.utility)
        }
        .menuStyle(.borderlessButton)
        .fixedSize()
        .help("How this address is matched when filling")
        .accessibilityLabel("Match type")
        .accessibilityValue(current)
    }
}

// MARK: - Setup key and website rules

/// Inline check of a login's setup key, shared by the form and the Save rule.
nonisolated enum SetupKeyValidation {
    static let message = "Enter a valid Base32 secret or otpauth://totp URI."

    /// Nil when the key is empty or parses; otherwise what to tell the user.
    static func error(_ seed: String?) -> String? {
        guard let seed, !seed.isEmpty else { return nil }
        do {
            _ = try TOTPSeedParser.parse(seed)
            return nil
        } catch {
            // Surfaced as the message above; the parser's detail could quote the key.
            return message
        }
    }
}

/// "Add Website" starts a row with "https://". A row left at just that is an empty row: it is
/// not flagged as invalid, does not block Save, and is dropped like any empty row on save.
nonisolated enum LoginURIPrefill {
    static let scheme = "https://"

    static func isUntouched(_ uri: String) -> Bool {
        uri.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() == scheme
    }

    /// The draft with untouched prefixes blanked, so the save path drops them.
    static func cleaned(_ item: DraftVaultItem) -> DraftVaultItem {
        guard case .login(var login) = item.content,
              login.uris.contains(where: { isUntouched($0.uri) }) else { return item }
        for index in login.uris.indices where isUntouched(login.uris[index].uri) {
            login.uris[index].uri = ""
        }
        var cleaned = item
        cleaned.content = .login(login)
        return cleaned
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
