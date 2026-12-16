import SwiftUI

// MARK: - FieldRowView

/// A single labeled field row with hover-activated action buttons (FR-023, FR-025).
///
/// Actions remain available to keyboard and VoiceOver users, including outside hover.
/// Background highlights on hover to indicate interactivity (FR-023).
///
/// For secret fields (password, card number, etc.) pass `isMasked: true` to show
/// a `MaskedFieldView` instead of plain text; the reveal button will be included automatically.
///
/// Usage:
/// ```swift
/// FieldRowView(label: "Username", value: item.username, itemId: item.id)
/// FieldRowView(label: "Password", value: item.password, itemId: item.id, isMasked: true)
/// FieldRowView(label: "Website", value: uri.uri, itemId: item.id, url: URL(string: uri.uri))
/// ```
struct FieldRowView: View {

    let label:    String
    let value:    String?
    let itemId:   String
    var isMasked: Bool  = false
    var isMultiLine: Bool = false
    var url:      URL?  = nil
    /// Hide the visible label when the section header already says it (Notes). VoiceOver
    /// still reads `label`.
    var showsLabel: Bool = true
    /// Re-prompt items hide this value until the master password is verified. Defaults to
    /// `isMasked`; notes pass `true` because they often hold recovery codes.
    var isSecret: Bool? = nil
    var onCopy:   ((String) -> Void)? = nil

    @FocusState private var actionFocused: Bool
    @Environment(\.openURL) private var openURL
    @Environment(\.secretGate) private var gate
    @State private var isHovered = false
    @State private var showCopied = false
    @State private var showsLargeType = false

    /// Collection policy ("hide passwords") covers concealed values only, never notes — the same
    /// line Bitwarden draws. Unlike re-prompt there is nothing the user can do to reveal them.
    private var isHidden: Bool { gate.hiddenReason != nil && isMasked }
    private var isLocked: Bool { isHidden || (gate.isLocked && (isSecret ?? isMasked)) }

    var body: some View {
        // Label above value, as in 1Password and Contacts: each field reads as its own unit
        // instead of a label and a value at opposite edges of the row.
        VStack(alignment: .leading, spacing: Spacing.compact) {
            if showsLabel {
                Text(label)
                    .font(Typography.fieldLabel)
                    .foregroundStyle(.secondary)
            }
            HStack(alignment: isMultiLine ? .firstTextBaseline : .center, spacing: Spacing.headerGap) {
                if isLocked {
                    lockedValue
                    Spacer(minLength: Spacing.none)
                } else if isMasked {
                    MaskedFieldView(label: label, value: value, itemId: itemId, onCopy: copyValue)
                    Spacer(minLength: Spacing.none)
                    hoverActions
                } else {
                    Text(value ?? "—")
                        .font(Typography.fieldValue)
                        .textSelection(.enabled)
                        .lineLimit(isMultiLine ? nil : 1)
                        .truncationMode(.middle)
                        .help(isMultiLine ? "" : value ?? "")
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .onTapGesture { if !isMultiLine { copyValue() } }
                    hoverActions
                    browserLink
                }
            }
        }
        .padding(.vertical, Spacing.formRowVertical)
        .contentShape(Rectangle())
        .contextMenu {
            if let reason = isHidden ? gate.hiddenReason : nil {
                Label(reason, systemImage: "eye.slash").disabled(true)
            } else if onCopy != nil, let value, !value.isEmpty {
                Button("Copy \(label)", systemImage: "doc.on.doc", action: copyValue)
            }
            if let url, !isLocked {
                let kind = FieldLinkKind(url)
                Button(kind.menuTitle, systemImage: kind.symbol) { openURL(url) }
            }
            // Every single-line value, as in 1Password: usernames, numbers and codes too.
            if !isHidden, !isMultiLine, value?.isEmpty == false {
                Button("Show in Large Type", systemImage: "textformat.size") {
                    if isLocked { gate.unlock?({ showsLargeType = true }) } else { showsLargeType = true }
                }
            }
        }
        .sheet(isPresented: $showsLargeType) { LargeTypeView(title: label, value: value ?? "") }
        .onHover { hovering in
            optionalAnimation(.easeInOut(duration: 0.15)) {
                isHovered = hovering
            }
        }
        .accessibilityElement(children: .contain)
        .accessibilityLabel(label)
        .accessibilityIdentifier(AccessibilityID.Field.row(label))
    }

    /// Re-prompt placeholder: the value is never put on screen or into the accessibility tree.
    @ViewBuilder
    private var lockedValue: some View {
        if let reason = isHidden ? gate.hiddenReason : nil {
            Text(MaskedFieldState.maskedPlaceholder)
                .font(Typography.fieldValue.monospaced())
                .foregroundStyle(.secondary)
                .accessibilityLabel("\(label) hidden")
            Image(systemName: "eye.slash")
                .foregroundStyle(.secondary)
                .help(reason)
                .accessibilityLabel(reason)
        } else {
            repromptValue
        }
    }

    @ViewBuilder
    private var repromptValue: some View {
        if onCopy != nil, value?.isEmpty == false {
            Button { gate.unlock?({ copyValue() }) } label: {
                Label("Copy \(label)", systemImage: "doc.on.doc").labelStyle(.iconOnly)
            }
            .buttonStyle(.borderless)
            .help("Verify your master password to copy \(label)")
            .accessibilityLabel("Copy \(label)")
            .accessibilityHint("Asks for your master password first")
        }
        Text(MaskedFieldState.maskedPlaceholder)
            .font(Typography.fieldValue.monospaced())
            .foregroundStyle(.secondary)
            .accessibilityLabel("\(label) hidden")
        Button { gate.unlock?({}) } label: {
            Label("Show \(label)", systemImage: "lock").labelStyle(.iconOnly)
        }
        .buttonStyle(.borderless)
        .help("Verify your master password to show \(label)")
        .accessibilityLabel("Show \(label)")
        .accessibilityHint("Asks for your master password first")
    }

    private func copyValue() {
        guard let copyValue = value, !copyValue.isEmpty else { return }
        onCopy?(copyValue)
        optionalAnimation(.easeInOut(duration: 0.1)) { showCopied = true }
        Task {
            try? await Task.sleep(for: FeedbackTiming.inlineCopied)
            optionalAnimation(.easeInOut(duration: 0.1)) { showCopied = false }
        }
    }

    @ViewBuilder
    private var hoverActions: some View {
        if let value, !value.isEmpty, onCopy != nil {
            Button(action: copyValue) {
                Label(showCopied ? "Copied" : "Copy", systemImage: showCopied ? "checkmark" : "doc.on.doc")
                    .labelStyle(.iconOnly)
            }
            .buttonStyle(.borderless)
            .focused($actionFocused)
            // Invisible, not removed: keyboard and VoiceOver users reach it without hovering.
            .opacity(isHovered || actionFocused || showCopied ? 1 : 0)
            .accessibilityLabel("Copy \(label)")
            .help("Copy \(label)")
        }
    }

    @ViewBuilder
    private var browserLink: some View {
        if let link = url, !isLocked {
            let kind = FieldLinkKind(link)
            Link(destination: link) {
                Image(systemName: kind.symbol == "safari" ? "arrow.up.right.square" : kind.symbol)
                    .imageScale(.medium)
                    .foregroundStyle(AccentStyle.text)
            }
            .buttonStyle(.plain)
            .help(kind.menuTitle)
            .accessibilityLabel(kind == .phone ? "Call \(label)" : "Open \(label)")
            .accessibilityHint(kind.hint)
            .accessibilityIdentifier(AccessibilityID.Field.openButton(label))
        }
    }
}

// MARK: - SecretGate

/// Re-prompt protection for the detail pane. Names and ordinary fields stay visible; secrets
/// (concealed values, notes, one-time codes, the Wi-Fi QR code) show a placeholder until the
/// master password is verified. `unlock` runs its closure after a successful verification.
///
/// Security goal: someone at an unlocked Mac cannot read or copy a re-prompt item's secrets
/// without the master password. Intentionally NOT done: hiding usernames and websites, which
/// Bitwarden's re-prompt does not treat as secrets either.
///
/// `hiddenReason` is set when the item's collection hides passwords: concealed values and
/// one-time codes then stay hidden with no way to reveal or copy them, and the reason is shown.
nonisolated struct SecretGate {
    var isLocked = false
    var hiddenReason: String? = nil
    var unlock: (@MainActor (_ then: @escaping @MainActor () -> Void) -> Void)?
}

extension SecretGate {
    /// Gate for another item's values shown inside this item (a "Sign in with" target): this
    /// item's re-prompt still applies, and the target's collection decides what is hidden.
    static func linked(own: SecretGate, target: SecretGate) -> SecretGate {
        SecretGate(isLocked: own.isLocked || target.isLocked, hiddenReason: target.hiddenReason ?? own.hiddenReason,
                   unlock: own.unlock)
    }
}

nonisolated private struct SecretGateKey: EnvironmentKey {
    // Computed, so no shared stored default has to be Sendable.
    static var defaultValue: SecretGate { SecretGate() }
}

extension EnvironmentValues {
    var secretGate: SecretGate {
        get { self[SecretGateKey.self] }
        set { self[SecretGateKey.self] = newValue }
    }
}

/// What a field's link opens, for its symbol, title and VoiceOver hint.
nonisolated enum FieldLinkKind: Equatable {
    case phone, maps, web

    init(_ url: URL) {
        if url.scheme?.lowercased() == "tel" { self = .phone }
        else if url.host?.lowercased() == "maps.apple.com" || url.scheme?.lowercased() == "maps" { self = .maps }
        else { self = .web }
    }

    var symbol: String {
        switch self {
        case .phone: "phone"
        case .maps: "map"
        case .web: "safari"
        }
    }

    var menuTitle: String {
        switch self {
        case .phone: "Call"
        case .maps: "Open in Maps"
        case .web: "Open in Browser"
        }
    }

    var hint: String {
        switch self {
        case .phone: "Opens your phone app"
        case .maps: "Opens the address in Maps"
        case .web: "Opens in browser"
        }
    }
}
