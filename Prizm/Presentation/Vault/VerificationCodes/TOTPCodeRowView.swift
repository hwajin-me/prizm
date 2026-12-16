import SwiftUI

// MARK: - TOTPCodeRowView

/// The code, its countdown, and a copy button for one item.
///
/// Used by the "Codes" card in the detail pane and by each row of the
/// Verification Codes list (which adds the favicon in front).
///
/// Accessibility (Constitution §VIII, FR-014): the code and countdown form ONE element that
/// speaks the digits individually plus the seconds remaining. It never posts an announcement
/// when the code rotates, so VoiceOver is not flooded every 30 seconds; the value is simply
/// current the next time the user focuses it. The copy button is a separate, labeled control.
struct TOTPCodeRowView: View {

    let itemId: String
    /// The item name, used for accessibility labels and, when `showsName` is true, shown.
    let name: String
    let state: TOTPCodeState
    var showsName: Bool = false
    /// Secondary line under the name in the list (the username); nil in the detail card.
    var subtitle: String? = nil
    /// Field label shown at the leading edge in the detail card (like "Username"); nil in the list.
    var label: String? = nil
    /// When true the whole row copies on tap, like `FieldRowView`. Off in the list, where a tap
    /// selects the row.
    var copiesOnTap: Bool = false
    /// The countdown ring and seconds. Shown in the detail card, hidden in the list where only
    /// the name and code matter.
    var showsCountdown: Bool = true
    /// The code to copy, generated for the moment of the click. The digits on screen can be one
    /// period old for up to a second after the period changes or the Mac wakes.
    let currentCopyValue: @MainActor () async -> String?
    let onCopy: (String) -> Void

    @FocusState private var copyFocused: Bool
    @State private var isHovered = false
    @State private var showCopied = false
    @State private var showsLargeType = false

    var body: some View {
        row
    }

    /// Whole seconds, shared by every row: the countdowns tick together, on the second and in
    /// one update, instead of each row waking the window at its own offset.
    private static let secondBoundary = Date(timeIntervalSinceReferenceDate: Date.now.timeIntervalSinceReferenceDate.rounded(.down))

    static func code(_ code: TOTPCode, at date: Date) -> TOTPCode {
        let seconds = max(0, Int(date.timeIntervalSince1970))
        return TOTPCode(digits: code.digits, period: code.period,
                        secondsRemaining: code.period - seconds % max(1, code.period))
    }

    private var row: some View {
        HStack(spacing: Spacing.itemRowGap) {
            if let label {
                Text(label)
                    .font(Typography.fieldValue)
                Spacer(minLength: Spacing.headerGap)
            }
            if showsName {
                VStack(alignment: .leading, spacing: Spacing.itemRowTextGap) {
                    Text(name)
                        .font(Typography.listTitle)
                        .lineLimit(1)
                        // The row identifier lives on the name, not on the container: SwiftUI
                        // propagates a container's identifier to its children and would
                        // overwrite the code and copy-button identifiers.
                        .accessibilityIdentifier(AccessibilityID.VerificationCodes.row(itemId))
                    // Username under the name, styled like the regular item list.
                    if let subtitle, !subtitle.isEmpty {
                        Text(subtitle)
                            .font(Typography.listSubtitle)
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    }
                }
                Spacer(minLength: Spacing.headerGap)
            }
            switch state {
            case .code(let code):
                if label == nil && !showsName { Spacer(minLength: Spacing.headerGap) }
                copyButton
                // Only the countdown is redrawn every second, not the name, icon and menus.
                TimelineView(.periodic(from: Self.secondBoundary, by: 1)) { context in
                    codeView(Self.code(code, at: context.date))
                }
            case .unavailable:
                if label == nil && !showsName { Spacer(minLength: 0) }
                Text("Code unavailable")
                    .font(Typography.fieldValue)
                    .foregroundStyle(.secondary)
                    .accessibilityLabel("Verification code for \(name): unavailable")
                    .accessibilityIdentifier(AccessibilityID.VerificationCodes.code(itemId))
            }
        }
        .contextMenu {
            if case .code = state {
                Button("Copy Verification Code", systemImage: "doc.on.doc") { copy() }
                Button("Show in Large Type", systemImage: "textformat.size") { showsLargeType = true }
            }
        }
        .sheet(isPresented: $showsLargeType) {
            if case .code(let code) = state { LargeTypeView(title: "One-Time Code for \(name)", value: code.digits) }
        }
        .contentShape(Rectangle())
        .onHover { hovering in
            optionalAnimation(.easeInOut(duration: 0.15)) { isHovered = hovering }
        }
        .onTapGesture {
            if copiesOnTap, case .code = state { copy() }
        }
    }

    // MARK: - Pieces

    private func codeView(_ code: TOTPCode) -> some View {
        HStack(spacing: Spacing.itemRowGap) {
            Text(code.grouped)
                .font(Typography.fieldValue.monospaced())
                // The list has no countdown ring, so the code itself warns in the last seconds:
                // orange and semibold (not color alone), matching the detail view's ring.
                .fontWeight(!showsCountdown && code.isExpiringSoon ? .semibold : nil)
                .foregroundStyle(!showsCountdown && code.isExpiringSoon ? Color.orange : Color.primary)
                .textSelection(.enabled)
            if showsCountdown { countdown(code) }
        }
        // One element, no per-rotation announcement. `.updatesFrequently` tells VoiceOver the
        // value changes on its own so it does not treat each change as news.
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("Verification code for \(name)")
        .accessibilityValue(showsCountdown
            ? "\(spokenDigits(code)), \(code.secondsRemaining) seconds remaining"
            : spokenDigits(code))
        .accessibilityAddTraits(.updatesFrequently)
        .accessibilityIdentifier(AccessibilityID.VerificationCodes.code(itemId))
    }

    /// Ring plus seconds. In the last seconds (FR-001a) the ring turns orange and thickens and
    /// the number turns bold, so the cue is not carried by color alone.
    private func countdown(_ code: TOTPCode) -> some View {
        let expiring = code.isExpiringSoon
        let progress = Double(code.secondsRemaining) / Double(max(code.period, 1))
        return HStack(spacing: Spacing.readOnlyField) {
            ZStack {
                Circle()
                    .stroke(.quaternary, lineWidth: expiring ? 4 : 2)
                Circle()
                    .trim(from: 0, to: progress)
                    .stroke(expiring ? Color.orange : Color.accentColor,
                            style: StrokeStyle(lineWidth: expiring ? 4 : 2, lineCap: .round))
                    .rotationEffect(.degrees(-90))
                Text("\(code.secondsRemaining)")
                    .font(Typography.utility.monospacedDigit().weight(expiring ? .bold : .regular))
            }
            .frame(width: ControlMetrics.countdownRing, height: ControlMetrics.countdownRing)
        }
        .accessibilityHidden(true) // spoken through the code element's value
    }

    /// Matches the "COPY" / "COPIED" hover label used by every other field (`FieldRowView`).
    /// It stays in the accessibility tree and stays clickable while invisible (clear text), so VoiceOver and
    /// keyboard users can always reach it.
    private var copyButton: some View {
        Button {
            copy()
        } label: {
            Image(systemName: showCopied ? "checkmark" : "doc.on.doc")
                .foregroundStyle(isHovered || copyFocused || showCopied ? Color.accentColor : Color.clear)
        }
        .buttonStyle(.plain)
        .focused($copyFocused)
        .help(showCopied ? "Copied" : "Copy verification code")
        .accessibilityLabel("Copy verification code for \(name)")
        .accessibilityIdentifier(AccessibilityID.VerificationCodes.copyButton(itemId))
    }

    private func copy() {
        Task {
            // Nil when the code can no longer be generated (the row then says "Code unavailable")
            // or the vault locked meanwhile; nothing is copied.
            guard let value = await currentCopyValue() else { return }
            onCopy(value)
            optionalAnimation(.easeInOut(duration: 0.1)) { showCopied = true }
            try? await Task.sleep(for: FeedbackTiming.inlineCopied)
            optionalAnimation(.easeInOut(duration: 0.1)) { showCopied = false }
        }
    }

    private func spokenDigits(_ code: TOTPCode) -> String {
        code.digits.map(String.init).joined(separator: " ")
    }
}
