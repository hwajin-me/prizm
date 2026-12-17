import SwiftUI

extension EnvironmentValues {
    @Entry var vaultReadOnly = false
    /// Set by the detail pane when the shown item sits in a read-only collection, so its
    /// attachment, icon and passkey controls explain why they are disabled.
    @Entry var itemEditBlockedReason: String? = nil
}

/// Keeps offline and read-only-collection write affordances consistent while leaving
/// viewing/copying enabled.
private struct VaultMutationControl: ViewModifier {
    @Environment(\.vaultReadOnly) private var readOnly
    @Environment(\.itemEditBlockedReason) private var itemReason

    @ViewBuilder
    func body(content: Content) -> some View {
        if let reason = readOnly ? VaultAccessError.readOnly.localizedDescription : itemReason {
            content
                .disabled(true)
                .help(reason)
                .accessibilityHint(reason)
        } else {
            content
        }
    }
}

extension View {
    func vaultMutationControl() -> some View { modifier(VaultMutationControl()) }
}
