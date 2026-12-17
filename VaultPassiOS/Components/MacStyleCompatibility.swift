import CoreTransferable
import SwiftUI

// Shared editor views name a few styles and modifiers that only macOS has. These give them
// their iOS equivalent, so the shared files need no platform checks.

extension PickerStyle where Self == SegmentedPickerStyle {
    static var radioGroup: SegmentedPickerStyle { .segmented }
}

extension ToggleStyle where Self == SwitchToggleStyle {
    static var checkbox: SwitchToggleStyle { .switch }
}

extension DatePickerStyle where Self == CompactDatePickerStyle {
    static var field: CompactDatePickerStyle { .compact }
}

extension View {
    /// iOS has no Escape command; sheets close with their Cancel button or a swipe.
    func onExitCommand(perform action: (() -> Void)?) -> some View { self }

    /// ⌘V on a focused view is macOS only; iOS offers Paste in the icon menu.
    func pasteDestination<T: Transferable>(for type: T.Type, action: @escaping ([T]) -> Void) -> some View { self }
}

/// Opens VaultPass's settings tab, where macOS opens the Settings window.
struct OpenVaultPassSettings {
    var action: @MainActor () -> Void = {}
    @MainActor func callAsFunction() { action() }
}

extension EnvironmentValues {
    @Entry var openVaultPassSettings = OpenVaultPassSettings()
    var openSettings: OpenVaultPassSettings { openVaultPassSettings }
}
