import SwiftUI

/// Settings line for "Show Prizm in form fields": the Safari extension's icon and menu in
/// focused sign-in, card and address fields (on by default). The value lives in the App
/// Group the extension reads (`SafariInlineMenuPreference`); a page asks once, at its first
/// focused field, so the change applies to pages opened or reloaded afterwards.
struct SafariInlineMenuToggle: View {
    @State private var isOn = SafariInlineMenuPreference.isEnabled()

    var body: some View {
        VStack(alignment: .leading, spacing: Spacing.small) {
            Toggle("Show Prizm in form fields", isOn: $isOn)
                .onChange(of: isOn) { _, enabled in SafariInlineMenuPreference.setEnabled(enabled) }
            Text("Safari shows Prizm’s icon in sign-in, card and address fields; click it or press ⌥↓ to fill. Applies to pages opened or reloaded afterwards.")
                .font(Typography.utility)
                .foregroundStyle(.secondary)
        }
    }
}
