import SwiftUI

/// Shared controls for macOS and iOS; the container routes success to master-password unlock.
struct SSOLoginControls: View {
    @ObservedObject var model: LoginViewModel
    var body: some View {
        if model.ssoAvailable {
            VStack(spacing: 12) {
                if !model.ssoDirect {
                    TextField("Organization identifier", text: $model.ssoIdentifier)
                        .textFieldStyle(.roundedBorder)
                        .accessibilityLabel("SSO organization identifier")
                }
                Button(model.ssoDirect ? "Sign in with SSO" : "Enterprise single sign-on") { model.signInWithSSO() }
                    .disabled(model.flowState != .login || (!model.ssoDirect && model.ssoIdentifier.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty))
                    .accessibilityHint("Authenticates in your browser, then asks for your master password to unlock the vault.")
            }
        }
    }
}
