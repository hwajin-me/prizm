import SwiftUI

/// Shared controls for macOS and iOS; the container routes success to master-password unlock.
///
/// A server that confirmed SSO (Vaultwarden) gets one button. Otherwise the organization
/// identifier entry sits in a collapsed group, so password sign-in stays the main path.
struct SSOLoginControls: View {
    @ObservedObject var model: LoginViewModel
    @State private var expanded = false

    var body: some View {
        if model.ssoAvailable {
            if model.ssoDirect {
                Button("Sign in with SSO") { model.signInWithSSO() }
                    .disabled(model.flowState != .login)
                    .accessibilityHint(Self.hint)
            } else {
                DisclosureGroup("Enterprise single sign-on", isExpanded: $expanded) {
                    VStack(spacing: 12) {
                        TextField("Organization identifier", text: $model.ssoIdentifier)
                            .textFieldStyle(.roundedBorder)
                            .accessibilityLabel("SSO organization identifier")
                            .onSubmit { model.signInWithSSO() }
                        Button("Continue with SSO") { model.signInWithSSO() }
                            .disabled(model.flowState != .login
                                      || model.ssoIdentifier.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                            .accessibilityHint(Self.hint)
                    }
                    .padding(.top, 8)
                }
                // A remembered identifier means this person used SSO here before.
                .onAppear { expanded = !model.ssoIdentifier.isEmpty }
            }
        }
    }

    private static let hint = "Authenticates in your browser, then asks for your master password to unlock the vault."
}
