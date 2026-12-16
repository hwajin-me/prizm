import SwiftUI

// MARK: - TOTPPromptView

/// Two-factor authentication prompt shown when the server requires an authenticator-app code.
/// (User Story 1, FR-016, FR-050)
///
/// Uses the same `LoginViewModel` as `LoginView`; the VM transitions to `.vault` on success.
struct TOTPPromptView: View {

    @ObservedObject var viewModel: LoginViewModel

    @State private var totpCode:      String = ""
    @State private var rememberDevice: Bool  = false
    @FocusState private var codeFieldFocused: Bool

    var body: some View {
        VStack(spacing: Spacing.authCardGap) {
            // MARK: Header
            VStack(spacing: Spacing.readOnlyField) {
                Image(systemName: "key.2.on.ring.fill")
                    .font(Typography.screenIcon)
                    .foregroundStyle(AccentStyle.text)
                    .accessibilityHidden(true)
                Text("Two-step login")
                    .font(Typography.screenHeading)
                    .accessibilityIdentifier(AccessibilityID.TOTP.headerTitle)
                Text("Enter the 6-digit code from your authenticator app.")
                    .font(Typography.fieldLabel)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
            }
            .padding(.top, Spacing.authCardGap)

            // MARK: Code field
            VStack(alignment: .leading, spacing: Spacing.readOnlyField) {
                Text("Authentication code")
                    .font(Typography.fieldLabelProminent)
                    .foregroundStyle(.secondary)
                TextField("000000", text: $totpCode)
                    .accessibilityLabel("Authentication code")
                    .textContentType(.oneTimeCode)
                    .textFieldStyle(.roundedBorder)
                    .focused($codeFieldFocused)
                    .frame(width: Spacing.authContentWidth)
                    .accessibilityIdentifier(AccessibilityID.TOTP.codeField)
                    .disabled(viewModel.flowState == .loading)
                    .onChange(of: totpCode) { _, new in
                        // Enforce 6 digits.
                        totpCode = String(new.filter(\.isNumber).prefix(6))
                    }
                    .onSubmit { submitIfReady() }
            }

            // MARK: Remember device — FR-050
            Toggle("Remember this device", isOn: $rememberDevice)
                .frame(width: Spacing.authContentWidth, alignment: .leading)
                .accessibilityIdentifier(AccessibilityID.TOTP.rememberToggle)

            // MARK: Error message
            if let error = viewModel.errorMessage {
                InlineNotice(message: error, isError: true)
                    .font(Typography.screenBody)
                    .multilineTextAlignment(.center)
                    .frame(maxWidth: Spacing.authContentWidth)
                    .accessibilityIdentifier(AccessibilityID.TOTP.errorMessage)
            }

            // MARK: Submit button
            Button(action: submitIfReady) {
                AuthPrimaryLabel(title: "Continue", loading: viewModel.flowState == .loading)
            }
            .buttonStyle(.borderedProminent)
            .disabled(isSubmitDisabled)
            .keyboardShortcut(.defaultAction)
            .accessibilityIdentifier(AccessibilityID.TOTP.continueButton)

            // MARK: Cancel button
            // Cancelling clears in-memory key material (stretched keys + password hash)
            // that was retained from the initial password-login step (Constitution §III).
            Button("Cancel") {
                viewModel.cancelTOTP()
            }
            .buttonStyle(.borderless)
            .foregroundStyle(.secondary)
            .keyboardShortcut(.cancelAction)
            .accessibilityIdentifier(AccessibilityID.TOTP.cancelButton)

        }
        .padding(Spacing.authCardPadding)
        .frame(width: Spacing.authCardWidth)
        .modifier(AuthCardSurface())
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background { Color(nsColor: .windowBackgroundColor).ignoresSafeArea() }
        .toolbarVisibility(.hidden, for: .windowToolbar)
        .frame(minWidth: Spacing.authWindowWidth, minHeight: Spacing.authWindowHeight)
        .onDisappear { totpCode = "" }
        .onAppear { codeFieldFocused = true }
    }

    // MARK: - Private helpers

    private var isSubmitDisabled: Bool {
        if case .loading = viewModel.flowState { return true }
        return totpCode.count != 6
    }

    private func submitIfReady() {
        guard !isSubmitDisabled else { return }
        viewModel.submitTOTP(code: totpCode, rememberDevice: rememberDevice)
    }
}
