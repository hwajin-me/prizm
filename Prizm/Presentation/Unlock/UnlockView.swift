import AppKit
import LocalAuthentication
import SwiftUI

// MARK: - UnlockView

/// The vault unlock screen shown to returning users (User Story 2, FR-003, FR-039).
///
/// Modelled after the macOS Passwords lock screen: app icon with biometric badge,
/// title "Prizm Is Locked", email inline in the subtitle, and a single centered
/// password field. Biometric unlock auto-triggers on appearance; the user can also
/// type their password and press Return.
struct UnlockView: View {

    @ObservedObject var viewModel: UnlockViewModel
    @Environment(AccountSwitcherModel.self) private var accounts: AccountSwitcherModel?

    @FocusState private var passwordFocused: Bool

    var body: some View {
        VStack(spacing: Spacing.authCardGap) {
            // MARK: App icon + biometric badge
            ZStack(alignment: .bottomTrailing) {
                Image(nsImage: NSApp.applicationIconImage)
                    .resizable()
                    .frame(width: Spacing.unlockIconSize, height: Spacing.unlockIconSize)
                    .accessibilityHidden(true)

                // Inline Touch ID badge — LAAuthenticationView routes auth through
                // the app's own view hierarchy so no system modal dialog appears.
                // Re-armed via .id(biometricContextVersion) after each attempt.
                if viewModel.biometricUnlockAvailable {
                    EmbeddedTouchIDView(context: viewModel.biometricContext)
                    .frame(width: Spacing.biometricBadgeSize, height: Spacing.biometricBadgeSize)
                    .offset(x: Spacing.biometricBadgeOffset, y: Spacing.biometricBadgeOffset)
                    .id(viewModel.biometricContextVersion)
                    .accessibilityIdentifier(AccessibilityID.Unlock.biometricBadge)
                }
            }

            // MARK: Title
            Text("Prizm Is Locked")
                .font(Typography.screenHeading)
                .accessibilityIdentifier(AccessibilityID.Unlock.headerTitle)

            // MARK: Subtitle — includes email so no separate field is needed (FR-003)
            Text(subtitleText)
                .font(Typography.screenBody)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .frame(maxWidth: Spacing.authContentWidth)

            // MARK: Password field / loading
            AuthSecretInput(title: "Master password", text: $viewModel.password)
                .frame(width: Spacing.unlockFieldWidth)
                .disabled(viewModel.flowState == .loading)
                .focused($passwordFocused)
                .onSubmit { unlockIfReady() }
                .accessibilityIdentifier(AccessibilityID.Unlock.passwordField)
            Button(action: unlockIfReady) {
                AuthPrimaryLabel(title: "Unlock", loading: viewModel.flowState == .loading)
            }
            .buttonStyle(.borderedProminent)
            .frame(width: Spacing.unlockFieldWidth)
            .disabled(isUnlockDisabled)
            .keyboardShortcut(.defaultAction)
            .accessibilityIdentifier(AccessibilityID.Unlock.unlockButton)
            if viewModel.biometricUnlockAvailable {
                // Re-arms with a fresh LAContext: one that already evaluated cannot run again.
                Button("Unlock with \(biometricMethodName)", systemImage: "touchid") {
                    viewModel.requestBiometricUnlock()
                }
                .disabled(viewModel.flowState != .unlock)
            }

            // MARK: Error message
            if let error = viewModel.errorMessage {
                InlineNotice(message: error, isError: true)
                    .font(Typography.screenBody)
                    .multilineTextAlignment(.center)
                    .frame(maxWidth: Spacing.authContentWidth)
                    .transition(.opacity)
                    .accessibilityIdentifier(AccessibilityID.Unlock.errorMessage)
            }

            // MARK: Other accounts — FR-039
            if let accounts {
                // Several accounts: switch to another one or add one; this account stays signed in.
                Menu("Use Another Account") {
                    ForEach(accounts.others) { other in
                        Button("\(other.displayName) — \(other.serverHost)") { accounts.onSwitch(other.id) }
                            .accessibilityLabel("Switch to \(other.accessibilityDescription)")
                    }
                    if !accounts.others.isEmpty { Divider() }
                    Button("Add Account…") { accounts.onAdd() }
                }
                .menuStyle(.button)
                .buttonStyle(.plain)
                .fixedSize()
                .font(Typography.screenBody)
                .foregroundStyle(.secondary)
                .accessibilityIdentifier(AccessibilityID.Unlock.switchAccount)
            } else {
                Button("Sign in with a different account") {
                    viewModel.signInWithDifferentAccount()
                }
                .buttonStyle(.plain)
                .font(Typography.screenBody)
                .foregroundStyle(.secondary)
                .accessibilityIdentifier(AccessibilityID.Unlock.switchAccount)
            }
        }
        .padding(Spacing.authCardPadding)
        .frame(width: Spacing.authCardWidth)
        .modifier(AuthCardSurface())
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background { Color(nsColor: .windowBackgroundColor).ignoresSafeArea() }
        .toolbarVisibility(.hidden, for: .windowToolbar)
        .frame(minWidth: Spacing.authWindowWidth, minHeight: Spacing.authWindowHeight)
        .onAppear { passwordFocused = true }
        .onDisappear { viewModel.password = "" }
        .onReceive(NotificationCenter.default.publisher(for: .vaultDidLock)) { _ in viewModel.password = "" }
        // .task(id:) re-fires whenever biometricContextVersion changes (re-arm).
        // By the time the task runs, SwiftUI has re-rendered EmbeddedTouchIDView
        // with the new LAContext — so evaluatePolicy routes inline, not to a modal.
        .task(id: viewModel.biometricContextVersion) {
            viewModel.triggerEmbeddedBiometricIfAvailable()
        }
        .sheet(isPresented: $viewModel.showEnrollmentPrompt) {
            BiometricEnrollmentPromptView(
                reason: viewModel.enrollmentReason,
                onEnable: { viewModel.confirmEnrollBiometric() },
                onDismiss: { viewModel.dismissEnrollmentPrompt() }
            )
            .prizmWindowChrome()
            .accessibilityIdentifier(AccessibilityID.Unlock.enrollmentPrompt)
        }
    }

    // MARK: - Private

    private var isUnlockDisabled: Bool {
        if case .loading = viewModel.flowState { return true }
        return viewModel.password.isEmpty
    }

    private func unlockIfReady() {
        guard !isUnlockDisabled else { return }
        viewModel.unlock()
    }

    /// Subtitle varies by whether biometric unlock is available.
    private var subtitleText: String {
        if viewModel.biometricUnlockAvailable {
            return "\(biometricMethodName) or enter the password for \(viewModel.email) to unlock."
        } else {
            return "Enter the password for \(viewModel.email) to unlock."
        }
    }

    private var biometricMethodName: String { Self.biometricMethodName }

    /// Read once: the hardware does not change while Prizm runs, and an LAContext per render
    /// is wasted work on every keystroke in the password field.
    private static let biometricMethodName: String = {
        let context = LAContext()
        _ = context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
        switch context.biometryType {
        case .touchID: return "Touch ID"
        case .faceID:  return "Face ID"
        default:       return "Biometrics"
        }
    }()

}

