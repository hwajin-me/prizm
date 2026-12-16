import SwiftUI

// MARK: - LoginView

/// The initial authentication screen (User Story 1, FR-001–FR-010).
///
/// Collects server URL, email, and master password, then initiates the login flow
/// via `LoginViewModel`. The view itself is stateless — all logic lives in the VM.
struct LoginView: View {

    @ObservedObject var viewModel: LoginViewModel
    /// Present while another account is being added; then the form offers Cancel.
    @Environment(AccountSwitcherModel.self) private var accounts: AccountSwitcherModel?

    /// Focus state used to advance through fields on Return.
    @FocusState private var focusedField: Field?
    @State private var serverOptionsExpanded = false

    private enum Field: Hashable {
        case serverURL, email, password
    }

    var body: some View {
        VStack(spacing: Spacing.authCardGap) {
            // MARK: Header
            VStack(spacing: Spacing.authHeaderGap) {
                Image(systemName: "lock.shield.fill")
                    .font(Typography.screenIcon)
                    .foregroundStyle(AccentStyle.text)
                    .accessibilityHidden(true)
                Text("Prizm")
                    .font(Typography.screenHeading)
                Text("Self-hosted vault")
                    .font(Typography.fieldLabel)
                    .foregroundStyle(.secondary)
            }

            // MARK: Form fields
            VStack(spacing: Spacing.pageHeaderBottom) {
                // Server URL — FR-001
                DisclosureGroup(isExpanded: $serverOptionsExpanded) {
                    LabeledContent("Server URL") {
                        TextField("https://vault.example.com", text: $viewModel.serverURL)
                            .textFieldStyle(.roundedBorder)
                            .focused($focusedField, equals: .serverURL)
                            .autocorrectionDisabled()
                            .onSubmit { focusedField = .email }
                            .accessibilityLabel("Server URL")
                            .accessibilityIdentifier(AccessibilityID.Login.serverURLField)
                    }
                } label: {
                    // Collapsed, the label still says which server is used.
                    Text(serverSummary)
                        .font(Typography.fieldLabel)
                        .foregroundStyle(.secondary)
                }

                // Email — FR-003
                LabeledContent("Email") {
                    TextField("you@example.com", text: $viewModel.email)
                        .textContentType(.username)
                        .textFieldStyle(.roundedBorder)
                        .focused($focusedField, equals: .email)
                        .autocorrectionDisabled()
                        .onSubmit { focusedField = .password }
                        .accessibilityLabel("Email")
                        .accessibilityIdentifier(AccessibilityID.Login.emailField)
                }

                // Master password — FR-005
                LabeledContent("Master password") {
                    AuthSecretInput(title: "Enter master password", text: $viewModel.password)
                        .textFieldStyle(.roundedBorder)
                        .focused($focusedField, equals: .password)
                        .onSubmit { signIn() }
                        .accessibilityIdentifier(AccessibilityID.Login.passwordField)
                }
            }
            .labeledContentStyle(.vertical)
            .frame(maxWidth: Spacing.authContentWidth)
            .disabled(viewModel.flowState == .loading)

            // MARK: Error message
            if let error = viewModel.errorMessage {
                InlineNotice(message: error, isError: true)
                    .font(Typography.screenBody)
                    .multilineTextAlignment(.center)
                    .frame(maxWidth: Spacing.authContentWidth)
                    .transition(.opacity)
                    .accessibilityIdentifier(AccessibilityID.Login.errorMessage)
            }

            // MARK: Sign In button — FR-007
            Button(action: signIn) {
                AuthPrimaryLabel(title: "Sign In", loading: viewModel.flowState == .loading)
            }
            .buttonStyle(.borderedProminent)
            .frame(maxWidth: Spacing.authContentWidth)
            .disabled(isSignInDisabled)
            .keyboardShortcut(.defaultAction)
            .accessibilityIdentifier(AccessibilityID.Login.signInButton)

            if let accounts, accounts.isAddingAccount {
                // Returns to the previous account's unlock screen; nothing is signed out.
                Button("Cancel") { accounts.onCancelAdd() }
                    .buttonStyle(.plain)
                    .font(Typography.screenBody)
                    .foregroundStyle(.secondary)
                    .keyboardShortcut(.cancelAction)
                    .disabled(viewModel.flowState == .loading)
                    .accessibilityHint("Returns to the previous account.")
            }

        }
        .padding(Spacing.authCardPadding)
        .frame(width: Spacing.authCardWidth)
        .modifier(AuthCardSurface())
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background { Color(nsColor: .windowBackgroundColor).ignoresSafeArea() }
        .toolbarVisibility(.hidden, for: .windowToolbar)
        .frame(minWidth: Spacing.authWindowWidth, minHeight: Spacing.authWindowHeight)
        .onAppear {
            // Expand before focusing: a collapsed field cannot take focus.
            serverOptionsExpanded = viewModel.serverURL.isEmpty
            focusedField = viewModel.serverURL.isEmpty ? .serverURL : (viewModel.email.isEmpty ? .email : .password)
        }
        .onReceive(NotificationCenter.default.publisher(for: .vaultDidLock)) { _ in viewModel.password = "" }
    }

    // MARK: - Private helpers

    private var isSignInDisabled: Bool {
        if case .loading = viewModel.flowState { return true }
        return viewModel.serverURL.isEmpty || viewModel.email.isEmpty || viewModel.password.isEmpty
    }

    private var serverSummary: String {
        let host = URL(string: viewModel.serverURL.trimmingCharacters(in: .whitespaces))?.host
        return host.map { "Server: \($0)" } ?? "Server options"
    }

    private func signIn() {
        // Return in an empty field moves to it instead of doing nothing.
        if viewModel.serverURL.isEmpty {
            serverOptionsExpanded = true
            focusedField = .serverURL
            return
        }
        if viewModel.email.isEmpty { focusedField = .email; return }
        guard !isSignInDisabled else { return }
        viewModel.signIn()
    }
}


