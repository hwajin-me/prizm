import SwiftUI

// MARK: - AboutView

/// Custom About window for VaultPass (replaces the default `NSApp.orderFrontStandardAboutPanel`).
///
/// Surfaces app version, tagline, GitHub link, "Built with" summary, and
/// acknowledgements — letting users verify the full dependency chain without
/// digging into source code. Required by CONSTITUTION §VII (Radical Transparency).
struct AboutView: View {

    // Initialized lazily from Bundle.main — safe here because View.body is @MainActor.
    @State private var viewModel = AboutViewModel.forCurrentApp()

    var body: some View {
        VStack(spacing: Spacing.none) {
            // App icon + name + version
            headerSection

            Divider()
                .padding(.vertical, Spacing.footerPadding)

            // Tagline
            Text(viewModel.tagline)
                .font(Typography.screenBody)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .padding(.horizontal, Spacing.authCardGap)

            Spacer().frame(height: Spacing.pageMargin)

            // GitHub link
            Link(destination: viewModel.gitHubURL) {
                Label("View on GitHub", systemImage: "arrow.up.right.square")
                    .font(Typography.fieldLabel)
            }
            .accentLinkButton()

            Spacer().frame(height: Spacing.authCardGap)

            Link(destination: viewModel.privacyPolicyURL) {
                Label("Privacy Policy", systemImage: "hand.raised")
                    .font(Typography.fieldLabel)
            }
            .accentLinkButton()
            .accessibilityLabel("Privacy Policy")

            Spacer().frame(height: Spacing.authCardGap)

            // Built with
            builtWithSection

            Spacer().frame(height: Spacing.footerPadding)

            // Acknowledgements
            acknowledgementsSection

            Spacer().frame(height: Spacing.authCardGap)
        }
        .frame(width: Spacing.authContentWidth)
        .padding(.top, Spacing.authCardPadding)
        .padding(.bottom, Spacing.authCardGap)
    }

    // MARK: - Sections

    private var headerSection: some View {
        VStack(spacing: Spacing.headerGap) {
            Image(nsImage: NSApp.applicationIconImage)
                .resizable()
                .frame(width: Spacing.unlockIconSize, height: Spacing.unlockIconSize)

            Text(viewModel.appName)
                .font(Typography.screenHeading)

            Text("Version \(viewModel.version)")
                .font(Typography.fieldLabel)
                .foregroundStyle(.secondary)
        }
    }

    private var builtWithSection: some View {
        VStack(alignment: .leading, spacing: Spacing.readOnlyField) {
            Text("Built with")
                .font(Typography.utility.bold())
                .foregroundStyle(.secondary)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.horizontal, Spacing.authCardGap)

            VStack(alignment: .leading, spacing: Spacing.itemRowTextGap) {
                Text("Swift 6.2 + SwiftUI")
                Text("Open source — all crypto is publicly auditable")
                    .foregroundStyle(.secondary)
            }
            .font(Typography.utility)
            .padding(.horizontal, Spacing.authCardGap)
        }
    }

    private var acknowledgementsSection: some View {
        VStack(alignment: .leading, spacing: Spacing.readOnlyField) {
            Text("Acknowledgements")
                .font(Typography.utility.bold())
                .foregroundStyle(.secondary)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.horizontal, Spacing.authCardGap)

            VStack(alignment: .leading, spacing: Spacing.itemRowTextGap) {
                ForEach(viewModel.acknowledgements, id: \.self) { entry in
                    Text(entry)
                }
            }
            .font(Typography.utility)
            .foregroundStyle(.secondary)
            .padding(.horizontal, Spacing.authCardGap)
        }
    }
}
