import Combine
import Security
import SwiftUI

@MainActor
final class SettingsSyncViewModel: ObservableObject {
    @Published private(set) var settings: NonSecretSettings {
        didSet { if settings != oldValue { applyInterfaceAppearance() } }
    }
    @Published private(set) var isEnabled: Bool
    @Published private(set) var errorMessage: String?
    @Published private(set) var securityNotice: String?
    @Published private(set) var pendingServer: AppSettings?
    func dismissSecurityNotice() { securityNotice = nil; pendingServer = nil }

    var canApplyServer: () -> Bool = { false }
    var writeActiveServer: ((AppSettings) async throws -> Void)?
    private var localUpdate = false
    private let repository: any SettingsSyncRepository
    var onSettingsChanged: ((NonSecretSettings) -> Void)?

    /// Inspect this executable, without reading account or Keychain contents.
    var syncAvailable: Bool {
        #if os(macOS)
        var code: SecCode?
        var info: CFDictionary?
        var staticCode: SecStaticCode?
        guard SecCodeCopySelf([], &code) == errSecSuccess, let code,
              SecCodeCopyStaticCode(code, [], &staticCode) == errSecSuccess, let staticCode,
              SecCodeCopySigningInformation(staticCode, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess,
              let values = info as? [String: Any],
              let entitlements = values[kSecCodeInfoEntitlementsDict as String] as? [String: Any],
              let identifier = entitlements["com.apple.developer.ubiquity-kvstore-identifier"] as? String
        else { return false }
        return !identifier.isEmpty
        #else
        // iOS has no SecCode API. A build without the entitlement fails `synchronize()`, which
        // the repository reports as `.unavailable`.
        return true
        #endif
    }

    var colorScheme: ColorScheme? {
        switch settings.appearance {
        case .system: nil
        case .light: .light
        case .dark: .dark
        }
    }

    init(repository: any SettingsSyncRepository, defaults: UserDefaults = AppDefaults.store) {
        self.repository = repository
        settings = repository.settings
        isEnabled = repository.isEnabled
        applyInterfaceAppearance()
        repository.onChange = { [weak self] in self?.refresh() }
        repository.onRemoteChange = { [weak self] in self?.refresh(remote: true) }
    }

    private func copyServer(from source: AppSettings, to target: inout AppSettings) {
        target.serverURL = source.serverURL
        target.apiURL = source.apiURL
        target.identityURL = source.identityURL
        target.iconsURL = source.iconsURL
        target.accountEmail = source.accountEmail
    }

    func mirrorActiveServer(_ active: AppSettings) {
        let proposal = pendingServer
        var next = settings
        copyServer(from: active, to: &next)
        settings = next
        // Mirror the active environment without turning a local update into a remote proposal.
        update(next)
        if isEnabled, let proposal, !proposal.serverURL.isEmpty,
           [proposal.serverURL, proposal.apiURL, proposal.identityURL, proposal.iconsURL] !=
           [active.serverURL, active.apiURL, active.identityURL, active.iconsURL] {
            pendingServer = proposal
        }
    }

    // MARK: Appearance

    /// The last choices given to the extensions, so unrelated edits do not rewrite them.
    private var publishedAppearance: (InterfaceAppearance.Values, String)?

    /// Settings > Appearance takes effect in every window at once, and in the AutoFill
    /// provider and Safari popover the next time they open.
    private func applyInterfaceAppearance() {
        let values = InterfaceAppearance.Values(settings: settings)
        InterfaceAppearance.shared.update(values)
        let scheme = settings.appearance.rawValue
        if let published = publishedAppearance, published.0 == values, published.1 == scheme { return }
        publishedAppearance = (values, scheme)
        InterfaceAppearance.publish(values, colorScheme: scheme)
    }

    /// View > Increase Size / Decrease Size; nil steps are ignored at the ends.
    func stepInterfaceSize(larger: Bool) {
        let current = InterfaceSize(rawValue: settings.interfaceSize) ?? .standard
        guard let next = larger ? current.larger : current.smaller else { return }
        edit { $0.interfaceSize = next.rawValue }
    }

    /// View > Actual Size.
    func resetInterfaceSize() {
        guard settings.interfaceSize != InterfaceSize.standard.rawValue else { return }
        edit { $0.interfaceSize = InterfaceSize.standard.rawValue }
    }

    func edit(_ change: (inout NonSecretSettings) -> Void) {
        var next = settings
        change(&next)
        update(next)
    }

    func setEnabled(_ enabled: Bool) { repository.setEnabled(enabled); refresh() }

    /// Setter of the MenuBarExtra `isInserted` binding: macOS reports the icon removed
    /// (⌘-drag) or restored. Writes only a real change, so re-rendering cannot loop.
    func menuBarIconInsertionChanged(_ inserted: Bool) {
        guard let next = AppVisibilityPolicy.menuBarIconInsertionChanged(inserted, settings: settings) else { return }
        update(next)
    }

    func update(_ settings: NonSecretSettings) {
        localUpdate = true
        defer { localUpdate = false }
        do {
            var published = settings
            if let pendingServer { copyServer(from: pendingServer, to: &published) }
            try repository.update(published)
            self.settings = settings
            refresh()
        } catch {
            errorMessage = error.localizedDescription
            AccessibilityNotification.Announcement(error.localizedDescription).post()
        }
    }

    func save(_ draft: AppSettings) async {
        var next = draft
        do {
            if canApplyServer() {
                try next.validate()
                try await writeActiveServer?(next)
            } else {
                copyServer(from: settings, to: &next)
            }
            update(next)
        } catch {
            errorMessage = error.localizedDescription
            AccessibilityNotification.Announcement(error.localizedDescription).post()
        }
    }

    func applyRemoteServer() async {
        guard isEnabled, canApplyServer(), let pendingServer else { return }
        do {
            try await writeActiveServer?(pendingServer)
            self.pendingServer = nil
            var next = settings
            copyServer(from: pendingServer, to: &next)
            update(next)
        } catch {
            errorMessage = error.localizedDescription
            AccessibilityNotification.Announcement(error.localizedDescription).post()
        }
    }
    private func refresh(remote: Bool = false) {
        var next = repository.settings
        if !repository.isEnabled { pendingServer = nil }
        if !localUpdate || pendingServer != nil {
            if remote && repository.isEnabled {
                let incoming = [next.serverURL, next.apiURL, next.identityURL, next.iconsURL]
                let active = [settings.serverURL, settings.apiURL, settings.identityURL, settings.iconsURL]
                pendingServer = !next.serverURL.isEmpty && incoming != active ? next : nil
            }
            copyServer(from: settings, to: &next)
        }
        settings = next
        securityNotice = (repository as? SettingsSyncRepositoryImpl)?.securityNotice
        isEnabled = repository.isEnabled
        errorMessage = repository.error?.localizedDescription
        if let errorMessage { AccessibilityNotification.Announcement(errorMessage).post() }
        #if os(macOS)
        AppVisibilityController.apply(settings)
        #endif
        onSettingsChanged?(settings)
    }
}

struct SettingsSyncSection: View {
    @ObservedObject var viewModel: SettingsSyncViewModel
    /// Server fields are validated as a whole, so they are edited in a draft and saved
    /// on Return or with the Save button; every other control applies immediately.
    @State private var serverDraft = NonSecretSettings()
    @State private var serverEdited = false

    private func text(_ path: WritableKeyPath<NonSecretSettings, String>) -> Binding<String> {
        Binding(get: { serverDraft[keyPath: path] }, set: { serverDraft[keyPath: path] = $0; serverEdited = true })
    }

    private func saveServer() {
        guard serverEdited else { return }
        var draft = viewModel.settings
        let paths: [WritableKeyPath<NonSecretSettings, String>] = [\.serverURL, \.accountEmail, \.apiURL, \.identityURL, \.iconsURL]
        for path in paths {
            draft[keyPath: path] = serverDraft[keyPath: path].trimmingCharacters(in: .whitespacesAndNewlines)
        }
        serverEdited = false
        Task { await viewModel.save(draft) }
    }

    var body: some View {
        Section("iCloud Settings") {
            Toggle("Sync non-secret settings between devices", isOn: Binding(
                get: { viewModel.isEnabled }, set: { viewModel.setEnabled($0) }
            ))
            .accessibilityValue(viewModel.isEnabled ? "On" : "Off")
            .disabled(!viewModel.syncAvailable)
            Text(viewModel.syncAvailable ? (viewModel.isEnabled ? "Settings sync is on." : "Settings sync is off.") : "iCloud settings sync is unavailable in this build.")
                .foregroundStyle(.secondary)
            Text("App preferences, server addresses, account email and appearance are synced. Passwords, keys, tokens and vault items never leave this device through settings sync.")
                .font(Typography.utility)
            if let notice = viewModel.securityNotice {
                InlineNotice(message: notice, isError: false)
            }
            if viewModel.pendingServer != nil {
                InlineNotice(message: "Server settings changed on another device.", isError: false)
                Button("Apply Server Settings") { Task { await viewModel.applyRemoteServer() } }
                    .modifier(FloatingActionStyle(prominent: true))
                    .disabled(!viewModel.canApplyServer())
                Text("Sign out before applying a different server environment.").font(Typography.utility)
            }
            DisclosureGroup("Server and account") {
                if viewModel.canApplyServer() {
                    Group {
                        TextField("Server URL", text: text(\.serverURL))
                        TextField("Account email", text: text(\.accountEmail))
                        TextField("API URL override", text: text(\.apiURL))
                        TextField("Identity URL override", text: text(\.identityURL))
                        TextField("Icons URL override", text: text(\.iconsURL))
                    }
                    .onSubmit(saveServer)
                    Button("Save Server Settings", action: saveServer)
                        .modifier(FloatingActionStyle(prominent: true))
                        .disabled(!serverEdited)
                } else {
                    LabeledContent("Server", value: viewModel.settings.serverURL.isEmpty ? "Default" : viewModel.settings.serverURL)
                    LabeledContent("Account", value: viewModel.settings.accountEmail)
                    LabeledContent("API", value: viewModel.settings.apiURL.isEmpty ? "Server default" : viewModel.settings.apiURL)
                    LabeledContent("Identity", value: viewModel.settings.identityURL.isEmpty ? "Server default" : viewModel.settings.identityURL)
                    LabeledContent("Icons", value: viewModel.settings.iconsURL.isEmpty ? "Server default" : viewModel.settings.iconsURL)
                    Text("Sign out to change server settings.").foregroundStyle(.secondary)
                }
            }
            if let error = viewModel.errorMessage {
                InlineNotice(message: error, isError: true)
            }
        }
        .onAppear { serverDraft = viewModel.settings; serverEdited = false }
        // Keep the draft current (another Mac, sign-in) unless the user is editing it.
        .onChange(of: viewModel.settings) { _, settings in if !serverEdited { serverDraft = settings } }
    }
}

struct SettingsChangeNotice: View {
    @ObservedObject var viewModel: SettingsSyncViewModel
    var body: some View {
        if viewModel.securityNotice != nil || viewModel.pendingServer != nil {
        VStack {
            if let notice = viewModel.securityNotice {
                InlineNotice(message: notice, isError: false)
            }
            if viewModel.pendingServer != nil {
                HStack {
                    InlineNotice(message: "Server settings changed on another device.", isError: false)
                    Button("Apply") { Task { await viewModel.applyRemoteServer() } }
                        .modifier(FloatingActionStyle(prominent: true))
                        .disabled(!viewModel.canApplyServer())
                }
            }
        }
        .safeAreaInset(edge: .bottom) {
            Button("Dismiss") { viewModel.dismissSecurityNotice() }
                .modifier(FloatingActionStyle())
        }
        .padding(Spacing.headerGap)
        .background(.regularMaterial)
        }
    }
}

extension InterfaceAppearance.Values {
    /// Unknown stored values (validated on decode) fall back to the default look.
    init(settings: AppSettings) {
        self.init(size: InterfaceSize(rawValue: settings.interfaceSize) ?? .standard,
                  density: ListDensity(rawValue: settings.listDensity) ?? .standard,
                  theme: AppTheme(rawValue: settings.theme) ?? .system)
        detailCardStyle = settings.detailCardStyle
        detailCardAccent = settings.detailCardAccent
    }

    func write(to settings: inout AppSettings) {
        settings.interfaceSize = size.rawValue
        settings.listDensity = density.rawValue
        settings.theme = theme.rawValue
        settings.detailCardStyle = detailCardStyle
        settings.detailCardAccent = detailCardAccent
    }
}
