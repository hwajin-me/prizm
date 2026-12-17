import Combine
import LocalAuthentication
import SwiftUI
import ServiceManagement
import os.log

/// Which Settings pane is showing. Shared with the app menu so "Check for Updates…" can
/// open the Updates pane.
@MainActor
final class SettingsNavigation: ObservableObject {
    enum Pane: String, CaseIterable, Identifiable {
        case general, accounts, appearance, security, customFields, sync, importExport, updates
        var id: Self { self }

        var title: String {
            switch self {
            case .general: "General"
            case .accounts: "Accounts"
            case .appearance: "Appearance"
            case .security: "Security"
            case .customFields: "Custom Fields"
            case .sync: "Sync"
            case .importExport: "Import & Export"
            case .updates: "Updates"
            }
        }

        var systemImage: String {
            switch self {
            case .general: "gearshape"
            case .accounts: "person.crop.circle"
            case .appearance: "textformat.size"
            case .security: "lock"
            case .customFields: "list.bullet.rectangle"
            case .sync: "arrow.triangle.2.circlepath"
            case .importExport: "square.and.arrow.up"
            case .updates: "arrow.down.circle"
            }
        }
    }

    @Published var pane: Pane = .general
}

/// Layout values used only by the Settings window.
enum SettingsMetrics {
    static var sidebarWidth: CGFloat { InterfaceAppearance.points(180) }
    static var minWidth: CGFloat { InterfaceAppearance.points(720) }
    static var idealWidth: CGFloat { InterfaceAppearance.points(780) }
    static var minHeight: CGFloat { InterfaceAppearance.points(520) }
    /// Release notes scroll inside the Updates pane instead of stretching the form.
    static var releaseNotesHeight: CGFloat { InterfaceAppearance.points(160) }
}

/// macOS Settings window (⌘,): a System Settings style sidebar with grouped forms.
struct SettingsView: View {

    let authRepository: any AuthRepository
    var settingsSync: SettingsSyncViewModel?
    var credentialExchange: CredentialExchangeViewModel?
    var exchangeEnabled = false
    var softwareUpdate: SoftwareUpdateViewModel?
    var quickAccessStatus: QuickAccessShortcutStatus?
    var navigation: SettingsNavigation?
    /// Local item change history; nil hides "Clear All Change History…".
    var itemHistory: (any ItemHistoryRepository)?

    /// Used when no shared navigation is injected (previews and tests).
    @StateObject private var localNavigation = SettingsNavigation()

    var body: some View {
        SettingsSplitView(authRepository: authRepository, settingsSync: settingsSync,
                          credentialExchange: credentialExchange, exchangeEnabled: exchangeEnabled,
                          softwareUpdate: softwareUpdate, quickAccessStatus: quickAccessStatus,
                          itemHistory: itemHistory, navigation: navigation ?? localNavigation)
    }
}

private struct SettingsSplitView: View {
    let authRepository: any AuthRepository
    let settingsSync: SettingsSyncViewModel?
    let credentialExchange: CredentialExchangeViewModel?
    let exchangeEnabled: Bool
    let softwareUpdate: SoftwareUpdateViewModel?
    let quickAccessStatus: QuickAccessShortcutStatus?
    let itemHistory: (any ItemHistoryRepository)?
    @ObservedObject var navigation: SettingsNavigation

    @State private var deviceHasBiometrics = false
    @Environment(\.openWindow) private var openWindow
    @Environment(\.scenePhase) private var scenePhase
    private let logger = Logger(subsystem: "com.prizm", category: "SettingsView")

    private func readBiometrics() -> Bool {
        var error: NSError?
        let capable = LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error)
        // Skip the routine device states (no hardware, no enrollment, no passcode set) —
        // those are normal, not failures, and would otherwise log on every render (#67).
        if let error, let laError = error as? LAError {
            switch laError.code {
            case .biometryNotAvailable, .biometryNotEnrolled, .passcodeNotSet:
                break
            default:
                logger.error("Biometric availability check failed: \(error.localizedDescription, privacy: .public)")
            }
        }
        return capable
    }

    private var panes: [SettingsNavigation.Pane] {
        SettingsNavigation.Pane.allCases.filter { $0 != .updates || softwareUpdate != nil }
    }

    var body: some View {
        NavigationSplitView {
            List(selection: $navigation.pane) {
                ForEach(panes) { pane in
                    Label(pane.title, systemImage: pane.systemImage).tag(pane)
                }
            }
            .interfaceSidebar()
            .navigationSplitViewColumnWidth(SettingsMetrics.sidebarWidth)
            .scrollEdgeEffectStyle(.soft, for: .top)
            // A settings window's sidebar is its only navigation, as in System Settings:
            // collapsing it would hide every other pane.
            .toolbar(removing: .sidebarToggle)
        } detail: {
            detail
                .formStyle(.grouped)
                .scrollEdgeEffectStyle(.soft, for: .top)
                .navigationTitle(navigation.pane.title)
        }
        .toolbarBackgroundVisibility(.hidden, for: .windowToolbar)
        .frame(minWidth: SettingsMetrics.minWidth, idealWidth: SettingsMetrics.idealWidth,
               minHeight: SettingsMetrics.minHeight)
        .task { deviceHasBiometrics = readBiometrics() }
        .onChange(of: scenePhase) { _, phase in if phase == .active { deviceHasBiometrics = readBiometrics() } }
    }

    @ViewBuilder private var detail: some View {
        switch navigation.pane {
        case .accounts:
            AccountsSettingsView()
        case .general:
            if let settingsSync {
                GeneralSettingsTab(viewModel: settingsSync, quickAccessStatus: quickAccessStatus)
            } else { SettingsUnavailableView() }
        case .appearance:
            if let settingsSync { AppearanceSettingsPane(viewModel: settingsSync) } else { SettingsUnavailableView() }
        case .security:
            Form {
                Section("Unlock") {
                    if deviceHasBiometrics {
                        BiometricUnlockToggle(authRepository: authRepository, settingsSync: settingsSync)
                    } else {
                        Text("Touch ID unlock is unavailable on this Mac.").foregroundStyle(.secondary)
                    }
                }
                if let settingsSync {
                    AutoLockSettingsSection(viewModel: settingsSync)
                    SecretVisibilitySettingsSection(viewModel: settingsSync)
                    ClipboardSettingsSection(viewModel: settingsSync)
                }
                ItemHistorySettingsSection(repository: itemHistory)
            }
        case .customFields:
            if let settingsSync { CustomFieldSettingsPane(viewModel: settingsSync) } else { SettingsUnavailableView() }
        case .sync:
            if let settingsSync {
                Form {
                    Section("Vault") {
                        Picker("Automatic vault sync", selection: Binding(get: { settingsSync.settings.syncInterval }, set: { value in settingsSync.edit { $0.syncInterval = value } })) {
                            Text("Manual").tag(0.0)
                            ForEach([5, 15, 30, 60], id: \.self) { Text("\($0) minutes").tag(Double($0 * 60)) }
                        }
                    }
                    SettingsSyncSection(viewModel: settingsSync)
                }
            } else { SettingsUnavailableView() }
        case .importExport:
            Form {
                if let credentialExchange {
                    Section {
                        // The pane's only action, so it is the prominent one.
                        Button("Import & Export…") { openWindow(id: "main"); NSApp.activate(ignoringOtherApps: true); credentialExchange.open(.hub) }
                            .modifier(FloatingActionStyle(prominent: true))
                    } header: {
                        Text("Apple Passwords, 1Password and other apps")
                    } footer: {
                        if !exchangeEnabled { Text("Unlock a writable vault to import or export credentials.") }
                    }
                    .disabled(!exchangeEnabled)
                } else {
                    Text("Import and export are not available in this window.").foregroundStyle(.secondary)
                }
            }
        case .updates:
            if let softwareUpdate {
                SoftwareUpdatePane(viewModel: softwareUpdate, settingsSync: settingsSync)
            }
        }
    }
}

/// Shown instead of a blank pane when the settings store is not available.
private struct SettingsUnavailableView: View {
    var body: some View {
        ContentUnavailableView("Settings Unavailable", systemImage: "gearshape",
                               description: Text("These settings could not be loaded. Quit Prizm completely and open it again."))
    }
}

/// When the master password (or Touch ID) is required again.
private struct AutoLockSettingsSection: View {
    @ObservedObject var viewModel: SettingsSyncViewModel

    var body: some View {
        Section {
            Picker("Require master password after", selection: Binding(
                get: { viewModel.settings.lockTimeout },
                set: { value in viewModel.edit { $0.lockTimeout = value } }
            )) {
                ForEach(AppVisibilityPolicy.lockTimeoutRows(current: viewModel.settings.lockTimeout), id: \.self) { seconds in
                    Text(SettingsDurationFormatter.string(seconds: seconds)).tag(seconds)
                }
            }
        } header: {
            Text("Auto-Lock")
        } footer: {
            Text(Self.footer)
        }
    }

    static let footer = """
        After this long without keyboard or mouse activity, Prizm locks and asks for your master \
        password, or Touch ID if it is turned on. Time is measured by the clock, so it keeps counting \
        while Prizm runs in the background. Sleep, the screen saver, locking the screen and switching \
        users always lock Prizm right away, also when this is set to Never.
        """
}

/// Whether passwords and other secrets start hidden, and when a revealed secret hides again.
private struct SecretVisibilitySettingsSection: View {
    @ObservedObject var viewModel: SettingsSyncViewModel

    private static let revealOptions: [Double] = [10, 30, 60, 300]

    private var revealRows: [Double] {
        let current = viewModel.settings.revealTimeout
        let rows = Self.revealOptions.contains(current) || current == 0
            ? Self.revealOptions : (Self.revealOptions + [current]).sorted()
        return rows + [0]
    }

    var body: some View {
        Section {
            Picker("Passwords and secrets", selection: Binding(
                get: { viewModel.settings.revealSecretsByDefault },
                set: { value in viewModel.edit { $0.revealSecretsByDefault = value } }
            )) {
                Text("Hidden until clicked").tag(false)
                Text("Always shown").tag(true)
            }
            Picker("Hide revealed secrets after", selection: Binding(
                get: { viewModel.settings.revealTimeout },
                set: { value in viewModel.edit { $0.revealTimeout = value } }
            )) {
                ForEach(revealRows, id: \.self) { seconds in
                    Text(SettingsDurationFormatter.string(seconds: seconds)).tag(seconds)
                }
            }
        } header: {
            Text("Passwords and Secrets")
        } footer: {
            Text("Items that ask for the master password again always stay hidden until you confirm it.")
        }
    }
}

/// How long a copied secret stays on the clipboard.
private struct ClipboardSettingsSection: View {
    @ObservedObject var viewModel: SettingsSyncViewModel

    var body: some View {
        Section {
            Toggle("Clear copied secrets from the clipboard", isOn: Binding(
                get: { viewModel.settings.clearClipboardAutomatically },
                set: { enabled in viewModel.edit { $0.clearClipboardAutomatically = enabled } }
            ))
            if viewModel.settings.clearClipboardAutomatically {
                Picker("Clear after", selection: Binding(
                    get: { viewModel.settings.clipboardClearSeconds },
                    set: { value in viewModel.edit { $0.clipboardClearSeconds = value } }
                )) {
                    ForEach(AppVisibilityPolicy.clipboardClearRows(current: viewModel.settings.clipboardClearSeconds), id: \.self) { seconds in
                        Text(SettingsDurationFormatter.string(seconds: seconds)).tag(seconds)
                    }
                }
            }
        } header: {
            Text("Clipboard")
        } footer: {
            Text(viewModel.settings.clearClipboardAutomatically ? Self.onFooter : Self.offFooter)
        }
    }

    static let onFooter = """
        A copied password, code or other secret is removed after this time, and when Prizm locks, \
        signs out or quits, unless you have copied something else since. Copies are marked as \
        concealed so clipboard managers that respect this skip them.
        """
    static let offFooter = """
        Copied secrets stay on the clipboard, also after Prizm locks, signs out or quits. Other apps \
        can read them until you copy something else. A value copied while clearing was on is still \
        cleared as planned.
        """
}

/// Local change history of vault items. Never synced; stored under `itemHistoryEnabled`.
private struct ItemHistorySettingsSection: View {
    let repository: (any ItemHistoryRepository)?
    @AppStorage("itemHistoryEnabled", store: AppDefaults.store) private var enabled = true
    @State private var confirmClear = false
    @State private var clearing = false
    @State private var cleared = false
    @State private var failure: String?
    private let logger = Logger(subsystem: "com.prizm", category: "ItemHistorySettings")

    var body: some View {
        Section {
            Toggle("Keep change history on this Mac", isOn: $enabled)
            if repository != nil {
                Button("Clear All Change History…", role: .destructive) { confirmClear = true }
                    .modifier(FloatingActionStyle())
                    .disabled(clearing)
            }
            if cleared { Text("Change history was cleared.").foregroundStyle(.secondary) }
            if let failure { InlineNotice(message: failure, isError: true) }
        } header: {
            Text("Change History")
        } footer: {
            Text("Earlier versions of items you edit are kept on this Mac only and never synced. Turning this off stops keeping new versions.")
        }
        .confirmationDialog("Clear all change history?", isPresented: $confirmClear) {
            Button("Clear History", role: .destructive, action: clearAll)
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("Earlier versions of every item are removed from this Mac. This cannot be undone.")
        }
    }

    private func clearAll() {
        guard let repository else { return }
        clearing = true
        cleared = false
        failure = nil
        Task {
            defer { clearing = false }
            do {
                try await repository.clearAll()
                cleared = true
            } catch {
                logger.error("Clearing change history failed: \(error.localizedDescription, privacy: .public)")
                failure = "Change history could not be cleared. \(error.localizedDescription)"
            }
        }
    }
}

private struct GeneralSettingsTab: View {
    @ObservedObject var viewModel: SettingsSyncViewModel
    let quickAccessStatus: QuickAccessShortcutStatus?
    @State private var pending: AppSettings?
    @State private var loginError: String?
    @State private var loginStatus = ""
    @State private var needsApproval = false
    @State private var notRegistered = false
    @State private var confirmLogin = false
    @Environment(\.scenePhase) private var scenePhase

    /// `shown` is the inverse of the stored "hide" flag: the controls read as what you see.
    private func shownBinding(_ hidden: WritableKeyPath<AppSettings, Bool>) -> Binding<Bool> {
        Binding(get: { !viewModel.settings[keyPath: hidden] }, set: { shown in
            var next = viewModel.settings
            next[keyPath: hidden] = !shown
            if AppVisibilityPolicy.requiresConfirmation(hideDock: next.hideDockIcon, hideMenuBar: next.hideMenuBarIcon) {
                pending = next
            } else { viewModel.update(next) }
        })
    }

    private func readLoginStatus() -> String {
        if AppContainer.isRunningTests { return "Login items are isolated during tests." }
        switch SMAppService.mainApp.status {
        case .enabled: return "Prizm opens in the background when you log in."
        case .requiresApproval: return "Allow Prizm in Login Items to open it at login."
        case .notRegistered: return "Prizm does not open at login."
        case .notFound: return "Login item is unavailable for this copy of Prizm."
        @unknown default: return "Login item status is unknown."
        }
    }

    var body: some View {
        Form {
            Section {
                Toggle("Open at login", isOn: Binding(
                    get: { viewModel.settings.launchAtLogin },
                    set: { enabled in
                        if enabled { confirmLogin = true }
                        else {
                            var next = viewModel.settings; next.launchAtLogin = false
                            viewModel.update(next)
                            AppVisibilityController.apply(next)
                            refreshStatus()
                        }
                    }))
                Text(loginStatus).foregroundStyle(.secondary)
                // The preference syncs between Macs; each Mac still registers (and consents) itself.
                if viewModel.settings.launchAtLogin && notRegistered {
                    Button("Open at Login on This Mac…") { confirmLogin = true }
                        .modifier(FloatingActionStyle())
                }
                if needsApproval {
                    Button("Open Login Items…") { SMAppService.openSystemSettingsLoginItems() }
                        .modifier(FloatingActionStyle())
                }
                if let loginError { InlineNotice(message: loginError, isError: true) }
                Toggle("Show in menu bar", isOn: shownBinding(\.hideMenuBarIcon))
                Toggle("Show in Dock when no window is open", isOn: shownBinding(\.hideDockIcon))
            } header: {
                Text("Background")
            } footer: {
                Text(Self.backgroundFooter)
            }
            Section {
                Picker("Order logins by", selection: Binding(
                    get: { viewModel.settings.loginOrder },
                    set: { order in viewModel.edit { $0.loginOrder = order } }
                )) {
                    ForEach(LoginOrder.allCases) { Text($0.title).tag($0) }
                }
            } header: {
                Text("AutoFill")
            } footer: {
                Text("Best match puts logins with a higher Login Priority first, then the closest matching subdomain, favorites and recently used logins. Applies in Safari, Passwords AutoFill and Quick Access.")
            }
            if let quickAccessStatus {
                QuickAccessShortcutSection(viewModel: viewModel, status: quickAccessStatus)
            }
        }
        .confirmationDialog("Hide Prizm from the Dock and menu bar?", isPresented: Binding(get: { pending != nil }, set: { if !$0 { pending = nil } })) {
            Button("Hide Both") { AppVisibilityController.consentToHideAll(); if let pending { viewModel.update(pending) }; pending = nil }
            Button("Cancel", role: .cancel) { pending = nil }
        } message: {
            Text("Prizm keeps running. To show its window again, open Prizm from Finder or Spotlight, or use the Quick Access shortcut.")
        }
        .task { refreshStatus() }
        .onChange(of: scenePhase) { _, phase in if phase == .active { refreshStatus() } }
        .confirmationDialog("Open Prizm at login?", isPresented: $confirmLogin) {
            Button("Open at Login") {
                AppVisibilityController.consentToLogin()
                var next = viewModel.settings; next.launchAtLogin = true
                viewModel.update(next)
                AppVisibilityController.apply(next)
                refreshStatus()
            }
        } message: {
            Text("Prizm starts in the background without a window and stays locked until you open it.")
        }
    }

    static let backgroundFooter = """
        ⌘Q closes Prizm's windows and keeps it running, so auto-lock, sync and Quick Access keep \
        working. To quit, choose Quit Prizm Completely (⌥⌘Q). If both icons are hidden, open Prizm \
        from Finder or Spotlight to show its window.
        """

    private func refreshStatus() {
        loginError = AppVisibilityController.loginError
        loginStatus = readLoginStatus()
        needsApproval = !AppContainer.isRunningTests && SMAppService.mainApp.status == .requiresApproval
        notRegistered = !AppContainer.isRunningTests && SMAppService.mainApp.status == .notRegistered
    }
}


nonisolated enum SettingsDurationFormatter {
    static func string(seconds: Double) -> String {
        guard seconds > 0 else { return "Never" }
        let formatter = DateComponentsFormatter()
        formatter.allowedUnits = [.day, .hour, .minute, .second]
        formatter.unitsStyle = .full
        return formatter.string(from: seconds) ?? String(seconds)
    }
}
