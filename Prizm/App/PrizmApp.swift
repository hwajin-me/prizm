import AppKit
import AuthenticationServices
import Combine
import SwiftUI
import os.log

@main
struct PrizmApp: App {

    @NSApplicationDelegateAdaptor(AppVisibilityController.self) private var appDelegate
    @StateObject private var container: AppContainer
    @StateObject private var rootVM:    RootViewModel
    // Built at launch but empty: it generates only when the menu's button asks for a password.
    @StateObject private var menuGenerator = PasswordGeneratorViewModel(
        provider: CryptographicRandomnessProvider(), reloadBeforeGenerate: true, generatesOnInit: false)
    @StateObject private var lifetime: AppLifetimeController
    @State       private var optionKeyMonitor = OptionKeyMonitor()

    // Used by the About menu item to open the custom About window scene.
    @Environment(\.openWindow) private var openWindow
    @Environment(\.openSettings) private var openSettings

    init() {
        let c = AppContainer()
        _container = StateObject(wrappedValue: c)
        let root = RootViewModel(container: c)
        _rootVM = StateObject(wrappedValue: root)
        SafariAppBridge.start(root: root, vault: c.vaultStore, saves: c.safariSaves, favicons: c.faviconLoader,
                              activeAccountID: { c.accountDirectory?.activeAccountID })
        _lifetime = StateObject(wrappedValue: AppLifetimeController(container: c, root: root))
        c.credentialExchange.onImportCompleted = { [weak browser = root.vaultBrowserVM] in
            browser?.refreshItems()
            browser?.refreshCounts()
        }
    }

    var body: some Scene {
        let _ = lifetime.configureOnce { configureReopen() }
        WindowGroup(id: "main") {
            rootView
                .environment(rootVM.accountSwitcher)
                .prizmWindowChrome()
                .background { Color(nsColor: .windowBackgroundColor).ignoresSafeArea() }
                .onReceive(NotificationCenter.default.publisher(for: AppVisibilityController.openNotification)) { _ in
                    openWindow(id: "main")
                    NSApp.activate(ignoringOtherApps: true)
                }
                .tracksWindowCoverage()
                .modifier(CredentialExchangePresentation(viewModel: container.credentialExchange))
                .modifier(SafariSavePresentation(saves: container.safariSaves))
                .modifier(SecurityPromptPresentation(prompts: container.securityPrompts))
                .onContinueUserActivity(ASCredentialExchangeActivity) { activity in
                    let raw = activity.userInfo?[ASCredentialImportToken]
                    if let token = raw as? UUID {
                        lifetime.receive(token: token)
                    } else if let text = raw as? String, let token = UUID(uuidString: text) {
                        lifetime.receive(token: token)
                    } else {
                        container.credentialExchange.invalidActivity()
                    }
                }
                .alert("Credential Import Expired", isPresented: Binding(get: { lifetime.importNotice != nil }, set: { if !$0 { lifetime.importNotice = nil } })) {
                    Button("OK") { lifetime.importNotice = nil }
                } message: { Text(lifetime.importNotice ?? "") }
                .safeAreaInset(edge: .top) { SettingsChangeNotice(viewModel: container.settingsSyncViewModel) }
                .frame(minWidth: ControlMetrics.mainWindowMinWidth, minHeight: ControlMetrics.mainWindowMinHeight)
                .task { AppVisibilityController.apply(container.settingsSyncViewModel.settings) }
                .onReceive(container.settingsSyncViewModel.$settings) { AppVisibilityController.apply($0) }
                .environment(optionKeyMonitor)
                .environment(\.oneTimeCodeQRDetector, VisionQRCodeDetector())
                .environment(\.oneTimeCodeGenerator, container.generateTOTPCodeUseCase)
                .environment(\.randomnessProvider, CryptographicRandomnessProvider())
                .environment(\.usernameGeneration, container.usernameGeneration)
                .environment(\.loginLinkOpener, LoginLinkOpener())
                .preferredColorScheme(container.settingsSyncViewModel.colorScheme)
        }
        .defaultLaunchBehavior(appDelegate.isLoginLaunch ? .suppressed : .presented)
        .windowStyle(.hiddenTitleBar)
        .windowToolbarStyle(.unified(showsTitle: false))
        .defaultSize(width: 1100, height: 700)
        .commands {
            // Replace the default "About Prizm" panel with our custom SwiftUI window.
            CommandGroup(replacing: .appInfo) {
                Button("About Prizm") {
                    openWindow(id: "about")
                }
                Button("Check for Updates…") {
                    container.settingsNavigation.pane = .updates
                    openSettings()
                    NSApp.activate(ignoringOtherApps: true)
                    container.softwareUpdate.checkNow()
                }
            }

            // ⌘Q keeps Prizm running in the background (auto-lock, sync, Quick Access);
            // ⌥⌘Q ends it. See AppVisibilityController for why termination is never delayed.
            CommandGroup(replacing: .appTermination) {
                Button("Close Prizm Windows") { appDelegate.closeToBackground() }
                    .keyboardShortcut("q", modifiers: .command)
                Button("Quit Prizm Completely") { appDelegate.quitCompletely() }
                    .keyboardShortcut("q", modifiers: [.command, .option])
            }

            // Prizm has one main window ("Open Prizm" shows it), so the default
            // "New Window" item is removed; it had no document type to create.
            CommandGroup(replacing: .newItem) { }

            CommandGroup(after: .appInfo) {
                Button("Open Prizm") { AppVisibilityController.showMainWindow(open: { openWindow(id: "main") }) }
                    .keyboardShortcut("o", modifiers: [.command, .shift])
                Button("Sign Out…") {
                    rootVM.confirmSignOut()
                }
                .disabled(!rootVM.isSignedIn)

                Button("Lock Vault") {
                    rootVM.lockVault()
                }
                .keyboardShortcut("l", modifiers: .command)
                .disabled(!rootVM.isVaultUnlocked)
            }

            VaultCommands()
            InterfaceSizeCommands(settings: container.settingsSyncViewModel)
            CommandGroup(after: .newItem) {
                Button("Import & Export…") { container.credentialExchange.open(.hub) }
                    .disabled(!rootVM.isVaultUnlocked || rootVM.vaultBrowserVM.isReadOnly)
            }

        }

        // Custom About window — opened via Prizm → About Prizm.
        // hiddenTitleBar: AboutView provides its own header with the app icon and name,
        // so the system title bar would be redundant.
        // contentSize resizability: window sizes to AboutView's fixed 380pt width; no
        // free resize since the content is a fixed-layout info panel.
        Window("About Prizm", id: "about") {
            AboutView()
                .prizmWindowChrome()
        }
        .windowStyle(.hiddenTitleBar)

        .windowResizability(.contentSize)

        // Settings window — opened via ⌘, (macOS convention) or the gear toolbar button.
        // The Settings scene does not inherit the WindowGroup environment, so we pass
        // the container explicitly via .environmentObject().
        MenuBarExtra("Prizm", systemImage: rootVM.isVaultUnlocked ? "lock.open" : "lock", isInserted: Binding(
            get: { !container.settingsSyncViewModel.settings.hideMenuBarIcon },
            set: { container.settingsSyncViewModel.menuBarIconInsertionChanged($0) }
        )) {
            MenuBarContent(root: rootVM, search: container.searchVaultUseCase,
                           generator: menuGenerator, generateCode: container.generateTOTPCodeUseCase,
                           faviconLoader: container.faviconLoader,
                           quitCompletely: { appDelegate.quitCompletely() })
        }.menuBarExtraStyle(.window)

        Settings {
            SettingsView(authRepository: container.authRepository,
                         settingsSync: container.settingsSyncViewModel,
                         credentialExchange: container.credentialExchange,
                         exchangeEnabled: rootVM.isVaultUnlocked && !rootVM.vaultBrowserVM.isReadOnly,
                         softwareUpdate: container.softwareUpdate,
                         quickAccessStatus: container.quickAccessStatus,
                         navigation: container.settingsNavigation,
                         itemHistory: container.itemHistory)
                .environment(rootVM.accountSwitcher)
                .environment(container.vaultContextsSettings)
                .environment(\.usernameGeneration, container.usernameGeneration)
                .preferredColorScheme(container.settingsSyncViewModel.colorScheme)
                .prizmWindowChrome()
        }
        .windowStyle(.hiddenTitleBar)
    }

    private func configureReopen() {
        rootVM.vaultBrowserVM.syncAction = { try await container.syncUseCase.execute(progress: { _ in }) }
        rootVM.vaultBrowserVM.discardSyncIssueAction = { try await container.syncUseCase.discardPendingPasskeyChange($0) }
        lifetime.openMainWindow = { openWindow(id: "main"); NSApp.activate(ignoringOtherApps: true) }
        container.safariSaves.openMainWindow = {
            AppVisibilityController.showMainWindow(open: { openWindow(id: "main") })
        }
        rootVM.accountSwitcher.onOpenSettings = {
            container.settingsNavigation.pane = .accounts
            openSettings()
        }
        appDelegate.settingsProvider = { container.settingsSyncViewModel.settings }
        appDelegate.hasUnsavedEdit = { rootVM.vaultBrowserVM.editSheetOpen }
        appDelegate.openMainWindow = {
            openWindow(id: "main")
            NSApp.activate(ignoringOtherApps: true)
        }
    }

    @ViewBuilder
    private var rootView: some View {
        switch rootVM.screen {
        case .starting:
            ProgressView("Loading…")
                .frame(maxWidth: .infinity, maxHeight: .infinity)
        case .login, .loading, .totpPrompt:
            if rootVM.awaitingTOTP {
                TOTPPromptView(viewModel: rootVM.loginVM)
            } else {
                LoginView(viewModel: rootVM.loginVM)
            }

        case .unlock:
            if let unlockVM = rootVM.unlockVM {
                UnlockView(viewModel: unlockVM)
            }

        case .syncing(let message):
            SyncProgressView(message: message)
                .toolbarVisibility(.hidden, for: .windowToolbar)

        case .vault:
            VaultBrowserView(
                viewModel:         rootVM.vaultBrowserVM,
                faviconLoader:     container.faviconLoader,
                makeEditViewModel: { [vaultBrowserVM = rootVM.vaultBrowserVM] item in
                    let vm = container.makeItemEditViewModel(
                        for: item,
                        folders: vaultBrowserVM.folders,
                        organizations: vaultBrowserVM.organizations,
                        collections: vaultBrowserVM.collections
                    )
                    // Wire the list-pane refresh callback to the shared VaultBrowserViewModel.
                    vm.onSaveSuccess = { [weak vaultBrowserVM] updatedItem in
                        vaultBrowserVM?.handleItemSaved(updatedItem)
                    }
                    return vm
                },
                makeCreateViewModel: { [vaultBrowserVM = rootVM.vaultBrowserVM] type, template, contextId in
                    // contextId is either a folderId (personal item) or collectionId (org item),
                    // determined by whether the current sidebar selection is a collection.
                    let cols = vaultBrowserVM.collections
                    let vm: ItemEditViewModel
                    switch NewItemPlacement.resolve(contextId: contextId, collections: cols) {
                    case .collection(let collectionId):
                        vm = container.makeItemCreateViewModel(
                            for: type, template: template, collectionId: collectionId,
                            folders: vaultBrowserVM.folders, organizations: vaultBrowserVM.organizations, collections: cols
                        )
                    case .folder(let folderId):
                        vm = container.makeItemCreateViewModel(
                            for: type, template: template, folderId: folderId,
                            folders: vaultBrowserVM.folders, organizations: vaultBrowserVM.organizations, collections: cols
                        )
                    }
                    vm.onSaveSuccess = { [weak vaultBrowserVM] item in
                        vaultBrowserVM?.handleItemSaved(item)
                    }
                    return vm
                },
                loadMetadataIcon: { url in await container.metadataIconLoader.load(url) },
                makeAddAttachmentViewModel: { cipherId in
                    container.makeAddAttachmentViewModel(for: cipherId)
                },
                makeBatchAttachmentViewModel: { cipherId in
                    container.makeBatchAttachmentViewModel(for: cipherId)
                },
                makeAttachmentRowViewModel: { cipherId, attachment in
                    container.makeAttachmentRowViewModel(cipherId: cipherId, attachment: attachment)
                },
                makeCodesViewModel: { container.makeTOTPCodesViewModel() },
                securityCheck: container.makeSecurityCheckDependencies(),
                itemHistory: container.itemHistory,
                makeAuthenticatorImport: {
                    AuthenticatorImportViewModel(create: container.createVaultItemUseCase,
                                                 edit: container.editVaultItemUseCase)
                }
            )

        }
    }
}

/// Shows the confirmation sheet for a login sent by the Safari extension.
private struct SafariSavePresentation: ViewModifier {
    @Bindable var saves: SafariSaveCoordinator

    func body(content: Content) -> some View {
        content.sheet(item: $saves.presented) { SafariSaveLoginView(model: $0) }
    }
}

// MARK: - RootViewModel

/// Dependencies required by `RootViewModel` — extracted for testability.
@MainActor
protocol RootViewModelDependencies: AnyObject {
    func loadInitialAccount() async -> Account?
    func clearSessionImages() async
    /// Reloads the Apple Passwords sync status; does nothing when the sync was never used.
    func refreshAppleSync() async
    /// Forgets every Apple Passwords sync link (sign-out).
    func clearAppleSync() async throws
    /// Forgets one account's Apple Passwords sync links, when it signs out while other
    /// accounts stay. Must run before its sign-out removes the account's stored server.
    func clearAppleSync(forAccountID id: String) async throws
    var authRepo: any AuthRepository { get }
    var vaultRepo: any VaultRepository { get }
    /// The per-cipher attachment key cache. Cleared on vault lock alongside the vault store.
    var vaultKeyCache: VaultKeyCache { get }
    /// The per-organisation symmetric key cache. Cleared on vault lock alongside the vault store.
    var orgKeyCache: OrgKeyCache { get }
    func makeLoginViewModel() -> LoginViewModel
    func makeUnlockViewModel(account: Account) -> UnlockViewModel
    func makeVaultBrowserViewModel() -> VaultBrowserViewModel
    /// Returns a fresh sync timestamp repository and use case scoped to the given email.
    /// Called after login/unlock to re-scope to the correct account before the first sync.
    func makeSyncTimestampDependencies(for email: String) -> (repository: any SyncTimestampRepository, useCase: any GetLastSyncDateUseCase)
    /// The same, scoped to one local account (two accounts may share an email).
    func makeSyncTimestampDependencies(for account: Account) -> (repository: any SyncTimestampRepository, useCase: any GetLastSyncDateUseCase)
    /// The signed-in accounts; nil where only one account is supported (test doubles).
    var accountDirectory: (any AccountDirectory)? { get }
}

extension RootViewModelDependencies {
    /// Test doubles keep their email-scoped repository.
    func makeSyncTimestampDependencies(for account: Account) -> (repository: any SyncTimestampRepository, useCase: any GetLastSyncDateUseCase) {
        makeSyncTimestampDependencies(for: account.email)
    }
}

extension RootViewModelDependencies {
    var accountDirectory: (any AccountDirectory)? { nil }
    func refreshAppleSync() async {}
    func clearAppleSync() async throws {}
    func clearAppleSync(forAccountID id: String) async throws {}
    func loadInitialAccount() async -> Account? { authRepo.storedAccount() }
    func clearSessionImages() async {}
}

extension AppContainer: RootViewModelDependencies {
    func loadInitialAccount() async -> Account? { await loadLaunchAccount(from: keychain) }
    func clearSessionImages() async {
        await faviconLoader.clearCache()
        URLCache.shared.removeAllCachedResponses()
        credentialExchange.locked()
    }
    func refreshAppleSync() async { await credentialExchange.appleSync?.refresh() }
    func clearAppleSync() async throws { try await appleSyncStore.clearAll() }
    func clearAppleSync(forAccountID id: String) async throws {
        try await appleSyncStore.clear(scope: AppleSyncScope.of(authRepository.account(for: id)))
    }
    var authRepo: any AuthRepository { authRepository }
    var vaultRepo: any VaultRepository { vaultStore }
    var accountDirectory: (any AccountDirectory)? { authRepository }
}

/// Top-level state machine that decides which screen to show.
///
/// On launch: checks for a stored session via `AuthRepository.storedAccount()`.
/// - Session found → `UnlockView` (User Story 2)
/// - No session    → `LoginView`  (User Story 1)
@MainActor
final class RootViewModel: ObservableObject {

    enum Screen {
        case starting
        case login
        case loading
        case totpPrompt
        case unlock
        case syncing(message: String)
        case vault
    }

    @Published private(set) var awaitingTOTP = false
    private var isStarting = false
    private var shutdownTask: Task<Void, Never>?
    private var shutdownGeneration: UInt64 = 0
    private var safariLocksInProgress = 0
    private(set) var safariBlocked = false
    private(set) var safariEpoch: UInt64 = 0
    @Published var screen: Screen { didSet { safariEpoch &+= 1; if case .vault = screen, safariLocksInProgress == 0 { safariBlocked = false } } }

    private let logger = Logger(subsystem: "com.prizm", category: "RootViewModel")

    let loginVM:          LoginViewModel
    @Published var unlockVM: UnlockViewModel?
    /// Signed-in accounts for the sidebar footer, unlock screen and Settings.
    let accountSwitcher = AccountSwitcherModel()
    /// Which system events lock the vault (Settings > Security); set by AppLifetimeController.
    /// The defaults lock on every system event, as before these were settings.
    var lockTriggers = LockTriggers()
    let vaultBrowserVM:   VaultBrowserViewModel

    private let container: any RootViewModelDependencies
    /// Combine subscriptions — held for the lifetime of this object.
    /// Using Combine (not SwiftUI .onChange) so transitions fire regardless
    /// of whether the source view is currently in the view hierarchy.
    private var cancellables = Set<AnyCancellable>()
    /// System notification observers for auto-lock (sleep, screensaver, screen lock).
    nonisolated(unsafe) private var sleepObserver: NSObjectProtocol?
    nonisolated(unsafe) private var screensaverObserver: NSObjectProtocol?
    nonisolated(unsafe) private var screenLockObserver: NSObjectProtocol?
    nonisolated(unsafe) private var sessionResignObserver: NSObjectProtocol?

    init(container: any RootViewModelDependencies, restoreSession: Bool? = nil) {
        self.container      = container
        self.loginVM        = container.makeLoginViewModel()
        self.vaultBrowserVM = container.makeVaultBrowserViewModel()

        var shouldRestore = restoreSession ?? !AppContainer.isRunningTests
        #if DEBUG
        // The seeded vault replaces the stored account; a lookup that ends later would show login over it.
        if UITestFixtures.isEnabled || LockedFixture.isEnabled { shouldRestore = false }
        #endif
        self.screen = shouldRestore ? .starting : .login
        self.unlockVM = nil
        self.isStarting = shouldRestore
        if isStarting {
            Task { [weak self] in
                let account = await container.loadInitialAccount()
                guard let self, self.isStarting else { return }
                self.isStarting = false
                self.refreshAccounts()
                if let account {
                    self.unlockVM = container.makeUnlockViewModel(account: account)
                    self.screen = .unlock
                } else {
                    self.screen = .login
                    if KeychainServiceImpl.securityUpdateRequired {
                        // Prompts are suppressed, so explain the denial instead of asking later.
                        self.loginVM.errorMessage = "macOS denied Prizm access to its saved sign-in data, usually after an update with a different signature. Sign in again. If that fails, open Keychain Access, delete the items named “com.prizm”, and retry."
                    }
                }
            }
        }

        subscribeToFlowStates()
        configureAccountSwitcher()

        #if DEBUG
        // XCUITest seam: skip login and show a seeded in-memory vault (see UITestFixtures).
        if UITestFixtures.isEnabled {
            Task { @MainActor [weak self] in
                guard let self else { return }
                await container.vaultRepo.populate(
                    items: UITestFixtures.items, folders: UITestFixtures.folders, organizations: [],
                    collections: [], syncedAt: Date()
                )
                self.transitionToVault(caller: "UITestFixtures")
                if UITestFixtures.staysOnSync { self.screen = .syncing(message: "Syncing vault…"); return }

                // Optional: open straight on the Codes list with an item selected (screenshots).
                if UITestFixtures.opensOnCodes {
                    try? await Task.sleep(for: .milliseconds(600))
                    self.vaultBrowserVM.sidebarSelection = .verificationCodes
                    try? await Task.sleep(for: .milliseconds(600))
                    self.vaultBrowserVM.itemSelection = self.vaultBrowserVM.displayedItems.first
                }
            }
        }
        // Lock-screen seam: a sample account's unlock screen, no keychain (see LockedFixture).
        if LockedFixture.isEnabled, let first = LockedFixture.accounts.first {
            showLockedFixture(accounts: LockedFixture.accounts, activeID: first.id)
        }
        #endif
    }

    #if DEBUG
    /// Shows the unlock screen of a `LockedFixture` account. The account menu works in memory:
    /// switching shows the other account's unlock screen, Add Account shows the sign-in form
    /// (Cancel returns), and Sign Out drops the account from the list.
    private func showLockedFixture(accounts: [AccountSummary], activeID: String) {
        guard let summary = accounts.first(where: { $0.id == activeID }) else {
            unlockVM?.invalidate()
            unlockVM = nil
            accountSwitcher.update(accounts: [], activeID: nil, isAddingAccount: false)
            screen = .login
            return
        }
        accountSwitcher.update(accounts: accounts, activeID: activeID, isAddingAccount: false)
        let account = LockedFixture.account(for: summary)
        unlockVM?.invalidate()
        unlockVM = UnlockViewModel(auth: LockedFixtureAuth(account: account), sync: LockedFixtureSync(), account: account)
        screen = .unlock

        accountSwitcher.onSwitch = { [weak self] id in self?.showLockedFixture(accounts: accounts, activeID: id) }
        accountSwitcher.onAdd = { [weak self] in
            guard let self else { return }
            self.accountSwitcher.update(accounts: accounts, activeID: activeID, isAddingAccount: true)
            self.screen = .login
        }
        accountSwitcher.onCancelAdd = { [weak self] in self?.showLockedFixture(accounts: accounts, activeID: activeID) }
        accountSwitcher.onSignOut = { [weak self] id in
            let remaining = accounts.filter { $0.id != id }
            let next = id == activeID ? remaining.first?.id : activeID
            self?.showLockedFixture(accounts: remaining, activeID: next ?? "")
        }
    }
    #endif

    deinit {
        if let sleepObserver { NSWorkspace.shared.notificationCenter.removeObserver(sleepObserver) }
        if let screensaverObserver { DistributedNotificationCenter.default().removeObserver(screensaverObserver) }
        if let screenLockObserver { DistributedNotificationCenter.default().removeObserver(screenLockObserver) }
        if let sessionResignObserver { NSWorkspace.shared.notificationCenter.removeObserver(sessionResignObserver) }
    }

    // MARK: - Combine subscriptions

    private func subscribeToFlowStates() {
        vaultBrowserVM.onSessionRevoked = { [weak self] in self?.signOut() }
        // Login flow — observe for the lifetime of the app (loginVM is never replaced).
        loginVM.$flowState
            .dropFirst()
            .receive(on: DispatchQueue.main)
            .sink { [weak self] state in self?.handleLoginFlow(state) }
            .store(in: &cancellables)

        // Unlock flow — re-subscribe whenever unlockVM is assigned.
        $unlockVM
            .compactMap { $0 }
            .map { [weak self] vm in
                let account = vm.lockedAccount
                vm.onSyncResult = { [weak self, weak vm] result in
                    guard let self, let vm, self.unlockVM === vm, self.safariLocksInProgress == 0 else { return }
                    let deps = self.container.makeSyncTimestampDependencies(for: account)
                    self.vaultBrowserVM.updateSyncTimestamp(repository: deps.repository, useCase: deps.useCase)
                    self.vaultBrowserVM.recordSyncResult(result)
                }
                return vm.$flowState.map { [weak vm] state in (vm, state) }
            }
            .switchToLatest()
            .receive(on: DispatchQueue.main)
            .sink { [weak self] vm, state in
                guard let self, let vm, self.unlockVM === vm else { return }
                self.handleUnlockFlow(state)
            }
            .store(in: &cancellables)

        // Auto-lock on Mac sleep.
        sleepObserver = NSWorkspace.shared.notificationCenter.addObserver(
            forName: NSWorkspace.willSleepNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in MainActor.assumeIsolated { self?.lock(on: .sleep) } }

        // Auto-lock on screensaver start.
        screensaverObserver = DistributedNotificationCenter.default().addObserver(
            forName: .init("com.apple.screensaver.didstart"),
            object: nil,
            queue: .main
        ) { [weak self] _ in MainActor.assumeIsolated { self?.lock(on: .screensaver) } }

        // Auto-lock on screen lock (⌃⌘Q / Lock Screen menu).
        screenLockObserver = DistributedNotificationCenter.default().addObserver(
            forName: .init("com.apple.screenIsLocked"),
            object: nil,
            queue: .main
        ) { [weak self] _ in MainActor.assumeIsolated { self?.lock(on: .screenLock) } }

        // Auto-lock on fast user switching: another user's session takes the console while
        // this app keeps running in the background.
        sessionResignObserver = NSWorkspace.shared.notificationCenter.addObserver(
            forName: NSWorkspace.sessionDidResignActiveNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in MainActor.assumeIsolated { self?.lock(on: .userSwitch) } }
    }

    /// Locks for a system event unless Settings > Security turned that event off.
    func lock(on event: SystemLockEvent) {
        guard lockTriggers.shouldLock(on: event) else {
            logger.info("System event did not lock: turned off in Settings")
            return
        }
        lockVault()
    }

    /// Re-scopes the sync timestamp to the current account and records a successful sync,
    /// then transitions to the vault screen.
    ///
    /// Called from both `handleLoginFlow` and `handleUnlockFlow` — the vault transition
    /// logic is identical in both flows. `caller` is included in the error log so the
    /// originating flow is identifiable when the account is unexpectedly missing.
    private func transitionToVault(caller: String) {
        refreshAccounts()
        // Re-scope before recording: on first login the AppContainer was initialised without
        // a known email; this corrects the UserDefaults key before handleSyncCompleted writes to it.
        if let account = container.authRepo.storedAccount() {
            let deps = container.makeSyncTimestampDependencies(for: account)
            vaultBrowserVM.updateSyncTimestamp(repository: deps.repository, useCase: deps.useCase)
        } else {
            // Unexpected: vault transition reached with no stored account — timestamp will
            // be written under the fallback empty-email key. Should not occur in normal flow.
            logger.error("\(caller, privacy: .public)(.vault): no stored account; sync timestamp not re-scoped")
        }
        screen = .vault
        // Defer handleSyncCompleted to the next run-loop cycle so that the initial
        // VaultBrowserView layout pass (triggered by `screen = .vault` above) commits
        // before any @Published mutations from async vault reads arrive.
        //
        // Root cause: VaultRepositoryImpl is an `actor`, so every refresh Task suspends
        // at a cross-actor hop; the continuations resume on @MainActor asynchronously.
        // If they land while SwiftUI is computing its first layout pass for VaultBrowserView,
        // SwiftUI emits "Publishing changes from within view updates is not allowed" →
        // undefined behaviour → heap corruption → z_ccm_xcma_malloc_freelist EXC_BREAKPOINT.
        //
        // DispatchQueue.main.async (not a Swift Task) is intentional: it guarantees
        // the block runs between run-loop iterations, after the current CATransaction
        // (which drives the SwiftUI layout commit) has flushed.
        DispatchQueue.main.async { [weak self] in
            guard let self else { return }
            MainActor.assumeIsolated {
                self.vaultBrowserVM.refreshItems()
                self.vaultBrowserVM.refreshCounts()
                self.vaultBrowserVM.refreshFolders()
                self.vaultBrowserVM.refreshOrganizations()
                self.finishPendingIconCleanup()
                Task { [weak self] in await self?.container.refreshAppleSync() }
            }
        }
    }

    /// Deletes icon uploads that a lock interrupted before they were attached to a saved item.
    private func finishPendingIconCleanup() {
        guard let userID = container.authRepo.storedAccount()?.userId else { return }
        PendingIconCleanup.shared.activate(account: userID)
        // Offline, the delete cannot be sent; keep the entries for the next unlock.
        guard !vaultBrowserVM.isReadOnly else { return }
        let vault = container.vaultRepo
        Task { _ = await PendingIconCleanup.shared.run(account: userID) { try? await vault.itemDetail(id: $0) } }
    }

    func handleLoginFlow(_ state: LoginFlowState) {
        guard !isStarting, safariLocksInProgress == 0 else { return }
        switch state {
        case .login:       awaitingTOTP = false; screen = .login
        case .loading:     screen = .loading
        case .totpPrompt:  awaitingTOTP = true; screen = .totpPrompt
        case .syncing(let msg): screen = .syncing(message: msg)
        case .vault:
            if let account = container.authRepo.storedAccount() {
                let deps = container.makeSyncTimestampDependencies(for: account)
                vaultBrowserVM.updateSyncTimestamp(repository: deps.repository, useCase: deps.useCase)
            }
            if let result = loginVM.latestSyncResult { vaultBrowserVM.recordSyncResult(result) }
            else { vaultBrowserVM.markOfflineReadOnly() }
            refreshAccounts()
            transitionToVault(caller: "handleLoginFlow")
        }
        logger.info("Screen transition → \(String(describing: state))")
    }

    /// Whether the user has an active session (vault or unlock screen).
    var isSignedIn: Bool {
        switch screen {
        case .vault, .unlock, .syncing: return true
        default: return false
        }
    }

    /// Shows a confirmation alert before signing out (FR-014).
    func confirmSignOut() {
        let alert = NSAlert()
        let email = accountSwitcher.active?.email
        alert.messageText = email.map { "Sign out of \($0)?" } ?? "Sign Out"
        alert.informativeText = accountSwitcher.accounts.count > 1
            ? "This account's sign-in and local data are removed from this Mac. Other accounts stay signed in."
            : "All local data will be cleared."
        alert.alertStyle = .warning
        alert.addButton(withTitle: "Sign Out")
        alert.addButton(withTitle: "Cancel")
        guard alert.runModal() == .alertFirstButtonReturn else { return }
        signOut()
    }

    /// Clears all session data and returns to the login screen.
    func signOut() {
        isStarting = false
        let signedOutID = container.accountDirectory?.activeAccountID
        let previousUnlock = unlockVM
        previousUnlock?.invalidate()
        loginVM.invalidate()
        vaultBrowserVM.clear()
        SecretClipboard.shared.clear()
        PendingIconCleanup.shared.clearForSignOut()
        // Neutral state while shutting down: `.loading` would render the sign-in form.
        awaitingTOTP = false
        screen = .starting
        safariLocksInProgress += 1; safariBlocked = true; safariEpoch &+= 1
        shutdownGeneration &+= 1
        let generation = shutdownGeneration
        let previousShutdown = shutdownTask
        shutdownTask = Task {
            defer { safariLocksInProgress -= 1 }
            await previousShutdown?.value
            await loginVM.finishInvalidation()
            await vaultBrowserVM.finishCancelledSync()
            await container.authRepo.lockVault()
            await previousUnlock?.finishInvalidation()
            var signOutError: Error?
            // With other accounts staying, only this account's Apple Passwords links go, and
            // they must go before the sign-out removes its stored server (the scope's input).
            let othersRemain = (container.accountDirectory?.accounts().count ?? 0) > 1
            if othersRemain, let signedOutID {
                do { try await container.clearAppleSync(forAccountID: signedOutID) }
                catch {
                    signOutError = error
                    logger.error("Clearing Apple Passwords sync links failed: \(error.localizedDescription, privacy: .public)")
                }
            }
            do {
                try await container.authRepo.signOut()
            } catch {
                // Keys are locked and stores cleared regardless; the user must learn that
                // credentials may remain (e.g. a keychain item could not be deleted).
                signOutError = error
                logger.error("Sign-out error: \(error.localizedDescription, privacy: .public)")
            }
            if !othersRemain {
                do {
                    try await container.clearAppleSync()
                } catch {
                    signOutError = signOutError ?? error
                    logger.error("Clearing Apple Passwords sync links failed: \(error.localizedDescription, privacy: .public)")
                }
            }
            // Also withdraws a scheduled reminder, as no account is left.
            await container.refreshAppleSync()
            await container.vaultRepo.clearVault()
            await container.clearSessionImages()
            await container.vaultKeyCache.clear()
            await container.orgKeyCache.clear()
            guard generation == shutdownGeneration else { return }
            awaitingTOTP = false
            refreshAccounts()
            // Only another account that is still signed in may follow; with one account (or
            // no account directory) sign-out always ends on login.
            if let directory = container.accountDirectory, let nextID = directory.activeAccountID,
               nextID != signedOutID, let next = container.authRepo.storedAccount(), next.userId == nextID {
                // Another account is still signed in: it becomes active, locked.
                let model = container.makeUnlockViewModel(account: next)
                model.errorMessage = signOutError?.localizedDescription
                unlockVM = model
                screen = .unlock
            } else {
                unlockVM = nil
                screen   = .login
                if let signOutError { loginVM.errorMessage = signOutError.localizedDescription }
            }
            logger.info("Sign out completed")
        }
    }

    // MARK: - Lock

    /// Zeros in-memory key material, clears the vault cache, and transitions to the unlock screen.
    /// Rebuilds the unlock model even when a lock arrives on the unlock screen.
    ///
    /// Also runs during sign-in (`.loading`, `.totpPrompt`): the login task is cancelled and
    /// any keys it loaded are locked. During launch nothing is unlocked yet, and the launch
    /// restore task owns the first screen, so a lock then is a no-op.
    /// - Parameter reason: Shown on the rebuilt unlock screen, e.g. why the session ended.
    func lockVault(reason: String? = nil) {
        shutDownVault(reason: reason, then: nil)
    }

    /// What happens after the vault is locked: another account becomes active, or the
    /// login screen adds one.
    private enum AfterLock { case switchTo(String), addAccount }

    private func shutDownVault(reason: String?, then next: AfterLock?) {
        if isStarting { return }
        if next == nil, case .login = screen, safariLocksInProgress == 0 { return }
        let previousUnlock = unlockVM
        previousUnlock?.invalidate()
        loginVM.invalidate()
        vaultBrowserVM.clear()
        SecretClipboard.shared.clear()
        // Neutral state while shutting down: `.loading` would render the sign-in form.
        awaitingTOTP = false
        screen = .starting
        safariLocksInProgress += 1; safariBlocked = true; safariEpoch &+= 1
        shutdownGeneration &+= 1
        let generation = shutdownGeneration
        let previousShutdown = shutdownTask
        shutdownTask = Task {
            defer { safariLocksInProgress -= 1 }
            await previousShutdown?.value
            await loginVM.finishInvalidation()
            await vaultBrowserVM.finishCancelledSync()
            await container.authRepo.lockVault()
            await previousUnlock?.finishInvalidation()
            await container.vaultRepo.clearVault()
            // Clear all key caches in the same lock path as the vault store.
            // Key material must not outlive the vault session (Constitution §III).
            await container.clearSessionImages()
            await container.vaultKeyCache.clear()
            await container.orgKeyCache.clear()
            var message = reason
            if let next, let directory = container.accountDirectory {
                switch next {
                case .switchTo(let id):
                    do { try await directory.switchAccount(to: id) }
                    catch {
                        message = error.localizedDescription
                        logger.error("Switching accounts failed: \(error.localizedDescription, privacy: .public)")
                    }
                case .addAccount:
                    await directory.beginAddingAccount()
                }
            }
            guard generation == shutdownGeneration else { return }
            refreshAccounts()
            if case .addAccount? = next {
                unlockVM = nil
                loginVM.serverURL = ""
                loginVM.email = ""
                loginVM.errorMessage = nil
                screen = .login
                logger.info("Vault locked to add an account")
                return
            }
            if let account = container.authRepo.storedAccount() {
                let model = container.makeUnlockViewModel(account: account)
                model.errorMessage = message
                unlockVM = model
                screen = .unlock
            } else {
                unlockVM = nil
                screen = .login
            }
            logger.info("Vault locked")
        }
    }

    // MARK: - Accounts

    private func configureAccountSwitcher() {
        accountSwitcher.onSwitch = { [weak self] id in self?.switchAccount(to: id) }
        accountSwitcher.onAdd = { [weak self] in self?.addAccount() }
        accountSwitcher.onCancelAdd = { [weak self] in self?.cancelAddingAccount() }
        accountSwitcher.onLock = { [weak self] in self?.lockVault() }
        accountSwitcher.onSignOut = { [weak self] id in self?.signOut(accountID: id) }
    }

    func refreshAccounts() {
        guard let directory = container.accountDirectory else { return }
        accountSwitcher.update(accounts: directory.accounts(), activeID: directory.activeAccountID,
                               isAddingAccount: directory.isAddingAccount)
    }

    /// Locks the current vault (decrypted items and keys are cleared) and shows the unlock
    /// screen of `id`. Only one vault is decrypted at a time.
    func switchAccount(to id: String) {
        guard id != accountSwitcher.activeID || accountSwitcher.isAddingAccount else { return }
        if case .login = screen, !accountSwitcher.isAddingAccount { return }
        shutDownVault(reason: nil, then: .switchTo(id))
    }

    /// Locks the current vault and shows the login screen with Cancel.
    func addAccount() {
        if case .login = screen { return }
        shutDownVault(reason: nil, then: .addAccount)
    }

    /// Leaves "Add Account" for the previous account's unlock screen.
    func cancelAddingAccount() {
        guard let directory = container.accountDirectory, directory.isAddingAccount else { return }
        loginVM.invalidate()
        shutdownGeneration &+= 1
        let generation = shutdownGeneration
        let previousShutdown = shutdownTask
        shutdownTask = Task {
            await previousShutdown?.value
            await loginVM.finishInvalidation()
            // A sign-in that finished in the meantime already unlocked its account.
            await container.authRepo.lockVault()
            await container.vaultRepo.clearVault()
            await directory.cancelAddingAccount()
            guard generation == shutdownGeneration else { return }
            refreshAccounts()
            awaitingTOTP = false
            if let account = container.authRepo.storedAccount() {
                unlockVM = container.makeUnlockViewModel(account: account)
                screen = .unlock
            } else {
                unlockVM = nil
                screen = .login
            }
        }
    }

    /// Signs out one account after the caller's confirmation. The active account goes
    /// through the full sign-out; another account only loses its stored sign-in.
    func signOut(accountID: String) {
        guard let directory = container.accountDirectory, accountID != directory.activeAccountID else {
            signOut()
            return
        }
        Task {
            // Before the sign-out: the scope names the account's stored server.
            do { try await container.clearAppleSync(forAccountID: accountID) }
            catch {
                logger.error("Clearing an account's Apple Passwords sync links failed: \(error.localizedDescription, privacy: .public)")
                accountSwitcher.errorMessage = error.localizedDescription
            }
            do { try await directory.signOut(accountID: accountID) }
            catch {
                logger.error("Signing out an account failed: \(error.localizedDescription, privacy: .public)")
                accountSwitcher.errorMessage = error.localizedDescription
            }
            refreshAccounts()
        }
    }

    /// Whether the vault is currently unlocked (vault browser or sync in progress).
    var isVaultUnlocked: Bool {
        switch screen {
        case .vault, .syncing: return true
        default: return false
        }
    }

    func handleUnlockFlow(_ state: UnlockFlowState) {
        guard safariLocksInProgress == 0 else { return }
        switch state {
        case .unlock:
            // Leaving an open vault (restored cache, then the account changed) must clear
            // every decrypted store, not just switch screens.
            switch screen {
            case .vault, .syncing:
                lockVault(reason: unlockVM?.errorMessage)
                return
            default:
                screen = .unlock
            }
        case .loading:      screen = .unlock   // stay on unlock screen with spinner
        case .syncing(let msg): screen = .syncing(message: msg)
        case .vault:        transitionToVault(caller: "handleUnlockFlow")
        case .login:
            // Also clear decrypted stores when a background refresh revokes the session.
            signOut()
        }
        logger.info("Screen transition → \(String(describing: state))")
    }

}

/// Shows sign-in and sync security decisions (weaker password protection, changed
/// organization key) as standard alerts on the main window.
private struct SecurityPromptPresentation: ViewModifier {
    @ObservedObject var prompts: SecurityPrompts

    func body(content: Content) -> some View {
        content
            .alert(prompts.pending?.title ?? "", isPresented: Binding(
                get: { prompts.pending != nil },
                // Only the buttons answer: SwiftUI may reset this binding before running
                // a button's action, which must not turn "Trust" into "Cancel".
                set: { _ in }
            ), presenting: prompts.pending) { request in
                Button(request.confirmTitle, role: .destructive) { prompts.answer(true) }
                Button("Cancel", role: .cancel) { prompts.answer(false) }
            } message: { request in
                Text(request.message)
            }
            .alert("Security Notice", isPresented: Binding(
                get: { prompts.warning != nil && prompts.pending == nil },
                set: { if !$0 { prompts.warning = nil } }
            )) {
                Button("OK") { prompts.warning = nil }
            } message: {
                Text(prompts.warning ?? "")
            }
    }
}
