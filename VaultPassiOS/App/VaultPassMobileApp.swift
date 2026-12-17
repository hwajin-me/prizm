import SwiftUI

@main
struct VaultPassMobileApp: App {
    @StateObject private var container: AppContainer
    @StateObject private var root: RootViewModel
    @StateObject private var lifetime: MobileLifetime
    @Environment(\.scenePhase) private var phase

    init() {
        let container = AppContainer()
        let root = RootViewModel(container: container)
        _container = StateObject(wrappedValue: container)
        _root = StateObject(wrappedValue: root)
        _lifetime = StateObject(wrappedValue: MobileLifetime(container: container, root: root))
    }

    var body: some Scene {
        WindowGroup {
            RootScreen(container: container, root: root, settings: container.settingsSyncViewModel)
                .background { ActivityMonitor { lifetime.noteActivity() } }
                .modifier(SecurityPromptPresentation(prompts: container.securityPrompts))
                .environment(root.accountSwitcher)
                .environment(\.oneTimeCodeQRDetector, VisionQRCodeDetector())
                .environment(\.oneTimeCodeGenerator, container.generateTOTPCodeUseCase)
                .environment(\.randomnessProvider, CryptographicRandomnessProvider())
                .environment(\.usernameGeneration, container.usernameGeneration)
                .environment(\.loginLinkOpener, LoginLinkOpener())
        }
        .onChange(of: phase) { _, phase in lifetime.sceneChanged(to: phase) }
    }
}
