import AppKit
@preconcurrency import SafariServices
import SwiftUI
import os

/// Principal class of the Safari App Extension (Info.plist `NSExtensionPrincipalClass`).
///
/// Safari may create several handler instances and call them off the main thread; all state
/// lives in `SafariExtensionState` on the main actor, so a sign-in flow keeps running after
/// the popover closes.
nonisolated final class SafariExtensionHandler: SFSafariExtensionHandler {
    override func messageReceived(withName messageName: String, from page: SFSafariPage, userInfo: [String: Any]?) {
        // The inline menu's own requests: tiny, and checked again by `SafariInlineMenu`
        // (active page only, rate-limited) before anything is listed or filled.
        if messageName == SafariInlineMessage.request {
            guard let userInfo else { return }
            var budget = SafariJSON.Budget(nodes: SafariInlineMessage.maxNodes, characters: SafariInlineMessage.maxCharacters)
            guard case .object(let info)? = SafariJSON(foundation: userInfo, depth: 2, budget: &budget) else { return }
            Task { @MainActor in SafariInlineMenu.shared.receive(info, from: page) }
            return
        }
        // Cheapest checks first, before any conversion or task: apart from the inline menu, the
        // only message the script sends is a reply, and only to a request still waiting (any page
        // can post messages through a content script it compromised, so everything else is dropped here).
        guard messageName == SafariPageMessage.reply, let userInfo,
              let id = userInfo[SafariPageMessage.idKey] as? String, SafariReplyGate.admit(id) else { return }
        // Converted before the hop, within a node and character budget: only bounded,
        // JSON-shaped values cross to the main actor.
        var budget = SafariJSON.Budget(nodes: SafariPageMessage.maxReplyNodes, characters: SafariPageMessage.maxReplyCharacters)
        guard case .object(let info)? = SafariJSON(foundation: userInfo, depth: 16, budget: &budget) else { return }
        Task { @MainActor in SafariAppChannel.shared.receive(messageName, from: page, userInfo: info) }
    }

    override func page(_ page: SFSafariPage, willNavigateTo url: URL?) {
        Task { @MainActor in await SafariAppChannel.shared.willNavigate(page, to: url) }
    }

    /// Open & Fill from the app (`SafariAppBridge.openAndFill`): `itemID` and `url` only.
    override func messageReceivedFromContainingApp(withName messageName: String, userInfo: [String: Any]? = nil) {
        guard messageName == PendingOpenFill.messageName, let itemID = userInfo?["itemID"] as? String, let address = userInfo?["url"] as? String,
              address.utf8.count <= 2048, let url = URL(string: address) else {
            SafariExtensionState.log.error("Message from the app refused: unknown shape")
            return
        }
        Task { @MainActor in
            SafariExtensionState.shared.observeVaultSignal()
            SafariExtensionState.shared.openAndFill.open(itemID: itemID, url: url)
        }
    }

    /// Constant time: no page, vault or badge work on Safari's validation path.
    override func validateToolbarItem(in window: SFSafariWindow, validationHandler: @escaping ((Bool, String) -> Void)) {
        validationHandler(true, "")
    }

    /// "Fill with Prizm…" in the page's context menu opens the same popover as the toolbar
    /// button (Info.plist `SFSafariContextMenu`). The page script is not involved.
    override func contextMenuItemSelected(withCommand command: String, in page: SFSafariPage, userInfo: [String: Any]? = nil) {
        guard command == Self.openCommand else { return }
        page.getContainingTab { tab in
            tab.getContainingWindow { window in
                window?.getToolbarItem { item in
                    // Safari hands the item over for this one call; it is not used here again.
                    nonisolated(unsafe) let item = item
                    DispatchQueue.main.async { item?.showPopover() }
                }
            }
        }
    }

    static let openCommand = "prizm.open"

    override func popoverWillShow(in window: SFSafariWindow) {
        Task { @MainActor in
            SafariExtensionState.shared.observeVaultSignal()
            SafariExtensionState.shared.model.perform { await $0.open() }
        }
    }

    override func popoverDidClose(in window: SFSafariWindow) {
        Task { @MainActor in SafariExtensionState.shared.model.close() }
    }

    override func popoverViewController() -> SFSafariExtensionViewController {
        Self.onMain { SafariPopoverController.shared }
    }

    private static func onMain<T: Sendable>(_ body: @MainActor () -> T) -> T {
        if Thread.isMainThread { return MainActor.assumeIsolated(body) }
        return DispatchQueue.main.sync { MainActor.assumeIsolated(body) }
    }
}

/// Lives as long as the extension process: the popover model, the channel and, once the
/// sign-in driver is linked in, the driver (so a flow survives the popover closing).
@MainActor
final class SafariExtensionState {
    static let shared = SafariExtensionState()
    nonisolated static let log = Logger(subsystem: "com.prizm", category: "safari-extension")

    let channel: SafariAppChannel = .shared
    private var vaultSignalObserved = false

    /// Registers once, on the first opening, for the app's lock signal (`SafariVaultSignal`):
    /// rows kept for an instant listing are dropped as soon as the vault locks or switches,
    /// not when the next popover asks the app.
    func observeVaultSignal() {
        guard !vaultSignalObserved else { return }
        vaultSignalObserved = true
        CFNotificationCenterAddObserver(CFNotificationCenterGetDarwinNotifyCenter(), Unmanaged.passUnretained(self).toOpaque(),
                                        { _, _, _, _, _ in
                                            Task { @MainActor in
                                                SafariExtensionState.shared.model.vaultChanged()
                                                SafariExtensionState.shared.openAndFill.forget()
                                            }
                                        },
                                        SafariVaultSignal.name as CFString, nil, .deliverImmediately)
    }
    let app = SafariAppClient(warm: { SafariConnection.shared.warm() })
    /// Outlives the popover, so a sign-in flow keeps driving the provider's pages.
    lazy var signIn = SafariSignInDriver(channel: channel, request: { [app] message in await Self.signInReply(app, message) })
    /// Fills the login in the tab it opened for the app's Open & Fill (`PendingOpenFill`).
    lazy var openAndFill: SafariOpenAndFill = makeOpenAndFill()

    private func makeOpenAndFill() -> SafariOpenAndFill {
        let app = self.app
        let request: @MainActor ([String: SafariJSON]) async throws -> [String: SafariJSON] = { try await app.request($0) }
        let channel = self.channel
        let openTab: @MainActor (URL) async -> SafariTabID? = { url in
            // The tab this extension opens is the only one Open & Fill fills.
            if let window = await SFSafariApplication.activeWindow() {
                // SafariServices' async imports of the completion-handler APIs.
                let tab = await window.openTab(with: url, makeActiveIfPossible: true)
                return tab.map { channel.id(for: $0) }
            }
            let window = await SFSafariApplication.openWindow(with: url)
            guard let tab = await window?.activeTab() else { return nil }
            return channel.id(for: tab)
        }
        return SafariOpenAndFill(SafariOpenAndFill.Dependencies(
            channel: channel, request: request, openTab: openTab,
            replyTimeout: nil, readyInterval: nil, readyAttempts: 40))
    }
    lazy var model = SafariPopoverModel(.init(
        channel: channel, app: app,
        openApp: { SafariExtensionState.openPrizm() },
        openExtensionSettings: {
            SFSafariApplication.showPreferencesForExtension(withIdentifier: Bundle.main.bundleIdentifier ?? "us.myong.prizm.safari") { error in
                if let error { SafariExtensionState.log.error("Safari extension settings did not open: \(error.localizedDescription, privacy: .public)") }
            }
        },
        dismiss: { SafariPopoverController.shared.dismissPopover() },
        recordUse: { LoginUsage.record(itemID: $0) },
        defaults: UserDefaults.standard,
        signIn: signIn,
        bridgeProblem: { SharedPreferences.store?.string(forKey: SafariSocket.failureKey) != nil }))

    /// Sign-in actions the extension forwards to the app; anything else is refused here, before
    /// the socket. Keep in step with `SafariSignInFlow.actions` in the app.
    static let signInActions: Set<String> = ["signInOptions", "signInStart", "signInBind", "signInStep", "signInCheck", "signInEnd"]
    /// The same bound the web extension handler applied to a forwarded sign-in message.
    static let signInMessageLimit = 4096

    /// The driver's sender never throws: transport failures become the statuses it understands.
    /// A sign-in outlives the popover, so its requests run in a task of their own that closing
    /// the popover does not cancel; only the list of options belongs to the popover.
    static func signInReply(_ app: SafariAppClient, _ message: [String: SafariJSON]) async -> [String: SafariJSON] {
        let status: String
        guard let action = message["action"]?.string, signInActions.contains(action),
              let size = try? JSONSerialization.data(withJSONObject: message.mapValues(\.foundation)).count,
              size <= signInMessageLimit else {
            log.error("Sign-in message refused before the app: unknown action or too large")
            return ["version": .number(1), "status": .string("invalid")]
        }
        do {
            if action == "signInOptions" { return try await app.request(message) }
            return try await Task {
                let reply = try await app.request(message)
                // "appBusy" means the request never ran, so asking once more repeats nothing.
                guard reply["status"]?.string == "appBusy" else { return reply }
                return try await app.request(message)
            }.value
        }
        catch SafariFillError.unavailable { status = "unavailable" }
        catch SafariFillError.untrusted { status = "untrusted" }
        catch SafariFillError.noAnswer {
            log.error("Prizm did not answer a sign-in request in time")
            status = "appBusy"
        }
        catch {
            log.error("Sign-in request to Prizm failed: \(String(describing: type(of: error)), privacy: .public)")
            status = "rejected"
        }
        return ["version": .number(1), "status": .string(status)]
    }

    /// Only our enclosing app (Prizm.app/Contents/PlugIns/X.appex); never a caller-supplied URL.
    static func openPrizm() {
        let app = Bundle.main.bundleURL.deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        guard app.pathExtension == "app" else { return }
        NSWorkspace.shared.openApplication(at: app, configuration: NSWorkspace.OpenConfiguration(), completionHandler: nil)
    }
}

/// The toolbar popover: SwiftUI in `SFSafariExtensionViewController`.
@MainActor
final class SafariPopoverController: SFSafariExtensionViewController {
    static let shared = SafariPopoverController()

    override func loadView() {
        let host = NSHostingView(rootView: SafariPopoverView(model: SafariExtensionState.shared.model))
        host.sizingOptions = [.preferredContentSize]
        view = host
    }
}

