import Foundation
@preconcurrency import SafariServices
import os

/// Messages of the inline menu (prizm-page.js "Inline menu"): Prizm's icon in a focused page
/// field and the short list it opens.
nonisolated enum SafariInlineMessage {
    /// Page to extension: `{id, action, …}`, the only message the script sends unasked.
    static let request = "prizm.inline"
    /// Extension to page: the answer, carrying the request's `id`.
    static let answer = "prizm.inlineAnswer"
    /// `popover`: the card and address entry, which opens the toolbar popover instead of filling.
    static let actions: Set<String> = ["state", "list", "fill", "generate", "unlock", "popover"]
    /// A request is a handful of short values; anything larger is not one of ours.
    static let maxNodes = 12
    static let maxCharacters = 256
    /// Requests admitted per `window`: a focus, an opening and a choice each ask once, so
    /// even a fast user stays far below this, and a page that triggers focus by script
    /// cannot make Prizm list or fill without end.
    static let burst = 20
    static let window: Duration = .seconds(10)
}

/// Checks and answers the inline menu's requests.
///
/// Security goal: the page script sends these on its own, so a page can trigger them (a
/// script can focus a field). Here a request only counts when it comes from the active tab's
/// current top page, within a small rate; the answer goes back to that page only. Listing and
/// filling then run through `SafariPopoverModel.inline`, which hands the page names and user
/// names only and fills through the popover's checked path. The page script, not this type,
/// requires a trusted click or key before it asks for a list.
@MainActor
final class SafariInlineMenu {
    static let shared = SafariInlineMenu()
    private let log = Logger(subsystem: "com.prizm", category: "safari-inline")
    private var admitted: [ContinuousClock.Instant] = []

    /// The user's choice in Prizm's settings, "Show Prizm in form fields".
    var enabled: () -> Bool = { SafariInlineMenuPreference.isEnabled() }

    func receive(_ info: [String: SafariJSON], from page: SFSafariPage) {
        guard let id = info["id"]?.string, id.count <= 64, let action = info["action"]?.string,
              SafariInlineMessage.actions.contains(action), admit(now: .now) else { return }
        Task {
            let tab = await page.containingTab()
            await answer(info, id: id, page: page, tab: tab)
        }
    }

    /// A sliding window of `SafariInlineMessage.burst` requests.
    func admit(now: ContinuousClock.Instant) -> Bool {
        admitted.removeAll { now - $0 > SafariInlineMessage.window }
        guard admitted.count < SafariInlineMessage.burst else {
            log.error("Inline menu request refused: too many in a short time")
            return false
        }
        admitted.append(now)
        return true
    }

    private func answer(_ info: [String: SafariJSON], id: String, page: SFSafariPage, tab: SFSafariTab) async {
        let state = SafariExtensionState.shared
        let tabID = state.channel.id(for: tab)
        // The active tab's current page only: a background tab or a page being replaced gets
        // no answer, and the script then shows nothing.
        guard await state.channel.activeTab() == tabID, let active = await tab.activePage(), active.isEqual(page) else {
            log.debug("Inline menu request dropped: not the active page")
            return
        }
        var reply: [String: SafariJSON]
        if info["action"]?.string == "popover" {
            // Prizm's own window, where the fill is confirmed; nothing is filled from the page.
            if let window = await tab.containingWindow(), let item = await window.toolbarItem() {
                item.showPopover()
                reply = ["status": .string("ok")]
            } else {
                reply = ["status": .string("failed")]
            }
        } else {
            reply = await state.model.inline(info, tab: tabID, enabled: enabled())
        }
        reply["id"] = .string(id)
        page.dispatchMessageToScript(withName: SafariInlineMessage.answer, userInfo: reply.mapValues(\.foundation))
    }
}
