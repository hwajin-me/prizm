import Foundation
@preconcurrency import SafariServices
import os

/// `SafariPageChannel` over the Safari App Extension API.
///
/// Origins come from `SFSafariPage.getPagePropertiesWithCompletionHandler` (Safari's own
/// report). Replies are matched by correlation ID and by the `SFSafariPage` the request went
/// to; an unrequested, late or foreign reply is dropped. Tabs and windows are kept as opaque
/// IDs; Safari compares its proxy objects with `isEqual`.
@MainActor
final class SafariAppChannel: SafariFrameChannel {
    static let shared = SafariAppChannel()

    private enum Mode { case top, document, collect }
    private final class Pending {
        let page: SFSafariPage
        let mode: Mode
        let expected: Int
        /// Sent to a page the tab is leaving (`takeSubmissions(fromLeaving:)`): its own
        /// navigation does not end it.
        let leaving: Bool
        var replies: [[String: SafariJSON]] = []
        var continuation: CheckedContinuation<[[String: SafariJSON]], any Error>?
        init(page: SFSafariPage, mode: Mode, expected: Int, leaving: Bool = false) {
            self.page = page; self.mode = mode; self.expected = expected; self.leaving = leaving
        }
    }

    private var tabObjects: [(SafariTabID, SFSafariTab)] = []
    private var windowObjects: [(SafariWindowID, SFSafariWindow)] = []
    private var nextID: UInt64 = 1
    private var pending: [String: Pending] = [:]
    /// The page and URL `info(of:)` just read per tab. A snapshot request right after reuses
    /// them instead of asking Safari again; commands that carry values always ask afresh.
    private var recent: [SafariTabID: (page: SFSafariPage, url: URL, at: ContinuousClock.Instant)] = [:]
    private static let recentLifetime: Duration = .seconds(2)
    private var listeners: [UUID: AsyncStream<SafariPageEvent>.Continuation] = [:]
    private let logger = Logger(subsystem: "com.vaultpass", category: "SafariChannel")
    /// Bounds the identity tables; the oldest entries go first.
    private static let maxObjects = 512

    // MARK: - Identities

    func id(for tab: SFSafariTab) -> SafariTabID {
        if let known = tabObjects.first(where: { $0.1.isEqual(tab) }) { return known.0 }
        let id = SafariTabID(rawValue: nextID); nextID += 1
        tabObjects.append((id, tab))
        if tabObjects.count > Self.maxObjects { tabObjects.removeFirst() }
        return id
    }

    func id(for window: SFSafariWindow) -> SafariWindowID {
        if let known = windowObjects.first(where: { $0.1.isEqual(window) }) { return known.0 }
        let id = SafariWindowID(rawValue: nextID); nextID += 1
        windowObjects.append((id, window))
        if windowObjects.count > Self.maxObjects { windowObjects.removeFirst() }
        return id
    }

    private func tab(_ id: SafariTabID) -> SFSafariTab? { tabObjects.first { $0.0 == id }?.1 }
    private func window(_ id: SafariWindowID) -> SFSafariWindow? { windowObjects.first { $0.0 == id }?.1 }

    // MARK: - SafariPageChannel

    func activeTab() async -> SafariTabID? {
        guard let window = await SFSafariApplication.activeWindow(), let tab = await window.activeTab() else { return nil }
        return id(for: tab)
    }

    func tabs(in window: SafariWindowID) async -> [SafariTabID] {
        guard let object = self.window(window) else { return [] }
        return await object.allTabs().map { id(for: $0) }
    }

    func windows() async -> [SafariWindowID] {
        await SFSafariApplication.allWindows().map { id(for: $0) }
    }

    func window(of tab: SafariTabID) async -> SafariWindowID? {
        guard let object = self.tab(tab), let window = await object.containingWindow() else { return nil }
        return id(for: window)
    }

    func info(of tab: SafariTabID) async -> SafariPageInfo? {
        guard let object = self.tab(tab), let page = await object.activePage(), let properties = await page.properties(),
              let url = properties.url else { return nil }
        recent[tab] = (page, url, .now)
        if recent.count > 16 { recent = recent.filter { ContinuousClock.now - $0.value.at < Self.recentLifetime } }
        return SafariPageInfo(url: url, isPrivate: properties.usesPrivateBrowsing, isActive: properties.isActive)
    }

    func send(_ name: String, _ payload: [String: SafariJSON], to tab: SafariTabID,
              expectedOrigin: String?, timeout: Duration) async throws -> [String: SafariJSON] {
        guard let reply = try await dispatch(name, payload, tab: tab, expectedOrigin: expectedOrigin, mode: .top, wait: timeout).first else {
            throw SafariPageChannelError.timeout
        }
        return reply
    }

    func send(_ name: String, _ payload: [String: SafariJSON], to tab: SafariTabID,
              expectedOrigin: String?, timeout: Duration,
              gate: @MainActor () async -> Bool) async throws -> [String: SafariJSON] {
        // The gate runs before `dispatch` returns; it never outlives this call.
        let replies = try await withoutActuallyEscaping(gate) { gate in
            try await dispatch(name, payload, tab: tab, expectedOrigin: expectedOrigin, mode: .top, wait: timeout, gate: gate)
        }
        guard let reply = replies.first else { throw SafariPageChannelError.timeout }
        return reply
    }

    func sendToDocument(_ name: String, _ payload: [String: SafariJSON], to tab: SafariTabID,
                        expectedOrigin: String, timeout: Duration) async throws -> [String: SafariJSON] {
        guard let reply = try await dispatch(name, payload, tab: tab, expectedOrigin: expectedOrigin, mode: .document, wait: timeout).first else {
            throw SafariPageChannelError.timeout
        }
        return reply
    }

    func broadcast(_ name: String, _ payload: [String: SafariJSON], to tab: SafariTabID,
                   expectedOrigin: String, window: Duration, expected: Int) async throws -> [[String: SafariJSON]] {
        try await dispatch(name, payload, tab: tab, expectedOrigin: expectedOrigin, mode: .collect,
                           wait: window, expected: min(max(expected, 1), SafariPageMessage.maxFrames + 1))
    }

    func reload(_ tab: SafariTabID) async throws {
        guard let object = self.tab(tab), let page = await object.activePage() else {
            throw SafariPageChannelError.noPage
        }
        // The page read before the reload is about to be replaced; a later snapshot request
        // must ask Safari for the new one.
        recent[tab] = nil
        page.reload()
    }

    func events() -> AsyncStream<SafariPageEvent> {
        let key = UUID()
        return AsyncStream { continuation in
            listeners[key] = continuation
            continuation.onTermination = { _ in Task { @MainActor [weak self] in self?.listeners[key] = nil } }
        }
    }

    // MARK: - Dispatch

    private func dispatch(_ name: String, _ payload: [String: SafariJSON], tab: SafariTabID, expectedOrigin: String?,
                          mode: Mode, wait: Duration, expected: Int = 1,
                          gate: (@MainActor () async -> Bool)? = nil) async throws -> [[String: SafariJSON]] {
        guard SafariPageMessage.all.contains(name) else { throw SafariPageChannelError.malformedReply }
        let page: SFSafariPage
        let url: URL
        if [SafariPageMessage.snapshot, SafariPageMessage.ping].contains(name), let known = recent[tab],
           ContinuousClock.now - known.at < Self.recentLifetime {
            // Reading only: the reply is still bound to this page object and checked against
            // the expected origin by its own report, and navigation clears this entry.
            page = known.page; url = known.url
        } else {
            guard let object = self.tab(tab), let active = await object.activePage() else { throw SafariPageChannelError.noPage }
            guard let properties = await active.properties(), let current = properties.url else { throw SafariPageChannelError.noAccess }
            page = active; url = current
        }
        if let expectedOrigin, SafariPageInfo(url: url, isPrivate: false, isActive: true).origin != expectedOrigin {
            throw SafariPageChannelError.navigated
        }
        // The caller's condition, after the lookups above: nothing awaits between it and the send.
        if let gate, !(await gate()) { throw SafariPageChannelError.refused }
        // After the last await before the message leaves: a caller cancelled meanwhile (popover
        // closed, vault locked) sends nothing, values least of all.
        try Task.checkCancellation()
        let id = UUID().uuidString
        var message = payload
        message[SafariPageMessage.idKey] = .string(id)
        let userInfo = message.mapValues(\.foundation)
        let entry = Pending(page: page, mode: mode, expected: expected)
        pending[id] = entry
        SafariReplyGate.expect(id)
        return try await withCheckedThrowingContinuation { continuation in
            entry.continuation = continuation
            page.dispatchMessageToScript(withName: name, userInfo: userInfo)
            Task { [weak self] in
                // Cancellation cannot happen here (unstructured task); the sleep only ends the wait.
                try? await Task.sleep(for: wait)
                self?.expire(id)
            }
        }
    }

    private func expire(_ id: String) {
        SafariReplyGate.forget(id)
        guard let entry = pending.removeValue(forKey: id), let continuation = entry.continuation else { return }
        entry.continuation = nil
        if entry.mode == .collect { continuation.resume(returning: entry.replies) }
        else { continuation.resume(throwing: SafariPageChannelError.timeout) }
    }

    /// From `SafariExtensionHandler.messageReceived`. Only answers to pending requests from the
    /// same page are accepted.
    func receive(_ name: String, from page: SFSafariPage, userInfo: [String: SafariJSON]) {
        guard name == SafariPageMessage.reply, let id = userInfo[SafariPageMessage.idKey]?.string,
              let entry = pending[id], entry.page.isEqual(page) else { return }
        let isTop = userInfo["isTop"]?.bool == true
        switch entry.mode {
        case .top:
            guard isTop else { return }
            resolve(id, [userInfo])
        case .document:
            resolve(id, [userInfo])
        case .collect:
            if entry.replies.count < SafariPageMessage.maxFrames + 1 { entry.replies.append(userInfo) }
            // Every frame the top page reported has answered: no need to wait out the window.
            if entry.replies.count >= entry.expected { resolve(id, entry.replies) }
        }
    }

    private func resolve(_ id: String, _ replies: [[String: SafariJSON]]) {
        SafariReplyGate.forget(id)
        guard let entry = pending.removeValue(forKey: id), let continuation = entry.continuation else { return }
        entry.continuation = nil
        continuation.resume(returning: replies)
    }

    /// From `SafariExtensionHandler.page(_:willNavigateTo:)`: requests to that page end now.
    func willNavigate(_ page: SFSafariPage, to url: URL?) async {
        recent = recent.filter { !$0.value.page.isEqual(page) }
        for (id, entry) in pending where entry.page.isEqual(page) && !entry.leaving {
            pending[id] = nil
            SafariReplyGate.forget(id)
            if let continuation = entry.continuation {
                entry.continuation = nil
                continuation.resume(throwing: SafariPageChannelError.navigated)
            }
        }
        let tab = await page.containingTab()
        emit(.willNavigate(id(for: tab), to: url))
    }

    /// The origin Safari last reported for `page`, while the channel still remembers it (call
    /// before `willNavigate`, which forgets it).
    func lastOrigin(of page: SFSafariPage) -> String? {
        recent.values.first { $0.page.isEqual(page) }.flatMap { SafariPageInfo(url: $0.url, isPrivate: false, isActive: true).origin }
    }

    /// `vaultpass.takeSubmission` to every frame of `page`, the page a tab is leaving: the user's
    /// submission is captured by the page script and would go with the page. No origin check
    /// against Safari's report, which may already name the next page; each capture carries its
    /// own frame's origin, which `SafariSubmissionPolicy` checks. Gathers replies for `window`;
    /// a page that is already gone answers nothing.
    func takeSubmissions(fromLeaving page: SFSafariPage, window: Duration) async -> [[String: SafariJSON]] {
        let id = UUID().uuidString
        let entry = Pending(page: page, mode: .collect, expected: SafariPageMessage.maxFrames + 1, leaving: true)
        pending[id] = entry
        SafariReplyGate.expect(id)
        let userInfo: [String: Any] = [SafariPageMessage.idKey: id]
        do {
            return try await withCheckedThrowingContinuation { continuation in
                entry.continuation = continuation
                page.dispatchMessageToScript(withName: SafariPageMessage.takeSubmission, userInfo: userInfo)
                Task { [weak self] in
                    try? await Task.sleep(for: window)
                    self?.expire(id)
                }
            }
        } catch {
            // Only `.collect` entries end here, by `expire`, which returns; kept for safety.
            logger.debug("Leaving page answered nothing: \(String(describing: type(of: error)), privacy: .public)")
            return []
        }
    }

    private func emit(_ event: SafariPageEvent) {
        for continuation in listeners.values { continuation.yield(event) }
    }
}
