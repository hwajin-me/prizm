import Foundation
import Synchronization

/// The Safari App Extension's only road to web pages, as a protocol so page-driving logic
/// (fill plans, Save Login, the "Sign in with" driver) is testable without Safari.
///
/// The production implementation wraps `SFSafariApplication` / `SFSafariWindow` /
/// `SFSafariTab` / `SFSafariPage`, `SFSafariPage.dispatchMessageToScript(withName:userInfo:)`
/// and `SFSafariExtensionHandler.messageReceived(withName:from:userInfo:)`. Tests use a fake.
///
/// Security rules every implementation keeps:
/// - `info(of:)` comes from `SFSafariPage.getPropertiesWithCompletionHandler` (what Safari
///   reports), never from anything a page script says. Origins used for policy come from here.
/// - `send` delivers only to the top-level page currently in that tab and accepts only the
///   reply carrying the request's own correlation ID, from that same page. A reply after a
///   navigation, from another page, or after the timeout is discarded, never delivered late.
/// - The content script answers requests only; it never sends on its own. Anything arriving
///   unrequested is dropped by the implementation.
/// - Nothing here stores values. Payloads carrying secrets live only as long as the call.
@MainActor
protocol SafariPageChannel: AnyObject {
    /// The front window's active tab, if any.
    func activeTab() async -> SafariTabID?
    /// Every open tab of a window, front to back as Safari reports them.
    func tabs(in window: SafariWindowID) async -> [SafariTabID]
    /// All open windows. Diff two calls to detect a window opened by a page (no Safari event).
    func windows() async -> [SafariWindowID]
    /// The window containing `tab`, or nil once the tab is closed.
    func window(of tab: SafariTabID) async -> SafariWindowID?
    /// Browser-reported facts about the tab's current top-level page; nil without a page or
    /// without website access for it (Safari then withholds the URL).
    func info(of tab: SafariTabID) async -> SafariPageInfo?
    /// Sends `name` with `payload` to the content script of the tab's current top-level page
    /// and awaits its reply. Throws `SafariPageChannelError` on timeout, navigation, missing
    /// access or a malformed reply. The page must still be at `expectedOrigin` (from `info`)
    /// when the message is dispatched; pass nil only for requests that carry no values.
    func send(_ name: String, _ payload: [String: SafariJSON], to tab: SafariTabID,
              expectedOrigin: String?, timeout: Duration) async throws -> [String: SafariJSON]
    /// `send`, with `gate` evaluated after the channel's own Safari lookups, as the last await
    /// before the message leaves; `false` throws `.refused` and sends nothing. For values that
    /// may only go to a page still in front (Open & Fill).
    func send(_ name: String, _ payload: [String: SafariJSON], to tab: SafariTabID,
              expectedOrigin: String?, timeout: Duration,
              gate: @MainActor () async -> Bool) async throws -> [String: SafariJSON]
    /// Asks Safari to reload the tab's current top-level page (`SFSafariPage.reload()`).
    /// Unlike `send`, this needs no content script: a page opened before VaultPass was allowed has
    /// none, and only Safari can reload it so the script loads with the new page. Throws
    /// `SafariPageChannelError.noPage` when the tab or its page is gone. Safari reports nothing
    /// after accepting the request, so success means "asked", not "finished loading".
    func reload(_ tab: SafariTabID) async throws
    /// Navigation, tab and window changes, as far as Safari reports them. Each call returns a
    /// new stream; it ends when the caller stops iterating or the channel is torn down.
    func events() -> AsyncStream<SafariPageEvent>
}

/// Opaque, process-local identities. The implementation maps them to Safari objects; they are
/// never shown, logged with URLs, or sent to pages.
nonisolated struct SafariTabID: Hashable, Sendable { let rawValue: UInt64 }
nonisolated struct SafariWindowID: Hashable, Sendable { let rawValue: UInt64 }

/// What Safari, not the page, says about the top-level page of a tab.
nonisolated struct SafariPageInfo: Equatable, Sendable {
    /// `SFSafariPageProperties.url`.
    let url: URL
    /// `SFSafariPageProperties.usesPrivateBrowsing`. Private pages are served (fill, save,
    /// generate) but nothing about them is remembered, not even "last used".
    let isPrivate: Bool
    /// `SFSafariPageProperties.isActive`.
    let isActive: Bool

    /// "scheme://host[:port]" in lowercase, for http and https only; nil otherwise.
    var origin: String? {
        guard let components = URLComponents(url: url, resolvingAgainstBaseURL: false),
              let scheme = components.scheme?.lowercased(), ["http", "https"].contains(scheme),
              let host = components.host?.lowercased(), !host.isEmpty else { return nil }
        let formatted = host.contains(":") && !host.hasPrefix("[") ? "[" + host + "]" : host
        let defaultPort = scheme == "https" ? 443 : 80
        let port = components.port.flatMap { $0 == defaultPort ? nil : ":\($0)" } ?? ""
        return scheme + "://" + formatted + port
    }
}

nonisolated enum SafariPageEvent: Equatable, Sendable {
    /// `SFSafariExtensionHandler.page(_:willNavigateTo:)`: the tab's page is about to change.
    /// `url` is nil when Safari withholds it (no website access).
    case willNavigate(SafariTabID, to: URL?)
    /// The content script of a freshly loaded top-level page became reachable.
    case pageReady(SafariTabID)
    case tabOpened(SafariTabID, in: SafariWindowID)
    case tabClosed(SafariTabID)
    case windowOpened(SafariWindowID)
    case windowClosed(SafariWindowID)
}

nonisolated enum SafariPageChannelError: Error, Equatable, Sendable {
    /// No reply within the timeout (page busy, script not injected, page navigated away).
    case timeout
    /// The tab has no page, or it closed.
    case noPage
    /// The tab's page is no longer at the expected origin.
    case navigated
    /// Safari has not granted VaultPass access to this website.
    case noAccess
    /// The reply did not have the agreed shape.
    case malformedReply
    /// The caller's last-moment condition (`send(…, gate:)`) no longer held; nothing was sent.
    case refused
}

/// JSON-shaped values that can cross actors, matching what `dispatchMessageToScript`
/// `userInfo` and the script's replies can carry.
nonisolated enum SafariJSON: Equatable, Sendable {
    case null
    case bool(Bool)
    case number(Double)
    case string(String)
    case array([SafariJSON])
    case object([String: SafariJSON])

    var string: String? { if case .string(let value) = self { value } else { nil } }
    var bool: Bool? { if case .bool(let value) = self { value } else { nil } }
    var number: Double? { if case .number(let value) = self { value } else { nil } }
    var array: [SafariJSON]? { if case .array(let value) = self { value } else { nil } }
    var object: [String: SafariJSON]? { if case .object(let value) = self { value } else { nil } }

    /// From Foundation property-list/JSON objects (`NSNumber` booleans stay booleans).
    /// Unsupported values (dates, data, cycles past `depth`) yield nil.
    /// What one conversion may consume; untrusted input that exceeds it is rejected whole.
    struct Budget: Sendable {
        var nodes: Int
        var characters: Int
    }

    init?(foundation value: Any, depth: Int = 32) {
        var budget = Budget(nodes: .max, characters: .max)
        self.init(foundation: value, depth: depth, budget: &budget)
    }

    init?(foundation value: Any, depth: Int, budget: inout Budget) {
        budget.nodes -= 1
        guard depth > 0, budget.nodes >= 0 else { return nil }
        switch value {
        case is NSNull: self = .null
        case let number as NSNumber:
            self = CFGetTypeID(number) == CFBooleanGetTypeID() ? .bool(number.boolValue) : .number(number.doubleValue)
        case let text as String:
            budget.characters -= text.utf16.count
            guard budget.characters >= 0 else { return nil }
            self = .string(text)
        case let list as [Any]:
            guard list.count <= budget.nodes else { return nil }
            var items: [SafariJSON] = []
            items.reserveCapacity(list.count)
            for element in list {
                guard let item = SafariJSON(foundation: element, depth: depth - 1, budget: &budget) else { return nil }
                items.append(item)
            }
            self = .array(items)
        case let map as [String: Any]:
            guard map.count <= budget.nodes else { return nil }
            var items: [String: SafariJSON] = [:]
            for (key, element) in map {
                budget.characters -= key.utf16.count
                guard budget.characters >= 0, let item = SafariJSON(foundation: element, depth: depth - 1, budget: &budget) else { return nil }
                items[key] = item
            }
            self = .object(items)
        default: return nil
        }
    }

    /// For `dispatchMessageToScript(withName:userInfo:)`.
    var foundation: Any {
        switch self {
        case .null: NSNull()
        case .bool(let value): value
        case .number(let value): value
        case .string(let value): value
        case .array(let values): values.map(\.foundation)
        case .object(let values): values.mapValues(\.foundation)
        }
    }
}

/// Admits page replies before they cost anything: only correlation IDs of requests still
/// waiting, each for at most `allowance` replies (every frame answers a snapshot), and at most
/// `maxPerSecond` overall. Called from the handler's thread, hence the lock.
nonisolated final class SafariReplyGate: Sendable {
    static let shared = SafariReplyGate()
    static let maxPerSecond = 400
    static let allowance = SafariPageMessage.maxFrames + 1

    private struct State {
        var expected: [String: Int] = [:]
        var order: [String] = []
        var windowStart: ContinuousClock.Instant?
        var count = 0
    }
    private let state = Mutex(State())

    static func expect(_ id: String) { shared.expect(id) }
    static func forget(_ id: String) { shared.forget(id) }
    static func admit(_ id: String) -> Bool { shared.admit(id) }

    func expect(_ id: String, allowance: Int = SafariReplyGate.allowance) {
        state.withLock { state in
            // Requests end by reply, timeout or navigation; the cap only guards against a leak.
            if state.expected[id] == nil {
                if state.expected.count >= 256 {
                    let oldest = state.order.removeFirst()
                    state.expected.removeValue(forKey: oldest)
                }
                state.order.append(id)
            }
            state.expected[id] = allowance
        }
    }

    func forget(_ id: String) {
        state.withLock { state in
            state.expected.removeValue(forKey: id)
            state.order.removeAll { $0 == id }
        }
    }

    func admit(_ id: String, now: ContinuousClock.Instant = .now) -> Bool {
        state.withLock { state in
            if let start = state.windowStart, now - start < .seconds(1) {
                state.count += 1
            } else {
                state.windowStart = now
                state.count = 1
            }
            guard state.count <= Self.maxPerSecond, let left = state.expected[id], left > 0 else { return false }
            state.expected[id] = left - 1
            return true
        }
    }
}

extension SafariPageChannel {
    /// For channels without lookups of their own (test doubles): the gate, then the send.
    func send(_ name: String, _ payload: [String: SafariJSON], to tab: SafariTabID,
              expectedOrigin: String?, timeout: Duration,
              gate: @MainActor () async -> Bool) async throws -> [String: SafariJSON] {
        guard await gate() else { throw SafariPageChannelError.refused }
        try Task.checkCancellation()
        return try await send(name, payload, to: tab, expectedOrigin: expectedOrigin, timeout: timeout)
    }
}
