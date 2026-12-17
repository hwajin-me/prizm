import Foundation
import os

/// Open & Fill, extension side. The app asks this extension (`SFSafariApplication
/// .dispatchMessage`) to open an item's website; the extension opens the tab itself and fills
/// that login once, without a click, only on a page of THAT tab: exactly the website's host,
/// in front (active tab of the frontmost window), within `PendingOpenFill.lifetime`. No other
/// tab, however it navigates, is ever looked at.
///
/// Security: nothing here decides that the item may be filled. The app lists the page's logins
/// with its usual URI match rules, origin and session checks, and the fill uses the grant from
/// that listing; an item that does not match this page is simply not listed, and nothing is
/// filled. Only the top frame is filled (`send`, never a frame message), and the page must
/// still be at the expected origin when the values go out.
@MainActor
final class SafariOpenAndFill {
    nonisolated struct Dependencies {
        var channel: any SafariPageChannel
        var request: @MainActor ([String: SafariJSON]) async throws -> [String: SafariJSON]
        /// Opens `url` in a new tab of Safari's frontmost window (a new window if none) and
        /// returns that tab; nil when Safari opened nothing. The handler passes it; no default,
        /// because a main-actor closure can't be a default argument of the nonisolated init.
        var openTab: @MainActor (URL) async -> SafariTabID?
        var now: @MainActor () -> Date
        var replyTimeout: Duration
        /// The page needs time to load and render its form: looked at this often, this many times.
        var readyInterval: Duration
        var readyAttempts: Int

        // Explicit init: the synthesized one's defaults trip Swift 6.2's isolation check
        // ("default argument cannot be both main actor-isolated and @concurrent").
        init(channel: any SafariPageChannel,
             request: @escaping @MainActor ([String: SafariJSON]) async throws -> [String: SafariJSON],
             openTab: @escaping @MainActor (URL) async -> SafariTabID?,
             now: (@MainActor () -> Date)? = nil,
             replyTimeout: Duration? = nil,
             readyInterval: Duration? = nil,
             readyAttempts: Int = 40) {
            self.channel = channel
            self.request = request
            self.openTab = openTab
            self.now = now ?? { Date() }
            self.replyTimeout = replyTimeout ?? .milliseconds(1500)
            self.readyInterval = readyInterval ?? .milliseconds(250)
            self.readyAttempts = readyAttempts
        }
    }

    /// What the last run ended with; for tests and the log.
    enum Outcome: Equatable { case filled, notListed, noForm, cancelled, notForeground, expired, failed }

    private let dependencies: Dependencies
    private var running: Task<Void, Never>?
    private(set) var lastOutcome: Outcome?
    private let logger = Logger(subsystem: "com.vaultpass", category: "SafariOpenAndFill")

    init(_ dependencies: Dependencies) { self.dependencies = dependencies }

    /// From the app (`messageReceived(fromContainingAppWithUserInfo:)`): opens the website and
    /// fills the item in the tab it opened. A newer request replaces an older one; a fill is
    /// attempted once per request.
    func open(itemID: String, url: URL) {
        guard !itemID.isEmpty, itemID.utf8.count <= 256, ["http", "https"].contains(url.scheme?.lowercased() ?? ""),
              let host = url.host?.lowercased(), !host.isEmpty else {
            logger.error("Open & Fill request refused: malformed")
            return
        }
        let fill = PendingOpenFill(itemID: itemID, host: host, created: dependencies.now())
        running?.cancel()
        running = Task { [weak self] in
            guard let self, let tab = await self.dependencies.openTab(url) else {
                self?.lastOutcome = .failed
                return
            }
            guard !Task.isCancelled else { return }
            await self.run(fill, tab: tab)
        }
    }

    /// Lock, unlock or account switch (`SafariVaultSignal`): a fill not yet sent never is.
    func forget() {
        running?.cancel()
        running = nil
    }

    /// The active page of the active tab in Safari's frontmost window.
    private func isForeground(_ tab: SafariTabID) async -> Bool {
        guard await dependencies.channel.activeTab() == tab else { return false }
        return await dependencies.channel.info(of: tab)?.isActive == true
    }

    /// Waits for the started run (tests).
    func settled() async { await running?.value }

    func run(_ fill: PendingOpenFill, tab: SafariTabID) async {
        let outcome: Outcome
        do {
            outcome = try await fillOnce(fill, tab: tab)
        } catch is CancellationError {
            outcome = .cancelled
        } catch {
            logger.error("Open & Fill stopped: \(String(describing: type(of: error)), privacy: .public)")
            outcome = .failed
        }
        lastOutcome = outcome
        logger.info("Open & Fill: \(String(describing: outcome), privacy: .public)")
    }

    private func fillOnce(_ fill: PendingOpenFill, tab: SafariTabID) async throws -> Outcome {
        guard let loaded = try await loadedForm(fill, tab: tab) else { return .noForm }
        let (origin, isPrivate, snapshot) = loaded
        let base: [String: SafariJSON] = [
            "version": .number(1), "kind": .string("login"), "origin": .string(origin), "topOrigin": .string(origin),
            "confirmHTTP": .bool(false), "confirmFrame": .bool(false),
            "tabID": .number(Double(tab.rawValue % 1_000_000_000)), "frameID": .number(0), "privateWindow": .bool(isPrivate),
        ]
        // No values are asked for while the user looks at another tab or window.
        guard await isForeground(tab) else { return .notForeground }
        var listing = base
        listing["action"] = .string("summaries")
        let listed = try await dependencies.request(listing)
        try Task.checkCancellation()
        guard listed["status"]?.string == "ok",
              let row = (listed["items"]?.array ?? []).compactMap(\.object).first(where: { $0["id"]?.string == fill.itemID }),
              SafariAutomaticFill.accepts(row), let requestID = row["requestID"]?.string else { return .notListed }
        var asking = base
        asking["action"] = .string("fill")
        asking["itemID"] = .string(fill.itemID)
        asking["requestID"] = .string(requestID)
        let reply = try await dependencies.request(asking)
        try Task.checkCancellation()
        guard reply["status"]?.string == "ok" else { return .failed }
        var values: [String: String] = [:]
        for (key, value) in reply["fields"]?.object ?? [:] { if let text = value.string { values[key] = text } }
        guard !values.isEmpty, case .fill(let assignments) = SafariPageAnalysis.plan(values: values, snapshot: snapshot) else { return .noForm }
        // Checked again right before the values go to the page: the user may have switched away
        // while VaultPass answered, or the page took longer than an Open & Fill may wait.
        guard await isForeground(tab) else { return .notForeground }
        try Task.checkCancellation()
        guard dependencies.now().timeIntervalSince(fill.created) <= PendingOpenFill.lifetime else { return .expired }
        let command = SafariFillCommand(document: snapshot.document, sequence: snapshot.sequence, assignments: assignments)
        // Checked once more inside the channel, after its own Safari lookups and as the last
        // await before the values leave: still in front, not cancelled (lock, newer request),
        // still within the lifetime.
        var refusal: Outcome?
        let gate: @MainActor () async -> Bool = { [self] in
            guard await isForeground(tab) else { refusal = .notForeground; return false }
            guard !Task.isCancelled else { refusal = .cancelled; return false }
            guard dependencies.now().timeIntervalSince(fill.created) <= PendingOpenFill.lifetime else { refusal = .expired; return false }
            return true
        }
        let result: [String: SafariJSON]
        do {
            result = try await dependencies.channel.send(SafariPageMessage.fill, command.payload, to: tab,
                                                         expectedOrigin: origin, timeout: dependencies.replyTimeout, gate: gate)
        } catch SafariPageChannelError.refused {
            if refusal == .cancelled { throw CancellationError() }
            return refusal ?? .notForeground
        }
        // The script re-checks every element before writing; anything else means nothing was
        // written or the page changed meanwhile, and Open & Fill never tries again.
        return SafariCommandResult(json: result)?.status == "ok" ? .filled : .failed
    }

    /// The tab's page once it is at the expected host and its script shows a login form.
    private func loadedForm(_ fill: PendingOpenFill, tab: SafariTabID) async throws -> (String, Bool, SafariPageSnapshot)? {
        for attempt in 0..<dependencies.readyAttempts {
            if attempt > 0 { try await Task.sleep(for: dependencies.readyInterval) }
            guard let info = await dependencies.channel.info(of: tab), let origin = info.origin else { continue }
            // Another host now: this pending fill was for a page the user left.
            // Still loading, or a redirect: only exactly the website's host is filled.
            guard URLComponents(string: origin)?.host?.lowercased() == fill.host else { continue }
            let reply: [String: SafariJSON]
            do {
                reply = try await dependencies.channel.send(SafariPageMessage.snapshot, SafariSnapshotRequest().payload,
                                                            to: tab, expectedOrigin: origin, timeout: dependencies.replyTimeout)
            } catch SafariPageChannelError.timeout {
                continue   // The script is not reachable yet: the page is still loading.
            } catch SafariPageChannelError.navigated {
                continue   // A redirect within the same host.
            }
            guard let object = reply["snapshot"]?.object, let snapshot = await SafariPageSnapshot.decode(object),
                  snapshot.isTop, snapshot.scriptOrigin == origin else { continue }
            if SafariPageAnalysis.entries(snapshot).contains(where: { $0.key == "current-password" || $0.key == "username" }) {
                return (origin, info.isPrivate, snapshot)
            }
        }
        return nil
    }
}
