import Foundation
import os

/// One login fill that reached a page (popover, inline menu, ⌘\, a sign-in step).
nonisolated struct SafariFilledLogin: Equatable, Sendable {
    let tab: SafariTabID
    let itemID: String
    /// The filled document's origin (the frame's, for a frame).
    let origin: String
    let topOrigin: String
    let inFrame: Bool
    /// A password box received the login's password.
    let filledPassword: Bool
    /// The filled page asked for a password (a visible current-password box).
    let pageHasPassword: Bool
}

/// Rules for multi-step sign-ins: the user name on one page, the password on the next.
nonisolated enum SafariLoginStepPolicy {
    /// A chosen login is kept for its tab this long.
    static let lifetime: TimeInterval = 120

    /// An identifier-first page: the login went in, but the page asked for no password yet.
    /// Frames are left out; their next step is not followed.
    static func remembers(_ fill: SafariFilledLogin) -> Bool {
        !fill.inFrame && !fill.filledPassword && !fill.pageHasPassword
    }

    /// The password step must be on the same site: the same registrable domain
    /// (`login.example.com` → `auth.example.com`), or the same host without the list.
    static func sameSite(_ first: String, _ second: String, suffixes: PublicSuffixList = .shared) -> Bool {
        guard let a = PublicSuffixList.canonicalHost(first.lowercased()), let b = PublicSuffixList.canonicalHost(second.lowercased()) else { return false }
        if a == b { return true }
        guard let siteA = suffixes.registrableDomain(for: a), let siteB = suffixes.registrableDomain(for: b) else { return false }
        return siteA == siteB
    }

    static func isLive(since: Date, now: Date) -> Bool {
        now.timeIntervalSince(since) >= 0 && now.timeIntervalSince(since) <= lifetime
    }

    /// The page now asks for the password: a visible, enabled current-password box. Pages that
    /// keep a hidden password box on the user name step (for password managers) do not count.
    static func asksForPassword(_ snapshot: SafariPageSnapshot) -> Bool {
        SafariPageAnalysis.entries(snapshot).contains { entry in
            entry.key == "current-password" && SafariPageAnalysis.usable(entry.field, viewport: snapshot.viewport)
        }
    }
}

/// Multi-step sign-ins beyond the "Sign in with" providers (`SafariSignInDriver` drives those):
/// after the user filled a login on a page that asked for the user name only, the extension
/// keeps that login for the tab (`SafariLoginStepPolicy.lifetime`, same site only) and fills
/// its password into the next step once that step shows a password box, in place (a page that
/// swaps its form) or after the tab navigates.
///
/// Security: the same checks as any fill. The app lists the step's page with its own URI rules
/// and session checks, and fills only through the grant of that listing; a login that does not
/// match the new page is simply not listed, and nothing is filled. Only the top frame of the
/// active tab, HTTPS, once per remembered choice.
@MainActor
final class SafariLoginSteps {
    nonisolated struct Dependencies {
        var channel: any SafariPageChannel
        var request: @MainActor ([String: SafariJSON]) async throws -> [String: SafariJSON]
        var now: @MainActor () -> Date
        /// Told about the step's own fill (the submission watch).
        var filled: @MainActor (SafariFilledLogin) -> Void
        var replyTimeout: Duration
        var readyInterval: Duration
        var readyAttempts: Int

        // Explicit init: the synthesized one's defaults trip Swift 6.2's isolation check.
        init(channel: any SafariPageChannel,
             request: @escaping @MainActor ([String: SafariJSON]) async throws -> [String: SafariJSON],
             now: (@MainActor () -> Date)? = nil,
             filled: (@MainActor (SafariFilledLogin) -> Void)? = nil,
             replyTimeout: Duration? = nil, readyInterval: Duration? = nil, readyAttempts: Int = 40) {
            self.channel = channel
            self.request = request
            self.now = now ?? { Date() }
            self.filled = filled ?? { _ in }
            self.replyTimeout = replyTimeout ?? .milliseconds(1500)
            self.readyInterval = readyInterval ?? .milliseconds(250)
            self.readyAttempts = readyAttempts
        }
    }

    enum Outcome: Equatable { case filled, notListed, noForm, notForeground, expired, cancelled, failed }

    private struct Step {
        let itemID: String
        let host: String
        let created: Date
    }

    private let dependencies: Dependencies
    private var steps: [SafariTabID: Step] = [:]
    private var running: [SafariTabID: Task<Void, Never>] = [:]
    private(set) var lastOutcome: Outcome?
    private let logger = Logger(subsystem: "com.vaultpass", category: "SafariLoginSteps")
    private static let maxTabs = 64

    init(_ dependencies: Dependencies) { self.dependencies = dependencies }

    /// After any login fill: remembers an identifier-first choice and watches the page for the
    /// password box; a fill that already gave the password ends the tab's step.
    func filled(_ fill: SafariFilledLogin) {
        guard SafariLoginStepPolicy.remembers(fill), let host = URLComponents(string: fill.origin)?.host?.lowercased(),
              fill.origin.hasPrefix("https://") else {
            steps[fill.tab] = nil
            return
        }
        if steps.count >= Self.maxTabs { steps.removeAll() }
        steps[fill.tab] = Step(itemID: fill.itemID, host: host, created: dependencies.now())
        watch(fill.tab)
    }

    /// The tab loads another page (`page(_:willNavigateTo:)`): its password step may be there.
    func pageWillLoad(tab: SafariTabID, url: URL?) {
        guard let step = steps[tab] else { return }
        guard SafariLoginStepPolicy.isLive(since: step.created, now: dependencies.now()), url?.scheme?.lowercased() == "https",
              let host = url?.host, SafariLoginStepPolicy.sameSite(step.host, host) else {
            // Left the site, or too late: the choice is not carried further.
            steps[tab] = nil
            running.removeValue(forKey: tab)?.cancel()
            return
        }
        watch(tab)
    }

    /// Lock or account switch: no remembered choice survives it.
    func forget() {
        running.values.forEach { $0.cancel() }
        running.removeAll()
        steps.removeAll()
    }

    /// Waits for the running watches (tests).
    func settled() async {
        for task in Array(running.values) { await task.value }
    }

    private func watch(_ tab: SafariTabID) {
        running[tab]?.cancel()
        running[tab] = Task { [weak self] in
            guard let self else { return }
            let outcome: Outcome
            do {
                outcome = try await self.fillStep(tab)
            } catch is CancellationError {
                outcome = .cancelled
            } catch {
                self.logger.error("Sign-in step not filled: \(String(describing: type(of: error)), privacy: .public)")
                outcome = .failed
            }
            self.lastOutcome = outcome
            self.logger.info("Sign-in step: \(String(describing: outcome), privacy: .public)")
            // A cancelled watch makes way for a newer one (the next page); anything else used the choice up.
            if outcome != .cancelled && outcome != .noForm { self.steps[tab] = nil }
        }
    }

    private func isForeground(_ tab: SafariTabID) async -> Bool {
        guard await dependencies.channel.activeTab() == tab else { return false }
        return await dependencies.channel.info(of: tab)?.isActive == true
    }

    private func live(_ step: Step) -> Bool { SafariLoginStepPolicy.isLive(since: step.created, now: dependencies.now()) }

    private func fillStep(_ tab: SafariTabID) async throws -> Outcome {
        guard let step = steps[tab] else { return .expired }
        guard let page = try await passwordPage(tab, step: step) else { return live(step) ? .noForm : .expired }
        let (origin, isPrivate, snapshot) = page
        guard await isForeground(tab) else { return .notForeground }
        let base: [String: SafariJSON] = [
            "version": .number(1), "kind": .string("login"), "origin": .string(origin), "topOrigin": .string(origin),
            "confirmHTTP": .bool(false), "confirmFrame": .bool(false),
            "tabID": .number(Double(tab.rawValue % 1_000_000_000)), "frameID": .number(0), "privateWindow": .bool(isPrivate),
        ]
        var listing = base
        listing["action"] = .string("summaries")
        let listed = try await dependencies.request(listing)
        try Task.checkCancellation()
        guard listed["status"]?.string == "ok",
              let row = (listed["items"]?.array ?? []).compactMap(\.object).first(where: { $0["id"]?.string == step.itemID }),
              SafariAutomaticFill.accepts(row), let requestID = row["requestID"]?.string else { return .notListed }
        var asking = base
        asking["action"] = .string("fill")
        asking["itemID"] = .string(step.itemID)
        asking["requestID"] = .string(requestID)
        let reply = try await dependencies.request(asking)
        try Task.checkCancellation()
        guard reply["status"]?.string == "ok" else { return .failed }
        var values: [String: String] = [:]
        for (key, value) in reply["fields"]?.object ?? [:] { if let text = value.string { values[key] = text } }
        guard !values.isEmpty, case .fill(let assignments) = SafariPageAnalysis.plan(values: values, snapshot: snapshot) else { return .noForm }
        let command = SafariFillCommand(document: snapshot.document, sequence: snapshot.sequence, assignments: assignments)
        var refusal: Outcome?
        let gate: @MainActor () async -> Bool = { [self] in
            guard await isForeground(tab) else { refusal = .notForeground; return false }
            guard !Task.isCancelled else { refusal = .cancelled; return false }
            guard live(step) else { refusal = .expired; return false }
            return true
        }
        let result: [String: SafariJSON]
        do {
            result = try await dependencies.channel.send(SafariPageMessage.fill, command.payload, to: tab, expectedOrigin: origin,
                                                         timeout: dependencies.replyTimeout, gate: gate)
        } catch SafariPageChannelError.refused {
            if refusal == .cancelled { throw CancellationError() }
            return refusal ?? .notForeground
        }
        guard SafariCommandResult(json: result)?.status == "ok" else { return .failed }
        dependencies.filled(SafariFilledLogin(tab: tab, itemID: step.itemID, origin: origin, topOrigin: origin, inFrame: false,
                                              filledPassword: SafariAutoSubmit.fillsPassword(command, in: snapshot), pageHasPassword: true))
        return .filled
    }

    /// The tab's top page once it is on the step's site, HTTPS, and shows a password box.
    private func passwordPage(_ tab: SafariTabID, step: Step) async throws -> (String, Bool, SafariPageSnapshot)? {
        for attempt in 0..<dependencies.readyAttempts {
            if attempt > 0 { try await Task.sleep(for: dependencies.readyInterval) }
            try Task.checkCancellation()
            guard live(step) else { return nil }
            guard let info = await dependencies.channel.info(of: tab), let origin = info.origin, origin.hasPrefix("https://"),
                  let host = URLComponents(string: origin)?.host, SafariLoginStepPolicy.sameSite(step.host, host) else { continue }
            let reply: [String: SafariJSON]
            do {
                reply = try await dependencies.channel.send(SafariPageMessage.snapshot, SafariSnapshotRequest().payload,
                                                            to: tab, expectedOrigin: origin, timeout: dependencies.replyTimeout)
            } catch SafariPageChannelError.timeout {
                continue   // Still loading.
            } catch SafariPageChannelError.navigated {
                continue   // A redirect; the next page's own load decides too.
            }
            guard let object = reply["snapshot"]?.object, let snapshot = await SafariPageSnapshot.decode(object),
                  snapshot.isTop, snapshot.scriptOrigin == origin else { continue }
            if SafariLoginStepPolicy.asksForPassword(snapshot) { return (origin, info.isPrivate, snapshot) }
        }
        return nil
    }
}

/// What a fill made without the user's choice of row may use (multi-step password step,
/// Open & Fill, and so whatever follows them).
///
/// Security goal: an automatic fill happens only where the login was saved: its exact host
/// or base domain (`LoginMatchRanking`'s auto-selectable reasons). A login that matches this
/// page only as a sibling subdomain, through a server-provided equivalent-domain group or a
/// regular expression is marked `sibling` in the listing; it stays available in the popover,
/// where the user picks it, and is never filled automatically. ⌘\ applies the same rule
/// (`SafariShortcut`).
nonisolated enum SafariAutomaticFill {
    static func accepts(_ row: [String: SafariJSON]) -> Bool {
        row["sibling"]?.bool != true
    }
}
