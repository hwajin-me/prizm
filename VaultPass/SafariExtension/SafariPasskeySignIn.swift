import Foundation
import os

/// Passkey sign-in from Safari, extension side: the popover's and the inline menu's "Sign in
/// with passkey" and the optional automatic start.
///
/// VaultPass never signs anything here. It asks the app whether the vault holds a passkey for the
/// page's site (`"passkeys"`: a count and login names, no credential data), then asks the page
/// script to focus its webauthn box or press its own passkey button (`vaultpass.passkey`). The page
/// then calls WebAuthn, macOS shows its passkey sheet, and VaultPass's CredentialProvider performs
/// the assertion after the user chooses there (`CredentialProviderViewController`).
nonisolated struct SafariPasskeyLookup: Equatable, Sendable {
    /// Passkeys for the page's site in the unlocked vault.
    let count: Int
    /// Names of the logins holding them (at most `SafariFillProjection.maxPasskeyNames`).
    let names: [String]

    /// From the app's reply; nil for any status but "ok" (locked, not running, refused).
    init?(reply: [String: SafariJSON]) {
        guard reply["status"]?.string == "ok", let number = reply["count"]?.number, let count = Int(exactly: number), count >= 0 else { return nil }
        self.count = count
        names = (reply["names"]?.array ?? []).prefix(SafariFillProjection.maxPasskeyNames).compactMap { $0.string }
    }

    /// The request for the top page at `origin` of `tab`.
    static func request(origin: String, tab: SafariTabID, privateWindow: Bool) -> [String: SafariJSON] {
        ["version": .number(1), "action": .string("passkeys"), "kind": .string("login"),
         "origin": .string(origin), "topOrigin": .string(origin), "confirmHTTP": .bool(false), "confirmFrame": .bool(false),
         "tabID": .number(Double(tab.rawValue % 1_000_000_000)), "frameID": .number(0), "privateWindow": .bool(privateWindow)]
    }

    /// Text under "Sign in with passkey": whose passkey it is.
    var subtitle: String? {
        names.isEmpty ? nil : ListFormatter.localizedString(byJoining: names)
    }
}

/// Sends `vaultpass.passkey` for the affordance in `snapshot` to the tab's top page.
@MainActor
enum SafariPasskeyPress {
    /// True when the script focused the box or pressed the button. False when the page changed
    /// meanwhile ("stale", "gone"); nothing happened on the page then.
    static func press(_ snapshot: SafariPageSnapshot, channel: any SafariPageChannel, tab: SafariTabID, origin: String,
                      timeout: Duration, gate: (@MainActor () async -> Bool)? = nil) async throws -> Bool {
        guard snapshot.isTop, let affordance = snapshot.passkey else { return false }
        let command = SafariPasskeyCommand(document: snapshot.document, sequence: snapshot.sequence, affordance: affordance)
        let reply: [String: SafariJSON]
        if let gate {
            reply = try await channel.send(SafariPageMessage.passkey, command.payload, to: tab, expectedOrigin: origin, timeout: timeout, gate: gate)
        } else {
            reply = try await channel.send(SafariPageMessage.passkey, command.payload, to: tab, expectedOrigin: origin, timeout: timeout)
        }
        return reply["status"]?.string == "ok"
    }
}

/// When the automatic start may happen. Every fact must hold; the test suite checks each one.
nonisolated enum SafariPasskeyAutoPolicy {
    /// After VaultPass started a sign-in on a host, it does not start one there again for this
    /// long, unless the sign-in visibly went through (the page left the sign-in form). A sheet
    /// the user dismissed therefore never comes back by itself on reload.
    static let backOff: TimeInterval = 600

    struct Facts: Equatable, Sendable {
        /// "Sign in with passkeys automatically" (off unless the user turned it on).
        var enabled: Bool
        /// The active tab of the frontmost window, with its page in front.
        var activeTab: Bool
        /// The snapshot came from the top frame.
        var topFrame: Bool
        /// HTTPS: WebAuthn needs a secure context, and VaultPass starts nothing on plain HTTP.
        var secure: Bool
        /// Passkeys the vault holds for the site.
        var passkeys: Int
        /// The page offers a passkey sign-in (webauthn box or passkey button).
        var affordance: Bool
        /// Already started once for this page load of this tab.
        var startedThisLoad: Bool
        /// Within `backOff` of a start on this host.
        var backedOff: Bool
    }

    /// Exactly one passkey: with several, the user has to pick, and the sheet would only ask.
    static func shouldStart(_ facts: Facts) -> Bool {
        facts.enabled && facts.activeTab && facts.topFrame && facts.secure && facts.passkeys == 1 && facts.affordance
            && !facts.startedThisLoad && !facts.backedOff
    }
}

/// "Sign in with passkeys automatically": at most once per page load of a tab, only in the
/// active tab, only the top frame of an HTTPS page, only with exactly one passkey for the site
/// and a passkey sign-in on the page, never while the host is backed off.
///
/// Dismissal: neither Safari nor the page script can see the system sheet, or learn that the
/// user closed it. So a start backs the host off for `SafariPasskeyAutoPolicy.backOff` right
/// away, and the back-off ends early only when the same tab's next page no longer offers the
/// passkey sign-in (the sign-in went through). A reload that still shows the sign-in page,
/// which is what a dismissed sheet leaves, renews the back-off.
///
/// Security: no value goes to the page. The app reveals a count and names only, and the page
/// starts WebAuthn itself; macOS shows its sheet and checks the relying party.
@MainActor
final class SafariPasskeyAutoSignIn {
    nonisolated struct Dependencies {
        var channel: any SafariPageChannel
        var request: @MainActor ([String: SafariJSON]) async throws -> [String: SafariJSON]
        /// The user's setting, read at every page load.
        var enabled: @MainActor () -> Bool
        var now: @MainActor () -> Date
        var replyTimeout: Duration
        /// A sign-in page renders its form, and often its passkey button, after loading.
        var readyInterval: Duration
        var readyAttempts: Int

        // Explicit init: the synthesized one's defaults trip Swift 6.2's isolation check
        // ("default argument cannot be both main actor-isolated and @concurrent").
        init(channel: any SafariPageChannel,
             request: @escaping @MainActor ([String: SafariJSON]) async throws -> [String: SafariJSON],
             enabled: @escaping @MainActor () -> Bool,
             now: (@MainActor () -> Date)? = nil,
             replyTimeout: Duration? = nil,
             readyInterval: Duration? = nil,
             readyAttempts: Int = 12) {
            self.channel = channel
            self.request = request
            self.enabled = enabled
            self.now = now ?? { Date() }
            self.replyTimeout = replyTimeout ?? .milliseconds(1500)
            self.readyInterval = readyInterval ?? .milliseconds(250)
            self.readyAttempts = readyAttempts
        }
    }

    /// How the last page load ended; for tests and the log.
    enum Outcome: Equatable {
        case off, notSecure, backedOff, notActive, notReady, noPasskey, noAffordance, pressed, signedIn, failed, cancelled
    }

    private struct Load: Hashable { let tab: SafariTabID; let number: Int }

    private let dependencies: Dependencies
    private var loads: [SafariTabID: Int] = [:]
    private var running: [SafariTabID: Task<Void, Never>] = [:]
    private var started: Set<Load> = []
    /// Host → end of its back-off.
    private var backedOff: [String: Date] = [:]
    /// Tab → host VaultPass last started a sign-in on: the tab's next page tells how it ended.
    private var awaiting: [SafariTabID: String] = [:]
    private(set) var lastOutcome: Outcome?
    private let logger = Logger(subsystem: "com.vaultpass", category: "SafariPasskeyAutoSignIn")
    /// Bounds for the in-memory maps; a browsing session never comes close.
    private static let maxEntries = 200

    init(_ dependencies: Dependencies) { self.dependencies = dependencies }

    /// `SFSafariExtensionHandler.page(_:willNavigateTo:)`: a new page load in `tab`. An earlier
    /// run for the tab (its previous page) stops.
    func pageWillLoad(tab: SafariTabID, url: URL?) {
        running[tab]?.cancel()
        running[tab] = nil
        let number = (loads[tab] ?? 0) &+ 1
        loads[tab] = number
        // Off: nothing is read, asked or sent.
        guard dependencies.enabled() else { return finish(.off) }
        guard let url, url.scheme?.lowercased() == "https", let host = url.host?.lowercased(), !host.isEmpty else { return finish(.notSecure) }
        prune()
        let load = Load(tab: tab, number: number)
        running[tab] = Task { [weak self] in
            guard let self else { return }
            let outcome: Outcome
            do {
                outcome = try await self.run(load, host: host)
            } catch is CancellationError {
                outcome = .cancelled
            } catch {
                self.logger.error("Passkey sign-in not started: \(String(describing: type(of: error)), privacy: .public)")
                outcome = .failed
            }
            guard self.loads[tab] == number else { return }
            self.running[tab] = nil
            self.finish(outcome)
        }
    }

    /// Lock, unlock or account switch (`SafariVaultSignal`): nothing not yet sent is sent.
    func forget() {
        for task in running.values { task.cancel() }
        running.removeAll()
    }

    /// Waits for every started run (tests).
    func settled() async {
        for task in Array(running.values) { await task.value }
    }

    private func finish(_ outcome: Outcome) {
        lastOutcome = outcome
        logger.debug("Passkey sign-in: \(String(describing: outcome), privacy: .public)")
    }

    private func prune() {
        let now = dependencies.now()
        backedOff = backedOff.filter { $0.value > now }
        if started.count > Self.maxEntries { started.removeAll() }
        if awaiting.count > Self.maxEntries { awaiting.removeAll() }
        if loads.count > Self.maxEntries { loads = loads.filter { running[$0.key] != nil } }
    }

    private func isBackedOff(_ host: String) -> Bool {
        backedOff[host].map { $0 > dependencies.now() } ?? false
    }

    private func isForeground(_ tab: SafariTabID) async -> Bool {
        guard await dependencies.channel.activeTab() == tab else { return false }
        return await dependencies.channel.info(of: tab)?.isActive == true
    }

    private func run(_ load: Load, host: String) async throws -> Outcome {
        let tab = load.tab
        let previous = awaiting.removeValue(forKey: tab)
        if isBackedOff(host) {
            // Only the tab where VaultPass started can tell how that start ended.
            guard previous == host else { return .backedOff }
            guard let page = try await readyPage(tab, host: host) else { return .backedOff }
            guard try await affordanceSnapshot(tab, origin: page.origin) == nil else {
                // Still the sign-in page: the sheet was dismissed (or failed). Back off from now.
                backedOff[host] = dependencies.now().addingTimeInterval(SafariPasskeyAutoPolicy.backOff)
                return .backedOff
            }
            backedOff[host] = nil
            return .signedIn
        }
        guard let page = try await readyPage(tab, host: host) else { return .notReady }
        // Nothing is asked about a page in the background.
        guard await isForeground(tab) else { return .notActive }
        let reply = try await dependencies.request(SafariPasskeyLookup.request(origin: page.origin, tab: tab, privateWindow: page.isPrivate))
        try Task.checkCancellation()
        guard let lookup = SafariPasskeyLookup(reply: reply), lookup.count == 1 else { return .noPasskey }
        // The page's own script may re-render the button between readings: a press that finds
        // the element gone is retried with a fresh reading, within the same attempts.
        for _ in 0..<dependencies.readyAttempts {
            guard let snapshot = try await affordanceSnapshot(tab, origin: page.origin) else { return .noAffordance }
            let facts = SafariPasskeyAutoPolicy.Facts(
                enabled: dependencies.enabled(), activeTab: await isForeground(tab), topFrame: snapshot.isTop, secure: page.origin.hasPrefix("https://"),
                passkeys: lookup.count, affordance: snapshot.passkey != nil, startedThisLoad: started.contains(load), backedOff: isBackedOff(host))
            guard SafariPasskeyAutoPolicy.shouldStart(facts) else { return !facts.enabled ? .off : !facts.activeTab ? .notActive : .backedOff }
            // Checked once more as the last await before the message leaves.
            let gate: @MainActor () async -> Bool = { [self] in
                await isForeground(tab) && !Task.isCancelled && dependencies.enabled() && !started.contains(load) && !isBackedOff(host)
            }
            let pressed: Bool
            do {
                pressed = try await SafariPasskeyPress.press(snapshot, channel: dependencies.channel, tab: tab, origin: page.origin,
                                                             timeout: dependencies.replyTimeout, gate: gate)
            } catch SafariPageChannelError.refused {
                return Task.isCancelled ? .cancelled : .notActive
            }
            if pressed {
                started.insert(load)
                backedOff[host] = dependencies.now().addingTimeInterval(SafariPasskeyAutoPolicy.backOff)
                awaiting[tab] = host
                return .pressed
            }
            try Task.checkCancellation()
        }
        return .failed
    }

    /// The tab's page once it is at `host` and its script answers.
    private func readyPage(_ tab: SafariTabID, host: String) async throws -> (origin: String, isPrivate: Bool)? {
        for attempt in 0..<dependencies.readyAttempts {
            if attempt > 0 { try await Task.sleep(for: dependencies.readyInterval) }
            try Task.checkCancellation()
            // Still loading, or a redirect to another host: only the page that loaded counts.
            guard let info = await dependencies.channel.info(of: tab), let origin = info.origin,
                  URLComponents(string: origin)?.host?.lowercased() == host else { continue }
            guard origin.hasPrefix("https://") else { return nil }
            return (origin, info.isPrivate)
        }
        return nil
    }

    /// The top page's reading once it shows a passkey sign-in; nil when none appears within
    /// the attempts.
    private func affordanceSnapshot(_ tab: SafariTabID, origin: String) async throws -> SafariPageSnapshot? {
        for attempt in 0..<dependencies.readyAttempts {
            if attempt > 0 { try await Task.sleep(for: dependencies.readyInterval) }
            try Task.checkCancellation()
            let reply: [String: SafariJSON]
            do {
                reply = try await dependencies.channel.send(SafariPageMessage.snapshot, SafariSnapshotRequest().payload,
                                                            to: tab, expectedOrigin: origin, timeout: dependencies.replyTimeout)
            } catch SafariPageChannelError.timeout {
                continue   // The script is not reachable yet: the page is still loading.
            } catch SafariPageChannelError.navigated {
                return nil  // Another page now: its own load decides.
            }
            guard let object = reply["snapshot"]?.object, let snapshot = await SafariPageSnapshot.decode(object),
                  snapshot.isTop, snapshot.scriptOrigin == origin else { continue }
            if snapshot.passkey != nil { return snapshot }
        }
        return nil
    }
}
