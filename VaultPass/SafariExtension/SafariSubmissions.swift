import Foundation
import os

/// What the page script captured when the user submitted a sign-in, sign-up or
/// change-password form (`vaultpass.takeSubmission`). Values typed by the user, never read
/// back from the vault; held in memory only until the app's Save/Update prompt has them.
nonisolated struct SafariSubmission: Equatable, Sendable {
    enum Trigger: String, Sendable { case submit, click, enter, spa }
    struct Password: Equatable, Sendable {
        let value: String
        let autocomplete: String
    }

    /// The submitting frame's own origin, as its script reports it.
    let origin: String
    let trigger: Trigger
    /// A submit event, or a click/Enter after which the password box left the page.
    let confirmed: Bool
    /// Seconds since the capture, as the script measured it.
    let age: TimeInterval
    let username: String
    let passwords: [Password]
    /// From the top frame (`isTop` of the reply).
    let fromTop: Bool

    /// One frame's reply; nil for "none", anything malformed or out of bounds.
    init?(reply: [String: SafariJSON]) {
        guard reply["status"]?.string == "ok", let object = reply["submission"]?.object,
              let origin = object["origin"]?.string, SafariSubmissionPolicy.acceptsOrigin(origin),
              let trigger = object["trigger"]?.string.flatMap(Trigger.init(rawValue:)),
              let ageMilliseconds = object["age"]?.number, ageMilliseconds >= 0,
              let username = object["username"]?.string, SafariSavePolicy.acceptsUsername(username),
              let values = object["passwords"]?.array, (1...3).contains(values.count) else { return nil }
        var passwords: [Password] = []
        for value in values {
            guard let entry = value.object, let password = entry["value"]?.string, !password.isEmpty,
                  SafariSavePolicy.acceptsPassword(password) else { return nil }
            passwords.append(Password(value: password, autocomplete: String((entry["autocomplete"]?.string ?? "").prefix(64)).lowercased()))
        }
        self.origin = origin
        self.trigger = trigger
        confirmed = object["confirmed"]?.bool == true
        age = ageMilliseconds / 1000
        self.username = username
        self.passwords = passwords
        fromTop = reply["isTop"]?.bool == true
    }

    init(origin: String, trigger: Trigger, confirmed: Bool, age: TimeInterval, username: String,
         passwords: [Password], fromTop: Bool) {
        self.origin = origin; self.trigger = trigger; self.confirmed = confirmed; self.age = age
        self.username = username; self.passwords = passwords; self.fromTop = fromTop
    }
}

/// Decisions about a captured submission. Pure, so each rule has a test.
nonisolated enum SafariSubmissionPolicy {
    /// A capture older than this is never offered (the script keeps it no longer either).
    static let lifetime: TimeInterval = 30

    enum Verdict: Equatable {
        /// Send to the app now.
        case offer
        /// Unconfirmed (a click or Enter): hold until the tab navigates or the form goes away.
        case hold
        case drop
    }

    /// HTTPS, or HTTP on this computer; nothing but scheme, host and port.
    static func acceptsOrigin(_ origin: String) -> Bool {
        guard let parts = URLComponents(string: origin), let host = parts.host, !host.isEmpty,
              parts.path.isEmpty, parts.query == nil, parts.fragment == nil, parts.user == nil,
              origin.utf8.count <= 2048 else { return false }
        if parts.scheme == "https" { return true }
        return parts.scheme == "http" && ["localhost", "127.0.0.1", "[::1]"].contains(host)
    }

    /// - `topOrigin`: Safari's report for the tab's top page, when known. A top-frame capture
    ///   must come from exactly that origin; a frame's capture keeps its own origin (where the
    ///   user typed), which the prompt names.
    /// - `navigated`: the tab left the page after the capture, which confirms a click or Enter.
    static func verdict(_ submission: SafariSubmission, topOrigin: String?, isPrivate: Bool, navigated: Bool) -> Verdict {
        guard !isPrivate, submission.age <= lifetime, acceptsOrigin(submission.origin), password(of: submission) != nil else { return .drop }
        if submission.fromTop, let topOrigin, submission.origin != topOrigin { return .drop }
        return submission.confirmed || navigated ? .offer : .hold
    }

    /// The password the login now has: a box marked `new-password`, else the value typed twice
    /// (new and confirm), else the last box (a change form lists the current one first).
    static func password(of submission: SafariSubmission) -> String? {
        let values = submission.passwords
        if let new = values.first(where: { $0.autocomplete.split(separator: " ").contains("new-password") }) { return new.value }
        if let repeated = values.first(where: { candidate in values.filter { $0.value == candidate.value }.count >= 2 }) { return repeated.value }
        return values.last?.value
    }
}

/// Repeats of one submission (the navigation and a timer both find it) prompt once. The key is
/// an in-memory `Hasher` value, seeded per process; it never leaves memory.
nonisolated enum SafariCaptureOffer {
    static let window: TimeInterval = SafariSubmissionPolicy.lifetime

    static func key(origin: String, username: String, password: String) -> Int {
        var hasher = Hasher()
        hasher.combine(origin)
        hasher.combine(username)
        hasher.combine(password)
        return hasher.finalize()
    }
}

/// "Submit forms after filling": whether a fill may be followed by `vaultpass.submit`.
nonisolated enum SafariAutoSubmit {
    /// Refusal reasons the page script gives (`vaultpass.submit`).
    static let refusals: Set<String> = ["noFill", "partial", "noForm", "multiForm", "noSubmit"]

    /// Only a login fill that put a password into the page; the script still refuses a partial
    /// fill, several password forms or a form without one submit control.
    static func shouldSubmit(enabled: Bool, kind: SafariFillKind, filledPassword: Bool) -> Bool {
        enabled && kind == .login && filledPassword
    }

    /// Whether `assignments` of the fill in `snapshot` include a password box.
    static func fillsPassword(_ command: SafariFillCommand, in snapshot: SafariPageSnapshot) -> Bool {
        let elements = Set(command.assignments.map(\.element))
        return snapshot.fields.contains { elements.contains($0.element) && $0.type == "password" }
    }
}

/// Offers the app what the user submitted, so it can prompt Save or Update.
///
/// When it asks the page (`vaultpass.takeSubmission`, every frame): when a tab leaves its page,
/// and every `pollInterval` for `watchFor` after VaultPass filled a login there. A capture that is
/// not yet confirmed (a click or Enter) is held for that tab until the tab navigates or the
/// password form disappears, and dropped after `SafariSubmissionPolicy.lifetime`.
///
/// Never in private windows. The app decides the rest: the "never" list, repeats, and whether
/// the login is new, changed or unchanged (`SafariSaveCoordinator`).
@MainActor
final class SafariSubmissionWatcher {
    nonisolated struct Dependencies {
        var channel: any SafariFrameChannel
        var request: @MainActor ([String: SafariJSON]) async throws -> [String: SafariJSON]
        var now: @MainActor () -> Date
        var pollInterval: Duration
        var watchFor: Duration
        /// How long frames may take to answer one request.
        var window: Duration

        // Explicit init: the synthesized one's defaults trip Swift 6.2's isolation check.
        init(channel: any SafariFrameChannel,
             request: @escaping @MainActor ([String: SafariJSON]) async throws -> [String: SafariJSON],
             now: (@MainActor () -> Date)? = nil,
             pollInterval: Duration? = nil, watchFor: Duration? = nil, window: Duration? = nil) {
            self.channel = channel
            self.request = request
            self.now = now ?? { Date() }
            self.pollInterval = pollInterval ?? .milliseconds(1500)
            self.watchFor = watchFor ?? .seconds(SafariSubmissionPolicy.lifetime)
            self.window = window ?? .milliseconds(300)
        }
    }

    private struct Held {
        let submission: SafariSubmission
        let topOrigin: String
        /// When it was captured, on this side's clock.
        let captured: Date
    }

    private let dependencies: Dependencies
    private var watching: [SafariTabID: Task<Void, Never>] = [:]
    private var watchNumbers: [SafariTabID: Int] = [:]
    private var watchNumber = 0
    /// Bumped by `forget` (lock, unlock, account switch): work begun before is void.
    private var epoch = 0
    private var held: [SafariTabID: Held] = [:]
    /// Offered to the app (key → when): one prompt per submission.
    private var offered: [Int: Date] = [:]
    /// Statuses the app answered, oldest first (tests, log).
    private(set) var answers: [String] = []
    private let logger = Logger(subsystem: "com.vaultpass", category: "SafariSubmissions")

    init(_ dependencies: Dependencies) { self.dependencies = dependencies }

    /// After a login fill in `tab`: look for the submission for a while.
    func filled(tab: SafariTabID) {
        watching[tab]?.cancel()
        watchNumber &+= 1
        let number = watchNumber, deadline = ContinuousClock.now + dependencies.watchFor, interval = dependencies.pollInterval
        watching[tab] = Task { [weak self] in
            while ContinuousClock.now < deadline, !Task.isCancelled {
                do { try await Task.sleep(for: interval) } catch { return }
                guard let self else { return }
                if await self.poll(tab) { break }
            }
            // A newer fill in this tab started its own watch: leave that one in place.
            if self?.watchNumbers[tab] == number { self?.watching[tab] = nil }
        }
        watchNumbers[tab] = number
    }

    /// The tab is leaving its page (`page(_:willNavigateTo:)`): what the leaving page's frames
    /// answered to `vaultpass.takeSubmission` (gathered by the caller from that page), and the
    /// tab's held capture, which this navigation confirms.
    /// `since`: `currentEpoch` read before the caller began gathering `replies`; a lock while it
    /// waited voids them.
    func tabLeft(_ tab: SafariTabID, replies: [[String: SafariJSON]], topOrigin: String?, isPrivate: Bool, since: Int? = nil) async {
        let epoch = since ?? self.epoch
        guard current(epoch) else { return }
        watching.removeValue(forKey: tab)?.cancel()
        let earlier = held.removeValue(forKey: tab)
        guard !isPrivate else { return }
        if let earlier, dependencies.now().timeIntervalSince(earlier.captured) <= SafariSubmissionPolicy.lifetime {
            await offer(earlier.submission, tab: tab, epoch: epoch)
        }
        await consider(replies, tab: tab, topOrigin: topOrigin ?? earlier?.topOrigin, isPrivate: isPrivate, navigated: true, epoch: epoch)
    }

    /// For callers that gather replies themselves (`tabLeft(since:)`).
    var currentEpoch: Int { epoch }

    /// Lock, unlock or account switch: nothing typed before is offered afterwards. A request
    /// already waiting for the page finds the epoch changed when it resumes and keeps nothing.
    func forget() {
        epoch &+= 1
        watching.values.forEach { $0.cancel() }
        watching.removeAll()
        held.removeAll()
    }

    /// Waits for the running watches (tests).
    func settled() async {
        for task in Array(watching.values) { await task.value }
    }

    /// Still the session the work began in, and not cancelled: checked after every await and
    /// before anything typed is kept or offered.
    private func current(_ epoch: Int) -> Bool { epoch == self.epoch && !Task.isCancelled }

    /// One look at the tab. True once nothing more is expected (offered, private, gone).
    private func poll(_ tab: SafariTabID) async -> Bool {
        let epoch = self.epoch
        guard let info = await dependencies.channel.info(of: tab), let origin = info.origin else { return true }
        guard current(epoch) else { return true }
        guard !info.isPrivate else { return true }
        let replies: [[String: SafariJSON]]
        do {
            replies = try await dependencies.channel.broadcast(SafariPageMessage.takeSubmission, [:], to: tab, expectedOrigin: origin,
                                                               window: dependencies.window, expected: SafariPageMessage.maxFrames + 1)
        } catch {
            // The page changed meanwhile: its navigation reports the capture (`tabLeft`).
            logger.debug("Submission check skipped: \(String(describing: type(of: error)), privacy: .public)")
            return false
        }
        // Locked while the page answered: what it handed over is dropped here.
        guard current(epoch) else { return true }
        let before = answers.count
        await consider(replies, tab: tab, topOrigin: origin, isPrivate: false, navigated: false, epoch: epoch)
        guard current(epoch) else { return true }
        if held[tab] != nil {
            let gone = await formGone(tab, origin: origin)
            guard current(epoch) else { return true }
            if gone, let waiting = held.removeValue(forKey: tab) {
                await offer(waiting.submission, tab: tab, epoch: epoch)
            }
        }
        return answers.count > before
    }

    /// A held click or Enter is confirmed once the page shows no password box any more (a
    /// single-page sign-in that never navigates).
    private func formGone(_ tab: SafariTabID, origin: String) async -> Bool {
        do {
            let reply = try await dependencies.channel.send(SafariPageMessage.snapshot, SafariSnapshotRequest().payload, to: tab,
                                                            expectedOrigin: origin, timeout: dependencies.window)
            guard let object = reply["snapshot"]?.object, let snapshot = await SafariPageSnapshot.decode(object) else { return false }
            return !snapshot.fields.contains { $0.type == "password" }
        } catch {
            logger.debug("Form check skipped: \(String(describing: type(of: error)), privacy: .public)")
            return false
        }
    }

    private func consider(_ replies: [[String: SafariJSON]], tab: SafariTabID, topOrigin: String?, isPrivate: Bool, navigated: Bool,
                          epoch: Int) async {
        for reply in replies {
            guard current(epoch) else { return }
            guard let submission = SafariSubmission(reply: reply) else { continue }
            switch SafariSubmissionPolicy.verdict(submission, topOrigin: topOrigin, isPrivate: isPrivate, navigated: navigated) {
            case .offer:
                await offer(submission, tab: tab, epoch: epoch)
            case .hold:
                held[tab] = Held(submission: submission, topOrigin: topOrigin ?? submission.origin,
                                 captured: dependencies.now().addingTimeInterval(-submission.age))
            case .drop:
                logger.debug("Submission dropped")
            }
        }
    }

    private func offer(_ submission: SafariSubmission, tab: SafariTabID, epoch: Int) async {
        guard current(epoch), let password = SafariSubmissionPolicy.password(of: submission) else { return }
        let now = dependencies.now()
        offered = offered.filter { now.timeIntervalSince($0.value) < SafariCaptureOffer.window }
        let key = SafariCaptureOffer.key(origin: submission.origin, username: submission.username, password: password)
        guard offered[key] == nil else { return }
        offered[key] = now
        // Saved for the origin the user typed into; the app checks it as any save.
        let message: [String: SafariJSON] = [
            "version": .number(1), "action": .string("save"), "kind": .string("login"),
            "origin": .string(submission.origin), "topOrigin": .string(submission.origin),
            "confirmHTTP": .bool(false), "confirmFrame": .bool(false),
            "tabID": .number(Double(tab.rawValue % 1_000_000_000)), "frameID": .number(0), "privateWindow": .bool(false),
            "username": .string(submission.username), "password": .string(password), "capture": .bool(true),
        ]
        do {
            let reply = try await dependencies.request(message)
            answers.append(reply["status"]?.string ?? "")
        } catch {
            answers.append("failed")
            logger.error("Save prompt request failed: \(String(describing: type(of: error)), privacy: .public)")
        }
    }
}
