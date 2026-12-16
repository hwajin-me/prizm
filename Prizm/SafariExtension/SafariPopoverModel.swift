import Foundation
import Observation
import os

/// What the toolbar popover fills.
nonisolated enum SafariFillKind: String, CaseIterable, Identifiable, Sendable {
    case login, otp, card, identity
    case passport = "passport-number", license = "license-number", ssn
    case krResident = "kr-rrn", jpMyNumber = "jp-my-number", jpResidence = "jp-residence-card"

    var id: String { rawValue }
    var title: String {
        switch self {
        case .login: "Logins"
        case .otp: "One-Time Codes"
        case .card: "Cards"
        case .identity: "Identities and Addresses"
        case .passport: "Passport Number"
        case .license: "Driver’s Licence Number"
        case .ssn: "Social Security Number"
        case .krResident: "Resident Registration Number (주민등록번호)"
        case .jpMyNumber: "My Number (個人番号)"
        case .jpResidence: "Residence Card Number (在留カード番号)"
        }
    }
    /// Document kinds: each fill is confirmed by name, top frame only.
    var sensitiveName: String? {
        switch self {
        case .passport: "passport number"
        case .license: "driver’s licence number"
        case .ssn: "Social Security number"
        case .krResident: "resident registration number (주민등록번호)"
        case .jpMyNumber: "My Number (個人番号)"
        case .jpResidence: "residence card number (在留カード番号)"
        default: nil
        }
    }
    static let documents: [SafariFillKind] = [.passport, .license, .ssn, .krResident, .jpMyNumber, .jpResidence]
}

/// State and actions of the Safari toolbar popover. All page access goes through
/// `SafariPageChannel`, all vault access through the app; nothing here is stored on disk
/// except the last kind chosen.
@MainActor @Observable
final class SafariPopoverModel {
    struct Dependencies {
        var channel: any SafariFrameChannel
        var app = SafariAppClient()
        var openApp: @MainActor () -> Void = {}
        var openExtensionSettings: @MainActor () -> Void = {}
        var dismiss: @MainActor () -> Void = {}
        /// Called with the item id after a login was filled (not in private windows); the
        /// extension passes `LoginUsage.record`, so the shared "last used" order learns from it.
        var recordUse: @MainActor (String) -> Void = { _ in }
        var defaults: UserDefaults = .standard
        /// "Sign in with" automation; kept alive by `SafariExtensionState` across popovers.
        var signIn: SafariSignInDriver?
        var retryInterval: Duration = .seconds(2)
        var retryLimit: Duration = .seconds(90)
        /// The page script answers in milliseconds; a page without it (opened before access
        /// was granted) must not hold the popover long.
        var replyTimeout: Duration = .milliseconds(1500)
        /// Upper bound for frames to answer; the wait ends early once every frame did.
        var frameWindow: Duration = .milliseconds(300)
        var now: @MainActor () -> ContinuousClock.Instant = { .now }
        /// True when the app recorded that its Safari connection failed to open.
        var bridgeProblem: @MainActor () -> Bool = { false }
    }

    enum Phase: Equatable {
        case loading, ready
        /// Not an http(s) page, or no page.
        case notWebPage
        /// Safari withholds the URL: Prizm has no access to this website.
        case noAccess
        /// Access exists but the page has no Prizm script: it was open before access was granted.
        case needsReload
        case locked, notRunning, untrusted
        /// Prizm runs but did not get to the request in time. Not the same as locked: the list
        /// is asked for again by itself.
        case busy
        /// Prizm could not open its connection for Safari when it last started.
        case bridgeFailed
    }

    nonisolated struct Row: Identifiable, Equatable, Sendable {
        /// Unique in the list: an identity can appear both for its passport number and for its
        /// address, so rows of a second kind carry that kind in front.
        let id: String
        let itemID: String
        let kind: SafariFillKind
        let title: String
        let subtitle: String?
        /// The app's one-use grant for this row; renewed when it is about to expire.
        var requestID: String
        var badge: String?
        var favorite = false
        /// The saved site when it differs from the page's host (sibling subdomain, base domain).
        var savedHost: String?
        /// Saved for another subdomain of the same site: listed, never preselected.
        var sibling = false
        /// "Sign in with Google — ann@…": the item signs in through another account.
        var signIn: String?
        /// Set when the sign-in driver can continue this login automatically.
        var automatic: SafariSignInOption?
        /// The login has a passkey whose relying party is this site.
        var passkey = false
        /// Saved hosts and tags, for searching only.
        var keywords: [String] = []
        var used = false

        /// What the row promises, in plain words: what Prizm does by itself and what it never does.
        var automaticNote: String? {
            guard let automatic, automatic.ready, let provider = automatic.provider else { return nil }
            return automatic.fills
                ? "Signs in automatically: Prizm presses \(provider.name) on this page and fills \(provider.name)’s own sign-in page. It never approves permission screens or retries a rejected password."
                : "Starts automatically: Prizm presses \(provider.name) on this page; you finish with \(provider.name)."
        }
    }

    struct Prompt: Identifiable, Equatable {
        let id = UUID()
        let message: String
        /// Labels in order; the first is the default action, the last cancels.
        let choices: [String]
    }

    struct Notice: Equatable {
        let text: String
        let isError: Bool
    }

    private(set) var phase: Phase = .loading
    private(set) var origin: String?
    private(set) var isPrivate = false
    var kind: SafariFillKind = .login
    var search = "" {
        didSet { if search != oldValue { filterRows() } }
    }
    private(set) var rows: [Row] = [] {
        didSet { filterRows() }
    }
    /// `rows` narrowed by `search`, worked out off the main actor. While a search runs, the
    /// rows found last stay visible.
    private(set) var visibleRows: [Row] = []
    /// What the page asks for; empty until it was read.
    private(set) var offer = SafariPageOffer()
    private(set) var notice: Notice?
    private(set) var signInNotice: String?
    private(set) var prompt: Prompt?
    private(set) var busy = false
    /// A note under the list, e.g. why embedded card fields may be missing.
    private(set) var hint: String?

    /// Logins with a passkey for this site, when the page takes one: shown above the list. The
    /// sign-in itself is macOS's AutoFill sheet, so these rows explain instead of filling.
    var passkeyRows: [Row] {
        offer.passkey == nil ? [] : Array(rows.filter { $0.kind == .login && $0.passkey }.prefix(3))
    }
    var passkeyHelp: String {
        offer.passkey == .autofill
            ? "Click the user name box on the page and choose this passkey in the macOS AutoFill list."
            : "Choose the page’s passkey button, then pick Prizm in the macOS sheet."
    }
    /// Keyboard focus starts on the first row, except a login saved for another host: a
    /// sibling subdomain's account is never preselected.
    var preselected: String? {
        guard let first = visibleRows.first(where: { !$0.used }) else { return nil }
        return first.sibling ? nil : first.id
    }
    var offersLoginActions: Bool { (kind == .login || offer.isSignUp) && origin != nil && [Phase.ready, .locked].contains(phase) }
    /// A sign-up form: a generated password is the first thing offered.
    var suggestsNewPassword: Bool { offer.isSignUp && offersLoginActions }

    private let dependencies: Dependencies
    @ObservationIgnored private var tab: SafariTabID?
    @ObservationIgnored private var targets: [SafariFillKind: Target] = [:]
    @ObservationIgnored private var filtering: Task<Void, Never>?
    @ObservationIgnored private var filterPass: UInt64 = 0
    /// A listing runs: a failure then belongs to the list, not to a fill.
    @ObservationIgnored private var isListing = false
    /// What each site's page asked for last, so the next opening lists that at once. Kinds
    /// only, in memory only, and nothing from private windows.
    @ObservationIgnored private var kindsByOrigin: [String: SafariFillKind] = [:]
    /// The app's state when the popover closed: "locked" shows at once instead of a skeleton.
    @ObservationIgnored private var lastPhase: Phase = .loading
    @ObservationIgnored private var promptAnswer: CheckedContinuation<Int?, Never>?
    @ObservationIgnored private var retry: Task<Void, Never>?
    @ObservationIgnored private var retryUntil: ContinuousClock.Instant?
    /// Changes when the popover opens or closes. Every flow captures it and re-checks it after
    /// each suspension, so a late reply can neither fill rows of a closed popover nor carry
    /// values it already received into the page.
    @ObservationIgnored private var session: UInt64 = 0
    /// Changes with every listing; an older listing still in flight stops at its next check.
    @ObservationIgnored private var listing: UInt64 = 0
    @ObservationIgnored private var tasks: [UUID: Task<Void, Never>] = [:]
    /// The latest listing's request to the app: cancelled by a newer listing and on closing, so
    /// an outdated one does not stay in line ahead of it.
    @ObservationIgnored private var listingRequest: Task<[String: SafariJSON], any Error>?
    @ObservationIgnored private var listedAt: [SafariFillKind: ContinuousClock.Instant] = [:]
    /// The top page's snapshot from the latest listing, reused by a fill while fresh.
    @ObservationIgnored private var page: (snapshot: SafariPageSnapshot, at: ContinuousClock.Instant)?
    /// Skeleton rows shown while listing: as many as the last list had (bounded).
    private(set) var placeholderCount = 3
    @ObservationIgnored private let signposter = OSSignposter(subsystem: "com.prizm", category: "SafariPerformance")
    /// The app's grants live 20 s (`SafariFillSession.grantLifetime`); older rows are renewed
    /// before use, with a margin for the round trip.
    static let grantRenewal: Duration = .seconds(15)

    /// Ends the current flow when the popover closed (or reopened) during a suspension.
    private struct Ended: Error {}
    private let logger = Logger(subsystem: "com.prizm", category: "SafariPopover")
    private static let lastKindKey = "prizm.safari.lastKind"

    /// Where the listed items would be filled: the top page, or a confirmed card frame.
    private struct Target: Equatable {
        let tab: SafariTabID
        let kind: SafariFillKind
        let topOrigin: String
        let frameOrigin: String
        var confirmHTTP: Bool
        var isFrame: Bool { frameOrigin != topOrigin }
    }

    init(_ dependencies: Dependencies) {
        self.dependencies = dependencies
        kind = dependencies.defaults.string(forKey: Self.lastKindKey).flatMap(SafariFillKind.init(rawValue:)) ?? .login
    }

    // MARK: - Lifecycle

    /// The popover opens. The skeleton shows at once; the app lists by host while the page is
    /// read at the same time, and the page's kind only refines the list afterwards.
    func open() async {
        reset()
        // Connecting (both signatures are verified) overlaps Safari's tab and page lookups.
        dependencies.app.warm()
        let interval = signposter.beginInterval("popover-open")
        defer { signposter.endInterval("popover-open", interval) }
        signInNotice = dependencies.signIn?.status?.text
        await list(detectKind: true)
    }

    /// The popover closed: end every flow of this session, drop listed grants, a pending
    /// question and the retry loop.
    func close() {
        session &+= 1
        answer(nil)
        for task in tasks.values { task.cancel() }
        tasks = [:]
        listingRequest?.cancel(); listingRequest = nil
        retry?.cancel(); retry = nil; retryUntil = nil
        rows = []
        targets = [:]
        page = nil
        listedAt = [:]
        busy = false
        isListing = false
        lastPhase = phase
        phase = .loading
        notice = nil
    }

    /// Runs a popover action as a task owned by this session: closing cancels it, and the
    /// session check inside the action stops it at its next suspension.
    func perform(_ work: @escaping @MainActor (SafariPopoverModel) async -> Void) {
        let key = UUID()
        tasks[key] = Task { [weak self] in
            guard let self else { return }
            await work(self)
            self.tasks[key] = nil
        }
    }

    private func ensureLive(_ session: UInt64) throws {
        guard session == self.session else { throw Ended() }
    }

    func kindChanged() async {
        dependencies.defaults.set(kind.rawValue, forKey: Self.lastKindKey)
        targets = [:]
        retryUntil = nil
        await list(detectKind: false)
    }

    private func reset() {
        session &+= 1
        busy = false
        retry?.cancel(); retry = nil; retryUntil = nil
        rows = []; notice = nil; hint = nil; prompt = nil; targets = [:]; origin = nil; page = nil
        search = ""; offer = SafariPageOffer()
        phase = Self.staysWhileListing(lastPhase) ? lastPhase : .loading
    }

    // MARK: - Listing

    func refresh() async { await list(detectKind: false) }

    private func list(detectKind: Bool) async {
        retry?.cancel(); retry = nil
        listingRequest?.cancel(); listingRequest = nil
        listing &+= 1
        let session = self.session, listing = self.listing
        /// False once the popover closed or a newer listing started: stop without touching state.
        func live() -> Bool { session == self.session && listing == self.listing }
        let interval = signposter.beginInterval("list")
        defer { signposter.endInterval("list", interval) }
        isListing = true
        defer { if live() { isListing = false } }
        // An explanation ("locked", "busy") stays while Prizm is asked again; a skeleton would
        // only flicker.
        if !Self.staysWhileListing(phase) { phase = .loading }
        rows = []
        listedAt = [:]
        hint = nil
        notice = nil
        page = nil
        offer = SafariPageOffer()
        let activeTab = await dependencies.channel.activeTab()
        guard live() else { return }
        guard let tab = activeTab else { return finish(.notWebPage) }
        self.tab = tab
        let pageInfo = await dependencies.channel.info(of: tab)
        guard live() else { return }
        guard let info = pageInfo else { return finish(.noAccess) }
        isPrivate = info.isPrivate
        guard let origin = info.origin else { return finish(.notWebPage) }
        self.origin = origin
        if detectKind, let known = kindsByOrigin[origin] { kind = known }
        let requested = kind
        // In parallel: the page snapshot (one message) and the app's list (one socket request).
        async let reading = snapshotResult(tab: tab, origin: origin)
        if !([.login, .otp].contains(requested) && Self.insecure(origin)) {
            await fetchRows(requested, tab: tab, origin: origin, first: true, live: live)
        }
        let taken = await reading
        guard live() else { return }
        let top: SafariPageSnapshot
        switch taken {
        case .success(let snapshot): top = snapshot
        case .failure(SafariPageChannelError.timeout): return finish(.needsReload)
        case .failure(SafariPageChannelError.noAccess): return finish(.noAccess)
        case .failure: return finish(.notWebPage, notice: Notice(text: "The page changed. Choose Refresh.", isError: true))
        }
        page = (top, dependencies.now())
        let path = info.url.path
        let found = await Task.detached(priority: .userInitiated) { SafariPageOffer(top, siteOrigin: origin, path: path) }.value
        guard live() else { return }
        offer = found
        if detectKind, kind == requested, let detected = found.kinds.first {
            if !isPrivate {
                if kindsByOrigin.count >= 100 { kindsByOrigin.removeAll() }
                kindsByOrigin[origin] = detected
            }
            if detected != requested {
                // The page asks for another kind: list that instead (the user's last choice is kept).
                kind = detected
                isListing = true
                if !Self.staysWhileListing(phase) { phase = .loading }
                rows = []
                if !([.login, .otp].contains(detected) && Self.insecure(origin)) {
                    await fetchRows(detected, tab: tab, origin: origin, first: true, live: live)
                    guard live() else { return }
                }
            }
        }
        if [.login, .otp].contains(kind) && Self.insecure(origin) {
            // Saving and generating still work; filling a login over HTTP does not.
            return finish(.ready, notice: Notice(text: "Logins and one-time codes are filled only on HTTPS pages (or this computer).", isError: true))
        }
        if kind == .card, !Self.hasCardFields(top), !top.frames.isEmpty {
            hint = "The card fields may be in an embedded payment frame: choose a card and Prizm asks before filling it."
        }
        guard phase == .ready else { return }
        if kind == found.kinds.first {
            // The same form's other half: a checkout's address, a passport holder's details.
            for other in found.kinds.dropFirst() {
                await fetchRows(other, tab: tab, origin: origin, first: false, live: live)
                guard live() else { return }
            }
        }
        preferPageProviders()
        await narrowToTypedUser(top, tab: tab, origin: origin, live: live)
    }

    /// The page only offers providers (no password box): logins that sign in through one of
    /// them come first. With a password box the app's own order stands.
    private func preferPageProviders() {
        guard kind == .login, !offer.providers.isEmpty, !offer.hasPasswordField else { return }
        func offered(_ row: Row) -> Bool {
            guard row.kind == .login, let automatic = row.automatic, let provider = automatic.provider else { return false }
            return offer.providers.contains(provider)
        }
        // The account suggested for a running sign-in keeps its place.
        let leading = rows.filter { $0.badge == Self.suggestedBadge }
        let rest = rows.filter { $0.badge != Self.suggestedBadge }
        let ordered = leading + rest.filter(offered) + rest.filter { !offered($0) }
        if ordered.map(\.id) != rows.map(\.id) { rows = ordered }
    }

    /// What the user typed into the page's user name box narrows the list, as a search they can
    /// see and clear. Only that one box is read, on this opening of the popover; the text stays
    /// in the popover and is never sent to Prizm or logged.
    private func narrowToTypedUser(_ snapshot: SafariPageSnapshot, tab: SafariTabID, origin: String, live: () -> Bool) async {
        guard kind == .login || kind == .otp, rows.count > 1, search.isEmpty, let element = offer.typedUser else { return }
        let command = SafariReadLoginCommand(document: snapshot.document, sequence: snapshot.sequence, elements: [element])
        let reply: [String: SafariJSON]
        do {
            reply = try await dependencies.channel.send(SafariPageMessage.readLogin, command.payload, to: tab,
                                                        expectedOrigin: origin, timeout: dependencies.replyTimeout)
        } catch {
            logger.debug("User name box not read: \(String(describing: type(of: error)), privacy: .public)")
            return
        }
        guard live(), search.isEmpty, let result = SafariCommandResult(json: reply), result.status == "ok",
              let typed = result.values.first?.trimmingCharacters(in: .whitespacesAndNewlines), !typed.isEmpty,
              typed.count <= SafariSavePolicy.maxUsername,
              rows.contains(where: { $0.subtitle?.localizedCaseInsensitiveContains(typed) == true }) else { return }
        search = typed
        if notice == nil { notice = Notice(text: "Narrowed to the user name typed on the page. Clear the search to see every login.", isError: false) }
    }

    // MARK: - Search

    private func filterRows() {
        filtering?.cancel(); filtering = nil
        filterPass &+= 1
        guard let filter = SafariRowFilter(search) else {
            visibleRows = rows
            return
        }
        // Changes to shown rows (used, a new grant, gone) show at once, the new result when ready.
        let current = Dictionary(rows.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        visibleRows = visibleRows.compactMap { current[$0.id] }
        let pass = filterPass, rows = self.rows
        filtering = Task { [weak self] in
            let found = await Task.detached(priority: .userInitiated) { filter.matching(rows.map { ($0.id, $0.searchTexts) }) }.value
            guard let self, pass == self.filterPass else { return }
            self.visibleRows = self.rows.filter { found.contains($0.id) }
        }
    }

    /// Waits for the latest search, if one runs (tests).
    func searchSettled() async { await filtering?.value }

    /// One summaries request for the top page; rows show as soon as it answers. `first`: the
    /// kind the list is about; later kinds are added below it, and stay out when they fail.
    private func fetchRows(_ kind: SafariFillKind, tab: SafariTabID, origin: String, first: Bool, live: () -> Bool) async {
        let listed = Target(tab: tab, kind: kind, topOrigin: origin, frameOrigin: origin, confirmHTTP: false)
        let reply: [String: SafariJSON]
        let app = dependencies.app, message = request("summaries", listed)
        let asking = Task { try await app.request(message) }
        listingRequest = asking
        do {
            reply = try await asking.value
        } catch {
            if live() && first { appFailure(error) }
            if !first { logger.debug("Second list not shown: \(String(describing: type(of: error)), privacy: .public)") }
            return
        }
        guard live(), self.kind == kind || !first else { return }
        guard reply["status"]?.string == "ok" else {
            if first { appStatus(reply["status"]?.string) }
            return
        }
        let listedRows = (reply["items"]?.array ?? []).compactMap { Self.row($0, kind: kind, first: first) }
        targets[kind] = listed
        listedAt[kind] = dependencies.now()
        guard first else {
            if rows.isEmpty && !listedRows.isEmpty { notice = nil }
            rows += listedRows
            return
        }
        retryUntil = nil
        rows = listedRows
        placeholderCount = min(max(rows.count, 1), Self.maxPlaceholders)
        if rows.isEmpty {
            notice = Notice(text: emptyText(listed), isError: false)
        } else if rows.first?.badge == Self.suggestedBadge {
            notice = Notice(text: "Suggested: the account you chose to sign in with.", isError: false)
        }
        phase = .ready
        // Shown: from here a failure belongs to what the user chooses.
        isListing = false
        // "Sign in with" automation refines the rows in its own task: neither this listing
        // nor a kind correction after it waits for the driver.
        if let driver = dependencies.signIn, kind == .login {
            let session = self.session, listing = self.listing, key = UUID()
            tasks[key] = Task { [weak self] in
                let options = await driver.options(for: tab)
                guard let self else { return }
                self.tasks[key] = nil
                guard session == self.session, listing == self.listing, self.kind == kind else { return }
                for index in self.rows.indices {
                    let option = self.rows[index].kind == kind ? options[self.rows[index].itemID] : nil
                    self.rows[index].automatic = option.flatMap { $0.ready ? $0 : nil }
                }
                self.preferPageProviders()
            }
        }
    }

    private func snapshotResult(tab: SafariTabID, origin: String) async -> Result<SafariPageSnapshot, any Error> {
        do { return .success(try await topSnapshot(tab: tab, origin: origin, controls: true)) } catch { return .failure(error) }
    }

    private func finish(_ phase: Phase, notice: Notice? = nil) {
        self.phase = phase
        self.notice = notice
    }

    private func emptyText(_ target: Target) -> String {
        switch target.kind {
        case .login: "No login matches \(target.frameOrigin). Add this website to a login in Prizm."
        case .otp: "No login for \(target.frameOrigin) has a one-time code."
        default: "Nothing to fill. Add an item of this kind in Prizm, or choose another kind."
        }
    }

    private static let suggestedBadge = "Suggested for this sign-in"
    static let maxPlaceholders = 6

    /// States that say why there is no list. They hold no vault value.
    private static func staysWhileListing(_ phase: Phase) -> Bool { [.busy, .locked, .notRunning, .bridgeFailed].contains(phase) }

    private static func row(_ value: SafariJSON, kind: SafariFillKind, first: Bool) -> Row? {
        guard let object = value.object, let id = object["id"]?.string, let title = object["title"]?.string,
              let requestID = object["requestID"]?.string else { return nil }
        let last4 = object["last4"]?.string.map { " •••• " + $0 } ?? ""
        let badge = object["suggested"]?.bool == true ? suggestedBadge
            : object["recent"]?.bool == true ? (kind == .otp ? "The login you just used" : "Last used here") : nil
        return Row(id: first ? id : kind.rawValue + ":" + id, itemID: id, kind: kind, title: title + last4, subtitle: object["subtitle"]?.string, requestID: requestID, badge: badge,
                   favorite: object["favorite"]?.bool == true, savedHost: object["host"]?.string,
                   sibling: object["sibling"]?.bool == true, signIn: object["signIn"]?.string,
                   passkey: object["passkey"]?.bool == true, keywords: (object["keywords"]?.array ?? []).prefix(16).compactMap(\.string))
    }

    static func hasCardFields(_ snapshot: SafariPageSnapshot) -> Bool {
        SafariPageAnalysis.entries(snapshot).contains { $0.key?.hasPrefix("cc-") == true }
    }

    /// Cards in a payment provider's frame: looked for only when a card is chosen and the
    /// page itself has no card fields, and filled only after the user confirms the frame by
    /// name. Frames answer within a short window; one that never answers is left out.
    private func chooseFrame(_ base: Target, top: SafariPageSnapshot, session: UInt64) async throws -> Target {
        let frames = try await frameSnapshots(tab: base.tab, origin: base.topOrigin, expected: top.frames.count + 1)
        try ensureLive(session)
        let others = Array(Set(SafariCardFrames.candidates(top: top, topOrigin: base.topOrigin, frames: frames).map(\.origin))).sorted()
        guard !others.isEmpty else {
            if !top.frames.isEmpty {
                hint = "Card fields inside an embedded payment frame need Prizm to have access to that frame’s website too: Safari Settings > Extensions > Prizm Safari AutoFill. Reload the page afterwards."
            }
            throw FillProblem(text: "No card fields are visible on this page.")
        }
        let labels = others.map { "Embedded frame from \($0)" } + ["Cancel"]
        let picked = await ask("The card fields are in an embedded payment frame. Fill the card there?", labels)
        try ensureLive(session)
        guard let picked, picked < labels.count - 1 else { throw FillProblem(text: "Not filled. Choose Refresh to pick again.") }
        let frameOrigin = others[picked]
        let confirmed = await ask("Send card details to \(frameOrigin), embedded in \(base.topOrigin)?", ["Allow", "Cancel"])
        try ensureLive(session)
        guard confirmed == 0 else { throw FillProblem(text: "Not filled. Choose Refresh to pick again.") }
        return Target(tab: base.tab, kind: base.kind, topOrigin: base.topOrigin, frameOrigin: frameOrigin, confirmHTTP: base.confirmHTTP)
    }

    private func request(_ action: String, _ target: Target, extra: [String: SafariJSON] = [:]) -> [String: SafariJSON] {
        var message: [String: SafariJSON] = [
            "action": .string(action), "origin": .string(target.frameOrigin), "topOrigin": .string(target.topOrigin),
            "kind": .string(target.kind.rawValue), "confirmHTTP": .bool(target.confirmHTTP), "confirmFrame": .bool(target.isFrame),
            "tabID": .number(Double(target.tab.rawValue % 1_000_000_000)), "frameID": .number(target.isFrame ? 1 : 0),
            "privateWindow": .bool(isPrivate),
        ]
        message.merge(extra) { _, new in new }
        return message
    }

    // MARK: - Filling

    /// Messages for a fill: page origin check, one app request (two when the grant is old or
    /// the target became a frame), one fill message; the page snapshot from opening is reused
    /// while fresh, since the script re-checks every element before writing.
    func choose(_ row: Row) async {
        // The row's current state decides, not the caller's copy: a used grant is never retried.
        guard !busy, let listed = targets[row.kind], let index = rows.firstIndex(where: { $0.id == row.id }), !rows[index].used else { return }
        let session = self.session
        busy = true
        defer { if session == self.session { busy = false } }
        let interval = signposter.beginInterval("fill")
        defer { signposter.endInterval("fill", interval) }
        // Each listed item is a one-use grant.
        rows[index].used = true
        do {
            if row.automatic != nil, let driver = dependencies.signIn {
                let result = await driver.start(itemID: row.itemID)
                try ensureLive(session)
                let started = result.active || ["clicked", "frame", "apple", "handover"].contains(result.code)
                // A refusal about the item itself falls back to the ordinary fill (it names the button).
                let fallback = ["reprompt", "hidden", "uri", "chain", "link"].contains(result.code)
                notice = Notice(text: result.text, isError: !started && !fallback)
                signInNotice = result.text
                if started { dependencies.dismiss(); return }
                // Nothing was sent for this row, so it can be chosen again.
                if result.code == "appBusy", let index = rows.firstIndex(where: { $0.id == row.id }) { rows[index].used = false }
                if !fallback { return }
            }
            var target = listed
            if target.kind == .card {
                let cached = cachedTop
                var top: SafariPageSnapshot
                if let cached { top = cached } else { top = try await readTop(target, session: session) }
                // A form rendered after the popover opened is not in the reused snapshot.
                if cached != nil, !Self.hasCardFields(top) { top = try await readTop(target, session: session) }
                if !Self.hasCardFields(top) { target = try await chooseFrame(target, top: top, session: session) }
            }
            if ![.login, .otp].contains(target.kind), [target.frameOrigin, target.topOrigin].contains(where: { $0.hasPrefix("http:") }) {
                let answer = await ask("This page is not encrypted (HTTP). Send details to \(target.frameOrigin) anyway?", ["Send over HTTP", "Cancel"])
                try ensureLive(session)
                guard answer == 0 else { throw FillProblem(text: "Not filled. Choose Refresh to pick again.") }
                target = Target(tab: target.tab, kind: target.kind, topOrigin: target.topOrigin, frameOrigin: target.frameOrigin, confirmHTTP: true)
            }
            if let secret = target.kind.sensitiveName {
                let question = "Fill the \(secret) from “\(row.title)” into \(target.frameOrigin)? The site can read it once filled."
                let answer = await ask(question, ["Fill \(secret)", "Cancel"])
                try ensureLive(session)
                guard answer == 0 else { throw FillProblem(text: "Not filled. Choose Refresh to pick again.") }
            }
            let reply: [String: SafariJSON]
            do {
                reply = try await askFill(for: row, target: target, session: session, retarget: target != listed)
            } catch is AppBusy {
                // The request never ran, so nothing is repeated: ask once more, after all checks.
                notice = Notice(text: "Prizm is busy. Trying again…", isError: false)
                reply = try await askFill(for: row, target: target, session: session, retarget: target != listed)
            }
            notice = nil
            guard reply["status"]?.string == "ok" else { return appStatus(reply["status"]?.string) }
            if let signIn = reply["signIn"]?.string {
                notice = Notice(text: signIn + ": choose that button on this page. On the sign-in page, Prizm lists that account first.", isError: false)
                return
            }
            var values: [String: String] = [:]
            for (key, value) in reply["fields"]?.object ?? [:] { if let text = value.string { values[key] = text } }
            try await apply(values, target: target, session: session)
            // A private window leaves no trace in the shared last-used dates.
            if target.kind == .login && !isPrivate { dependencies.recordUse(row.itemID) }
            notice = Notice(text: "Filled \(row.title).", isError: false)
            dependencies.dismiss()
        } catch let error where session != self.session {
            logger.debug("Fill ended, the popover closed: \(String(describing: type(of: error)), privacy: .public)")
        } catch is AppBusy {
            // Prizm never saw the grant, so the row can be chosen again.
            if let index = rows.firstIndex(where: { $0.id == row.id }) { rows[index].used = false }
            notice = Notice(text: Self.statusText("appBusy"), isError: true)
        } catch let problem as FillProblem {
            notice = Notice(text: problem.text, isError: true)
        } catch {
            appFailure(error)
        }
    }

    /// Prizm answered "appBusy": it did not run the request and never will.
    private struct AppBusy: Error {}

    /// One fill request, with every check before it: Safari's current origin, then a live grant.
    /// Values received after the popover closed are dropped here, never written.
    private func askFill(for row: Row, target: Target, session: UInt64, retarget: Bool) async throws -> [String: SafariJSON] {
        try await verify(target)
        try ensureLive(session)
        let requestID = try await grant(for: row, target: target, session: session, retarget: retarget)
        var extra: [String: SafariJSON] = ["itemID": .string(row.itemID), "requestID": .string(requestID)]
        if target.kind.sensitiveName != nil { extra["confirmSensitive"] = .bool(true) }
        let reply = try await dependencies.app.request(request("fill", target, extra: extra))
        try ensureLive(session)
        if reply["status"]?.string == "appBusy" { throw AppBusy() }
        return reply
    }

    /// The row's grant, renewed first when the app may already have expired it or the fill
    /// goes to a frame the list was not made for: the item is listed again for that target
    /// (whose page was just re-verified) and its new one-use grant is taken.
    private func grant(for row: Row, target: Target, session: UInt64, retarget: Bool) async throws -> String {
        if !retarget, let listedAt = listedAt[row.kind], dependencies.now() - listedAt < Self.grantRenewal {
            // The listed row, not the caller's copy: an earlier renewal replaced its grant.
            return rows.first(where: { $0.id == row.id })?.requestID ?? row.requestID
        }
        let reply = try await dependencies.app.request(request("summaries", target))
        try ensureLive(session)
        if reply["status"]?.string == "appBusy" { throw AppBusy() }
        guard reply["status"]?.string == "ok" else { throw FillProblem(text: Self.statusText(reply["status"]?.string)) }
        let fresh = (reply["items"]?.array ?? []).compactMap { Self.row($0, kind: row.kind, first: true) }
        guard let renewed = fresh.first(where: { $0.itemID == row.itemID }) else {
            throw FillProblem(text: "“\(row.title)” no longer matches this page. Choose Refresh.")
        }
        if !retarget {
            let grants = Dictionary(fresh.map { ($0.itemID, $0.requestID) }, uniquingKeysWith: { first, _ in first })
            rows = rows.map { listed in
                guard listed.kind == row.kind, let grant = grants[listed.itemID] else { return listed }
                var renewed = listed
                renewed.requestID = grant
                return renewed
            }
            listedAt[row.kind] = dependencies.now()
        }
        return renewed.requestID
    }

    struct FillProblem: Error { let text: String }

    /// The top page as last read, while fresh.
    private var cachedTop: SafariPageSnapshot? {
        guard let page, dependencies.now() - page.at < Self.snapshotReuse else { return nil }
        return page.snapshot
    }

    /// Reads the top page now.
    private func readTop(_ target: Target, session: UInt64) async throws -> SafariPageSnapshot {
        page = nil
        let top = try await topSnapshot(tab: target.tab, origin: target.topOrigin)
        try ensureLive(session)
        page = (top, dependencies.now())
        return top
    }

    /// Plans against a snapshot of the target document and sends exactly that plan. A reused
    /// snapshot can be out of date: the form rendered later (nothing to fill), or the page was
    /// replaced ("stale" or "gone", answered before anything is written). Then the page is read
    /// and planned once more. A fill that wrote anything, or got no answer, is never repeated.
    private func apply(_ values: [String: String], target: Target, session: UInt64) async throws {
        if target.isFrame {
            let top = try await topSnapshot(tab: target.tab, origin: target.topOrigin)
            try ensureLive(session)
            let frames = try await frameSnapshots(tab: target.tab, origin: target.topOrigin, expected: top.frames.count + 1)
            try ensureLive(session)
            guard let frame = SafariCardFrames.candidates(top: top, topOrigin: target.topOrigin, frames: frames)
                .first(where: { $0.origin == target.frameOrigin }) else { throw FillProblem(text: "The payment frame changed. Choose Refresh.") }
            // Card values only, ever, into a frame.
            guard values.keys.allSatisfy({ $0.hasPrefix("cc-") }) else { throw FillProblem(text: "Prizm fills only card fields in embedded frames.") }
            try await send(values, to: frame.snapshot, target: target, session: session)
            return
        }
        if let reused = cachedTop {
            do {
                return try await send(values, to: reused, target: target, session: session, rereads: true)
            } catch let stale as StaleSnapshot {
                logger.debug("Reused snapshot: \(stale.status, privacy: .public); reading the page again")
            }
        }
        let top = try await readTop(target, session: session)
        try await send(values, to: top, target: target, session: session)
    }

    private struct StaleSnapshot: Error { let status: String }
    /// A snapshot taken when the popover opened serves a fill this long.
    static let snapshotReuse: Duration = .seconds(10)

    /// `rereads`: the caller reads the page again when this snapshot turns out to be out of date.
    private func send(_ values: [String: String], to snapshot: SafariPageSnapshot, target: Target, session: UInt64,
                      rereads: Bool = false) async throws {
        switch SafariPageAnalysis.plan(values: values, snapshot: snapshot) {
        case .nothing where rereads: throw StaleSnapshot(status: "nothing to fill")
        case .nothing: throw FillProblem(text: "Nothing was filled: no visible matching fields here, or the page changed.")
        case .ambiguous:
            throw FillProblem(text: "This page’s ID box could mean more than one kind of number. Prizm filled nothing; type the \(target.kind.sensitiveName ?? "number") yourself.")
        case .fill(let assignments):
            let command = SafariFillCommand(document: snapshot.document, sequence: snapshot.sequence, assignments: assignments)
            let reply = target.isFrame
                ? try await dependencies.channel.sendToDocument(SafariPageMessage.fill, command.payload, to: target.tab,
                                                                expectedOrigin: target.topOrigin, timeout: dependencies.replyTimeout)
                : try await dependencies.channel.send(SafariPageMessage.fill, command.payload, to: target.tab,
                                                      expectedOrigin: target.topOrigin, timeout: dependencies.replyTimeout)
            try ensureLive(session)
            let result = SafariCommandResult(json: reply)
            switch result?.status {
            case "ok": page = nil   // The page changed by our own writes.
            case "stale" where rereads, "gone" where rereads: throw StaleSnapshot(status: result?.status ?? "")
            case "changed" where result?.applied.isEmpty == false:
                // The page reacted to a write by changing a later target: Prizm stopped there.
                throw FillProblem(text: "The page changed while Prizm was filling it, so Prizm stopped. Some fields may be filled; check them, then choose Refresh.")
            default: throw FillProblem(text: "The page changed before Prizm could fill it. Choose Refresh.")
            }
        }
    }

    // MARK: - Save Login and Generate Password

    func saveLogin() async {
        guard !busy else { return }
        let session = self.session
        busy = true
        defer { if session == self.session { busy = false } }
        do {
            let picked = try await loginTarget()
            try ensureLive(session)
            guard let base = picked else { return }
            let snapshot = try await topSnapshot(tab: base.tab, origin: base.topOrigin)
            try ensureLive(session)
            guard let read = SafariPageAnalysis.loginRead(snapshot) else {
                throw FillProblem(text: "Type your username and password into the page first, then choose Save Login.")
            }
            let command = SafariReadLoginCommand(document: snapshot.document, sequence: snapshot.sequence, elements: read.elements)
            let reply = try await dependencies.channel.send(SafariPageMessage.readLogin, command.payload, to: base.tab,
                                                            expectedOrigin: base.topOrigin, timeout: dependencies.replyTimeout)
            // Typed values read after the popover closed are dropped, never sent.
            try ensureLive(session)
            guard let result = SafariCommandResult(json: reply), result.status == "ok" else { throw FillProblem(text: "The page changed. Choose Save Login again.") }
            switch read.evaluate(result.values) {
            case .failure(.empty): throw FillProblem(text: "Type your username and password into the page first, then choose Save Login.")
            case .failure(.mismatch): throw FillProblem(text: "The new password and its confirmation differ on this page. Correct them, then choose Save Login.")
            case .failure(.tooLong): throw FillProblem(text: "This username or password is too long for Prizm to save.")
            case .success(let login):
                try await verify(base)
                try ensureLive(session)
                let answer = try await dependencies.app.request(request("save", base, extra: ["username": .string(login.username), "password": .string(login.password)]))
                try ensureLive(session)
                try saved(answer)
                notice = Notice(text: "Check Prizm’s Save Login window: nothing is saved until you confirm there.", isError: false)
                dependencies.dismiss()
            }
        } catch let error where session != self.session {
            logger.debug("Save Login ended, the popover closed: \(String(describing: type(of: error)), privacy: .public)")
        } catch SafariFillError.noAnswer {
            notice = Notice(text: "Prizm did not answer in time. If its Save Login window is not open, choose Save Login again.", isError: true)
        } catch let problem as FillProblem {
            notice = Notice(text: problem.text, isError: true)
        } catch {
            appFailure(error)
        }
    }

    func generatePassword() async {
        guard !busy else { return }
        let session = self.session
        busy = true
        defer { if session == self.session { busy = false } }
        do {
            let picked = try await loginTarget()
            try ensureLive(session)
            guard let base = picked else { return }
            let before = try await topSnapshot(tab: base.tab, origin: base.topOrigin)
            try ensureLive(session)
            let info = SafariPageAnalysis.signupInfo(before)
            var limits: [String: SafariJSON] = [:]
            if let rules = info?.rules { limits["rules"] = .string(rules) }
            if let min = info?.minLength { limits["minLength"] = .number(Double(min)) }
            if let max = info?.maxLength { limits["maxLength"] = .number(Double(max)) }
            let generated = try await dependencies.app.request(request("generate", base, extra: limits))
            guard generated["status"]?.string == "ok", let token = generated["saveToken"]?.string,
                  let password = generated["password"]?.string else {
                try ensureLive(session)
                return appStatus(generated["status"]?.string)
            }
            var username = ""
            var filled = false
            var fillProblem: String?
            do {
                // Closed meanwhile: nothing is written into the page, but the password still
                // reaches Prizm's save sheet below, so it is not lost.
                try ensureLive(session)
                let snapshot = try await topSnapshot(tab: base.tab, origin: base.topOrigin)
                try ensureLive(session)
                if let plan = SafariPageAnalysis.newPasswordPlan(password, snapshot: snapshot) {
                    let command = SafariFillCommand(document: snapshot.document, sequence: snapshot.sequence, assignments: plan.assignments)
                    let reply = try await dependencies.channel.send(SafariPageMessage.fill, command.payload, to: base.tab,
                                                                    expectedOrigin: base.topOrigin, timeout: dependencies.replyTimeout)
                    filled = SafariCommandResult(json: reply)?.status == "ok"
                    if filled, let user = plan.user, user.hasValue, session == self.session {
                        let read = SafariReadLoginCommand(document: snapshot.document, sequence: snapshot.sequence, elements: [user.element])
                        let values = try await dependencies.channel.send(SafariPageMessage.readLogin, read.payload, to: base.tab,
                                                                         expectedOrigin: base.topOrigin, timeout: dependencies.replyTimeout)
                        username = SafariCommandResult(json: values)?.values.first?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
                    }
                }
            } catch {
                // Prizm still opens the save sheet with this password; say why the page is empty.
                fillProblem = "The page changed while Prizm filled it."
                logger.error("Generated password not filled: \(String(describing: type(of: error)), privacy: .public)")
            }
            // Whatever happened on the page, the generated password must reach the save sheet:
            // a task of its own, so closing the popover does not cancel this request.
            let app = dependencies.app
            let message = request("save", base, extra: ["saveToken": .string(token), "username": .string(String(username.prefix(SafariSavePolicy.maxUsername)))])
            let answer: [String: SafariJSON]
            do { answer = try await Task { try await app.request(message) }.value } catch SafariFillError.noAnswer {
                answer = ["status": .string("appBusy")]
            }
            try ensureLive(session)
            if answer["status"]?.string == "locked" {
                throw FillProblem(text: filled ? "The page has the new password but Prizm locked and did not keep it. Unlock Prizm, then generate a new one."
                                               : Self.statusText("locked"))
            }
            guard answer["status"]?.string == "ok" else {
                let status = answer["status"]?.string
                let reason = status == "appBusy" ? "Prizm is busy." : Self.statusText(status)
                throw FillProblem(text: reason + " Prizm keeps the generated password for 5 minutes and opens its Save Login window as soon as it can.")
            }
            notice = Notice(text: filled ? "Filled a new password. Save it in Prizm’s Save Login window, then submit the page."
                                         : [fillProblem, "No new-password box could take it. Save it in Prizm’s window, where you can copy it."].compactMap { $0 }.joined(separator: " "),
                            isError: !filled)
            if filled { dependencies.dismiss() }
        } catch let error where session != self.session {
            logger.debug("Generate Password ended, the popover closed: \(String(describing: type(of: error)), privacy: .public)")
        } catch let problem as FillProblem {
            notice = Notice(text: problem.text, isError: true)
        } catch {
            appFailure(error)
        }
    }

    /// Top frame of an http(s) page; HTTP asks first (the save sheet warns again).
    private func loginTarget() async throws -> Target? {
        guard let tab = await dependencies.channel.activeTab(), let info = await dependencies.channel.info(of: tab), let origin = info.origin else {
            throw FillProblem(text: "Open a web page first.")
        }
        isPrivate = info.isPrivate
        var confirmHTTP = false
        if origin.hasPrefix("http:") {
            if Self.insecure(origin) {
                guard await ask("This page is not encrypted (HTTP). Others on the network can see what is sent. Continue?", ["Continue over HTTP", "Cancel"]) == 0 else {
                    notice = Notice(text: "Cancelled. Nothing was read.", isError: false)
                    return nil
                }
            }
            confirmHTTP = true
        }
        return Target(tab: tab, kind: .login, topOrigin: origin, frameOrigin: origin, confirmHTTP: confirmHTTP)
    }

    private func saved(_ answer: [String: SafariJSON]) throws {
        guard answer["status"]?.string == "ok" else { throw FillProblem(text: Self.statusText(answer["status"]?.string)) }
    }

    // MARK: - Shared

    /// Safari, not the page, must still report the same origin before values go anywhere.
    private func verify(_ target: Target) async throws {
        guard let info = await dependencies.channel.info(of: target.tab), info.origin == target.topOrigin else {
            throw FillProblem(text: "The page changed. Choose Refresh.")
        }
    }

    private func topSnapshot(tab: SafariTabID, origin: String, controls: Bool = false) async throws -> SafariPageSnapshot {
        let reply = try await dependencies.channel.send(SafariPageMessage.snapshot, SafariSnapshotRequest(controls: controls).payload,
                                                        to: tab, expectedOrigin: origin, timeout: dependencies.replyTimeout)
        guard let object = reply["snapshot"]?.object, let snapshot = await SafariPageSnapshot.decode(object),
              snapshot.isTop, snapshot.scriptOrigin == origin else { throw SafariPageChannelError.malformedReply }
        return snapshot
    }

    private func frameSnapshots(tab: SafariTabID, origin: String, expected: Int) async throws -> [SafariPageSnapshot] {
        let replies = try await dependencies.channel.broadcast(SafariPageMessage.snapshot, SafariSnapshotRequest().payload, to: tab,
                                                               expectedOrigin: origin, window: dependencies.frameWindow, expected: expected)
        return replies.compactMap { $0["snapshot"]?.object.flatMap(SafariPageSnapshot.init(json:)) }.filter { !$0.isTop }
    }

    static func insecure(_ origin: String) -> Bool {
        guard let parts = URLComponents(string: origin), parts.scheme == "http" else { return false }
        return !["localhost", "127.0.0.1", "[::1]", "::1"].contains(parts.host ?? "")
    }

    static func statusText(_ status: String?) -> String {
        switch status {
        case "locked": "Prizm is locked, so nothing was kept. Unlock Prizm, then try again."
        case "unavailable": "Prizm is not running. Open it and unlock your vault."
        case "untrusted": "Prizm could not be verified. Install Prizm and its Safari extension from the same signed build."
        case "readOnly": "Prizm is offline and read-only. Nothing was saved. Connect, sync and try again."
        case "unsatisfiable": "Prizm cannot make a password that meets this page’s rules. Nothing was filled."
        case "appBusy": "Prizm is busy, so nothing was done. Try again in a moment."
        case "noAnswer": "Prizm did not answer in time, so nothing was filled. Choose Refresh, then try again."
        case "busy": "Several Save Login windows are waiting in Prizm. Finish those, then try again."
        default: "Prizm refused the request. Choose Refresh; if it repeats, reload the page."
        }
    }

    private func appStatus(_ status: String?) {
        switch status {
        case "locked": phase = .locked; scheduleRetry()
        case "unavailable": phase = dependencies.bridgeProblem() ? .bridgeFailed : .notRunning; scheduleRetry()
        case "untrusted": phase = .untrusted
        // While listing: say so and ask again. An action on a shown list only gets a notice.
        case "appBusy" where listingPhase, "noAnswer" where listingPhase: phase = .busy; scheduleRetry()
        default: notice = Notice(text: Self.statusText(status), isError: true); if listingPhase { phase = .ready }
        }
    }

    private var listingPhase: Bool { isListing || phase == .loading || phase == .busy }

    private func appFailure(_ error: any Error) {
        switch error {
        case SafariFillError.unavailable: appStatus("unavailable")
        case SafariFillError.untrusted: appStatus("untrusted")
        case SafariFillError.invalid: appStatus("rejected")
        case let channel as SafariPageChannelError:
            notice = Notice(text: channel == .noAccess ? "Prizm has no access to this website." : "The page changed. Choose Refresh.", isError: true)
            if listingPhase { phase = .ready }
        case SafariFillError.noAnswer: appStatus("noAnswer")
        default:
            logger.error("App request failed: \(String(describing: type(of: error)), privacy: .public)")
            appStatus("rejected")
        }
    }

    /// While the popover stays open, wait for Prizm to start, unlock or catch up.
    private func scheduleRetry() {
        let now = ContinuousClock.now
        if retryUntil == nil { retryUntil = now + dependencies.retryLimit }
        guard let until = retryUntil, now < until else { retryUntil = nil; return }
        let interval = dependencies.retryInterval
        retry?.cancel()
        retry = Task { [weak self] in
            do { try await Task.sleep(for: interval) } catch { return }   // Cancelled: closed or refreshed.
            guard let self, !Task.isCancelled else { return }
            // No longer the waiting retry: the listing it starts must not cancel this very task.
            self.retry = nil
            await self.refresh()
        }
    }

    func openPrizm() {
        dependencies.openApp()
        retryUntil = ContinuousClock.now + dependencies.retryLimit
        scheduleRetry()
    }

    func openExtensionSettings() { dependencies.openExtensionSettings() }

    /// "Reload Page" in the reload-required state. That page has no Prizm script (it was open
    /// before access was granted), so no message can reach it; Safari's own reload can, and the
    /// script loads with the new page. The popover then closes: its contents describe the old
    /// page. A failure stays in the popover so the user knows to reload by hand.
    func reloadPage() async {
        let session = self.session
        do {
            guard let tab else { throw SafariPageChannelError.noPage }
            try await dependencies.channel.reload(tab)
            guard session == self.session else { return }
            dependencies.dismiss()
        } catch {
            // Only the error's type: nothing about the page goes to the log.
            logger.error("Page reload failed: \(String(describing: type(of: error)), privacy: .public)")
            guard session == self.session else { return }
            notice = Notice(text: "Safari couldn’t reload this page. Reload it yourself (Command-R), then open Prizm again.", isError: true)
        }
    }

    // MARK: - Questions

    private func ask(_ message: String, _ choices: [String]) async -> Int? {
        answer(nil)
        return await withCheckedContinuation { continuation in
            promptAnswer = continuation
            prompt = Prompt(message: message, choices: choices)
        }
    }

    /// The user's choice by index; nil cancels.
    func answer(_ index: Int?) {
        guard let continuation = promptAnswer else { prompt = nil; return }
        promptAnswer = nil
        let choices = prompt?.choices.count ?? 0
        prompt = nil
        continuation.resume(returning: index.flatMap { $0 >= 0 && $0 < choices ? $0 : nil })
    }
}

extension SafariPopoverModel.Row {
    /// What a search looks at: title, user name or detail, provider, saved hosts and tags.
    nonisolated var searchTexts: [String] { [title, subtitle ?? "", signIn ?? "", savedHost ?? ""] + keywords }
}

/// The popover's search: every word must occur somewhere in a row. Uses the app search's own
/// folding, so case, accents, width, kana and Korean initial consonants ("ㄱㅁ" finds "국민")
/// behave the same in both.
nonisolated struct SafariRowFilter: Sendable {
    private nonisolated struct Word: Sendable {
        let bytes: [UInt8]
        let initials: [UInt8]?
        /// Full syllables of the word, which must match exactly even in an initials search.
        let syllables: [Range<Int>]
    }
    private let words: [Word]

    /// Nil when there is nothing to search for.
    init?(_ text: String) {
        words = SearchFolding.fold(String(text.prefix(512))).split(separator: " ").map { part in
            let bytes = Array(part.utf8)
            guard SearchFolding.containsInitialConsonant(String(part)) else { return Word(bytes: bytes, initials: nil, syllables: []) }
            return Word(bytes: bytes, initials: SearchFolding.initialConsonantProjection(bytes) ?? bytes,
                        syllables: SearchFolding.syllableRanges(bytes))
        }
        if words.isEmpty { return nil }
    }

    func matching(_ rows: [(id: String, texts: [String])]) -> Set<String> {
        var found: Set<String> = []
        for row in rows {
            if Task.isCancelled { break }
            if matches(row.texts) { found.insert(row.id) }
        }
        return found
    }

    func matches(_ texts: [String]) -> Bool {
        // The separator never occurs in folded text, so no word matches across two fields.
        var folded: [UInt8] = []
        for text in texts where !text.isEmpty {
            folded += SearchFolding.foldedBytes(text)
            folded.append(SearchFolding.fieldSeparator)
        }
        let initials = words.contains { $0.initials != nil } ? SearchFolding.initialConsonantProjection(folded) ?? folded : folded
        return words.allSatisfy { contains($0, folded: folded, initials: initials) }
    }

    private func contains(_ word: Word, folded: [UInt8], initials: [UInt8]) -> Bool {
        guard let needle = word.initials else { return SearchFolding.find(word.bytes, in: folded) != nil }
        var from = 0
        while let offset = SearchFolding.find(needle, in: initials, from: from) {
            if word.syllables.allSatisfy({ range in
                folded[(offset + range.lowerBound)..<(offset + range.upperBound)].elementsEqual(word.bytes[range])
            }) { return true }
            from = offset + 1
        }
        return false
    }
}
