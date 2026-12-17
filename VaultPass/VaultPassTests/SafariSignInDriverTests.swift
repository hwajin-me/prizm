import XCTest
@testable import VaultPass

/// A scripted Safari: tabs in windows, each showing a `SignInPage` with a document token.
/// Commands are honoured only for the latest snapshot of the current document, as the content
/// script does. Press handlers navigate, open or close tabs.
@MainActor
final class FakeSafari: SafariPageChannel {
    final class Tab {
        var url: URL
        var page: SignInPage?
        var accessible: Bool
        var document: String
        var sequence = 0
        var onPress: [Int: () -> Void] = [:]
        var filled: [Int: String] = [:]
        init(url: URL, page: SignInPage?, accessible: Bool, document: String) {
            self.url = url; self.page = page; self.accessible = accessible; self.document = document
        }
    }
    private(set) var tabsByID: [SafariTabID: Tab] = [:]
    private var windowTabs: [SafariWindowID: [SafariTabID]] = [:]
    private var documents = 0
    /// Every command: name, tab, origin of the page it reached.
    private(set) var commands: [(name: String, tab: UInt64, origin: String)] = []
    var onInfo: (@MainActor () async -> Void)?

    @discardableResult
    func open(_ id: UInt64, window: UInt64 = 1, url: String, page: SignInPage?, accessible: Bool = true) -> Tab {
        documents += 1
        let tab = Tab(url: URL(string: url)!, page: page, accessible: accessible, document: "document-\(documents)")
        tabsByID[SafariTabID(rawValue: id)] = tab
        windowTabs[SafariWindowID(rawValue: window), default: []].append(SafariTabID(rawValue: id))
        return tab
    }
    func navigate(_ id: UInt64, url: String, page: SignInPage?, accessible: Bool = true) {
        guard let tab = tabsByID[SafariTabID(rawValue: id)] else { return }
        documents += 1
        tab.url = URL(string: url)!; tab.page = page; tab.accessible = accessible
        tab.document = "document-\(documents)"; tab.sequence = 0; tab.onPress = [:]
    }
    func close(_ id: UInt64) {
        tabsByID[SafariTabID(rawValue: id)] = nil
        for key in windowTabs.keys { windowTabs[key]?.removeAll { $0.rawValue == id } }
    }
    func tab(_ id: UInt64) -> Tab? { tabsByID[SafariTabID(rawValue: id)] }

    func activeTab() async -> SafariTabID? { tabsByID.keys.min { $0.rawValue < $1.rawValue } }
    func tabs(in window: SafariWindowID) async -> [SafariTabID] { windowTabs[window] ?? [] }
    func windows() async -> [SafariWindowID] { Array(windowTabs.keys) }
    func window(of tab: SafariTabID) async -> SafariWindowID? { windowTabs.first { $0.value.contains(tab) }?.key }
    func info(of tab: SafariTabID) async -> SafariPageInfo? {
        if let hook = onInfo { onInfo = nil; await hook() }
        guard let page = tabsByID[tab], page.accessible else { return nil }
        return SafariPageInfo(url: page.url, isPrivate: false, isActive: true)
    }
    func send(_ name: String, _ payload: [String: SafariJSON], to tab: SafariTabID, expectedOrigin: String?,
              timeout: Duration) async throws -> [String: SafariJSON] {
        guard let page = tabsByID[tab] else { throw SafariPageChannelError.noPage }
        guard page.accessible else { throw SafariPageChannelError.noAccess }
        let origin = SafariPageInfo(url: page.url, isPrivate: false, isActive: true).origin ?? ""
        if let expectedOrigin, expectedOrigin != origin { throw SafariPageChannelError.navigated }
        commands.append((name, tab.rawValue, origin))
        guard let content = page.page else { throw SafariPageChannelError.timeout }
        if name == SafariPageMessage.snapshot {
            page.sequence += 1
            // As vaultpass-page.js answers: the snapshot is one value of the reply.
            return ["status": .string("ok"), "isTop": .bool(true),
                    "snapshot": .object(content.json(document: page.document, sequence: page.sequence))]
        }
        guard payload["document"]?.string == page.document, payload["sequence"]?.index == page.sequence else { return ["status": .string("stale")] }
        if name == SafariPageMessage.fill {
            var applied: [SafariJSON] = []
            for item in payload["assignments"]?.array ?? [] {
                guard let object = item.object, let element = object["element"]?.index, let value = object["value"]?.string else { continue }
                page.filled[element] = value
                applied.append(.number(Double(element)))
            }
            return ["status": .string("ok"), "applied": .array(applied)]
        }
        guard name == SafariPageMessage.press, let element = payload["element"]?.index else { return ["status": .string("invalid")] }
        page.onPress[element]?()
        return ["status": .string("ok"), "applied": .array([.number(Double(element))])]
    }
    func reload(_ tab: SafariTabID) async throws {
        guard tabsByID[tab] != nil else { throw SafariPageChannelError.noPage }
    }
    func events() -> AsyncStream<SafariPageEvent> { AsyncStream { $0.finish() } }
}

@MainActor
final class SafariSignInDriverTests: XCTestCase {
    private let shop = "https://shop.test"
    private let google = "https://accounts.google.com"
    private var safari: FakeSafari!
    private var log: [[String: SafariJSON]] = []
    private var clock = Date(timeIntervalSince1970: 1_000)
    /// The fake VaultPass app; tests replace it. Set up per test by `setUpSafari()` (XCTest's own
    /// setUp is nonisolated, this class is main-actor isolated).
    private var app: @MainActor ([String: SafariJSON]) async -> [String: SafariJSON] = { _ in [:] }

    private func setUpSafari() {
        safari = FakeSafari()
        log = []
        clock = Date(timeIntervalSince1970: 1_000)
        app = { [unowned self] request in self.defaultReply(request) }
    }

    private func defaultReply(_ request: [String: SafariJSON]) -> [String: SafariJSON] {
        switch request["action"]?.string {
        case "signInStart": return ["status": .string("ok"), "flow": .string("F1"), "provider": .string("google"), "otp": .bool(false)]
        case "signInStep":
            let password = request["step"]?.string == "password"
            return ["status": .string("ok"), "fields": .object(password ? ["current-password": .string("pw-1"), "username": .string("alice@example.com")]
                                                                     : ["username": .string("alice@example.com")])]
        case "signInOptions":
            return ["status": .string("ok"), "items": .array([.object(["id": .string("site"), "provider": .string("google"), "ready": .bool(true)]),
                                                              .object(["id": .string("locked"), "ready": .bool(false), "reason": .string("reprompt")])])]
        default: return ["status": .string("ok")]
        }
    }

    private func driver() -> SafariSignInDriver {
        SafariSignInDriver(channel: safari, request: { [unowned self] request in
            self.log.append(request)
            return await self.app(request)
        }, now: { [unowned self] in self.clock }, sleep: { [unowned self] seconds in
            self.clock.addTimeInterval(seconds)
            await Task.yield()
        })
    }
    private var actions: [String] {
        log.map { r in [r["action"]?.string, r["step"]?.string, r["outcome"]?.string].compactMap { $0 }.joined(separator: ":") }
    }
    private func siteWithButton(onPress: @escaping () -> Void = {}) {
        var page = SignInPage(shop)
        let button = page.control("Sign in with Google")
        safari.open(1, url: shop + "/login", page: page).onPress[button] = onPress
    }
    private func run(_ driver: SafariSignInDriver, item: String = "site") async -> SafariSignInStatus {
        _ = await driver.options(for: SafariTabID(rawValue: 1))
        let started = await driver.start(itemID: item)
        await driver.waitUntilIdle()
        return driver.status ?? started
    }
    private func identifierPage(onNext: @escaping () -> Void, tab: UInt64 = 1) {
        var page = SignInPage(google)
        page.field("email", autocomplete: "username", form: nil)
        let next = page.control("Next")
        safari.navigate(tab, url: google + "/v3/signin/identifier", page: page)
        safari.tab(tab)?.onPress[next] = onNext
    }
    private func passwordPage(_ path: String, onNext: @escaping () -> Void) {
        var page = SignInPage(google, text: "alice@example.com")
        page.field("password", autocomplete: "current-password", form: nil)
        let next = page.control("Next")
        safari.navigate(1, url: google + path, page: page)
        safari.tab(1)?.onPress[next] = onNext
    }

    func testOptionsComeFromVaultPassForTheTabsOrigin() async {
        setUpSafari()
        siteWithButton()
        let options = await driver().options(for: SafariTabID(rawValue: 1))
        XCTAssertEqual(options["site"], SafariSignInOption(provider: .google, ready: true, reason: nil))
        XCTAssertEqual(options["locked"], SafariSignInOption(provider: nil, ready: false, reason: "reprompt"))
        XCTAssertEqual(log.first?["origin"], .string(shop))
    }

    func testFullSignInReleasesOneValuePerStepToTheProviderOnly() async {
        setUpSafari()
        siteWithButton { [unowned self] in
            self.identifierPage { [unowned self] in
                self.passwordPage("/challenge/pwd") { [unowned self] in self.safari.navigate(1, url: self.shop + "/home", page: SignInPage(self.shop)) }
            }
        }
        let status = await run(driver())
        XCTAssertEqual(status.code, "success")
        XCTAssertTrue(status.ok)
        XCTAssertEqual(actions, ["signInOptions", "signInStart", "signInStep:username", "signInCheck:username",
                                 "signInStep:password", "signInCheck:password", "signInEnd:success"])
        XCTAssertTrue(log.filter { $0["action"]?.string == "signInStep" }.allSatisfy { $0["origin"] == .string(google) })
        // The starting site received snapshots and one press, never a fill.
        XCTAssertFalse(safari.commands.contains { $0.origin == shop && $0.name == SafariPageMessage.fill })
        XCTAssertEqual(safari.commands.filter { $0.origin == google && $0.name == SafariPageMessage.fill }.count, 2)
    }

    func testConsentStopsWithoutReleasingAnything() async {
        setUpSafari()
        siteWithButton { [unowned self] in
            var page = SignInPage(self.google, text: "Shop wants to access your Google Account")
            page.field("password", form: nil)
            page.control("Allow")
            self.safari.navigate(1, url: self.google + "/signin/oauth/consent", page: page)
        }
        let status = await run(driver())
        XCTAssertEqual(status.code, "consent")
        XCTAssertFalse(actions.contains { $0.hasPrefix("signInStep") })
        XCTAssertEqual(actions.last, "signInEnd:stopped")
    }

    func testTheSameStepIsNeverTriedTwice() async {
        setUpSafari()
        func again(_ path: String) { passwordPage(path) { again(path + "/again") } }
        siteWithButton { again("/challenge/pwd") }
        let status = await run(driver())
        XCTAssertEqual(status.code, "again")
        XCTAssertEqual(actions.filter { $0 == "signInStep:password" }.count, 1)
    }

    func testTheOneProviderWindowIsBoundOnce() async {
        setUpSafari()
        siteWithButton { [unowned self] in
            self.safari.open(2, window: 2, url: self.google + "/v3/signin/identifier", page: nil)
            self.identifierPage(onNext: { [unowned self] in self.safari.close(2) }, tab: 2)
        }
        let status = await run(driver())
        XCTAssertEqual(status.code, "closed")
        let binds = log.filter { $0["action"]?.string == "signInBind" }
        XCTAssertEqual(binds.map { [$0["tabID"]?.index, $0["childTabID"]?.index] }, [[1, 2]])
        XCTAssertEqual(log.filter { $0["action"]?.string == "signInStep" }.map { $0["tabID"]?.index }, [2])
    }

    func testAmbiguousWindowsStopWithoutBinding() async {
        setUpSafari()
        // Two provider windows, or a provider window next to another new tab: never guess.
        for extra in [google + "/v3/signin/identifier", "https://news.test"] {
            setUpSafari()
            siteWithButton { [unowned self] in
                self.safari.open(2, window: 2, url: self.google + "/v3/signin/identifier", page: SignInPage(self.google))
                self.safari.open(3, window: 3, url: extra, page: nil)
            }
            let status = await run(driver())
            XCTAssertEqual(status.code, "windows", extra)
            XCTAssertFalse(actions.contains { $0.hasPrefix("signInBind") || $0.hasPrefix("signInStep") }, extra)
        }
    }

    func testAProviderPageReturningToAnotherSiteStops() async {
        setUpSafari()
        siteWithButton { [unowned self] in
            var page = SignInPage(self.google)
            page.field("email", autocomplete: "username", form: nil)
            page.control("Next")
            self.safari.navigate(1, url: self.google + "/o/oauth2/auth?client_id=1&redirect_uri=https%3A%2F%2Fevil.test%2Fcb", page: page)
        }
        let status = await run(driver())
        XCTAssertEqual(status.code, "wrongSite")
        XCTAssertFalse(actions.contains { $0.hasPrefix("signInStep") })
    }

    func testVaultPassMustConfirmTheFlowRightBeforeEveryFill() async {
        setUpSafari()
        siteWithButton { [unowned self] in self.identifierPage { } }
        app = { [unowned self] request in
            request["action"]?.string == "signInCheck" ? ["status": .string("locked")] : self.defaultReply(request)
        }
        let status = await run(driver())
        XCTAssertEqual(status.code, "locked")
        XCTAssertFalse(safari.commands.contains { $0.name == SafariPageMessage.fill })
        XCTAssertTrue(safari.tab(1)?.filled.isEmpty ?? false)
    }

    func testCancelWhileStartingEndsTheNewFlowAndPressesNothing() async {
        setUpSafari()
        let driver = driver()
        siteWithButton()
        app = { [unowned self] request in
            if request["action"]?.string == "signInStart" { await driver.cancel() }
            return self.defaultReply(request)
        }
        _ = await driver.options(for: SafariTabID(rawValue: 1))
        let status = await driver.start(itemID: "site")
        XCTAssertEqual(status.code, "cancelled")
        XCTAssertFalse(driver.isRunning)
        XCTAssertEqual(actions.suffix(2), ["signInStart", "signInEnd:cancelled"])
        XCTAssertFalse(safari.commands.contains { $0.name == SafariPageMessage.press })
    }

    func testCancelAfterReleaseNeverFills() async {
        setUpSafari()
        let driver = driver()
        siteWithButton { [unowned self] in self.identifierPage { } }
        app = { [unowned self] request in
            if request["action"]?.string == "signInStep" {
                // The cancel lands during the last origin check, after the value was released.
                self.safari.onInfo = { await driver.cancel() }
            }
            return self.defaultReply(request)
        }
        let status = await run(driver)
        XCTAssertEqual(status.code, "cancelled")
        XCTAssertTrue(safari.tab(1)?.filled.isEmpty ?? false)
        XCTAssertFalse(safari.commands.contains { $0.name == SafariPageMessage.fill })
    }

    func testANewerFlowIsNeitherFilledNorEndedByTheOlderOne() async {
        setUpSafari()
        let driver = driver()
        var starts = 0
        siteWithButton { [unowned self] in self.identifierPage { } }
        var second = SignInPage(shop)
        second.control("Sign in with Google")
        safari.open(5, url: shop + "/login", page: second)
        app = { [unowned self] request in
            switch request["action"]?.string {
            case "signInStart":
                starts += 1
                return ["status": .string("ok"), "flow": .string("F\(starts)"), "provider": .string("google")]
            case "signInStep" where request["flow"] == .string("F1"):
                _ = await driver.options(for: SafariTabID(rawValue: 5))
                _ = await driver.start(itemID: "site")
            default: break
            }
            return self.defaultReply(request)
        }
        _ = await driver.options(for: SafariTabID(rawValue: 1))
        _ = await driver.start(itemID: "site")
        for _ in 0..<200 where starts < 2 { await Task.yield() }
        for _ in 0..<50 { await Task.yield() }
        XCTAssertEqual(log.filter { $0["action"]?.string == "signInEnd" }.map { $0["flow"]?.string }, ["F1"])
        XCTAssertTrue(safari.tab(1)?.filled.isEmpty ?? false)
        XCTAssertTrue(driver.isRunning)
        await driver.cancel()
        await driver.waitUntilIdle()
    }

    func testRefusalsAndWebsiteAccess() async {
        setUpSafari()
        // No options call first: nothing to start.
        var status = await driver().start(itemID: "site")
        XCTAssertEqual(status.code, "rejected")
        // VaultPass refuses the item.
        siteWithButton()
        app = { _ in ["status": .string("reprompt")] }
        status = await run(driver())
        XCTAssertEqual(status.code, "reprompt")
        // No button: nothing clicked, flow ended.
        app = { [unowned self] request in self.defaultReply(request) }
        log = []
        safari.navigate(1, url: shop + "/login", page: SignInPage(shop))
        status = await run(driver())
        XCTAssertEqual(status.code, "none")
        XCTAssertEqual(actions.last, "signInEnd:stopped")
        // The provider's site is not allowed yet: a clear instruction, no step.
        log = []
        siteWithButton { [unowned self] in self.safari.navigate(1, url: self.google + "/v3/signin/identifier", page: nil, accessible: false) }
        status = await run(driver())
        XCTAssertEqual(status.code, "websiteAccess")
        XCTAssertTrue(status.text.contains("accounts.google.com"))
        XCTAssertFalse(actions.contains { $0.hasPrefix("signInStep") })
    }

    func testLookAlikeOriginsNeverGetAStepAndTheFlowExpires() async {
        setUpSafari()
        siteWithButton { [unowned self] in
            var page = SignInPage("https://accounts.google.com.evil.test")
            page.field("password", form: nil)
            page.control("Next")
            self.safari.navigate(1, url: "https://accounts.google.com.evil.test/signin", page: page)
        }
        let status = await run(driver())
        XCTAssertEqual(status.code, "expired")
        XCTAssertFalse(actions.contains { $0.hasPrefix("signInStep") })
        XCTAssertEqual(actions.last, "signInEnd:failed")
    }

    func testLockAndTruncatedPagesStop() async {
        setUpSafari()
        siteWithButton { [unowned self] in self.identifierPage { } }
        app = { [unowned self] request in request["action"]?.string == "signInStep" ? ["status": .string("locked")] : self.defaultReply(request) }
        var status = await run(driver())
        XCTAssertEqual(status.code, "locked")
        XCTAssertFalse(safari.commands.contains { $0.name == SafariPageMessage.fill })
        app = { [unowned self] request in self.defaultReply(request) }
        log = []
        siteWithButton { [unowned self] in
            var page = SignInPage(self.google)
            page.field("password", form: nil)
            page.control("Next")
            page.truncated = true
            self.safari.navigate(1, url: self.google + "/challenge/pwd", page: page)
        }
        status = await run(driver())
        XCTAssertEqual(status.code, "unknown")
        XCTAssertFalse(actions.contains { $0.hasPrefix("signInStep") })
    }

    /// An item that only names its provider: VaultPass presses the button once and stops there.
    func testAProviderWithoutALinkedLoginIsPressedAndHandedOver() async {
        setUpSafari()
        var presses = 0
        var page = SignInPage(shop)
        let button = page.control("Log in with Okta")
        safari.open(1, url: shop + "/login", page: page).onPress[button] = { presses += 1 }
        app = { [unowned self] request in
            request["action"]?.string == "signInStart"
                ? ["status": .string("ok"), "flow": .string("F1"), "provider": .string("okta"), "fills": .bool(false)] : self.defaultReply(request)
        }
        let status = await run(driver())
        XCTAssertEqual(status.code, "handover")
        XCTAssertEqual(presses, 1)
        XCTAssertFalse(actions.contains { $0.hasPrefix("signInStep") })
        XCTAssertFalse(safari.commands.contains { $0.name == SafariPageMessage.fill })
        XCTAssertEqual(actions.last, "signInEnd:stopped")
    }

    /// Slack and X are providers themselves and also offer "Sign in with Google".
    func testASiteThatIsAProviderCanStartWithAnotherOne() async {
        setUpSafari()
        var page = SignInPage("https://slack.com")
        let button = page.control("Sign in with Google")
        safari.open(1, url: "https://slack.com/signin", page: page).onPress[button] = { [unowned self] in self.identifierPage { } }
        let started = await run(driver())
        XCTAssertNotEqual(started.code, "rejected")
        XCTAssertEqual(log.first { $0["action"]?.string == "signInStep" }?["origin"], .string(google))
        // But never with itself.
        setUpSafari()
        safari.open(1, url: google + "/signin", page: SignInPage(google))
        let own = await run(driver())
        XCTAssertEqual(own.code, "rejected")
        XCTAssertFalse(safari.commands.contains { $0.name == SafariPageMessage.press })
    }
}
