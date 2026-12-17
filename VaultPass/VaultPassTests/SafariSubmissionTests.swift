import XCTest
@testable import VaultPass

/// Automatic Save/Update prompts, sign-in frames, multi-step sign-ins and auto-submit: the
/// decisions as pure functions, and the extension's watchers against a fake Safari and app.
/// Nothing here touches Safari, the socket or the user's settings.
final class SafariSubmissionTests: XCTestCase {
    private typealias F = SafariSnapshotFixture

    private static func reply(origin: String = "https://shop.test", trigger: String = "submit", confirmed: Bool = true,
                              age: Double = 500, username: String = "ann", passwords: [(String, String)] = [("pw", "current-password")],
                              isTop: Bool = true) -> [String: SafariJSON] {
        let values: [SafariJSON] = passwords.map { .object(["value": .string($0.0), "autocomplete": .string($0.1)]) }
        return ["status": .string("ok"), "isTop": .bool(isTop),
                "submission": .object(["origin": .string(origin), "trigger": .string(trigger), "confirmed": .bool(confirmed),
                                       "age": .number(age), "username": .string(username), "passwords": .array(values)])]
    }

    // MARK: - Captured submissions

    func testSubmissionIsReadWithinBoundsOnly() throws {
        let read = try XCTUnwrap(SafariSubmission(reply: Self.reply()))
        XCTAssertEqual(read.origin, "https://shop.test")
        XCTAssertEqual(read.trigger, .submit)
        XCTAssertTrue(read.confirmed)
        XCTAssertEqual(read.age, 0.5, accuracy: 0.001)
        XCTAssertEqual(read.passwords.map(\.value), ["pw"])
        XCTAssertTrue(read.fromTop)
        XCTAssertNil(SafariSubmission(reply: ["status": .string("none"), "isTop": .bool(true)]))
        let refused: [[String: SafariJSON]] = [
            Self.reply(origin: "https://shop.test/login"), Self.reply(origin: "http://shop.test"), Self.reply(trigger: "magic"),
            Self.reply(age: -1), Self.reply(passwords: []), Self.reply(passwords: [("", "")]),
            Self.reply(passwords: Array(repeating: ("pw", ""), count: 4)),
            Self.reply(passwords: [(String(repeating: "x", count: SafariSavePolicy.maxPassword + 1), "")]),
        ]
        for reply in refused { XCTAssertNil(SafariSubmission(reply: reply)) }
        XCTAssertNotNil(SafariSubmission(reply: Self.reply(origin: "http://localhost:8080")), "HTTP on this computer")
    }

    func testVerdict() throws {
        func verdict(_ reply: [String: SafariJSON], top: String? = "https://shop.test", isPrivate: Bool = false,
                     navigated: Bool = false) throws -> SafariSubmissionPolicy.Verdict {
            SafariSubmissionPolicy.verdict(try XCTUnwrap(SafariSubmission(reply: reply)), topOrigin: top, isPrivate: isPrivate, navigated: navigated)
        }
        XCTAssertEqual(try verdict(Self.reply()), .offer)
        XCTAssertEqual(try verdict(Self.reply(), isPrivate: true), .drop, "Never for private windows")
        XCTAssertEqual(try verdict(Self.reply(age: 31_000)), .drop, "Older than 30 s")
        XCTAssertEqual(try verdict(Self.reply(origin: "https://evil.test")), .drop, "The top frame must be the tab's page")
        XCTAssertEqual(try verdict(Self.reply(origin: "https://id.test", isTop: false)), .offer, "A frame keeps its own origin")
        XCTAssertEqual(try verdict(Self.reply(trigger: "click", confirmed: false)), .hold)
        XCTAssertEqual(try verdict(Self.reply(trigger: "click", confirmed: false), navigated: true), .offer, "The navigation confirms it")
        XCTAssertEqual(try verdict(Self.reply(), top: nil), .offer)
    }

    func testThePasswordTheLoginNowHas() throws {
        func password(_ values: [(String, String)]) throws -> String? {
            SafariSubmissionPolicy.password(of: try XCTUnwrap(SafariSubmission(reply: Self.reply(passwords: values))))
        }
        XCTAssertEqual(try password([("pw", "current-password")]), "pw")
        XCTAssertEqual(try password([("old", "current-password"), ("new", "new-password"), ("new", "new-password")]), "new")
        XCTAssertEqual(try password([("old", ""), ("new", ""), ("new", "")]), "new", "Typed twice: the new one")
        XCTAssertEqual(try password([("old", ""), ("new", "")]), "new", "A change form lists the current one first")
    }

    // MARK: - Auto-submit

    func testAutoSubmitOnlyAfterALoginFillWithAPassword() {
        XCTAssertTrue(SafariAutoSubmit.shouldSubmit(enabled: true, kind: .login, filledPassword: true))
        XCTAssertFalse(SafariAutoSubmit.shouldSubmit(enabled: false, kind: .login, filledPassword: true), "Off by default")
        XCTAssertFalse(SafariAutoSubmit.shouldSubmit(enabled: true, kind: .login, filledPassword: false), "A user name step")
        XCTAssertFalse(SafariAutoSubmit.shouldSubmit(enabled: true, kind: .card, filledPassword: true))
        let page = F.page([F.field(0, autocomplete: "username"), F.field(1, type: "password", autocomplete: "current-password")])
        let both = SafariFillCommand(document: page.document, sequence: 1, assignments: [.init(element: 0, value: "ann"), .init(element: 1, value: "pw")])
        let userOnly = SafariFillCommand(document: page.document, sequence: 1, assignments: [.init(element: 0, value: "ann")])
        XCTAssertTrue(SafariAutoSubmit.fillsPassword(both, in: page))
        XCTAssertFalse(SafariAutoSubmit.fillsPassword(userOnly, in: page))
        let store = AppDefaults.ephemeral()
        XCTAssertFalse(SafariAutoSubmitPreference.isEnabled(in: store))
        SafariAutoSubmitPreference.setEnabled(true, in: store)
        XCTAssertTrue(SafariAutoSubmitPreference.isEnabled(in: store))
    }

    // MARK: - Sign-in frames

    private static func frameElement(_ origin: String, y: Double = 100) -> SafariFrameSnapshot {
        let rect = SafariRect(x: 20, y: y, width: 400, height: 300)
        return SafariFrameSnapshot(srcOrigin: origin, rect: rect, visibility: F.visible(rect), contentWidth: 1000, contentHeight: 800)
    }

    private static func loginFrame(_ origin: String) -> SafariPageSnapshot {
        F.page([F.field(0, autocomplete: "username"), F.field(1, type: "password", autocomplete: "current-password")],
               origin: origin, isTop: false, ancestors: ["https://shop.test"])
    }

    func testSameOriginLoginFrameIsTheTargetAndOthersAreChoices() {
        let top = F.page([], frames: [Self.frameElement("https://shop.test"), Self.frameElement("https://id.test", y: 500)])
        let found = SafariLoginFrames.find(top: top, topOrigin: "https://shop.test",
                                           frames: [Self.loginFrame("https://shop.test"), Self.loginFrame("https://id.test")])
        XCTAssertEqual(found.sameOrigin?.origin, "https://shop.test")
        XCTAssertEqual(found.otherOrigins, ["https://id.test"], "Another origin is only offered by name")
        XCTAssertEqual(SafariLoginFrames.choiceTitle("https://id.test"), "Fill in id.test frame")
    }

    func testLoginFramesAreLeftAloneWhenThePageHasItsOwnForm() {
        let top = F.page([F.field(0, autocomplete: "username")], frames: [Self.frameElement("https://shop.test")])
        let found = SafariLoginFrames.find(top: top, topOrigin: "https://shop.test", frames: [Self.loginFrame("https://shop.test")])
        XCTAssertNil(found.sameOrigin)
        XCTAssertTrue(found.otherOrigins.isEmpty)
    }

    func testTwoSameOriginLoginFramesAreAmbiguous() {
        let top = F.page([], frames: [Self.frameElement("https://shop.test"), Self.frameElement("https://shop.test", y: 500)])
        var second = Self.loginFrame("https://shop.test")
        second.document = "fedcba9876543210fedcba9876543210"
        let found = SafariLoginFrames.find(top: top, topOrigin: "https://shop.test", frames: [Self.loginFrame("https://shop.test"), second])
        XCTAssertNil(found.sameOrigin)
    }

    func testFramesTakeOnlyTheLoginsUserNameAndPassword() {
        XCTAssertEqual(SafariLoginFrames.values(["username": "ann", "current-password": "pw", "email": "a@b.c", "custom:pin": "1234"]),
                       ["username": "ann", "current-password": "pw", "email": "a@b.c"])
    }

    // MARK: - Requests

    private static func request(_ changes: [String: Any]) throws -> SafariFillRequest {
        var value: [String: Any] = ["version": 1, "action": "summaries", "origin": "https://shop.test", "topOrigin": "https://shop.test",
                                    "kind": "login", "confirmHTTP": false, "confirmFrame": false, "tabID": 1, "frameID": 0]
        value.merge(changes) { _, new in new }
        return try SafariFillRequest.decode(JSONSerialization.data(withJSONObject: value))
    }

    func testLoginFramesListAndFillForTheirOwnOriginOnlyWhenConfirmed() {
        XCTAssertNoThrow(try Self.request(["origin": "https://id.test", "confirmFrame": true, "frameID": 1]))
        XCTAssertNoThrow(try Self.request(["action": "fill", "itemID": "a", "requestID": "r", "origin": "https://id.test",
                                           "confirmFrame": true, "frameID": 1]))
        XCTAssertThrowsError(try Self.request(["origin": "https://id.test"]), "Not without the frame confirmation")
        XCTAssertThrowsError(try Self.request(["action": "save", "origin": "https://id.test", "confirmFrame": true, "username": "a", "password": "p"]))
    }

    func testOnlyASaveMayBeACapture() {
        XCTAssertNoThrow(try Self.request(["action": "save", "username": "ann", "password": "pw", "capture": true]))
        XCTAssertThrowsError(try Self.request(["capture": true]))
        XCTAssertThrowsError(try Self.request(["action": "save", "saveToken": "t", "capture": true]))
    }

    func testNeverListIsPerHostAndBounded() {
        let store = AppDefaults.ephemeral()
        SafariSaveNeverList.add("Shop.Test", in: store)
        XCTAssertTrue(SafariSaveNeverList.contains("shop.test", in: store))
        XCTAssertFalse(SafariSaveNeverList.contains("other.test", in: store))
        for index in 0..<(SafariSaveNeverList.capacity + 5) { SafariSaveNeverList.add("h\(index).test", in: store) }
        XCTAssertEqual(SafariSaveNeverList.hosts(in: store).count, SafariSaveNeverList.capacity)
        XCTAssertFalse(SafariSaveNeverList.contains("shop.test", in: store), "The oldest went first")
        XCTAssertFalse(SafariSaveNeverList.contains("shop.test", in: nil))
    }

    // MARK: - Multi-step sign-ins

    private nonisolated static let list = """
    // ===BEGIN ICANN DOMAINS===
    com
    test
    // ===END ICANN DOMAINS===
    """
    private let suffixes = PublicSuffixList(loader: { SafariSubmissionTests.list })

    func testLoginStepRules() {
        func fill(password: Bool, asks: Bool, frame: Bool = false) -> SafariFilledLogin {
            SafariFilledLogin(tab: SafariTabID(rawValue: 1), itemID: "a", origin: "https://shop.test", topOrigin: "https://shop.test",
                              inFrame: frame, filledPassword: password, pageHasPassword: asks)
        }
        XCTAssertTrue(SafariLoginStepPolicy.remembers(fill(password: false, asks: false)), "Identifier first")
        XCTAssertFalse(SafariLoginStepPolicy.remembers(fill(password: true, asks: true)))
        XCTAssertFalse(SafariLoginStepPolicy.remembers(fill(password: false, asks: true)), "The page asked for the password and got none")
        XCTAssertFalse(SafariLoginStepPolicy.remembers(fill(password: false, asks: false, frame: true)))
        XCTAssertTrue(SafariLoginStepPolicy.sameSite("login.shop.test", "auth.shop.test", suffixes: suffixes))
        XCTAssertFalse(SafariLoginStepPolicy.sameSite("shop.test", "evil.test", suffixes: suffixes))
        let start = Date()
        XCTAssertTrue(SafariLoginStepPolicy.isLive(since: start, now: start.addingTimeInterval(119)))
        XCTAssertFalse(SafariLoginStepPolicy.isLive(since: start, now: start.addingTimeInterval(121)), "Two minutes")
    }
}

// MARK: - Fakes

/// Safari with one tab whose page answers like vaultpass-page.js; every message is recorded.
@MainActor
private final class SubmitSafari: SafariFrameChannel {
    let tab = SafariTabID(rawValue: 5)
    var origin = "https://shop.test"
    var isPrivate = false
    var active = true
    /// Answers to the next `vaultpass.takeSubmission` broadcasts, one list per request.
    var submissions: [[[String: SafariJSON]]] = []
    /// The page asks for the password only (a sign-in's second step).
    var asksForPassword = false
    /// Otherwise: a user name box, and a password box too when this is set.
    var passwordBoxPresent = false
    private(set) var takes = 0
    private(set) var fills: [[String: SafariJSON]] = []
    /// Runs while a `vaultpass.takeSubmission` request waits for the page (the vault may lock then).
    var duringTake: (@MainActor () -> Void)?

    func activeTab() async -> SafariTabID? { active ? tab : nil }
    func tabs(in window: SafariWindowID) async -> [SafariTabID] { [tab] }
    func windows() async -> [SafariWindowID] { [] }
    func window(of tab: SafariTabID) async -> SafariWindowID? { nil }
    func info(of tab: SafariTabID) async -> SafariPageInfo? {
        SafariPageInfo(url: URL(string: origin + "/signin")!, isPrivate: isPrivate, isActive: active)
    }
    func send(_ name: String, _ payload: [String: SafariJSON], to tab: SafariTabID,
              expectedOrigin: String?, timeout: Duration) async throws -> [String: SafariJSON] {
        guard expectedOrigin == origin else { throw SafariPageChannelError.navigated }
        if name == SafariPageMessage.fill {
            fills.append(payload)
            return ["status": .string("ok"), "applied": .array([])]
        }
        var page = SignInPage(origin)
        if asksForPassword {
            page.field("password", autocomplete: "current-password")
        } else {
            page.field("email", autocomplete: "username")
            if passwordBoxPresent { page.field("password", autocomplete: "current-password") }
        }
        return ["snapshot": .object(page.json())]
    }
    func broadcast(_ name: String, _ payload: [String: SafariJSON], to tab: SafariTabID,
                   expectedOrigin: String, window: Duration, expected: Int) async throws -> [[String: SafariJSON]] {
        guard name == SafariPageMessage.takeSubmission, expectedOrigin == origin else { throw SafariPageChannelError.navigated }
        takes += 1
        duringTake?()
        return submissions.isEmpty ? [["status": .string("none"), "isTop": .bool(true)]] : submissions.removeFirst()
    }
    func sendToDocument(_ name: String, _ payload: [String: SafariJSON], to tab: SafariTabID,
                        expectedOrigin: String, timeout: Duration) async throws -> [String: SafariJSON] {
        throw SafariPageChannelError.noPage
    }
    func reload(_ tab: SafariTabID) async throws {}
    func events() -> AsyncStream<SafariPageEvent> { AsyncStream { $0.finish() } }
}

/// What the fake app was asked; answers like the app.
@MainActor
private final class SubmitApp {
    private(set) var requests: [[String: SafariJSON]] = []
    var saveStatus = "ok"
    var now = Date(timeIntervalSince1970: 1_000_000)
    var listed = ["a"]
    /// Listed only as a sibling, equivalent-domain or pattern match.
    var siblings: Set<String> = []

    func request(_ message: [String: SafariJSON]) -> [String: SafariJSON] {
        requests.append(message)
        switch message["action"]?.string {
        case "summaries":
            return ["version": .number(1), "status": .string("ok"),
                    "items": .array(listed.map { id -> SafariJSON in
                        var row: [String: SafariJSON] = ["id": .string(id), "title": .string(id), "requestID": .string("grant-" + id)]
                        if siblings.contains(id) { row["sibling"] = .bool(true) }
                        return .object(row)
                    })]
        case "fill":
            return ["version": .number(1), "status": .string("ok"),
                    "fields": .object(["username": .string("ann@shop.test"), "current-password": .string("pw")])]
        default:
            return ["version": .number(1), "status": .string(saveStatus)]
        }
    }
    var saves: [[String: SafariJSON]] { requests.filter { $0["action"]?.string == "save" } }
}

@MainActor
final class SafariSubmissionWatcherTests: XCTestCase {
    private func watcher(_ safari: SubmitSafari, _ app: SubmitApp) -> SafariSubmissionWatcher {
        SafariSubmissionWatcher(SafariSubmissionWatcher.Dependencies(
            channel: safari, request: { app.request($0) }, now: { app.now },
            pollInterval: .zero, watchFor: .milliseconds(200), window: .zero))
    }

    private static func capture(confirmed: Bool = true, trigger: String = "submit", password: String = "pw",
                                isTop: Bool = true, origin: String = "https://shop.test") -> [String: SafariJSON] {
        ["status": .string("ok"), "isTop": .bool(isTop),
         "submission": .object(["origin": .string(origin), "trigger": .string(trigger), "confirmed": .bool(confirmed), "age": .number(100),
                                "username": .string("ann"),
                                "passwords": .array([.object(["value": .string(password), "autocomplete": .string("current-password")])])])]
    }

    func testASubmissionAfterAFillReachesTheAppOnceAsACapture() async throws {
        let safari = SubmitSafari(), app = SubmitApp()
        safari.submissions = [[Self.capture()], [Self.capture()]]
        let watch = watcher(safari, app)
        watch.filled(tab: safari.tab)
        await watch.settled()
        let save = try XCTUnwrap(app.saves.first)
        XCTAssertEqual(app.saves.count, 1, "Offered once")
        XCTAssertEqual(save["capture"]?.bool, true)
        XCTAssertEqual(save["origin"]?.string, "https://shop.test")
        XCTAssertEqual(save["username"]?.string, "ann")
        XCTAssertEqual(save["password"]?.string, "pw")
        XCTAssertEqual(save["privateWindow"]?.bool, false)
        // The same submission reported again by the navigation: not offered twice.
        await watch.tabLeft(safari.tab, replies: [Self.capture()], topOrigin: "https://shop.test", isPrivate: false)
        XCTAssertEqual(app.saves.count, 1)
    }

    func testNeverForPrivateWindows() async {
        let safari = SubmitSafari(), app = SubmitApp()
        safari.isPrivate = true
        safari.submissions = [[Self.capture()]]
        let watch = watcher(safari, app)
        watch.filled(tab: safari.tab)
        await watch.settled()
        await watch.tabLeft(safari.tab, replies: [Self.capture(password: "other")], topOrigin: "https://shop.test", isPrivate: true)
        XCTAssertEqual(safari.takes, 0, "A private page is not even asked")
        XCTAssertTrue(app.saves.isEmpty)
    }

    func testAClickIsHeldUntilTheTabNavigates() async {
        let safari = SubmitSafari(), app = SubmitApp()
        safari.submissions = [[Self.capture(confirmed: false, trigger: "click")]]
        safari.passwordBoxPresent = true
        let watch = watcher(safari, app)
        watch.filled(tab: safari.tab)
        await watch.settled()
        XCTAssertTrue(app.saves.isEmpty, "Not confirmed yet: the form is still there")
        await watch.tabLeft(safari.tab, replies: [], topOrigin: "https://shop.test", isPrivate: false)
        XCTAssertEqual(app.saves.count, 1, "The navigation after the click confirms it")
    }

    func testAClickIsConfirmedWhenTheFormGoesAway() async {
        let safari = SubmitSafari(), app = SubmitApp()
        safari.submissions = [[Self.capture(confirmed: false, trigger: "enter")]]
        let watch = watcher(safari, app)
        watch.filled(tab: safari.tab)
        await watch.settled()
        XCTAssertEqual(app.saves.count, 1, "A single-page sign-in that removed its password box")
    }

    func testAnotherOriginClaimingTheTopFrameIsDropped() async {
        let safari = SubmitSafari(), app = SubmitApp()
        let watch = watcher(safari, app)
        await watch.tabLeft(safari.tab, replies: [Self.capture(origin: "https://evil.test")], topOrigin: "https://shop.test", isPrivate: false)
        XCTAssertTrue(app.saves.isEmpty)
        // A frame's own capture keeps its origin.
        await watch.tabLeft(safari.tab, replies: [Self.capture(isTop: false, origin: "https://id.test")], topOrigin: "https://shop.test", isPrivate: false)
        XCTAssertEqual(app.saves.first?["origin"]?.string, "https://id.test")
    }

    /// Red-team P2: a lock while the page is answering voids what it hands over.
    func testForgetDuringASuspendedPollOffersNothing() async {
        let safari = SubmitSafari(), app = SubmitApp()
        safari.submissions = [[Self.capture()], [Self.capture(confirmed: false, trigger: "click", password: "held")]]
        let watch = watcher(safari, app)
        safari.duringTake = { watch.forget() }
        watch.filled(tab: safari.tab)
        await watch.settled()
        XCTAssertEqual(safari.takes, 1)
        XCTAssertTrue(app.saves.isEmpty, "Taken from the page before the lock, never offered after it")
        // Nothing was held for the navigation either.
        safari.duringTake = nil
        await watch.tabLeft(safari.tab, replies: [], topOrigin: "https://shop.test", isPrivate: false)
        XCTAssertTrue(app.saves.isEmpty)
    }

    func testRepliesGatheredAcrossALockAreDropped() async {
        let safari = SubmitSafari(), app = SubmitApp()
        let watch = watcher(safari, app)
        let before = watch.currentEpoch
        watch.forget()
        await watch.tabLeft(safari.tab, replies: [Self.capture()], topOrigin: "https://shop.test", isPrivate: false, since: before)
        XCTAssertTrue(app.saves.isEmpty)
        // Gathered after the lock: offered as usual.
        await watch.tabLeft(safari.tab, replies: [Self.capture()], topOrigin: "https://shop.test", isPrivate: false, since: watch.currentEpoch)
        XCTAssertEqual(app.saves.count, 1)
    }

    func testLockForgetsAHeldSubmission() async {
        let safari = SubmitSafari(), app = SubmitApp()
        safari.submissions = [[Self.capture(confirmed: false, trigger: "click")]]
        safari.passwordBoxPresent = true
        let watch = watcher(safari, app)
        watch.filled(tab: safari.tab)
        await watch.settled()
        watch.forget()
        await watch.tabLeft(safari.tab, replies: [], topOrigin: "https://shop.test", isPrivate: false)
        XCTAssertTrue(app.saves.isEmpty)
    }
}

@MainActor
final class SafariLoginStepsTests: XCTestCase {
    private func steps(_ safari: SubmitSafari, _ app: SubmitApp) -> SafariLoginSteps {
        SafariLoginSteps(SafariLoginSteps.Dependencies(
            channel: safari, request: { app.request($0) }, now: { app.now },
            replyTimeout: .milliseconds(50), readyInterval: .zero, readyAttempts: 3))
    }

    private func identifierFill(_ safari: SubmitSafari, item: String = "a") -> SafariFilledLogin {
        SafariFilledLogin(tab: safari.tab, itemID: item, origin: safari.origin, topOrigin: safari.origin, inFrame: false,
                          filledPassword: false, pageHasPassword: false)
    }

    func testThePasswordStepIsFilledOnceWithTheChosenLogin() async throws {
        let safari = SubmitSafari(), app = SubmitApp()
        let watcher = steps(safari, app)
        watcher.filled(identifierFill(safari))
        await watcher.settled()
        XCTAssertTrue(safari.fills.isEmpty, "No password box yet")
        // The next page of the same site asks for the password.
        safari.origin = "https://auth.shop.test"
        safari.asksForPassword = true
        watcher.pageWillLoad(tab: safari.tab, url: URL(string: "https://auth.shop.test/password"))
        await watcher.settled()
        XCTAssertEqual(safari.fills.count, 1)
        XCTAssertEqual(watcher.lastOutcome, .filled)
        XCTAssertEqual(app.requests.last?["itemID"]?.string, "a", "The login chosen on the first step")
        // Used up: another load does not fill again.
        watcher.pageWillLoad(tab: safari.tab, url: URL(string: "https://auth.shop.test/password"))
        await watcher.settled()
        XCTAssertEqual(safari.fills.count, 1)
    }

    func testAnotherSiteOrALateStepIsNotFilled() async {
        let safari = SubmitSafari(), app = SubmitApp()
        let watcher = steps(safari, app)
        watcher.filled(identifierFill(safari))
        await watcher.settled()
        safari.origin = "https://evil.test"
        safari.asksForPassword = true
        watcher.pageWillLoad(tab: safari.tab, url: URL(string: "https://evil.test/password"))
        await watcher.settled()
        XCTAssertTrue(safari.fills.isEmpty)

        safari.origin = "https://shop.test"
        safari.asksForPassword = false
        watcher.filled(identifierFill(safari))
        await watcher.settled()
        app.now += SafariLoginStepPolicy.lifetime + 1
        safari.asksForPassword = true
        watcher.pageWillLoad(tab: safari.tab, url: URL(string: "https://shop.test/password"))
        await watcher.settled()
        XCTAssertTrue(safari.fills.isEmpty, "After two minutes the choice is gone")
    }

    func testALoginTheNewPageDoesNotListIsNotFilled() async {
        let safari = SubmitSafari(), app = SubmitApp()
        app.listed = ["other"]
        let watcher = steps(safari, app)
        watcher.filled(identifierFill(safari))
        await watcher.settled()
        safari.asksForPassword = true
        watcher.pageWillLoad(tab: safari.tab, url: URL(string: "https://shop.test/password"))
        await watcher.settled()
        XCTAssertTrue(safari.fills.isEmpty)
        XCTAssertEqual(watcher.lastOutcome, .notListed)
    }

    func testASiblingMatchIsNeverFilledAutomatically() async {
        let safari = SubmitSafari(), app = SubmitApp()
        app.siblings = ["a"]
        let watcher = steps(safari, app)
        watcher.filled(identifierFill(safari))
        await watcher.settled()
        // The redirect lands on a host where the login matches only through an equivalent
        // domain group or a pattern: the user picks it in the popover instead.
        safari.origin = "https://auth.shop.test"
        safari.asksForPassword = true
        watcher.pageWillLoad(tab: safari.tab, url: URL(string: "https://auth.shop.test/password"))
        await watcher.settled()
        XCTAssertTrue(safari.fills.isEmpty)
        XCTAssertEqual(watcher.lastOutcome, .notListed)
        XCTAssertFalse(app.requests.contains { $0["action"]?.string == "fill" })
        XCTAssertFalse(SafariAutomaticFill.accepts(["sibling": .bool(true)]))
        XCTAssertTrue(SafariAutomaticFill.accepts(["id": .string("a")]))
    }

    func testOnlyTheActiveTab() async {
        let safari = SubmitSafari(), app = SubmitApp()
        let watcher = steps(safari, app)
        watcher.filled(identifierFill(safari))
        await watcher.settled()
        safari.asksForPassword = true
        safari.active = false
        watcher.pageWillLoad(tab: safari.tab, url: URL(string: "https://shop.test/password"))
        await watcher.settled()
        XCTAssertTrue(safari.fills.isEmpty)
        XCTAssertEqual(watcher.lastOutcome, .notForeground)
    }
}
