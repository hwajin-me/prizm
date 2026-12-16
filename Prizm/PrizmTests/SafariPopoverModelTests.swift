import XCTest
@testable import Prizm

/// A page with a login form, answering like prizm-page.js would; nothing touches Safari.
@MainActor
private final class FakePage: SafariFrameChannel {
    var info: SafariPageInfo? = SafariPageInfo(url: URL(string: "https://shop.test/login")!, isPrivate: false, isActive: true)
    var snapshotTimesOut = false
    /// Runs while a snapshot request is outstanding (the popover may close meanwhile).
    var onSnapshot: (@MainActor () -> Void)?
    /// The first snapshots show no form yet, as on a page that renders it later.
    var snapshotsWithoutForm = 0
    /// Answers for the next fills; "ok" once used up.
    var fillStatuses: [String] = []
    /// Replaces the login form; `typed` is what its user name box holds.
    var content: SignInPage?
    var typed = ""
    private(set) var snapshots = 0
    private(set) var fills: [[String: SafariJSON]] = []
    let tab = SafariTabID(rawValue: 7)

    func activeTab() async -> SafariTabID? { tab }
    func tabs(in window: SafariWindowID) async -> [SafariTabID] { [tab] }
    func windows() async -> [SafariWindowID] { [SafariWindowID(rawValue: 1)] }
    func window(of tab: SafariTabID) async -> SafariWindowID? { SafariWindowID(rawValue: 1) }
    func info(of tab: SafariTabID) async -> SafariPageInfo? { info }
    func events() -> AsyncStream<SafariPageEvent> { AsyncStream { $0.finish() } }
    /// Makes `reload` fail as Safari does when the tab closed meanwhile.
    var reloadFails = false
    private(set) var reloads: [SafariTabID] = []
    func reload(_ tab: SafariTabID) async throws {
        if reloadFails { throw SafariPageChannelError.noPage }
        reloads.append(tab)
    }

    func send(_ name: String, _ payload: [String: SafariJSON], to tab: SafariTabID,
              expectedOrigin: String?, timeout: Duration) async throws -> [String: SafariJSON] {
        switch name {
        case SafariPageMessage.snapshot:
            if snapshotTimesOut { throw SafariPageChannelError.timeout }
            snapshots += 1
            onSnapshot?()
            if let content { return ["snapshot": .object(content.json())] }
            return ["snapshot": Self.loginSnapshot(origin: info?.origin ?? "", form: snapshots > snapshotsWithoutForm)]
        case SafariPageMessage.fill:
            fills.append(payload)
            return ["status": .string(fillStatuses.isEmpty ? "ok" : fillStatuses.removeFirst())]
        case SafariPageMessage.readLogin where content != nil:
            return ["status": .string("ok"), "values": .array([.string(typed)])]
        default:
            throw SafariPageChannelError.malformedReply
        }
    }
    func broadcast(_ name: String, _ payload: [String: SafariJSON], to tab: SafariTabID,
                   expectedOrigin: String, window: Duration, expected: Int) async throws -> [[String: SafariJSON]] { [] }
    func sendToDocument(_ name: String, _ payload: [String: SafariJSON], to tab: SafariTabID,
                        expectedOrigin: String, timeout: Duration) async throws -> [String: SafariJSON] {
        throw SafariPageChannelError.noPage
    }

    static func loginSnapshot(origin: String, form: Bool = true) -> SafariJSON {
        func field(_ element: Int, _ type: String, _ autocomplete: String) -> SafariJSON {
            let rect: SafariJSON = .object(["x": .number(20), "y": .number(Double(20 + element * 40)), "width": .number(200), "height": .number(24)])
            return .object(["element": .number(Double(element)), "tag": .string("input"), "type": .string(type),
                            "autocomplete": .string(autocomplete), "form": .number(0), "disabled": .bool(false), "readOnly": .bool(false),
                            "rect": rect,
                            "visibility": .object(["rendered": .bool(true), "hiddenByStyle": .bool(false), "opacity": .number(1),
                                                   "visibleRect": rect, "clipped": .bool(false), "sampledPoints": .number(9), "ownPoints": .number(9)])])
        }
        return .object(["document": .string("0123456789abcdef"), "sequence": .number(1), "scriptOrigin": .string(origin), "isTop": .bool(true),
                        "viewport": .object(["x": .number(0), "y": .number(0), "width": .number(1000), "height": .number(800)]),
                        "formCount": .number(1), "fields": .array(form ? [field(0, "text", "username"), field(1, "password", "current-password")] : [])])
    }
}

/// Stands in for Prizm's socket: answers summaries and fills, records every request.
private final class FakeApp: @unchecked Sendable {
    private let lock = NSLock()
    private var log: [[String: Any]] = []
    var failure: SafariFillError?
    /// Fails only this action.
    var failures: [String: SafariFillError] = [:]
    /// Statuses for the next requests of an action; "ok" once used up.
    var statuses: [String: [String]] = [:]
    /// Never answers; ends only when the request is cancelled.
    var hangs = false
    var rows: [[String: Any]] = [["id": "a", "title": "Shop", "requestID": "r1"]]
    /// Rows for one kind instead of `rows`.
    var rowsByKind: [String: [[String: Any]]] = [:]
    var kinds: [String] { lock.withLock { log.compactMap { $0["kind"] as? String } } }

    var actions: [String] { lock.withLock { log.compactMap { $0["action"] as? String } } }
    var requestIDs: [String] { lock.withLock { log.compactMap { $0["requestID"] as? String } } }
    var privateFlags: [Bool] { lock.withLock { log.compactMap { $0["privateWindow"] as? Bool } } }
    private var listings = 0

    var client: SafariAppClient {
        var client = SafariAppClient()
        client.transport = { [self] data in
            let request = try JSONSerialization.jsonObject(with: data) as? [String: Any] ?? [:]
            let action = request["action"] as? String ?? ""
            try Task.checkCancellation()
            let (failure, status, rows, listing): (SafariFillError?, String?, [[String: Any]], Int) = lock.withLock {
                log.append(request)
                if action == "summaries" { listings += 1 }
                let status = statuses[action]?.isEmpty == false ? statuses[action]?.removeFirst() : nil
                return (self.failure ?? failures[action], status, rowsByKind[request["kind"] as? String ?? ""] ?? self.rows, listings)
            }
            if hangs { try await Task.sleep(for: .seconds(60)) }
            if let failure { throw failure }
            if let status { return try JSONSerialization.data(withJSONObject: ["version": 1, "status": status] as [String: Any]) }
            // Every listing hands out new one-use grants, as the app does.
            let granted = rows.map { row in row.merging(["requestID": "grant-\(listing)"]) { _, new in new } }
            let reply: [String: Any] = request["action"] as? String == "fill"
                ? ["version": 1, "status": "ok", "fields": ["username": "ann", "current-password": "pw"]]
                : ["version": 1, "status": "ok", "items": granted]
            return try JSONSerialization.data(withJSONObject: reply)
        }
        return client
    }
}

@MainActor
final class SafariPopoverModelTests: XCTestCase {
    private var page: FakePage!
    private var app: FakeApp!
    private var used: [String] = []
    private var dismissals = 0
    private var clock = ContinuousClock.now

    private func makeModel() -> SafariPopoverModel {
        page = page ?? FakePage()
        app = app ?? FakeApp()
        return SafariPopoverModel(.init(channel: page, app: app.client, dismiss: { [weak self] in self?.dismissals += 1 }, recordUse: { [weak self] in self?.used.append($0) },
                                        defaults: AppDefaults.ephemeral(), retryInterval: .seconds(3600), retryLimit: .zero,
                                        now: { [unowned self] in self.clock }))
    }

    func testNoAccessWhenSafariHidesThePage() async {
        page = FakePage()
        page.info = nil
        let model = makeModel()
        await model.refresh()
        XCTAssertEqual(model.phase, .noAccess)
        model.close()
    }

    func testPageOpenedBeforeAccessNeedsReload() async {
        page = FakePage()
        page.snapshotTimesOut = true
        let model = makeModel()
        await model.refresh()
        XCTAssertEqual(model.phase, .needsReload)
    }

    func testReloadPageReloadsTheTabAndCloses() async {
        page = FakePage()
        page.snapshotTimesOut = true
        let model = makeModel()
        await model.refresh()
        XCTAssertEqual(model.phase, .needsReload)
        await model.reloadPage()
        XCTAssertEqual(page.reloads, [page.tab])
        XCTAssertEqual(dismissals, 1)
        XCTAssertNil(model.notice)
    }

    func testFailedReloadStaysOpenAndSaysSo() async {
        page = FakePage()
        page.snapshotTimesOut = true
        page.reloadFails = true
        let model = makeModel()
        await model.refresh()
        await model.reloadPage()
        XCTAssertEqual(dismissals, 0)
        XCTAssertEqual(model.phase, .needsReload)
        XCTAssertEqual(model.notice?.isError, true)
    }

    func testReloadBeforeAnyPageWasReadReportsIt() async {
        page = FakePage()
        let model = makeModel()
        await model.reloadPage()
        XCTAssertTrue(page.reloads.isEmpty)
        XCTAssertEqual(dismissals, 0)
        XCTAssertEqual(model.notice?.isError, true)
    }

    func testAppNotRunning() async {
        app = FakeApp()
        app.failure = .unavailable
        let model = makeModel()
        await model.refresh()
        XCTAssertEqual(model.phase, .notRunning)
        model.close()
    }

    func testSiblingSubdomainLoginIsListedButNotPreselected() async {
        app = FakeApp()
        app.rows = [["id": "s", "title": "Mail", "requestID": "r1", "host": "mail.shop.test", "sibling": true, "favorite": true],
                    ["id": "e", "title": "Shop", "requestID": "r2"]]
        let model = makeModel()
        await model.refresh()
        XCTAssertEqual(model.rows.map(\.id), ["s", "e"])
        XCTAssertEqual(model.rows.first?.savedHost, "mail.shop.test")
        XCTAssertEqual(model.rows.first?.favorite, true)
        XCTAssertNil(model.preselected)
    }

    func testChoosingALoginFillsThePlanAndRecordsUse() async throws {
        let model = makeModel()
        await model.refresh()
        let row = try XCTUnwrap(model.rows.first)
        await model.choose(row)
        XCTAssertEqual(app.actions, ["summaries", "fill"])
        let assignments = page.fills.first?["assignments"]?.array?.compactMap(\.object) ?? []
        XCTAssertEqual(assignments.compactMap { $0["value"]?.string }, ["ann", "pw"])
        XCTAssertEqual(used, ["a"])
        // A listed row is a one-use grant.
        await model.choose(row)
        XCTAssertEqual(app.actions.count, 2)
    }

    func testPrivateWindowLeavesNoUsageTrace() async throws {
        page = FakePage()
        page.info = SafariPageInfo(url: URL(string: "https://shop.test/")!, isPrivate: true, isActive: true)
        let model = makeModel()
        await model.refresh()
        XCTAssertTrue(model.isPrivate)
        await model.choose(try XCTUnwrap(model.rows.first))
        XCTAssertEqual(page.fills.count, 1)
        XCTAssertTrue(used.isEmpty)
    }

    func testLoginsAreNotFilledOverHTTP() async {
        page = FakePage()
        page.info = SafariPageInfo(url: URL(string: "http://shop.test/")!, isPrivate: false, isActive: true)
        let model = makeModel()
        await model.refresh()
        XCTAssertEqual(model.phase, .ready)
        XCTAssertTrue(model.rows.isEmpty)
        XCTAssertEqual(model.notice?.isError, true)
    }

    // MARK: - Review fixes

    func testClosingWhileFillingDropsTheValuesUnwritten() async throws {
        let model = makeModel()
        await model.refresh()
        let row = try XCTUnwrap(model.rows.first)
        // Past the snapshot reuse window (but inside the grant's): the fill reads the page
        // again, and the popover closes while it does.
        clock = clock + .seconds(12)
        page.onSnapshot = { model.close() }
        await model.choose(row)
        XCTAssertEqual(app.actions, ["summaries", "fill"])
        XCTAssertTrue(page.fills.isEmpty, "Nothing is written after the popover closed")
        XCTAssertTrue(used.isEmpty)
        XCTAssertFalse(model.busy)
    }

    func testLateListingDoesNotRepopulateAClosedPopover() async {
        page = FakePage()
        let model = makeModel()
        page.onSnapshot = { model.close() }
        await model.refresh()
        XCTAssertTrue(model.rows.isEmpty, "The list that answered after closing is dropped")
        XCTAssertEqual(model.phase, .loading)
    }

    func testOldRowsRenewTheirGrantBeforeFilling() async throws {
        let model = makeModel()
        await model.refresh()
        let row = try XCTUnwrap(model.rows.first)
        XCTAssertEqual(row.requestID, "grant-1")
        clock = clock + .seconds(30)
        await model.choose(row)
        XCTAssertEqual(app.actions, ["summaries", "summaries", "fill"])
        XCTAssertEqual(app.requestIDs, ["grant-2"], "The fill uses the renewed grant")
        XCTAssertEqual(page.fills.count, 1)
    }

    func testRequestsSayWhenTheWindowIsPrivate() async {
        page = FakePage()
        page.info = SafariPageInfo(url: URL(string: "https://shop.test/")!, isPrivate: true, isActive: true)
        let model = makeModel()
        await model.refresh()
        XCTAssertEqual(app.privateFlags, [true])
    }

    func testListingDoesNotWaitForThePageSnapshot() async throws {
        // The app's list and the snapshot run together: one summaries request, one snapshot.
        let model = makeModel()
        await model.open()
        XCTAssertEqual(app.actions, ["summaries"])
        XCTAssertEqual(page.snapshots, 1, "The snapshot taken while listing is reused for the fill")
        await model.choose(try XCTUnwrap(model.rows.first))
        XCTAssertEqual(page.snapshots, 1)
        XCTAssertEqual(page.fills.count, 1)
    }

    // MARK: - Forms that render late

    func testAFormRenderedAfterOpeningIsFilledOnceFromAFreshSnapshot() async throws {
        page = FakePage()
        page.snapshotsWithoutForm = 1
        let model = makeModel()
        await model.refresh()
        await model.choose(try XCTUnwrap(model.rows.first))
        XCTAssertEqual(page.snapshots, 2)
        XCTAssertEqual(page.fills.count, 1)
        XCTAssertEqual(app.actions, ["summaries", "fill"], "The values are asked for once")
        XCTAssertEqual(used, ["a"])
    }

    func testAPageWithoutAFormIsReadAgainOnlyOnce() async throws {
        page = FakePage()
        page.snapshotsWithoutForm = .max
        let model = makeModel()
        await model.refresh()
        await model.choose(try XCTUnwrap(model.rows.first))
        XCTAssertEqual(page.snapshots, 2)
        XCTAssertTrue(page.fills.isEmpty)
        XCTAssertEqual(model.notice?.isError, true)
        XCTAssertEqual(model.phase, .ready)
    }

    func testAPageReplacedTwiceIsNotShownAsLocked() async throws {
        page = FakePage()
        page.fillStatuses = ["gone", "gone"]
        let model = makeModel()
        await model.refresh()
        await model.choose(try XCTUnwrap(model.rows.first))
        XCTAssertEqual(page.fills.count, 2, "Both were refused before anything was written")
        XCTAssertEqual(model.phase, .ready)
        XCTAssertEqual(model.notice?.isError, true)
        XCTAssertTrue(used.isEmpty)
    }

    // MARK: - A busy app

    func testABusyAppIsNotShownAsLocked() async {
        app = FakeApp()
        app.statuses = ["summaries": ["appBusy"]]
        let model = makeModel()
        await model.refresh()
        XCTAssertEqual(model.phase, .busy)
        await model.refresh()
        XCTAssertEqual(model.phase, .ready)
        XCTAssertEqual(model.rows.map(\.id), ["a"])
    }

    func testAListingWithoutAnAnswerIsShownAsBusy() async {
        app = FakeApp()
        app.failure = .noAnswer
        let model = makeModel()
        await model.refresh()
        XCTAssertEqual(model.phase, .busy)
    }

    func testABusyAppIsAskedAgainByItself() async throws {
        page = FakePage()
        app = FakeApp()
        app.statuses = ["summaries": ["appBusy", "appBusy"]]
        let model = SafariPopoverModel(.init(channel: page, app: app.client, defaults: AppDefaults.ephemeral(),
                                             retryInterval: .milliseconds(10), retryLimit: .seconds(60)))
        await model.refresh()
        for _ in 0..<500 where model.phase != .ready { try await Task.sleep(for: .milliseconds(10)) }
        XCTAssertEqual(model.phase, .ready)
        XCTAssertEqual(app.actions, ["summaries", "summaries", "summaries"])
        model.close()
    }

    func testAFillTheBusyAppDidNotRunIsAskedOnceMore() async throws {
        app = FakeApp()
        app.statuses = ["fill": ["appBusy"]]
        let model = makeModel()
        await model.refresh()
        await model.choose(try XCTUnwrap(model.rows.first))
        XCTAssertEqual(app.actions, ["summaries", "fill", "fill"])
        XCTAssertEqual(page.fills.count, 1)
        XCTAssertEqual(used, ["a"])
    }

    func testAStillBusyAppLeavesTheRowUsable() async throws {
        app = FakeApp()
        app.statuses = ["fill": ["appBusy", "appBusy"]]
        let model = makeModel()
        await model.refresh()
        await model.choose(try XCTUnwrap(model.rows.first))
        XCTAssertEqual(app.actions, ["summaries", "fill", "fill"])
        XCTAssertTrue(page.fills.isEmpty)
        XCTAssertEqual(model.phase, .ready)
        XCTAssertEqual(model.rows.first?.used, false)
    }

    func testAFillWithoutAnAnswerIsNeverRepeated() async throws {
        app = FakeApp()
        app.failures = ["fill": .noAnswer]
        let model = makeModel()
        await model.refresh()
        let row = try XCTUnwrap(model.rows.first)
        await model.choose(row)
        await model.choose(row)
        XCTAssertEqual(app.actions, ["summaries", "fill"])
        XCTAssertTrue(page.fills.isEmpty)
        XCTAssertEqual(model.phase, .ready, "Not shown as locked")
        XCTAssertEqual(model.notice?.isError, true)
    }

    func testClosingCancelsTheListingRequest() async throws {
        app = FakeApp()
        app.hangs = true
        let model = makeModel()
        let listing = Task { await model.refresh() }
        for _ in 0..<500 where app.actions.isEmpty { try await Task.sleep(for: .milliseconds(10)) }
        let closed = ContinuousClock.now
        model.close()
        await listing.value
        XCTAssertLessThan(ContinuousClock.now - closed, .seconds(10), "The request ended with the popover")
        XCTAssertEqual(model.phase, .loading)
    }

    func testBridgeFailureIsNamed() async {
        app = FakeApp()
        app.failure = .unavailable
        page = FakePage()
        let model = SafariPopoverModel(.init(channel: page, app: app.client, defaults: AppDefaults.ephemeral(),
                                             retryInterval: .seconds(3600), retryLimit: .zero, bridgeProblem: { true }))
        await model.refresh()
        XCTAssertEqual(model.phase, .bridgeFailed)
        model.close()
    }

    // MARK: - What the page asks for

    private let shop = "https://shop.test"

    func testACheckoutListsCardsThenAddressesAndFillsEachUnderItsOwnKind() async throws {
        page = FakePage()
        var checkout = SignInPage(shop)
        checkout.field("text", autocomplete: "cc-number")
        checkout.field("text", autocomplete: "cc-csc")
        checkout.field("text", autocomplete: "address-line1")
        page.content = checkout
        app = FakeApp()
        app.rowsByKind = ["card": [["id": "visa", "title": "Visa", "last4": "1111"]], "identity": [["id": "home", "title": "Home"]]]
        let model = makeModel()
        await model.open()
        XCTAssertEqual(model.kind, .card)
        XCTAssertEqual(model.rows.map(\.itemID), ["visa", "home"])
        XCTAssertEqual(model.rows.map(\.kind), [.card, .identity])
        await model.choose(try XCTUnwrap(model.rows.last))
        XCTAssertEqual(app.kinds.last, "identity", "The address goes through its own grant")
        XCTAssertEqual(app.actions.last, "fill")
        // The next opening asks for the right kind at once.
        model.close()
        let before = app.kinds.count
        await model.open()
        XCTAssertEqual(Array(app.kinds.dropFirst(before)), ["card", "identity"])
    }

    func testASignUpFormSuggestsANewPassword() async {
        page = FakePage()
        var form = SignInPage(shop)
        form.field("email", autocomplete: "email")
        form.field("password", autocomplete: "new-password")
        page.content = form
        let model = makeModel()
        await model.open()
        XCTAssertTrue(model.suggestsNewPassword)
    }

    func testTheUserNameTypedOnThePageNarrowsTheListVisibly() async {
        page = FakePage()
        var form = SignInPage(shop)
        form.field("text", autocomplete: "username", hasValue: true)
        form.field("password", autocomplete: "current-password")
        page.content = form
        page.typed = " bob "
        app = FakeApp()
        app.rows = [["id": "a", "title": "Shop", "subtitle": "ann@shop.test"], ["id": "b", "title": "Shop 2", "subtitle": "bob@shop.test"]]
        let model = makeModel()
        await model.open()
        await model.searchSettled()
        XCTAssertEqual(model.search, "bob")
        XCTAssertEqual(model.visibleRows.map(\.id), ["b"])
        model.search = ""
        XCTAssertEqual(model.visibleRows.map(\.id), ["a", "b"])
        // Nothing typed there reaches Prizm, and an unknown name hides nothing.
        XCTAssertEqual(Set(app.actions), ["summaries"])
        page.typed = "carol"
        model.close()
        await model.open()
        XCTAssertEqual(model.search, "")
    }

    func testPasskeysAreExplainedAboveTheListWhenThePageTakesOne() async {
        page = FakePage()
        var form = SignInPage(shop)
        form.field("text", autocomplete: "username webauthn")
        form.field("password", autocomplete: "current-password")
        page.content = form
        app = FakeApp()
        app.rows = [["id": "a", "title": "Plain"], ["id": "b", "title": "Keyed", "passkey": true]]
        let model = makeModel()
        await model.open()
        XCTAssertEqual(model.passkeyRows.map(\.id), ["b"])
        XCTAssertEqual(model.rows.map(\.id), ["a", "b"], "Both stay in the list for their passwords")
        XCTAssertTrue(page.fills.isEmpty)
    }

    func testALockedStateShowsAtOnceWhenReopened() async {
        app = FakeApp()
        app.statuses = ["summaries": ["locked"]]
        let model = makeModel()
        await model.open()
        XCTAssertEqual(model.phase, .locked)
        model.close()
        XCTAssertEqual(model.phase, .loading)
        app.hangs = true
        let opening = Task { await model.open() }
        for _ in 0..<500 where app.actions.count < 2 { try? await Task.sleep(for: .milliseconds(10)) }
        XCTAssertEqual(model.phase, .locked)
        XCTAssertTrue(model.rows.isEmpty, "No item is shown from memory")
        model.close()
        await opening.value
    }

    // MARK: - Search

    func testSearchCoversTitleUserHostAndTagsWithInitialConsonants() async {
        app = FakeApp()
        app.rows = [["id": "bank", "title": "국민은행", "subtitle": "ann"], ["id": "mail", "title": "Mail", "subtitle": "bob", "keywords": ["mail.shop.test", "Work"]],
                    ["id": "cafe", "title": "Café", "subtitle": "carol"]]
        let model = makeModel()
        await model.refresh()
        for (query, expected) in [("ㄱㅁ", ["bank"]), ("국ㅁ", ["bank"]), ("각ㅁ", []), ("BOB", ["mail"]), ("mail.shop", ["mail"]), ("work", ["mail"]),
                                  ("cafe", ["cafe"]), ("mail work", ["mail"]), ("mail ann", []), ("  ", ["bank", "mail", "cafe"])] as [(String, [String])] {
            model.search = query
            await model.searchSettled()
            XCTAssertEqual(model.visibleRows.map(\.id), expected, query)
        }
    }

    func testOnlyTheNewestSearchIsShown() async {
        app = FakeApp()
        app.rows = (0..<100).map { ["id": "\($0)", "title": "Item \($0)"] }
        let model = makeModel()
        await model.refresh()
        for text in ["1", "2", "Item 42"] { model.search = text }
        await model.searchSettled()
        XCTAssertEqual(model.visibleRows.map(\.id), ["42"])
    }
}
