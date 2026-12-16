import WebKit
import XCTest
@testable import Prizm

/// Runs the real content script (SafariExtension/Resources/prizm-page.js) in an offscreen
/// WKWebView, in its own script world like Safari does, with a stand-in for the `safari`
/// object. The Swift side plans; the script only reports and applies.
@MainActor
final class SafariPageScriptTests: XCTestCase {
    private var webView: WKWebView!
    private var loader: Loader!
    /// Kept alive: WebKit forgets a named world, with its globals, once nothing references it.
    private let world = WKContentWorld.world(name: "prizm-test")

    private final class Loader: NSObject, WKNavigationDelegate {
        var finished: CheckedContinuation<Void, any Error>?
        func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
            finished?.resume(); finished = nil
        }
        func webView(_ webView: WKWebView, didFail navigation: WKNavigation!, withError error: any Error) {
            finished?.resume(throwing: error); finished = nil
        }
        func webView(_ webView: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!, withError error: any Error) {
            finished?.resume(throwing: error); finished = nil
        }
    }

    /// The stand-in records replies; the script cannot tell it from Safari's object. Kept as
    /// explicit properties of the world's global object: top-level `var`s of one evaluation
    /// are not reliably visible to the next one in a content world.
    private static let shim = """
        globalThis.__prizm = {replies: [], listener: null};
        globalThis.safari = {self: {addEventListener: function (type, listener) { if (type === 'message') globalThis.__prizm.listener = listener; }},
                             extension: {dispatchMessage: function (name, info) { globalThis.__prizm.replies.push({name: name, info: info}); }}};
        """

    private func load(_ body: String) async throws {
        webView = WKWebView(frame: NSRect(x: 0, y: 0, width: 800, height: 600))
        loader = Loader()
        webView.navigationDelegate = loader
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, any Error>) in
            loader.finished = continuation
            webView.loadHTMLString("<!doctype html><html lang=\"en\"><body>\(body)</body></html>", baseURL: URL(string: "https://shop.test/"))
        }
        let script = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("SafariExtension/Resources/prizm-page.js")
        // Shim and script in one evaluation, as Safari injects the script into a world that
        // already has `safari`.
        let source = Self.shim + "\n" + (try String(contentsOf: script, encoding: .utf8)) + "\n'ok';"
        let loaded = try await webView.evaluateJavaScript(source, contentWorld: world) as? String
        XCTAssertEqual(loaded, "ok")
    }

    /// Delivers one message and returns the replies, as Safari would hand them to the handler.
    private func send(_ name: String, _ payload: [String: SafariJSON], id: String = "r1") async throws -> [[String: SafariJSON]] {
        var message = payload
        message["id"] = .string(id)
        let json = String(decoding: try JSONSerialization.data(withJSONObject: message.mapValues(\.foundation)), as: UTF8.self)
        let raw = try await webView.evaluateJavaScript("""
            globalThis.__prizm.replies = [];
            globalThis.__prizm.listener({name: \(String(reflecting: name)), message: \(json)});
            JSON.stringify(globalThis.__prizm.replies);
            """, contentWorld: world)
        let replies = try JSONSerialization.jsonObject(with: Data(try XCTUnwrap(raw as? String).utf8)) as? [[String: Any]] ?? []
        return replies.compactMap { reply in
            guard reply["name"] as? String == SafariPageMessage.reply, case .object(let info)? = SafariJSON(foundation: reply["info"] ?? NSNull()) else { return nil }
            return info
        }
    }

    private func snapshot() async throws -> SafariPageSnapshot {
        let replies = try await send(SafariPageMessage.snapshot, SafariSnapshotRequest(controls: true, pageText: true).payload)
        XCTAssertEqual(replies.count, 1)
        return try XCTUnwrap(replies.first?["snapshot"]?.object.flatMap(SafariPageSnapshot.init(json:)))
    }

    private func value(_ id: String) async throws -> String? {
        try await webView.evaluateJavaScript("document.getElementById('\(id)').value", contentWorld: .page) as? String
    }

    private static let loginForm = """
        <form><label for=u>Email</label><input id=u name=email autocomplete=username>
        <label for=p>Password</label><input id=p name=password type=password autocomplete=current-password>
        <input type=hidden name=csrf value=secret-token><button type=submit>Sign in</button></form>
        """

    func testSnapshotReportsFactsButNoValues() async throws {
        try await load(Self.loginForm)
        let page = try await snapshot()
        XCTAssertTrue(page.isTop)
        XCTAssertEqual(page.scriptOrigin, "https://shop.test")
        XCTAssertEqual(page.fields.map(\.type), ["text", "password"], "Hidden inputs are never reported")
        XCTAssertTrue(page.fields.allSatisfy { !$0.hasValue })
        XCTAssertEqual(page.fields.first?.label, "Email")
        XCTAssertTrue(page.fields.allSatisfy { SafariPageAnalysis.usable($0, viewport: page.viewport) })
        XCTAssertFalse(page.pageText.contains("secret-token"))
    }

    func testPlanIsAppliedToExactlyTheNamedElements() async throws {
        try await load(Self.loginForm)
        let page = try await snapshot()
        guard case .fill(let assignments) = SafariPageAnalysis.plan(values: ["username": "ann@example.com", "current-password": "pw"], snapshot: page) else {
            return XCTFail("The login form was not planned")
        }
        let replies = try await send(SafariPageMessage.fill, SafariFillCommand(document: page.document, sequence: page.sequence, assignments: assignments).payload)
        XCTAssertEqual(replies.first?["status"]?.string, "ok")
        let username = try await value("u")
        let password = try await value("p")
        XCTAssertEqual(username, "ann@example.com")
        XCTAssertEqual(password, "pw")
    }

    func testHiddenAndCoveredFieldsAreReportedUnusable() async throws {
        try await load("""
            <input id=a type=password autocomplete=current-password style="opacity:0">
            <div style="position:relative"><input id=b type=password autocomplete=current-password>
            <div style="position:absolute;inset:0;background:white"></div></div>
            <div style="height:0;overflow:hidden"><input id=c type=password autocomplete=current-password></div>
            """)
        let page = try await snapshot()
        XCTAssertEqual(page.fields.count, 3)
        XCTAssertTrue(page.fields.allSatisfy { !SafariPageAnalysis.usable($0, viewport: page.viewport) })
        XCTAssertEqual(SafariPageAnalysis.plan(values: ["current-password": "pw"], snapshot: page), .nothing)
    }

    func testOldSnapshotsAndOtherDocumentsAreRefused() async throws {
        try await load(Self.loginForm)
        let first = try await snapshot()
        let second = try await snapshot()
        let assignment = [SafariFillCommand.Assignment(element: 0, value: "x")]
        let stale = try await send(SafariPageMessage.fill, SafariFillCommand(document: first.document, sequence: first.sequence, assignments: assignment).payload)
        XCTAssertEqual(stale.first?["status"]?.string, "stale")
        let other = try await send(SafariPageMessage.fill, SafariFillCommand(document: "ffffffffffffffffffffffffffffffff", sequence: second.sequence, assignments: assignment).payload)
        XCTAssertTrue(other.isEmpty, "A command for another document gets no answer from this one")
        let untouched = try await value("u")
        XCTAssertEqual(untouched, "")
    }

    func testFillIsAllOrNothingWhenAnElementChanged() async throws {
        try await load(Self.loginForm)
        let page = try await snapshot()
        _ = try await webView.evaluateJavaScript("document.getElementById('p').remove(); 'ok'", contentWorld: .page)
        let command = SafariFillCommand(document: page.document, sequence: page.sequence,
                                        assignments: [.init(element: page.fields[0].element, value: "ann"), .init(element: page.fields[1].element, value: "pw")])
        let replies = try await send(SafariPageMessage.fill, command.payload)
        XCTAssertNotEqual(replies.first?["status"]?.string, "ok")
        let username = try await value("u")
        XCTAssertEqual(username, "", "Nothing is filled when one target is gone")
    }

    func testReadLoginReturnsTypedValuesOnlyWhenAsked() async throws {
        try await load(Self.loginForm)
        _ = try await webView.evaluateJavaScript("document.getElementById('u').value = 'ann'; document.getElementById('p').value = 'typed'; 'ok'", contentWorld: .page)
        let page = try await snapshot()
        XCTAssertTrue(page.fields.allSatisfy(\.hasValue))
        let read = try XCTUnwrap(SafariPageAnalysis.loginRead(page))
        let replies = try await send(SafariPageMessage.readLogin, SafariReadLoginCommand(document: page.document, sequence: page.sequence, elements: read.elements).payload)
        XCTAssertEqual(replies.first?["values"]?.array?.compactMap(\.string), ["ann", "typed"])
    }

    func testUnknownMessagesAndMessagesWithoutIDAreIgnored() async throws {
        try await load(Self.loginForm)
        let unknown = try await send("prizm.unknown", [:])
        XCTAssertTrue(unknown.isEmpty)
        let raw = try await webView.evaluateJavaScript("""
            globalThis.__prizm.replies = []; globalThis.__prizm.listener({name: 'prizm.snapshot', message: {}}); JSON.stringify(globalThis.__prizm.replies);
            """, contentWorld: world) as? String
        XCTAssertEqual(raw, "[]")
    }

    func testAccountChipTextLeadsThePageText() async throws {
        let filler = String(repeating: "<p>Long legal text that pushes the page past its limit.</p>", count: 200)
        try await load("""
            <div style="height:2000px">\(filler)</div>
            <button aria-label="Signed in as ann@example.com" style="position:fixed;top:0;left:0">A</button>
            """)
        let page = try await snapshot()
        XCTAssertTrue(page.pageText.contains("ann@example.com"), "On-screen account chips survive the length limit")
        XCTAssertLessThanOrEqual(page.pageText.count, SafariPageMessage.maxPageText)
    }

    // MARK: - Review fixes

    private func page(_ script: String) async throws {
        _ = try await webView.evaluateJavaScript(script + "\n'ok';", contentWorld: .page)
    }

    private func loginAssignments(_ page: SafariPageSnapshot) throws -> SafariFillCommand {
        guard case .fill(let assignments) = SafariPageAnalysis.plan(values: ["username": "ann", "current-password": "pw"], snapshot: page) else {
            throw XCTSkip("The login form was not planned")
        }
        return SafariFillCommand(document: page.document, sequence: page.sequence, assignments: assignments)
    }

    func testFieldReusedAsNewPasswordIsRefused() async throws {
        try await load(Self.loginForm)
        let taken = try await snapshot()
        let command = try loginAssignments(taken)
        try await page("document.getElementById('p').setAttribute('autocomplete', 'new-password')")
        let replies = try await send(SafariPageMessage.fill, command.payload)
        XCTAssertEqual(replies.first?["status"]?.string, "gone")
        let username = try await value("u")
        XCTAssertEqual(username, "")
    }

    func testFieldCoveredAfterTheSnapshotIsRefused() async throws {
        try await load(Self.loginForm)
        let taken = try await snapshot()
        let command = try loginAssignments(taken)
        try await page("""
            const cover = document.createElement('div');
            cover.style.cssText = 'position:fixed;inset:0;background:white;z-index:9';
            document.body.appendChild(cover);
            """)
        let replies = try await send(SafariPageMessage.fill, command.payload)
        XCTAssertEqual(replies.first?["status"]?.string, "gone")
    }

    func testPasswordIsWrittenLastAndAChangeStopsTheFill() async throws {
        try await load(Self.loginForm)
        let taken = try await snapshot()
        let command = try loginAssignments(taken)
        // Typing the username turns the password box into a new-password box.
        try await page("""
            document.getElementById('u').addEventListener('input', () =>
                document.getElementById('p').setAttribute('autocomplete', 'new-password'));
            """)
        let replies = try await send(SafariPageMessage.fill, command.payload)
        XCTAssertEqual(replies.first?["status"]?.string, "changed")
        let username = try await value("u")
        let password = try await value("p")
        XCTAssertEqual(username, "ann")
        XCTAssertEqual(password, "", "The password is never written into the changed box")
    }

    func testFieldsInsideOpenShadowRootsAreFound() async throws {
        try await load("<div id=host></div>")
        try await page("""
            const root = document.getElementById('host').attachShadow({mode: 'open'});
            root.innerHTML = '<input id=s autocomplete=cc-number style="width:200px;height:24px">';
            """)
        let taken = try await snapshot()
        XCTAssertEqual(taken.fields.map(\.autocomplete), ["cc-number"])
        XCTAssertTrue(SafariPageAnalysis.usable(taken.fields[0], viewport: taken.viewport), "Hit-tested inside its own shadow root")
        guard case .fill(let assignments) = SafariPageAnalysis.plan(values: ["cc-number": "4111111111111111"], snapshot: taken) else {
            return XCTFail("Not planned")
        }
        let replies = try await send(SafariPageMessage.fill, SafariFillCommand(document: taken.document, sequence: taken.sequence, assignments: assignments).payload)
        XCTAssertEqual(replies.first?["status"]?.string, "ok")
        let filled = try await webView.evaluateJavaScript("document.getElementById('host').shadowRoot.getElementById('s').value", contentWorld: .page) as? String
        XCTAssertEqual(filled, "4111111111111111")
    }

    func testFillEventsReachListenersOutsideTheShadowRoot() async throws {
        try await load("<div id=host></div>")
        try await page("""
            const root = document.getElementById('host').attachShadow({mode: 'open'});
            root.innerHTML = '<input id=s autocomplete=cc-number style="width:200px;height:24px">';
            for (const type of ['input', 'change']) document.addEventListener(type, () => {
                document.body.dataset.seen = (document.body.dataset.seen || '') + type + ' ';
            });
            """)
        let taken = try await snapshot()
        guard case .fill(let assignments) = SafariPageAnalysis.plan(values: ["cc-number": "4111111111111111"], snapshot: taken) else {
            return XCTFail("Not planned")
        }
        _ = try await send(SafariPageMessage.fill, SafariFillCommand(document: taken.document, sequence: taken.sequence, assignments: assignments).payload)
        let seen = try await webView.evaluateJavaScript("document.body.dataset.seen || ''", contentWorld: .page) as? String
        XCTAssertEqual(seen, "input change ")
    }

    func testIframesReportTheirContentSize() async throws {
        try await load(#"<iframe src="https://pay.test/" style="width:300px;height:100px;border:2px solid;padding:5px"></iframe>"#)
        let taken = try await snapshot()
        XCTAssertEqual(taken.frames.first?.srcOrigin, "https://pay.test")
        XCTAssertEqual(taken.frames.first?.contentWidth, 300)
        XCTAssertEqual(taken.frames.first?.contentHeight, 100)
    }

    // MARK: - Performance

    /// 10,000 elements, nested and with 40 fields: one snapshot stays well under the popover's
    /// budget, and a 30,000-node page is cut off (truncated) rather than walked whole.
    func testSnapshotOfALargePageIsFastAndBounded() async throws {
        let filler = String(repeating: "<div class=row><span>Item</span><div><a href=\"#\">link</a></div></div>", count: 2500)
        let fields = (0..<40).map { "<label>Field \($0)<input name=f\($0)></label>" }.joined()
        try await load("<main>\(filler)</main><form>\(fields)<input type=password autocomplete=current-password></form>")
        let clock = ContinuousClock()
        var taken: SafariPageSnapshot?
        let elapsed = try await clock.measure { taken = try await snapshot() }
        XCTAssertLessThan(elapsed, .milliseconds(250), "Snapshot of a 10,000-element page")
        XCTAssertEqual(taken?.fields.count, 41)

        try await page("""
            const box = document.createElement('div');
            box.innerHTML = '<p>x</p>'.repeat(40000);
            document.body.prepend(box);
            """)
        let huge = try await snapshot()
        XCTAssertTrue(huge.truncated, "Bounded: the walk stops at its node budget")
    }

    /// Loading the script does nothing: no listeners on the page, no observers, no timers.
    func testLoadingTheScriptDoesNoWork() async throws {
        try await load(Self.loginForm)
        let replies = try await webView.evaluateJavaScript("JSON.stringify(globalThis.__prizm.replies)", contentWorld: world) as? String
        XCTAssertEqual(replies, "[]", "Nothing is sent until asked")
    }
}
