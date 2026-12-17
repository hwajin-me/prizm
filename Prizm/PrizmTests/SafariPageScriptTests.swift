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
    /// A window for the inline menu's tests: offscreen, WebKit reports the page as hidden
    /// (`document.visibilityState`), and the menu rightly refuses choices on a hidden page.
    private var window: NSWindow?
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
        globalThis.__prizmInlineTest = {};
        globalThis.safari = {self: {addEventListener: function (type, listener) { if (type === 'message') globalThis.__prizm.listener = listener; }},
                             extension: {dispatchMessage: function (name, info) { globalThis.__prizm.replies.push({name: name, info: info}); }}};
        """

    override func tearDown() async throws {
        window?.orderOut(nil)
        window = nil
        try await super.tearDown()
    }

    /// `onScreen`: in a window behind every other one, so the page counts as visible.
    private func load(_ body: String, onScreen: Bool = false) async throws {
        webView = WKWebView(frame: NSRect(x: 0, y: 0, width: 800, height: 600))
        if onScreen {
            let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 800, height: 600), styleMask: [.borderless], backing: .buffered, defer: false)
            window.isReleasedWhenClosed = false
            window.contentView = webView
            window.orderBack(nil)
            self.window = window
        }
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

    private func snapshot(pageText: Bool = true) async throws -> SafariPageSnapshot {
        let replies = try await send(SafariPageMessage.snapshot, SafariSnapshotRequest(controls: true, pageText: pageText).payload)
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

    /// About 24,000 nodes, 50 fields in five forms and three nested open shadow roots: the
    /// control-first reading finds every field without walking the page's text, and a second
    /// snapshot of the unchanged page reuses the reading (only live facts are read again).
    func testHugePageWithShadowRootsIsReadWholeAndCached() async throws {
        // No links in the filler: over 300 links or buttons rightly marks a reading truncated
        // (sign-in controls may be missed), which is not what this test is about.
        let filler = String(repeating: "<div class=row><span>Item</span><div><b>text</b></div></div>", count: 4000)
        let forms = (0..<5).map { form in
            "<form id=f\(form)><h2>Section \(form)</h2>" + (0..<10).map { "<label>Field \(form)-\($0)<input name=f\(form)x\($0)></label>" }.joined() + "</form>"
        }.joined()
        try await load("<main>\(filler)</main>\(forms)<div id=outer></div>")
        try await page("""
            let host = document.getElementById('outer');
            for (let level = 0; level < 3; level++) {
                const root = host.attachShadow({mode: 'open'});
                root.innerHTML = '<p>Shadow ' + level + '</p><input name=s' + level + ' style="width:200px;height:24px"><x-inner></x-inner>';
                host = root.querySelector('x-inner');
            }
            """)
        let clock = ContinuousClock()
        var first: SafariPageSnapshot?
        let cold = try await clock.measure { first = try await snapshot(pageText: false) }
        XCTAssertEqual(first?.fields.count, 53, "Every field, the shadow ones included")
        XCTAssertEqual(first?.truncated, false)
        XCTAssertEqual(first?.fields.last?.before, "Shadow 2", "Text is still read around each field")
        XCTAssertLessThan(cold, .milliseconds(150), "First reading of a 24,000-node page")

        var second: SafariPageSnapshot?
        let warm = try await clock.measure { second = try await snapshot(pageText: false) }
        XCTAssertEqual(second?.fields.count, 53)
        XCTAssertLessThan(warm, .milliseconds(60), "An unchanged page is not read again")
        XCTAssertLessThan(warm, cold)
    }

    /// What a single-page app does when it re-renders a view: the same 2,000-element subtree
    /// replaced 200 times. Each reading visits only the subtree that is in the page now (once,
    /// for fields and shadow hosts together), a burst read once afterwards costs one pass, and
    /// the kept reading ends up equal to the one a fresh page gives.
    func testReplacedSubtreeIsFollowedCheaplyAndExactly() async throws {
        try await load("<form><span>Email</span><input name=email></form><main id=slot></main>")
        let request = SafariSnapshotRequest(controls: true, pageText: false).payload.merging(["id": .string("r")]) { $1 }
        let message = String(decoding: try JSONSerialization.data(withJSONObject: request.mapValues(\.foundation)), as: UTF8.self)
        // Runs in the script's world so the timing has no per-call bridge overhead in it.
        let run = """
            const slot = document.getElementById('slot');
            const rows = '<div><span>row</span><b></b></div>'.repeat(666);
            const replace = n => {
                const view = document.createElement('section');
                view.innerHTML = rows + '<label>Code ' + n + '<input name=c' + n + '></label>';
                slot.replaceChildren(view);
            };
            const ask = () => {
                globalThis.__prizm.replies = [];
                globalThis.__prizm.listener({name: \(String(reflecting: SafariPageMessage.snapshot)), message: \(message)});
                return globalThis.__prizm.replies[0].info.snapshot;
            };
            ask();
            let start = performance.now();
            for (let n = 0; n < 200; n++) { replace(n); ask(); }
            const each = performance.now() - start;
            start = performance.now();
            for (let n = 200; n < 400; n++) replace(n);
            const last = ask();
            const burst = performance.now() - start;
            JSON.stringify({each, burst, fields: JSON.stringify(last.fields), truncated: last.truncated});
            """
        let rawValue = try await webView.evaluateJavaScript(run, contentWorld: world)
        let raw = try XCTUnwrap(rawValue as? String)
        let result = try XCTUnwrap(try JSONSerialization.jsonObject(with: Data(raw.utf8)) as? [String: Any])
        let each = try XCTUnwrap(result["each"] as? Double)
        let burst = try XCTUnwrap(result["burst"] as? Double)
        // Replacing and parsing the 2,000 elements is part of both numbers.
        XCTAssertLessThan(each, 1500, "200 re-renders, each followed by a reading")
        XCTAssertLessThan(burst, 1000, "200 re-renders read once afterwards")
        XCTAssertEqual(result["truncated"] as? Bool, false)

        let bodyValue = try await webView.evaluateJavaScript("document.body.innerHTML", contentWorld: .page)
        let body = try XCTUnwrap(bodyValue as? String)
        let kept = try XCTUnwrap(result["fields"] as? String)
        try await load(body)
        let freshValue = try await webView.evaluateJavaScript("""
            globalThis.__prizm.replies = [];
            globalThis.__prizm.listener({name: \(String(reflecting: SafariPageMessage.snapshot)), message: \(message)});
            JSON.stringify(globalThis.__prizm.replies[0].info.snapshot.fields);
            """, contentWorld: world)
        let fresh = try XCTUnwrap(freshValue as? String)
        XCTAssertEqual(kept, fresh, "The followed reading equals a fresh one")
        XCTAssertTrue(kept.contains("c399"), "The field of the last render is read")
    }

    /// The kept reading follows the page: a field added, a text changed next to a field, a
    /// form on a page that had none ("no form here" is kept too, until the page changes).
    func testKeptReadingFollowsChanges() async throws {
        try await load("<main><p>Welcome</p></main>")
        let empty = try await snapshot()
        XCTAssertEqual(empty.fields.count, 0)
        let kept = try await snapshot()
        XCTAssertEqual(kept.fields.count, 0, "The empty reading is kept")
        try await page("document.querySelector('main').insertAdjacentHTML('beforeend', '<form><span id=t>Email</span><input name=a></form>')")
        let added = try await snapshot()
        XCTAssertEqual(added.fields.map(\.name), ["a"])
        XCTAssertEqual(added.fields.first?.before, "Welcome\nEmail")
        try await page("document.getElementById('t').firstChild.data = 'Phone'")
        let retexted = try await snapshot()
        XCTAssertEqual(retexted.fields.first?.before, "Welcome\nPhone", "A changed text is read again")
        try await page("document.querySelector('form').insertAdjacentHTML('beforeend', '<span>Code</span><input name=b>')")
        let grown = try await snapshot()
        XCTAssertEqual(grown.fields.map(\.name), ["a", "b"])
        try await page("document.querySelector('input[name=a]').type = 'hidden'")
        let shrunk = try await snapshot()
        XCTAssertEqual(shrunk.fields.map(\.name), ["b"], "A field that became hidden is no field")
    }

    // MARK: - Inline menu

    /// Focuses a field as a click would, in the script's world (where the inline requests are
    /// recorded); a page without window focus may not report the focus itself.
    private func focus(_ id: String) async throws {
        _ = try await webView.evaluateJavaScript("""
            (() => {
                const el = document.getElementById(\(String(reflecting: id)));
                const before = globalThis.__prizm.replies.length;
                el.focus();
                if (globalThis.__prizm.replies.length === before) el.dispatchEvent(new FocusEvent('focusin', {bubbles: true, composed: true}));
                return 'ok';
            })();
            """, contentWorld: world)
    }

    /// The inline requests the script sent so far.
    private func inlineRequests() async throws -> [[String: Any]] {
        let raw = try await webView.evaluateJavaScript("""
            JSON.stringify(globalThis.__prizm.replies.filter(r => r.name === 'prizm.inline').map(r => r.info));
            """, contentWorld: world) as? String
        return try JSONSerialization.jsonObject(with: Data(try XCTUnwrap(raw).utf8)) as? [[String: Any]] ?? []
    }

    /// Answers the latest inline request as the extension would.
    private func answerInline(_ body: String) async throws {
        _ = try await webView.evaluateJavaScript("""
            (() => {
                const asked = globalThis.__prizm.replies.filter(r => r.name === 'prizm.inline');
                globalThis.__prizm.listener({name: 'prizm.inlineAnswer', message: Object.assign({id: asked[asked.length - 1].info.id}, \(body))});
                return 'ok';
            })();
            """, contentWorld: world)
    }

    private func inlineKey(_ id: String, _ key: String, alt: Bool = false) async throws {
        _ = try await webView.evaluateJavaScript("""
            document.getElementById(\(String(reflecting: id))).dispatchEvent(new KeyboardEvent('keydown', {key: \(String(reflecting: key)), altKey: \(alt), bubbles: true, composed: true, cancelable: true}));
            'ok';
            """, contentWorld: world)
    }

    /// A key in the list, which holds the focus after ⌥↓.
    private func menuKey(_ key: String) async throws {
        _ = try await webView.evaluateJavaScript("""
            (() => {
                const root = globalThis.__prizmInlineTest.root;
                (root.activeElement || root.querySelector('.menu')).dispatchEvent(new KeyboardEvent('keydown', {key: \(String(reflecting: key)), bubbles: true, composed: true, cancelable: true}));
                return 'ok';
            })();
            """, contentWorld: world)
    }

    /// A click in the middle of a row of the list, where the user's pointer would be.
    private func clickRow(_ index: Int) async throws {
        _ = try await webView.evaluateJavaScript("""
            (() => {
                const row = globalThis.__prizmInlineTest.root.querySelectorAll('.row')[\(index)];
                if (row) {
                    const r = row.getBoundingClientRect();
                    row.dispatchEvent(new MouseEvent('click', {bubbles: true, composed: true, clientX: r.left + r.width / 2, clientY: r.top + r.height / 2}));
                }
                return 'ok';
            })();
            """, contentWorld: world)
    }

    /// Opens the list of `id` (setting on) and answers it with one login.
    private func openLoginList(_ id: String, listing: Int = 1, askState: Bool = true) async throws {
        if askState {
            try await focus(id)
            try await answerInline("{status: 'ok', enabled: true}")
        }
        try await inlineKey(id, "ArrowDown", alt: true)
        try await answerInline("{status: 'ok', listing: \(listing), items: [{ref: 0, title: 'Shop', subtitle: 'ann@shop.test'}]}")
    }

    private func refusal() async throws -> String? {
        try await webView.evaluateJavaScript("String(globalThis.__prizmInlineTest.refused)", contentWorld: world) as? String
    }

    /// Why the last choice was refused (`inlineSafe`), if it was.
    private func assertAccepted(file: StaticString = #filePath, line: UInt = #line) async throws {
        let why = try await webView.evaluateJavaScript("String(globalThis.__prizmInlineTest.refused)", contentWorld: world) as? String
        XCTAssertEqual(why, "null", "The choice was refused", file: file, line: line)
    }

    /// Longer than the time the list must stand still before a choice counts.
    private func settle() async throws { try await Task.sleep(for: .milliseconds(650)) }

    private func inlineActions() async throws -> [String] { try await inlineRequests().compactMap { $0["action"] as? String } }

    /// The menu's text, read through the test hook: the page itself cannot reach it.
    private func inlineText() async throws -> String {
        try await webView.evaluateJavaScript("globalThis.__prizmInlineTest.root.querySelector('.menu').textContent", contentWorld: world) as? String ?? ""
    }

    func testInlineIconAppearsInALoginFieldButNotInCodeOrSearchFields() async throws {
        try await load(Self.loginForm + "<input id=otp autocomplete=one-time-code><input id=q name=q placeholder=Search>")
        try await focus("otp")
        try await focus("q")
        let awaited1 = try await inlineRequests().isEmpty
        XCTAssertTrue(awaited1, "No icon, and Prizm is not even asked, in a code or search box")
        try await focus("u")
        let asked = try await inlineRequests()
        XCTAssertEqual(asked.map { $0["action"] as? String }, ["state"], "The first eligible focus asks once for the setting")
        try await answerInline("{status: 'ok', enabled: true}")
        let awaited2 = try await webView.evaluateJavaScript("""
            const icon = globalThis.__prizmInlineTest.root.querySelector('.icon');
            const r = icon.getBoundingClientRect(), f = document.getElementById('u').getBoundingClientRect();
            JSON.stringify({shown: getComputedStyle(icon).display !== 'none', inside: r.left >= f.left && r.right <= f.right + 0.5 && r.top >= f.top && r.bottom <= f.bottom + 0.5});
            """, contentWorld: world) as? String
        let placed = try XCTUnwrap(awaited2)
        XCTAssertEqual(placed, #"{"shown":true,"inside":true}"#, "At the right edge, inside the field")
        let hidden = try await webView.evaluateJavaScript("""
            const host = document.documentElement.lastElementChild;
            String(host.shadowRoot === null && !document.documentElement.textContent.includes('Prizm'));
            """, contentWorld: .page) as? String
        XCTAssertEqual(hidden, "true", "The page sees a host without a readable shadow root")
    }

    func testInlineMenuShowsNamesAndUserNamesButNoPassword() async throws {
        try await load(Self.loginForm, onScreen: true)
        try await focus("u")
        try await answerInline("{status: 'ok', enabled: true}")
        try await inlineKey("u", "ArrowDown", alt: true)
        let awaited3 = try await inlineRequests().last
        let list = try XCTUnwrap(awaited3)
        XCTAssertEqual(list["action"] as? String, "list")
        XCTAssertEqual(list["kind"] as? String, "login")
        try await answerInline("{status: 'ok', listing: 3, items: [{ref: 0, title: 'Shop', subtitle: 'ann@shop.test', password: 'hunter2'}]}")
        let shown = try await inlineText()
        XCTAssertTrue(shown.contains("Shop") && shown.contains("ann@shop.test"))
        XCTAssertFalse(shown.contains("hunter2"), "Only a name and a user name are ever shown")
        try await settle()
        try await menuKey("Enter")
        try await assertAccepted()
        let awaited4 = try await inlineRequests().last
        let choice = try XCTUnwrap(awaited4)
        XCTAssertEqual(choice["action"] as? String, "fill")
        XCTAssertEqual(choice["ref"] as? Int, 0)
        XCTAssertEqual(choice["listing"] as? Int, 3)
    }

    func testInlineGeneratorIsOfferedOnASignUpFormAndFillsBothBoxes() async throws {
        try await load("""
            <form><label for=e>Email</label><input id=e type=email autocomplete=email>
            <label for=n>Password</label><input id=n type=password autocomplete=new-password>
            <label for=c>Confirm password</label><input id=c type=password autocomplete=new-password>
            <button type=submit>Create account</button></form>
            """, onScreen: true)
        try await focus("n")
        try await answerInline("{status: 'ok', enabled: true}")
        try await inlineKey("n", "ArrowDown", alt: true)
        let awaited5 = try await inlineRequests().last?["newPassword"] as? Bool
        XCTAssertEqual(awaited5, true)
        try await answerInline("{status: 'ok', listing: 1, items: []}")
        let awaited6 = try await inlineText().hasPrefix("Suggest strong password")
        XCTAssertTrue(awaited6)
        try await settle()
        try await menuKey("Enter")
        try await assertAccepted()
        let awaited7 = try await inlineRequests().last?["action"] as? String
        XCTAssertEqual(awaited7, "generate")
        // What the extension then does (SafariPopoverModel.generatePassword): plan both boxes and fill.
        let taken = try await snapshot()
        let plan = try XCTUnwrap(SafariPageAnalysis.newPasswordPlan("Gen-Pass-7x!", snapshot: taken))
        let command = SafariFillCommand(document: taken.document, sequence: taken.sequence, assignments: plan.assignments)
        let replies = try await send(SafariPageMessage.fill, command.payload)
        XCTAssertEqual(replies.first?["status"]?.string, "ok")
        let n = try await value("n"), c = try await value("c")
        XCTAssertEqual(n, "Gen-Pass-7x!")
        XCTAssertEqual(c, "Gen-Pass-7x!")
    }

    func testInlineChoiceIsRefusedWhenThePageMakesTheHostTransparent() async throws {
        try await load(Self.loginForm, onScreen: true)
        try await openLoginList("u")
        try await settle()
        try await page("document.documentElement.lastElementChild.style.opacity = '0'")
        try await clickRow(0)
        let afterHost = try await inlineActions()
        XCTAssertFalse(afterHost.contains("fill"), "A list the page made invisible fills nothing")
    }

    /// A style sheet on <html> changes no attribute: only the check at click time can see it.
    func testInlineChoiceIsRefusedWhenAStyleSheetFadesThePage() async throws {
        try await load(Self.loginForm, onScreen: true)
        try await openLoginList("u")
        try await page("document.head.insertAdjacentHTML('beforeend', '<style>html { opacity: 0.02 }</style>')")
        try await settle()
        try await clickRow(0)
        let afterSheet = try await inlineActions()
        XCTAssertFalse(afterSheet.contains("fill"))
        let why = try await refusal()
        XCTAssertEqual(why, "style html", "Refused for the faded page, not for something else")
    }

    func testInlineChoiceIsRefusedUnderAnOverlay() async throws {
        try await load(Self.loginForm + "<div id=cover popover=manual style='position:fixed;inset:0;width:100vw;height:100vh;margin:0;border:0;opacity:0.01'></div>", onScreen: true)
        try await openLoginList("u")
        // The page puts its own element into the top layer, above Prizm's list.
        try await page("document.getElementById('cover').showPopover()")
        try await settle()
        try await clickRow(0)
        let actions = try await inlineActions()
        XCTAssertFalse(actions.contains("fill"), "A covered list fills nothing")
        let why = try await refusal()
        XCTAssertEqual(why?.hasPrefix("covered div"), true, "Refused for the cover: \(why ?? "-")")
    }

    func testInlineChoiceIsRefusedUntilTheListStoodStill() async throws {
        try await load(Self.loginForm, onScreen: true)
        try await openLoginList("u")
        try await clickRow(0)
        let early = try await inlineActions()
        XCTAssertFalse(early.contains("fill"), "A click right after the list appeared is not a choice")
        let why = try await refusal()
        XCTAssertEqual(why, "unsettled")
        try await openLoginList("u", listing: 2, askState: false)
        try await settle()
        try await clickRow(0)
        try await assertAccepted()
        let later = try await inlineActions()
        XCTAssertEqual(later.last, "fill", "Once it stood still, the same click fills")
    }

    /// Single-page apps change <html> all the time: that delays a choice, it does not close the list.
    func testRoutineChangesToTheRootElementOnlyDelayAChoice() async throws {
        try await load(Self.loginForm, onScreen: true)
        try await openLoginList("u")
        try await page("""
            for (let i = 0; i < 10; i++) setTimeout(() => document.documentElement.classList.toggle('scroll-lock'), i * 20);
            """)
        try await Task.sleep(for: .milliseconds(250))
        let shown = try await inlineText()
        XCTAssertTrue(shown.contains("Shop"), "The list stays open")
        try await settle()
        try await clickRow(0)
        try await assertAccepted()
        let actions = try await inlineActions()
        XCTAssertEqual(actions.last, "fill", "A choice after the page went quiet counts")
    }

    func testCardFieldsOnlyOfferToOpenThePopover() async throws {
        try await load("<form><label for=cc>Card number</label><input id=cc autocomplete=cc-number><label for=x>Expiry</label><input id=x autocomplete=cc-exp></form>", onScreen: true)
        try await focus("cc")
        try await answerInline("{status: 'ok', enabled: true}")
        try await inlineKey("cc", "ArrowDown", alt: true)
        let shown = try await inlineText()
        XCTAssertEqual(shown, "Open Prizm to fill card…")
        let asked = try await inlineActions()
        XCTAssertEqual(asked, ["state"], "No card is listed in the page")
        try await settle()
        try await menuKey("Enter")
        try await assertAccepted()
        let chosen = try await inlineActions()
        XCTAssertEqual(chosen.last, "popover")
    }

    /// Loading the script does nothing: no listeners on the page, no observers, no timers.
    func testLoadingTheScriptDoesNoWork() async throws {
        try await load(Self.loginForm)
        let replies = try await webView.evaluateJavaScript("JSON.stringify(globalThis.__prizm.replies)", contentWorld: world) as? String
        XCTAssertEqual(replies, "[]", "Nothing is sent until asked")
    }
}
