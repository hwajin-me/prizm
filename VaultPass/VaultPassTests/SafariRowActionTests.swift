import XCTest
@testable import VaultPass

/// The popover's row actions: the app's gate (`SafariRowAccess`), the request shape, the
/// session's grant check (`SafariFillSession.rowItem`) and the popover's own state.
final class SafariRowActionTests: XCTestCase {
    private func login(_ id: String = "one", username: String? = "ann@shop.test", password: String? = "hunter2-secret",
                       totp: String? = nil, uri: String = "https://shop.test", reprompt: Int = 0, deleted: Bool = false) -> VaultItem {
        VaultItem(id: id, name: "Shop", isFavorite: false, isDeleted: deleted, creationDate: Date(), revisionDate: Date(),
                  content: .login(LoginContent(username: username, password: password, uris: [.init(uri: uri, matchType: .host)],
                                               totp: totp, notes: nil, customFields: [])),
                  reprompt: reprompt)
    }
    private func request(_ changes: [String: Any] = [:]) throws -> Data {
        var r: [String: Any] = ["version": 1, "action": "summaries", "kind": "login", "origin": "https://shop.test",
                                "topOrigin": "https://shop.test", "confirmHTTP": false, "confirmFrame": false, "tabID": 7, "frameID": 0]
        r.merge(changes) { _, new in new }
        return try JSONSerialization.data(withJSONObject: r)
    }
    private func refusal(_ body: () throws -> SafariRowAccess.Source) -> SafariRowAccess.Refusal? {
        do { _ = try body(); return nil } catch { return error as? SafariRowAccess.Refusal }
    }

    // MARK: - Gate

    func testUsernameIsCopiedEvenWhenTheCollectionHidesPasswords() throws {
        XCTAssertEqual(try SafariRowAccess.source(login(), field: .username, action: .copy, canViewPassword: false), .value("ann@shop.test"))
    }

    func testHiddenPasswordsAreNeitherShownNorCopied() {
        XCTAssertEqual(refusal { try SafariRowAccess.source(login(), field: .password, action: .reveal, canViewPassword: false) }, .hidden)
        XCTAssertEqual(refusal { try SafariRowAccess.source(login(), field: .password, action: .copy, canViewPassword: false) }, .hidden)
        XCTAssertEqual(refusal { try SafariRowAccess.source(login(totp: "JBSWY3DPEHPK3PXP"), field: .code, action: .copy, canViewPassword: false) },
                       .hidden, "a collection that hides passwords hides codes too")
    }

    func testRepromptItemsGiveNothing() {
        let item = login(totp: "JBSWY3DPEHPK3PXP", reprompt: 1)
        for field in [SafariRowAccess.Field.username, .password, .code] {
            XCTAssertEqual(refusal { try SafariRowAccess.source(item, field: field, action: .copy, canViewPassword: true) }, .reprompt)
        }
        XCTAssertEqual(refusal { try SafariRowAccess.source(item, field: .password, action: .reveal, canViewPassword: true) }, .reprompt)
    }

    func testRevealIsForThePasswordOnly() throws {
        XCTAssertEqual(try SafariRowAccess.source(login(), field: .password, action: .reveal, canViewPassword: true), .value("hunter2-secret"))
        XCTAssertEqual(refusal { try SafariRowAccess.source(login(), field: .username, action: .reveal, canViewPassword: true) }, .invalid)
        XCTAssertEqual(refusal { try SafariRowAccess.source(login(totp: "JBSWY3DPEHPK3PXP"), field: .code, action: .reveal, canViewPassword: true) }, .invalid)
    }

    func testCodeNeedsASeedAndHandsOnlyTheSeedToTheCodeMaker() throws {
        XCTAssertEqual(try SafariRowAccess.source(login(totp: "JBSWY3DPEHPK3PXP"), field: .code, action: .copy, canViewPassword: true),
                       .seed("JBSWY3DPEHPK3PXP"))
        XCTAssertEqual(refusal { try SafariRowAccess.source(login(), field: .code, action: .copy, canViewPassword: true) }, .empty)
        XCTAssertEqual(refusal { try SafariRowAccess.source(login(username: ""), field: .username, action: .copy, canViewPassword: true) }, .empty)
        XCTAssertEqual(refusal { try SafariRowAccess.source(login(password: nil), field: .password, action: .copy, canViewPassword: true) }, .empty)
    }

    func testDeletedOrNonLoginItemsAreRefused() {
        XCTAssertEqual(refusal { try SafariRowAccess.source(login(deleted: true), field: .username, action: .copy, canViewPassword: true) }, .invalid)
        let note = VaultItem(id: "n", name: "Note", isFavorite: false, isDeleted: false, creationDate: Date(), revisionDate: Date(),
                             content: .secureNote(SecureNoteContent(notes: "x", customFields: [])), reprompt: 0)
        XCTAssertEqual(refusal { try SafariRowAccess.source(note, field: .username, action: .copy, canViewPassword: true) }, .invalid)
    }

    // MARK: - Request shape

    func testRowActionsDecodeOnlyForLoginsWithARowAndAnAllowedField() throws {
        let row: [String: Any] = ["itemID": "one", "requestID": "r1"]
        XCTAssertNoThrow(try SafariFillRequest.decode(request(row.merging(["action": "copy", "field": "code"]) { $1 })))
        XCTAssertNoThrow(try SafariFillRequest.decode(request(row.merging(["action": "reveal", "field": "password"]) { $1 })))
        XCTAssertThrowsError(try SafariFillRequest.decode(request(row.merging(["action": "reveal", "field": "username"]) { $1 })))
        XCTAssertThrowsError(try SafariFillRequest.decode(request(row.merging(["action": "copy", "field": "notes"]) { $1 })))
        XCTAssertThrowsError(try SafariFillRequest.decode(request(row.merging(["action": "copy"]) { $1 })), "no field")
        XCTAssertThrowsError(try SafariFillRequest.decode(request(["action": "copy", "field": "password", "itemID": "one"])), "no grant")
        XCTAssertThrowsError(try SafariFillRequest.decode(request(row.merging(["action": "copy", "field": "password", "kind": "card"]) { $1 })))
        XCTAssertThrowsError(try SafariFillRequest.decode(request(["action": "summaries", "field": "password"])), "field only for row actions")
    }

    func testCountDecodesForLoginsOnly() throws {
        XCTAssertNoThrow(try SafariFillRequest.decode(request(["action": "count"])))
        XCTAssertThrowsError(try SafariFillRequest.decode(request(["action": "count", "kind": "card"])))
        XCTAssertThrowsError(try SafariFillRequest.decode(request(["action": "count", "origin": "http://shop.test", "topOrigin": "http://shop.test"])),
                             "plain HTTP lists no login, so it counts none")
    }

    // MARK: - Session

    private func listed(_ session: SafariFillSession, items: [VaultItem], now: Date = Date()) async throws -> String {
        let data = try await session.handle(request(), peerTrusted: true, generation: 1, items: items, now: now)
        let rows = try XCTUnwrap((JSONSerialization.jsonObject(with: data) as? [String: Any])?["items"] as? [[String: Any]])
        return try XCTUnwrap(rows.first?["requestID"] as? String)
    }

    func testRowItemChecksTheGrantWithoutUsingItUp() async throws {
        let session = SafariFillSession(), items = [login()]
        let grant = try await listed(session, items: items)
        let copy = try SafariFillRequest.decode(request(["action": "copy", "field": "password", "itemID": "one", "requestID": grant]))
        let first = try await session.rowItem(copy, generation: 1, items: items)
        XCTAssertEqual(first.id, "one")
        _ = try await session.rowItem(copy, generation: 1, items: items)
        // The row still fills afterwards with the same grant.
        let fill = try request(["action": "fill", "itemID": "one", "requestID": grant])
        let filled = try await session.handle(fill, peerTrusted: true, generation: 1, items: items)
        XCTAssertTrue(String(decoding: filled, as: UTF8.self).contains("hunter2-secret"))
    }

    func testRowItemRefusesAnotherTabItemSessionOrStaleGrant() async throws {
        let session = SafariFillSession(), items = [login(), login("two")]
        let now = Date()
        let grant = try await listed(session, items: items, now: now)
        func decode(_ changes: [String: Any]) throws -> SafariFillRequest {
            var base: [String: Any] = ["action": "reveal", "field": "password", "itemID": "one", "requestID": grant]
            base.merge(changes) { $1 }
            return try SafariFillRequest.decode(request(base))
        }
        for (changes, generation, at) in [(["tabID": 8], 1, now), (["itemID": "two"], 1, now), ([:], 2, now),
                                          (["requestID": "unknown"], 1, now),
                                          ([:], 1, now.addingTimeInterval(SafariFillSession.grantRenewalWindow + 1))] as [([String: Any], UInt64, Date)] {
            do {
                _ = try await session.rowItem(decode(changes), generation: generation, items: items, now: at)
                XCTFail("Accepted \(changes.keys.sorted()) generation \(generation)")
            } catch {}
        }
        await session.invalidate()
        do { _ = try await session.rowItem(decode([:]), generation: 1, items: items, now: now); XCTFail("Navigation voids grants") } catch {}
    }

    func testRowItemSaysWhenTheLoginNoLongerMatchesThePage() async throws {
        let session = SafariFillSession()
        let grant = try await listed(session, items: [login()])
        let copy = try SafariFillRequest.decode(request(["action": "copy", "field": "username", "itemID": "one", "requestID": grant]))
        do {
            _ = try await session.rowItem(copy, generation: 1, items: [login(uri: "https://elsewhere.test")])
            XCTFail("Moved to another site")
        } catch SafariFillError.noLongerListed {
        } catch { XCTFail("Unexpected \(error)") }
    }

    // MARK: - Popover state

    @MainActor private final class Box { var sent: [[String: SafariJSON]] = []; var reply: [String: SafariJSON] = ["status": .string("ok")] }

    @MainActor private func actions(_ box: Box, rowAllowed: Bool = true,
                                    delay: Duration = .zero) -> SafariRowActions {
        SafariRowActions(.init(
            message: { row, action, field in
                rowAllowed ? ["action": .string(action), "field": .string(field), "itemID": .string(row.itemID)] : nil
            },
            request: { message in
                box.sent.append(message)
                if delay > .zero { try await Task.sleep(for: delay) }
                return box.reply
            },
            revealDuration: .seconds(60), noticeDuration: .seconds(60)))
    }
    private let row = SafariPopoverModel.Row(id: "one", itemID: "one", kind: .login, title: "Shop", subtitle: "ann", requestID: "r1", badge: nil)

    @MainActor func testRevealShowsTheAppsPasswordAndClearForgetsIt() async {
        let box = Box(); box.reply = ["status": .string("ok"), "value": .string("hunter2-secret")]
        let model = actions(box)
        await model.reveal(row)
        XCTAssertEqual(model.revealed["one"], "hunter2-secret")
        XCTAssertEqual(box.sent.first?["action"]?.string, "reveal")
        XCTAssertEqual(box.sent.first?["field"]?.string, "password")
        model.clear()
        XCTAssertTrue(model.revealed.isEmpty, "closing the popover or locking drops a shown password")
    }

    @MainActor func testRefusedRevealShowsWhyAndNoValue() async {
        let box = Box(); box.reply = ["status": .string("hidden")]
        let model = actions(box)
        await model.reveal(row)
        XCTAssertNil(model.revealed["one"])
        XCTAssertEqual(model.notice, .init(rowID: "one", text: SafariRowActions.text("hidden", field: .password), isError: true))
    }

    @MainActor func testHoldReleasedBeforeTheAnswerLeavesNothingShown() async {
        let box = Box(); box.reply = ["status": .string("ok"), "value": .string("hunter2-secret")]
        let model = actions(box, delay: .milliseconds(50))
        let row = self.row
        let pending = Task { await model.reveal(row) }
        // Released while the app is still answering.
        while box.sent.isEmpty { await Task.yield() }
        model.conceal(row)
        await pending.value
        XCTAssertNil(model.revealed["one"])
    }

    @MainActor func testCopyGoesThroughTheAppAndNeverHoldsTheValue() async {
        let box = Box()
        let model = actions(box)
        await model.copy(row, .code)
        XCTAssertEqual(box.sent.first?["action"]?.string, "copy")
        XCTAssertEqual(box.sent.first?["field"]?.string, "code")
        XCTAssertTrue(model.revealed.isEmpty)
        XCTAssertEqual(model.notice?.text, "Verification code copied")
        XCTAssertEqual(model.notice?.isError, false)
    }

    @MainActor func testRowsThatCannotAskSendNothing() async {
        let box = Box()
        let model = actions(box, rowAllowed: false)
        await model.copy(row, .password)
        XCTAssertTrue(box.sent.isEmpty)
        XCTAssertEqual(model.notice?.text, SafariRowActions.outOfDate)
    }

    func testClickTogglesAndHoldShowsOnlyWhilePressed() {
        XCTAssertTrue(SafariRevealPress.staysRevealed(wasRevealed: false, held: .milliseconds(100)))
        XCTAssertFalse(SafariRevealPress.staysRevealed(wasRevealed: true, held: .milliseconds(100)))
        XCTAssertFalse(SafariRevealPress.staysRevealed(wasRevealed: false, held: .seconds(1)))
        XCTAssertFalse(SafariRevealPress.staysRevealed(wasRevealed: true, held: .seconds(1)))
    }
}
