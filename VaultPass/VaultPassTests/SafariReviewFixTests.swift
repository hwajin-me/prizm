import XCTest
@testable import VaultPass

/// Regressions for the review of the Safari App Extension conversion (all parse-checked only).
final class SafariReviewFixTests: XCTestCase {
    private typealias F = SafariSnapshotFixture

    // MARK: - Private windows record nothing in the app session

    private func request(_ changes: [String: Any] = [:]) throws -> Data {
        var r: [String: Any] = ["version": 1, "action": "summaries", "kind": "card", "origin": "https://shop.test", "topOrigin": "https://shop.test",
                                "confirmHTTP": false, "confirmFrame": false, "tabID": 7, "frameID": 0]
        r.merge(changes) { _, new in new }
        return try JSONSerialization.data(withJSONObject: r)
    }

    private var card: VaultItem {
        VaultItem(id: "one", name: "Card", isFavorite: false, isDeleted: false, creationDate: Date(), revisionDate: Date(),
                  content: .card(CardContent(cardholderName: "Holder", brand: "Visa", number: "4111111111111111", expMonth: "12",
                                             expYear: "2030", code: "789", notes: nil, customFields: [])), reprompt: 0)
    }

    private func rows(_ data: Data) throws -> [[String: Any]] {
        try XCTUnwrap((JSONSerialization.jsonObject(with: data) as? [String: Any])?["items"] as? [[String: Any]])
    }

    func testPrivateWindowFillLeavesNoLastUsedEntry() async throws {
        for (privateWindow, remembered) in [(true, false), (false, true)] {
            let session = SafariFillSession()
            let listed = try rows(await session.handle(request(["privateWindow": privateWindow]), peerTrusted: true, generation: 1, items: [card]))
            let id = try XCTUnwrap(listed.first?["requestID"] as? String)
            _ = try await session.handle(request(["action": "fill", "itemID": "one", "requestID": id, "privateWindow": privateWindow]),
                                         peerTrusted: true, generation: 1, items: [card])
            let again = try rows(await session.handle(request(), peerTrusted: true, generation: 1, items: [card]))
            XCTAssertEqual(again.first?["recent"] as? Bool == true, remembered, "private: \(privateWindow)")
        }
    }

    // MARK: - Replies are gated before conversion

    func testReplyGateAdmitsOnlyExpectedIDsWithinAllowanceAndRate() {
        let gate = SafariReplyGate()
        XCTAssertFalse(gate.admit("unknown"))
        gate.expect("a", allowance: 2)
        XCTAssertTrue(gate.admit("a"))
        XCTAssertTrue(gate.admit("a"))
        XCTAssertFalse(gate.admit("a"), "Allowance used up")
        gate.expect("b", allowance: 1)
        gate.forget("b")
        XCTAssertFalse(gate.admit("b"), "Forgotten when the request ended")

        let flood = SafariReplyGate()
        flood.expect("c", allowance: .max)
        let now = ContinuousClock.now
        for _ in 0..<SafariReplyGate.maxPerSecond { XCTAssertTrue(flood.admit("c", now: now)) }
        XCTAssertFalse(flood.admit("c", now: now), "Rate limit")
        XCTAssertTrue(flood.admit("c", now: now + .seconds(2)))
    }

    func testConversionBudgetRejectsOversizedReplies() {
        var small = SafariJSON.Budget(nodes: 10, characters: 100)
        XCTAssertNotNil(SafariJSON(foundation: ["id": "x", "list": [1, 2, 3]], depth: 8, budget: &small))
        var nodes = SafariJSON.Budget(nodes: 10, characters: 100)
        XCTAssertNil(SafariJSON(foundation: ["list": Array(repeating: 1, count: 50)], depth: 8, budget: &nodes))
        var characters = SafariJSON.Budget(nodes: 10, characters: 100)
        XCTAssertNil(SafariJSON(foundation: ["text": String(repeating: "a", count: 200)], depth: 8, budget: &characters))
    }

    // MARK: - New and confirmation password boxes in every language

    func testNewAndConfirmPasswordLabelsAreNotCurrentPasswords() {
        for label in ["新しいパスワード", "パスワード（確認）", "새 비밀번호", "비밀번호 확인", "Neues Passwort", "Confirm password"] {
            XCTAssertNil(SafariPageAnalysis.classify(autocomplete: "", hint: label, type: "password"), label)
        }
        XCTAssertEqual(SafariPageAnalysis.classify(autocomplete: "", hint: "現在のパスワード", type: "password"), "current-password")
        XCTAssertEqual(SafariPageAnalysis.classify(autocomplete: "", hint: "비밀번호", type: "password"), "current-password")
        XCTAssertEqual(SafariPageAnalysis.classify(autocomplete: "", hint: "CVC", type: "password"), "cc-csc")
    }

    // MARK: - Card frames are bound to one iframe instance

    func testHiddenSameOriginSiblingMakesTheFrameAmbiguous() {
        let shownRect = SafariRect(x: 20, y: 100, width: 400, height: 60)
        let shown = SafariFrameSnapshot(srcOrigin: "https://js.pay.test", rect: shownRect, visibility: F.visible(shownRect),
                                        contentWidth: 1000, contentHeight: 800)
        var hidden = shown
        hidden.visibility = SafariVisibility(json: nil)
        let frame = F.page([F.field(0, autocomplete: "cc-number")], origin: "https://js.pay.test", isTop: false, ancestors: ["https://shop.test"])

        let both = F.page([], frames: [shown, hidden])
        XCTAssertTrue(SafariCardFrames.candidates(top: both, topOrigin: "https://shop.test", frames: [frame]).isEmpty,
                      "Two iframes could hold this document: one is hidden, so nothing is offered")
        var otherSize = hidden
        otherSize.contentWidth = 300
        let distinct = F.page([], frames: [shown, otherSize])
        XCTAssertEqual(SafariCardFrames.candidates(top: distinct, topOrigin: "https://shop.test", frames: [frame]).count, 1)
        let onlyHidden = F.page([], frames: [hidden])
        XCTAssertTrue(SafariCardFrames.candidates(top: onlyHidden, topOrigin: "https://shop.test", frames: [frame]).isEmpty)
        var unmeasured = shown
        unmeasured.contentWidth = -1
        XCTAssertTrue(SafariCardFrames.candidates(top: F.page([], frames: [unmeasured]), topOrigin: "https://shop.test", frames: [frame]).isEmpty)
    }

    func testNestedFrameNeedsEveryLevelBound() {
        let rect = SafariRect(x: 20, y: 100, width: 400, height: 60)
        let outerElement = SafariFrameSnapshot(srcOrigin: "https://widget.test", rect: rect, visibility: F.visible(rect), contentWidth: 1000, contentHeight: 800)
        let innerElement = SafariFrameSnapshot(srcOrigin: "https://pay.test", rect: rect, visibility: F.visible(rect), contentWidth: 1000, contentHeight: 800)
        let top = F.page([], frames: [outerElement])
        let outer = F.page([], origin: "https://widget.test", isTop: false, ancestors: ["https://shop.test"], frames: [innerElement])
        let inner = F.page([F.field(0, autocomplete: "cc-number")], origin: "https://pay.test", isTop: false,
                           ancestors: ["https://widget.test", "https://shop.test"])
        let found = SafariCardFrames.candidates(top: top, topOrigin: "https://shop.test", frames: [outer, inner])
        XCTAssertEqual(found.map(\.origin), ["https://pay.test"])
        XCTAssertEqual(found.first?.embedder, "https://widget.test")
        XCTAssertTrue(SafariCardFrames.candidates(top: top, topOrigin: "https://shop.test", frames: [inner]).isEmpty, "Parent frame unknown")
    }

    // MARK: - Socket path limit (audit)

    /// sun_path holds 104 bytes. The App Group path grows with the account name; past the
    /// limit the socket is bound and connected relative to its folder.
    func testSocketPathLengthLimit() {
        let suffix = "/Library/Group Containers/group.us.myong.vaultpass/" + SafariSocket.fileName
        XCTAssertTrue(SafariSocket.fitsAddress("/Users/ann" + suffix))
        // The group ID is part of the path, so the longest user name that fits follows its length.
        XCTAssertTrue(SafariSocket.fitsAddress("/Users/" + String(repeating: "a", count: 34) + suffix), "103 bytes")
        XCTAssertFalse(SafariSocket.fitsAddress("/Users/" + String(repeating: "a", count: 35) + suffix), "104 bytes plus terminator")
        XCTAssertTrue(SafariSocket.fitsAddress(SafariSocket.fileName), "The relative fallback always fits")
    }

    // MARK: - Login Priority field name (audit)

    func testRankingUsesTheConfiguredPriorityFieldName() {
        func login(_ id: String, priority: String?) -> VaultItem {
            let fields = priority.map { [CustomField(name: "rank", value: $0, type: .text, linkedId: nil)] } ?? []
            let content = LoginContent(username: id, password: "pw", uris: [.init(uri: "https://shop.test", matchType: nil)],
                                       totp: nil, notes: nil, customFields: fields)
            return VaultItem(id: id, name: id, isFavorite: false, isDeleted: false, creationDate: Date(), revisionDate: Date(), content: .login(content))
        }
        let items = [login("a", priority: nil), login("b", priority: "5")]
        let renamed = SafariFillProjection.order(items, origin: "https://shop.test", suggested: nil, recent: nil,
                                                 order: .bestMatch, lastUsed: [:], priorityFieldNames: ["rank"])
        XCTAssertEqual(renamed.map(\.id), ["b", "a"])
        let switchedOff = SafariFillProjection.order(items, origin: "https://shop.test", suggested: nil, recent: nil,
                                                     order: .bestMatch, lastUsed: [:], priorityFieldNames: [])
        XCTAssertEqual(switchedOff.map(\.id), ["a", "b"])
    }

    // MARK: - The index keeps no item content

    func testIndexHoldsNoItems() {
        let index = SafariItemIndex(items: [card], fingerprint: 1)
        for child in Mirror(reflecting: index).children {
            // Dynamic type, not `is`: an empty [Int] would pass an `is [VaultItem]` cast.
            let dynamicType = type(of: child.value)
            XCTAssertFalse(dynamicType == VaultItem.self || dynamicType == [VaultItem].self, child.label ?? "")
        }
        XCTAssertEqual(index.item("one", in: [card])?.id, "one")
        XCTAssertNil(index.item("one", in: []), "Read from the vault's current array, never kept")
    }

    func testSignInChainIsReadFromTheVaultWhenListed() async throws {
        let provider = VaultItem(id: "google", name: "Google", isFavorite: false, isDeleted: false, creationDate: Date(), revisionDate: Date(),
                                 content: .login(LoginContent(username: "ann@gmail.com", password: "pw", uris: [], totp: nil, notes: nil, customFields: [])))
        let site = VaultItem(id: "site", name: "Shop", isFavorite: false, isDeleted: false, creationDate: Date(), revisionDate: Date(),
                             content: .login(LoginContent(username: nil, password: nil, uris: [.init(uri: "https://shop.test", matchType: nil)], totp: nil, notes: nil,
                                                          customFields: [CustomField(name: ItemMetadata.signInName, value: "item:google", type: .text, linkedId: nil)])))
        let session = SafariFillSession()
        let listed = try rows(await session.handle(request(["kind": "login"]), peerTrusted: true, generation: 1, items: [site, provider]))
        XCTAssertEqual(listed.first?["signIn"] as? String, "Sign in with Google — ann@gmail.com")
    }
}
