import XCTest
import os
@testable import VaultPass

/// The toolbar badge: the app's count (`SafariFillSession.matchCount`) and the extension's
/// kept counts and text (`SafariToolbarBadge`).
final class SafariToolbarBadgeTests: XCTestCase {
    private func login(_ id: String, uri: String, reprompt: Int = 0) -> VaultItem {
        VaultItem(id: id, name: id, isFavorite: false, isDeleted: false, creationDate: Date(), revisionDate: Date(),
                  content: .login(LoginContent(username: "ann", password: "secret-\(id)", uris: [.init(uri: uri, matchType: .host)],
                                               totp: nil, notes: nil, customFields: [])),
                  reprompt: reprompt)
    }
    private func count(_ origin: String = "https://shop.test") throws -> Data {
        try JSONSerialization.data(withJSONObject: ["version": 1, "action": "count", "kind": "login", "origin": origin, "topOrigin": origin,
                                                    "confirmHTTP": false, "confirmFrame": false] as [String: Any])
    }
    private func object(_ data: Data) throws -> [String: Any] {
        try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
    }

    // MARK: - App

    func testCountIsTheNumberOfListableLoginsAndNothingElse() async throws {
        let items = [login("a", uri: "https://shop.test"), login("b", uri: "https://shop.test"),
                     login("c", uri: "https://other.test"), login("d", uri: "https://shop.test", reprompt: 1)]
        let reply = try await SafariFillSession().matchCount(count(), peerTrusted: true, generation: 1, items: items)
        let answer = try object(reply)
        XCTAssertEqual(answer["status"] as? String, "ok")
        XCTAssertEqual(answer["count"] as? Int, 2, "other sites and reprompt items are not listed, so not counted")
        XCTAssertEqual(Set(answer.keys), ["version", "status", "count"])
        let text = String(decoding: reply, as: UTF8.self)
        XCTAssertFalse(text.contains("secret-"))
        XCTAssertFalse(text.contains("ann"))
    }

    func testCountMakesNoGrantAndReusesTheListing() async throws {
        let session = SafariFillSession(), items = [login("a", uri: "https://shop.test")]
        _ = try await session.matchCount(count(), peerTrusted: true, generation: 1, items: items)
        _ = try await session.matchCount(count(), peerTrusted: true, generation: 1, items: items)
        let built = await session.listingsBuilt
        XCTAssertEqual(built, 1)
        // No grant: a fill naming the item has nothing to use.
        let fill = try JSONSerialization.data(withJSONObject: ["version": 1, "action": "fill", "kind": "login", "origin": "https://shop.test",
                                                               "topOrigin": "https://shop.test", "confirmHTTP": false, "confirmFrame": false,
                                                               "tabID": 7, "frameID": 0, "itemID": "a", "requestID": "guess"] as [String: Any])
        do { _ = try await session.handle(fill, peerTrusted: true, generation: 1, items: items); XCTFail("Filled without a listing") } catch {}
    }

    func testCountRefusesUntrustedPeersFramesAndFloods() async throws {
        let session = SafariFillSession(), items = [login("a", uri: "https://shop.test")]
        do { _ = try await session.matchCount(count(), peerTrusted: false, generation: 1, items: items); XCTFail("Peer") } catch {}
        let frame = try JSONSerialization.data(withJSONObject: ["version": 1, "action": "count", "kind": "login", "origin": "https://pay.test",
                                                                "topOrigin": "https://shop.test", "confirmHTTP": false, "confirmFrame": false] as [String: Any])
        do { _ = try await session.matchCount(frame, peerTrusted: true, generation: 1, items: items); XCTFail("Frame origin") } catch {}
        let now = Date()
        for _ in 0..<(SafariFillSession.countsPerMinute - 1) {
            _ = try await session.matchCount(count(), peerTrusted: true, generation: 1, items: items, now: now)
        }
        do { _ = try await session.matchCount(count(), peerTrusted: true, generation: 1, items: items, now: now); XCTFail("Flood") } catch {}
        // Its own budget: the popover's listing still works.
        let list = try JSONSerialization.data(withJSONObject: ["version": 1, "action": "summaries", "kind": "login", "origin": "https://shop.test",
                                                               "topOrigin": "https://shop.test", "confirmHTTP": false, "confirmFrame": false,
                                                               "tabID": 7, "frameID": 0] as [String: Any])
        _ = try await session.handle(list, peerTrusted: true, generation: 1, items: items, now: now)
    }

    // MARK: - Extension

    func testTextHidesZeroLockedAndUnavailableAndCapsLargeCounts() {
        XCTAssertNil(SafariToolbarBadge.text(.count(0)))
        XCTAssertNil(SafariToolbarBadge.text(.locked))
        XCTAssertNil(SafariToolbarBadge.text(.unavailable))
        XCTAssertEqual(SafariToolbarBadge.text(.count(3)), "3")
        XCTAssertEqual(SafariToolbarBadge.text(.count(99)), "99")
        XCTAssertEqual(SafariToolbarBadge.text(.count(140)), "99+")
    }

    @MainActor private final class Fake { var now = ContinuousClock.now; var answers: [String: SafariToolbarBadge.Answer] = [:]; var asked: [String] = [] }

    @MainActor private func badge(_ clock: Fake) -> SafariToolbarBadge {
        SafariToolbarBadge(.init(ask: { origin in
            clock.asked.append(origin)
            return clock.answers[origin] ?? .unavailable
        }, now: { clock.now }, lifetime: .seconds(30)))
    }

    @MainActor func testKeptCountsAreReusedUntilTheyAge() async {
        let clock = Fake(); clock.answers["https://shop.test"] = .count(2)
        let badge = badge(clock)
        let first = await badge.text(origin: "https://shop.test")
        let second = await badge.text(origin: "https://shop.test")
        XCTAssertEqual(first, "2")
        XCTAssertEqual(second, "2")
        XCTAssertEqual(clock.asked.count, 1, "a tab switch back to a known site asks nothing")
        clock.now += .seconds(31)
        clock.answers["https://shop.test"] = .count(3)
        let aged = await badge.text(origin: "https://shop.test")
        XCTAssertEqual(aged, "3")
        XCTAssertEqual(clock.asked.count, 2)
    }

    @MainActor func testLockedShowsNothingAndTheVaultSignalDropsKeptCounts() async {
        let clock = Fake(); clock.answers["https://shop.test"] = .count(2)
        let badge = badge(clock)
        _ = await badge.text(origin: "https://shop.test")
        clock.answers["https://shop.test"] = .locked
        badge.clear()
        let locked = await badge.text(origin: "https://shop.test")
        XCTAssertNil(locked)
        XCTAssertEqual(clock.asked.count, 2, "the lock dropped the kept count")
    }

    @MainActor func testPlainHTTPAndUnknownPagesAskNothing() async {
        let clock = Fake()
        let badge = badge(clock)
        let http = await badge.text(origin: "http://shop.test")
        let none = await badge.text(origin: nil)
        XCTAssertNil(http)
        XCTAssertNil(none)
        XCTAssertTrue(clock.asked.isEmpty)
    }

    func testAskReadsTheAppsReply() async throws {
        func client(_ reply: [String: Any]) throws -> SafariAppClient {
            let answer = try JSONSerialization.data(withJSONObject: reply)
            var app = SafariAppClient()
            app.transport = { request in
                let sent = try XCTUnwrap(JSONSerialization.jsonObject(with: request) as? [String: Any])
                XCTAssertEqual(sent["action"] as? String, "count")
                XCTAssertEqual(sent["kind"] as? String, "login")
                // The request must pass the app's own decoding.
                _ = try SafariFillRequest.decode(request)
                return answer
            }
            return app
        }
        let log = Logger(subsystem: "com.vaultpass", category: "tests")
        let ok = try await SafariToolbarBadge.ask(client(["version": 1, "status": "ok", "count": 4]), origin: "https://shop.test", log: log)
        let locked = try await SafariToolbarBadge.ask(client(["version": 1, "status": "locked"]), origin: "https://shop.test", log: log)
        let refused = try await SafariToolbarBadge.ask(client(["version": 1, "status": "rejected"]), origin: "https://shop.test", log: log)
        XCTAssertEqual(ok, .count(4))
        XCTAssertEqual(locked, .locked)
        XCTAssertEqual(refused, .unavailable)
    }
}
